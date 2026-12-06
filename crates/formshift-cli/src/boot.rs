// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    Result,
    bytes::{at, u16_at, u32_at},
    invalid, read,
    stage::TemporaryFile,
};
use formshift_common::{Guid, PatchEnvelope};
use std::{
    ffi::OsString,
    fs::{self, File},
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::Command,
};

const COLLECT: &str = "formshift-collect";
const APPLY: &str = "formshift-apply";
const DIR: &str = "EFI/formshift";
const EFI_SYSFS: &str = "/sys/firmware/efi";

#[derive(Debug, PartialEq, Eq)]
struct Esp {
    mountpoint: PathBuf,
    device: PathBuf,
    disk: PathBuf,
    partition: u32,
    partuuid: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeArch {
    X86_64,
    Aarch64,
}

impl PeArch {
    fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

pub fn arm(
    efi: &Path,
    mount: Option<&Path>,
    label: Option<&str>,
    dry_run: bool,
    apply: bool,
) -> Result<()> {
    let binary = read(efi)?;
    let arch = validate_pe(&binary)?;
    if !dry_run {
        check_host_arch(arch, std::env::consts::ARCH)?;
        require_uefi(Path::new(EFI_SYSFS))?;
    }
    let stem = if apply { APPLY } else { COLLECT };
    let label = label.unwrap_or(stem);
    if label.trim() != label || label.is_empty() || label.chars().any(char::is_control) {
        return Err(invalid(
            "boot label must be nonempty and contain no control characters or outer whitespace",
        )
        .into());
    }
    let mut esp = resolve_esp(mount)?;
    let dir = esp.mountpoint.join(DIR);
    if apply {
        validate_patch(&dir)?;
    }
    let dest = dir.join(format!("{stem}.efi"));
    if dry_run {
        println!(
            "Would copy {} (EFI architecture: {}) to {}",
            efi.display(),
            arch.as_str(),
            dest.display()
        );
        println!("Would run efibootmgr {:?}", create_args(&esp, label, stem));
        println!("Would run efibootmgr {:?}", next_args("NEW_BOOT_NUMBER"));
    } else {
        require_root()?;
        // Older kernels omit PARTUUID from partition uevents.
        if esp.partuuid.is_none() {
            esp.partuuid = probe_partuuid(&esp.device);
        }
        fs::create_dir_all(&dir)?;
        let directory = File::open(&dir)?;
        directory.lock()?;
        let previous = boot_state()?;
        if previous
            .entries
            .iter()
            .any(|entry| entry.loads(stem) && previous.ordered.contains(&entry.id))
        {
            return Err(invalid("an existing ordered boot entry references this loader").into());
        }
        let temp = TemporaryFile::write(&dir, &binary)?;
        fs::rename(&temp.0, &dest)?;
        directory.sync_all()?;
        let reuse = previous.reusable_entry(&esp, label, stem);
        let id = if let Some(id) = reuse {
            id
        } else {
            efibootmgr(&create_args(&esp, label, stem))?;
            let after = boot_state()?;
            let node = esp.gpt_device_node();
            let mut created = after.entries.iter().filter(|entry| {
                entry.label == label
                    && entry.loads(stem)
                    && !previous.entries.iter().any(|prior| prior.id == entry.id)
                    && !after.ordered.contains(&entry.id)
                    && node
                        .as_deref()
                        .is_none_or(|node| entry.has_device_node(node))
            });
            let entry = created
                .next()
                .ok_or_else(|| invalid("could not identify the new efibootmgr entry"))?;
            if created.next().is_some() {
                return Err(invalid("multiple new efibootmgr entries matched the loader").into());
            }
            entry.id
        };
        let id = format!("{id:04X}");
        efibootmgr(&next_args(&id))?;
        if reuse.is_some() {
            println!("Reusing Boot{id} ({label}); set BootNext to {id}.");
        } else {
            println!("Set BootNext to {id} ({label}).");
        }
    }
    // N3 ← SPEC Soul. Manual reboot instruction only.
    println!("Reboot manually when you are ready to launch the EFI application.");
    Ok(())
}

pub fn cleanup(mount: Option<&Path>, label: Option<&str>, dry_run: bool) -> Result<()> {
    if !dry_run {
        require_uefi(Path::new(EFI_SYSFS))?;
    }
    let esp = resolve_esp(mount)?;
    let dir = esp.mountpoint.join(DIR);
    if !dir.is_dir() {
        println!("No formshift EFI applications at {}.", dir.display());
        return Ok(());
    }
    if !dry_run {
        require_root()?;
    }
    let directory = File::open(&dir)?;
    directory.lock()?;
    let state = boot_state()?;
    for stem in cleanup_targets(&state, label)? {
        let file = dir.join(format!("{stem}.efi"));
        if !file.try_exists()? {
            continue;
        }
        if dry_run {
            println!("Would remove {}", file.display());
        } else {
            fs::remove_file(&file)?;
            println!("Removed {}", file.display());
        }
    }
    if !dry_run {
        directory.sync_all()?;
    }
    Ok(())
}

fn cleanup_targets(state: &BootState, label: Option<&str>) -> Result<Vec<&'static str>> {
    // N2 ← S1, D6. Deleting an EFI option through efibootmgr can rewrite the
    // persistent boot order. Clean up the installed loaders after their one-shot boot.
    let targets: Vec<_> = [COLLECT, APPLY]
        .into_iter()
        .filter(|stem| {
            label.is_none_or(|label| {
                state
                    .entries
                    .iter()
                    .any(|entry| entry.label == label && entry.loads(stem))
            })
        })
        .collect();
    for entry in state
        .entries
        .iter()
        .filter(|entry| targets.iter().any(|stem| entry.loads(stem)))
    {
        if state.ordered.contains(&entry.id) {
            return Err(invalid("an ordered boot entry references a selected loader").into());
        }
        if state.next == Some(entry.id) {
            return Err(invalid(
                "a selected loader has a pending one-shot launch; reboot manually before cleanup",
            )
            .into());
        }
    }
    Ok(targets)
}

fn validate_patch(dir: &Path) -> Result<()> {
    // F1 ← D1, D3
    let path = dir.join("patch.bin");
    PatchEnvelope::decode(&read(&path)?)
        .map_err(|error| invalid(format!("{}: {error}", path.display())))?;
    Ok(())
}

fn check_host_arch(pe_arch: PeArch, host_arch: &str) -> Result<()> {
    if pe_arch.as_str() != host_arch {
        return Err(invalid(format!(
            "EFI architecture {} does not match Linux host architecture {host_arch}",
            pe_arch.as_str()
        ))
        .into());
    }
    Ok(())
}

fn validate_pe(bytes: &[u8]) -> Result<PeArch> {
    if at::<2>(bytes, 0)? != *b"MZ" {
        return Err(invalid("EFI binary is missing the DOS signature").into());
    }
    let pe = u32_at(bytes, 0x3c)? as usize;
    if pe < 0x40 {
        return Err(invalid("EFI PE header overlaps the DOS header").into());
    }
    let coff = bytes
        .get(pe..)
        .ok_or_else(|| invalid("EFI PE header offset is out of bounds"))?;
    if at::<4>(coff, 0)? != *b"PE\0\0" {
        return Err(invalid("EFI binary is missing the PE signature").into());
    }
    let arch = match u16_at(coff, 4)? {
        0x8664 => PeArch::X86_64,
        0xaa64 => PeArch::Aarch64,
        machine => {
            return Err(invalid(format!("unsupported EFI PE machine {machine:#06x}")).into());
        }
    };
    let size = usize::from(u16_at(coff, 20)?);
    let header = coff
        .get(24..24 + size)
        .ok_or_else(|| invalid("truncated PE optional header"))?;
    if size < 112 || u16_at(header, 0)? != 0x020b || u16_at(header, 68)? != 10 {
        return Err(invalid("EFI binary must be a PE32+ EFI application (subsystem 10)").into());
    }
    Ok(arch)
}

fn resolve_esp(mount: Option<&Path>) -> Result<Esp> {
    let override_path = mount.map(fs::canonicalize).transpose()?;
    let candidates = [
        Path::new("/boot/efi"),
        Path::new("/efi"),
        Path::new("/boot"),
    ];
    let override_path = override_path.as_deref();
    let candidates = match override_path {
        Some(ref path) => std::slice::from_ref(path),
        None => &candidates,
    };
    for candidate in candidates {
        let _ = fs::metadata(candidate);
    }
    let mounts = fs::read("/proc/mounts")?;
    find_esp(&mounts, candidates, Path::new("/sys/class/block"), |path| {
        fs::canonicalize(path)
    })
}

fn find_esp(
    mounts: &[u8],
    candidates: &[&Path],
    sys_block: &Path,
    device_path: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<Esp> {
    for candidate in candidates {
        for line in mounts.split(|&byte| byte == b'\n').rev() {
            let mut fields = line
                .split(|byte| byte.is_ascii_whitespace())
                .filter(|field| !field.is_empty());
            let (Some(source), Some(mountpoint), Some(kind)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            // The last record for a mountpoint is the visible mount.
            if mount_path(mountpoint) != *candidate {
                continue;
            }
            let source = mount_path(source);
            if !matches!(kind, b"vfat" | b"msdos") || !source.starts_with("/dev") {
                break;
            }
            let path = device_path(&source)?;
            let partition_name = path
                .file_name()
                .ok_or_else(|| invalid("ESP has no block device name"))?;
            let partition_path = fs::canonicalize(sys_block.join(partition_name))?;
            let number: u32 = fs::read_to_string(partition_path.join("partition"))?
                .trim()
                .parse()?;
            if number == 0 {
                return Err(invalid("ESP sysfs partition number is zero").into());
            }
            let disk = partition_path
                .parent()
                .and_then(Path::file_name)
                .ok_or_else(|| invalid("ESP has no parent disk in sysfs"))?;
            return Ok(Esp {
                mountpoint: candidate.to_path_buf(),
                disk: Path::new("/dev").join(disk),
                device: path,
                partition: number,
                partuuid: read_partuuid(&partition_path),
            });
        }
    }
    Err(invalid("no mounted FAT ESP found; specify its mountpoint with --esp").into())
}

fn read_partuuid(partition_path: &Path) -> Option<String> {
    fs::read_to_string(partition_path.join("uevent"))
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("PARTUUID=")
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned)
}

fn probe_partuuid(device: &Path) -> Option<String> {
    let output = Command::new("blkid")
        .args([
            "--probe",
            "--match-tag",
            "PART_ENTRY_UUID",
            "--output",
            "value",
            "--",
        ])
        .arg(device)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    Some(value.trim().parse::<Guid>().ok()?.to_string())
}

impl Esp {
    fn gpt_device_node(&self) -> Option<String> {
        let uuid = self.partuuid.as_deref()?.parse::<Guid>().ok()?;
        Some(format!("hd({},gpt,{uuid},", self.partition))
    }
}

fn mount_path(input: &[u8]) -> PathBuf {
    let mut input = input;
    let mut value = Vec::new();
    while let Some((&byte, rest)) = input.split_first() {
        if byte == b'\\'
            && let Some(code) = rest.first_chunk::<3>()
        {
            let decoded = match code {
                b"040" => Some(b' '),
                b"011" => Some(b'\t'),
                b"012" => Some(b'\n'),
                b"134" => Some(b'\\'),
                _ => None,
            };
            if let Some(decoded) = decoded {
                value.push(decoded);
                input = &rest[3..];
                continue;
            }
        }
        value.push(byte);
        input = rest;
    }
    OsString::from_vec(value).into()
}

// N2 ← S1, D6. Create an entry outside the persistent order; select it once.
fn create_args(esp: &Esp, label: &str, stem: &str) -> Vec<OsString> {
    vec![
        "-C".into(),
        "-d".into(),
        esp.disk.as_os_str().to_owned(),
        "-p".into(),
        esp.partition.to_string().into(),
        "-L".into(),
        label.into(),
        "-l".into(),
        loader(stem).into(),
    ]
}

fn next_args(id: &str) -> Vec<OsString> {
    vec!["-n".into(), id.into()]
}

fn loader(stem: &str) -> String {
    format!("\\EFI\\formshift\\{stem}.efi")
}

fn efibootmgr(args: &[OsString]) -> Result<String> {
    let output = Command::new("efibootmgr")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                invalid(
                    "efibootmgr was not found in PATH; install your distro's efibootmgr package",
                )
            } else {
                error
            }
        })?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "efibootmgr failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn require_uefi(path: &Path) -> Result<()> {
    if !path.is_dir() {
        return Err(invalid(format!(
            "the host is not booted in UEFI mode ({} is missing)",
            path.display()
        ))
        .into());
    }
    Ok(())
}

fn require_root() -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1));
    if uid != Some("0") {
        return Err(invalid("this operation requires root; use --dry-run to preview").into());
    }
    Ok(())
}

#[derive(Debug, Default)]
struct BootState {
    next: Option<u16>,
    ordered: Vec<u16>,
    entries: Vec<BootEntry>,
}

impl BootState {
    // N2 ← S1, D6. Apply deterministic reuse only to entries outside the persistent order.
    fn reusable_entry(&self, esp: &Esp, label: &str, stem: &str) -> Option<u16> {
        let node = esp.gpt_device_node()?;
        self.entries
            .iter()
            .filter(|entry| {
                !self.ordered.contains(&entry.id)
                    && entry.label == label
                    && entry.loads(stem)
                    && entry.has_device_node(&node)
            })
            .map(|entry| entry.id)
            .min()
    }
}

#[derive(Debug)]
struct BootEntry {
    id: u16,
    label: String,
    path: String,
}

impl BootEntry {
    fn has_device_node(&self, prefix: &str) -> bool {
        self.path
            .to_ascii_lowercase()
            .split('/')
            .any(|node| node.starts_with(prefix))
    }

    fn loads(&self, stem: &str) -> bool {
        let path = self.path.to_ascii_lowercase();
        let loader = loader(stem).to_ascii_lowercase();
        path.match_indices(&loader).any(|(start, _)| {
            let before = &path[..start];
            let after = &path[start + loader.len()..];
            if before.ends_with("file(") {
                after.starts_with(')')
            } else {
                let prefix_ok = before.is_empty()
                    || before.ends_with('/')
                    || before.ends_with(char::is_whitespace);
                let suffix_ok = after.is_empty()
                    || after.starts_with('/')
                    || after.starts_with(char::is_whitespace);
                prefix_ok && suffix_ok
            }
        })
    }
}

fn boot_state() -> Result<BootState> {
    parse_boot_state(&efibootmgr(&["-v".into()])?)
}

fn parse_boot_state(text: &str) -> Result<BootState> {
    let mut state = BootState::default();
    for rest in text.lines().filter_map(|line| line.strip_prefix("Boot")) {
        if let Some(id) = rest.strip_prefix("Next:") {
            state.next = Some(u16::from_str_radix(id.trim(), 16)?);
        } else if let Some(order) = rest.strip_prefix("Order:") {
            for id in order.trim().split(',').filter(|id| !id.is_empty()) {
                state.ordered.push(u16::from_str_radix(id, 16)?);
            }
        } else if let Some(id) = rest.get(..4)
            && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            && let Some((label, path)) = rest[4..]
                .trim_start_matches('*')
                .trim_start()
                .split_once('\t')
        {
            state.entries.push(BootEntry {
                id: u16::from_str_radix(id, 16)?,
                label: label.trim_end().into(),
                path: path.into(),
            });
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests;
