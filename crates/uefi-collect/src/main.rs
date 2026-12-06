// SPDX-License-Identifier: BSD-3-Clause

#![no_std]
#![no_main]

extern crate alloc;

mod smbios;

use alloc::{string::String, vec, vec::Vec};
use core::{fmt, fmt::Write as _, ptr};
use formshift_common::{BiosIdentity, Guid, VarEntry, VarsArchive};
use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams};
use uefi::fs::{self, FileSystem};
use uefi::prelude::*;
use uefi::proto::{loaded_image::LoadedImage, media::fs::SimpleFileSystem};
use uefi::runtime::{self, ResetType, VariableVendor};
use uefi::{CStr16, Status, cstr16};
use uefi_raw::protocol::hii::database::HiiDatabaseProtocol;

const SNAPSHOT: &CStr16 = cstr16!(r"\EFI\formshift\snapshot");
const LOG: &CStr16 = cstr16!(r"\EFI\formshift\snapshot\collect.log");

#[entry]
fn main() -> Status {
    if let Err(error) = uefi::helpers::init() {
        return error.status();
    }

    let mut fs = match open_esp() {
        Ok(fs) => fs,
        Err(error) => {
            uefi::println!("formshift: cannot open loaded image ESP: {error:?}");
            return error.status();
        }
    };
    if let Err(error) = fs.create_dir_all(SNAPSHOT) {
        uefi::println!("formshift: cannot create snapshot directory: {error:?}");
        return fs_status(error);
    }

    let mut trace = Trace(String::new());
    trace.line(format_args!("collection started"));
    // Invalidate any previous success marker before updating snapshot files.
    if let Err(error) = fs.write(LOG, trace.0.as_bytes()) {
        uefi::println!("formshift: cannot initialize collect.log: {error:?}");
        return fs_status(error);
    }

    let status = match collect(&mut fs, &mut trace) {
        Ok(()) => {
            trace.0.push_str("collection success\n");
            Status::SUCCESS
        }
        Err(status) => {
            trace.line(format_args!("collection failed: {status:?}"));
            status
        }
    };
    if let Err(error) = fs.write(LOG, trace.0.as_bytes()) {
        uefi::println!("formshift: cannot flush collect.log: {error:?}");
        return fs_status(error);
    }

    drop(fs);
    if status == Status::SUCCESS {
        uefi::println!("formshift: collection success");
        runtime::reset(ResetType::COLD, Status::SUCCESS, None);
    }
    status
}

fn open_esp() -> uefi::Result<FileSystem> {
    let agent = boot::image_handle();
    // SAFETY: Firmware keeps the running image loaded. We only read its device handle.
    let image = unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams {
                handle: agent,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }?;
    let device = image.device().ok_or(Status::NOT_FOUND)?;
    // SAFETY: The boot volume stays installed for this application. Collection
    // uses synchronous filesystem operations and never disconnects the device.
    let volume = unsafe {
        boot::open_protocol::<SimpleFileSystem>(
            OpenProtocolParams {
                handle: device,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }?;
    Ok(FileSystem::new(volume))
}

fn fs_status(error: fs::Error) -> Status {
    match error {
        fs::Error::Io(error) => error.uefi_error.status(),
        _ => Status::INVALID_PARAMETER,
    }
}

struct Trace(String);

impl Trace {
    fn line(&mut self, line: fmt::Arguments<'_>) {
        // All trace messages use ASCII literals, statuses, numbers and GUIDs.
        let _ = writeln!(self.0, "{line}");
        uefi::println!("formshift: {line}");
    }
}

// N1 ← S1, D2. Firmware collection uses query and export services.
fn collect(fs: &mut FileSystem, trace: &mut Trace) -> Result<(), Status> {
    trace.line(format_args!("exporting HII package lists"));
    let hii = export_hii()?;
    let hii_len = hii.len();
    fs.write(cstr16!(r"\EFI\formshift\snapshot\hii.bin"), hii)
        .map_err(fs_status)?;
    trace.line(format_args!("wrote hii.bin ({hii_len} bytes)"));

    trace.line(format_args!("enumerating UEFI variables"));
    let (vars, skipped) = collect_vars(trace)?;
    let var_count = vars.entries.len();
    let bytes = vars.encode().map_err(|_| Status::BAD_BUFFER_SIZE)?;
    fs.write(cstr16!(r"\EFI\formshift\snapshot\vars.bin"), bytes)
        .map_err(fs_status)?;
    trace.line(format_args!(
        "wrote vars.bin ({var_count} variables, {skipped} skipped)"
    ));

    trace.line(format_args!("reading SMBIOS tables"));
    let (identity, source) = smbios::identity()?;
    let meta = metadata(&identity, hii_len, var_count, skipped);
    fs.write(
        cstr16!(r"\EFI\formshift\snapshot\meta.json"),
        meta.as_bytes(),
    )
    .map_err(fs_status)?;
    trace.line(format_args!("wrote meta.json ({source})"));
    Ok(())
}

#[repr(transparent)]
#[uefi::proto::unsafe_protocol(HiiDatabaseProtocol::GUID)]
struct HiiDatabase(HiiDatabaseProtocol);

fn export_hii() -> Result<Vec<u8>, Status> {
    let handle = boot::get_handle_for_protocol::<HiiDatabase>().map_err(|error| error.status())?;
    // SAFETY: The firmware HII database stays installed during the synchronous
    // export. We only call ExportPackageLists and never disconnect its driver.
    let database = unsafe {
        boot::open_protocol::<HiiDatabase>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .map_err(|error| error.status())?;
    let mut data = Vec::<u8>::new();
    loop {
        let mut size = data.len();
        let buffer = if data.is_empty() {
            ptr::null_mut()
        } else {
            data.as_mut_ptr()
        };
        // SAFETY: The protocol is open and the output is writable for size bytes.
        // A null buffer with size zero queries the needed size. A null HII handle
        // selects every package list (UEFI 2.10, section 34.8.6).
        let status = unsafe {
            (database.0.export_package_lists)(
                &database.0,
                ptr::null_mut(),
                &mut size,
                buffer.cast(),
            )
        };
        match status {
            Status::BUFFER_TOO_SMALL => grow(&mut data, size)?,
            Status::SUCCESS if size > 0 && size <= data.len() => {
                data.truncate(size);
                return Ok(data);
            }
            Status::SUCCESS => return Err(Status::COMPROMISED_DATA),
            error => return Err(error),
        }
    }
}

fn collect_vars(trace: &mut Trace) -> Result<(VarsArchive, usize), Status> {
    let mut entries = Vec::new();
    let mut skipped = 0;
    let mut name = vec![0_u16; 512];
    let mut vendor = VariableVendor(uefi::Guid::ZERO);
    let mut data = Vec::new();

    loop {
        match runtime::get_next_variable_key(&mut name, &mut vendor) {
            Ok(()) => {}
            Err(error) if error.status() == Status::NOT_FOUND => break,
            Err(error) => {
                let required = error.data().ok_or(error.status())?;
                grow(&mut name, required)?;
                continue;
            }
        }

        let guid = Guid(vendor.0.to_bytes());
        let result = match CStr16::from_u16_until_nul(&name) {
            Ok(key) if !key.is_empty() => read_variable(key, &vendor, &mut data),
            _ if name[0] != 0 && name.contains(&0) => Err(Status::COMPROMISED_DATA),
            _ => return Err(Status::COMPROMISED_DATA),
        };
        match result {
            Ok(entry) => entries.push(entry),
            Err(status) => {
                trace.line(format_args!(
                    "skipped variable #{} ({guid}): {status:?}",
                    entries.len() + skipped + 1
                ));
                skipped += 1;
            }
        }
    }
    Ok((VarsArchive { entries }, skipped))
}

fn read_variable(
    key: &CStr16,
    vendor: &VariableVendor,
    buffer: &mut Vec<u8>,
) -> Result<VarEntry, Status> {
    loop {
        match runtime::get_variable(key, vendor, buffer) {
            Ok((data, attrs)) => {
                return Ok(VarEntry {
                    guid: Guid(vendor.0.to_bytes()),
                    attrs: attrs.bits(),
                    name: key.to_u16_slice().to_vec(),
                    data: data.to_vec(),
                });
            }
            Err(error) => {
                let required = error.data().ok_or(error.status())?;
                grow(buffer, required)?;
            }
        }
    }
}

fn grow<T: Copy + Default>(buffer: &mut Vec<T>, required: usize) -> Result<(), Status> {
    let extra = required
        .checked_sub(buffer.len())
        .filter(|&extra| extra > 0)
        .ok_or(Status::COMPROMISED_DATA)?;
    buffer
        .try_reserve_exact(extra)
        .map_err(|_| Status::OUT_OF_RESOURCES)?;
    buffer.resize(required, T::default());
    Ok(())
}

fn metadata(identity: &BiosIdentity, hii_size: usize, variables: usize, skipped: usize) -> String {
    let mut json = String::from("{\n");
    for (key, value) in [
        ("bios_vendor", &identity.bios_vendor),
        ("bios_version", &identity.bios_version),
        ("bios_release_date", &identity.bios_release_date),
        ("system_manufacturer", &identity.system_manufacturer),
        ("system_product", &identity.system_product),
    ] {
        let _ = write!(json, "  \"{key}\": ");
        push_json_string(&mut json, value);
        json.push_str(",\n");
    }
    json.push_str("  \"fingerprint_sha256\": \"");
    for byte in identity.fingerprint_sha256() {
        let _ = write!(json, "{byte:02x}");
    }
    let _ = write!(
        json,
        "\",\n  \"hii_bytes\": {hii_size},\n  \"variable_count\": {variables},\n  \"variables_skipped\": {skipped}\n}}\n"
    );
    json
}

fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}
