// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::test_support::TestDir;
use std::os::unix::fs::symlink;

const PARTUUID: &str = "01234567-89ab-cdef-0123-456789abcdef";
const OTHER_PARTUUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn pe32_plus(machine: u16) -> Vec<u8> {
    let mut pe = vec![0; 64 + 24 + 112];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&machine.to_le_bytes());
    pe[84..86].copy_from_slice(&112u16.to_le_bytes());
    pe[88..90].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[156..158].copy_from_slice(&10u16.to_le_bytes());
    pe
}

// D6 ← S1. Validate the complete bounded header for either EFI architecture.
#[test]
fn validates_pe32_plus_efi_application() {
    for (machine, arch) in [(0x8664, PeArch::X86_64), (0xaa64, PeArch::Aarch64)] {
        let good = pe32_plus(machine);
        assert_eq!(validate_pe(&good).unwrap(), arch);
        for end in 0..good.len() {
            assert!(validate_pe(&good[..end]).is_err(), "{arch:?} length {end}");
        }
        for (offset, patch) in [
            (0, &[0, 0][..]),
            (0x3c, &[0xff; 4]),
            (0x3c, &[1, 0, 0, 0]),
            (64, &[0, 0]),
            (84, &[69, 0]),
            (88, &[0x0b, 0x01]),
            (156, &[11, 0]),
        ] {
            let mut bad = good.clone();
            bad[offset..offset + patch.len()].copy_from_slice(patch);
            assert!(validate_pe(&bad).is_err(), "{arch:?} offset {offset:#x}");
        }
    }
}

// D6 ← S1. A valid optional header cannot make an unsupported machine bootable.
#[test]
fn rejects_unsupported_pe_machines() {
    for machine in [0, 0x014c, 0x01c4, 0x5064] {
        let error = validate_pe(&pe32_plus(machine)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("unsupported EFI PE machine {machine:#06x}")
        );
    }
}

// D6 ← S1. Match both supported architectures and reject cross-architecture arming.
#[test]
fn checks_efi_architecture_against_linux_host() {
    for (arch, native, foreign) in [
        (PeArch::X86_64, "x86_64", "aarch64"),
        (PeArch::Aarch64, "aarch64", "x86_64"),
    ] {
        assert!(check_host_arch(arch, native).is_ok());
        let error = check_host_arch(arch, foreign).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("EFI architecture {native}"))
        );
        assert!(
            error
                .to_string()
                .contains(&format!("Linux host architecture {foreign}"))
        );
        assert!(check_host_arch(arch, "riscv64").is_err());
    }
}

// D6 ← S1. The mismatch guard runs before ESP access on both arming paths.
#[test]
fn arm_checks_architecture_except_in_dry_run() {
    let t = TestDir::new();
    let machine = if std::env::consts::ARCH == "aarch64" {
        0x8664
    } else {
        0xaa64
    };
    let efi = t.0.join("foreign.efi");
    fs::write(&efi, pe32_plus(machine)).unwrap();
    let missing_esp = t.0.join("missing");
    for apply in [false, true] {
        let error = arm(&efi, Some(&missing_esp), None, false, apply).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match Linux host architecture")
        );
        let error = arm(&efi, Some(&missing_esp), None, true, apply).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
    }
}

// D6 ← S1. Resolve aliases and partition parents using actual sysfs topology.
#[test]
fn discovers_mount_and_disk_with_sysfs() {
    let t = TestDir::new();
    let sys = t.0.join("class/block");
    fs::create_dir_all(&sys).unwrap();
    for (disk, part, index) in [
        ("sdb", "sdb1", 1),
        ("nvme3n4", "nvme3n4p7", 7),
        ("mmcblk3", "mmcblk3p4", 4),
    ] {
        let target = t.0.join("devices").join(disk).join(part);
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("partition"), index.to_string()).unwrap();
        if index == 7 {
            fs::write(
                target.join("uevent"),
                format!("DEVNAME={part}\nDEVTYPE=partition\nPARTN={index}\nPARTUUID={PARTUUID}\n"),
            )
            .unwrap();
        }
        symlink(target, sys.join(part)).unwrap();
    }
    let mounts = b"/dev/sdb2 /boot ext4 rw 0 0\n/dev/sdb1 /efi msdos rw 0 0\n/dev/disk/by-partuuid/token /boot/my\\040esp vfat rw 0 0\n/dev/mmcblk3p4 /boot/efi vfat rw 0 0\n";
    let resolve = |path: &Path| {
        Ok(if path.ends_with("token") {
            "/dev/nvme3n4p7".into()
        } else {
            path.into()
        })
    };
    for (mount, device, disk, partition, partuuid) in [
        ("/boot/efi", "/dev/mmcblk3p4", "/dev/mmcblk3", 4, None),
        (
            "/boot/my esp",
            "/dev/nvme3n4p7",
            "/dev/nvme3n4",
            7,
            Some(PARTUUID),
        ),
        ("/efi", "/dev/sdb1", "/dev/sdb", 1, None),
    ] {
        assert_eq!(
            find_esp(mounts, &[Path::new(mount)], &sys, resolve).unwrap(),
            Esp {
                mountpoint: mount.into(),
                device: device.into(),
                disk: disk.into(),
                partition,
                partuuid: partuuid.map(str::to_owned),
            }
        );
    }
    assert!(find_esp(mounts, &[Path::new("/boot")], &sys, resolve).is_err());
    let overmounted = [mounts.as_slice(), b"tmpfs /boot/efi tmpfs rw 0 0\n"].concat();
    assert!(find_esp(&overmounted, &[Path::new("/boot/efi")], &sys, resolve).is_err());
    assert!(
        find_esp(
            b"/dev/sdb /boot/efi vfat rw 0 0\n",
            &[Path::new("/boot/efi")],
            &sys,
            resolve
        )
        .is_err()
    );
    assert_eq!(
        mount_path(b"/a\\011b\\012c\\134d"),
        Path::new("/a\tb\nc\\d")
    );
}

// N2, N3 ← S1, D6. Assert the complete argument allowlist for every mutation.
#[test]
fn only_create_and_one_shot_arguments_are_constructed() {
    let esp = Esp {
        mountpoint: "/efi".into(),
        device: "/dev/nvme3n4p7".into(),
        disk: "/dev/nvme3n4".into(),
        partition: 7,
        partuuid: None,
    };
    assert_eq!(
        create_args(&esp, "Collector 2", COLLECT),
        [
            "-C",
            "-d",
            "/dev/nvme3n4",
            "-p",
            "7",
            "-L",
            "Collector 2",
            "-l",
            r"\EFI\formshift\formshift-collect.efi"
        ]
    );
    assert_eq!(
        create_args(&esp, "apply", APPLY),
        [
            "-C",
            "-d",
            "/dev/nvme3n4",
            "-p",
            "7",
            "-L",
            "apply",
            "-l",
            r"\EFI\formshift\formshift-apply.efi"
        ]
    );
    assert_eq!(next_args("000A"), ["-n", "000A"]);
}

// D6 ← S1. A legacy-mode host has no UEFI sysfs directory.
#[test]
fn checks_host_uefi_mode() {
    let t = TestDir::new();
    let sysfs = t.0.join("efi");
    let error = require_uefi(&sysfs).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("host is not booted in UEFI mode")
    );
    fs::create_dir(&sysfs).unwrap();
    assert!(require_uefi(&sysfs).is_ok());
}

// N2 ← S1, D6. Reuse requires the same GPT partition, loader, and label.
#[test]
fn reuses_lowest_matching_unordered_entry() {
    let mut esp = Esp {
        mountpoint: "/efi".into(),
        device: "/dev/sdb1".into(),
        disk: "/dev/sdb".into(),
        partition: 1,
        partuuid: Some(PARTUUID.into()),
    };
    let loader = loader(COLLECT);
    let upper_uuid = PARTUUID.to_ascii_uppercase();
    let entries = format!(
        "Boot000A* Collector\tHD(1,GPT,{PARTUUID},0x28,0x96000)/File({loader})\n\
         Boot0006* Collector\tPciRoot(0)/hD(1,GpT,{upper_uuid},0x28,0x96000)/{loader}\n\
         Boot0003* Collector\tHD(1,GPT,{PARTUUID},0x28,0x96000)/File({loader})\n\
         Boot0001* Collector\tHD(1,GPT,{OTHER_PARTUUID},0x28,0x96000)/File({loader})\n\
         Boot0002* Collector\tHD(2,GPT,{PARTUUID},0x28,0x96000)/File({loader})\n\
         Boot0000* Other\tHD(1,GPT,{PARTUUID},0x28,0x96000)/File({loader})\n"
    );
    let mut state = parse_boot_state(&entries).unwrap();
    state.ordered = vec![3, 1];
    assert_eq!(state.reusable_entry(&esp, "Collector", COLLECT), Some(6));
    assert_eq!(state.reusable_entry(&esp, "Collector", APPLY), None);
    state.ordered.extend([6, 10]);
    assert_eq!(state.reusable_entry(&esp, "Collector", COLLECT), None);
    state.ordered.clear();
    esp.partuuid = None;
    assert_eq!(state.reusable_entry(&esp, "Collector", COLLECT), None);
}

// N2 ← S1, D6. Cleanup only selects owned files without a pending or ordered launch.
#[test]
fn cleanup_respects_pending_and_ordered_entries() {
    let entries = concat!(
        "Boot0002* Test label\tHD(1,GPT,123)/File(\\EFI\\formshift\\formshift-collect.efi)..\n",
        "Boot000B* Other\tHD(3,GPT,124)/File(\\EFI\\ubuntu\\shimx64.efi)\n",
        "Boot000C* formshift-apply\tHD(3,GPT,124)/File(\\EFI\\formshift\\formshift-apply.efi)\n",
    );
    let state =
        parse_boot_state(&format!("BootNext: 000B\nBoot{}: 000B\n{entries}", "Order")).unwrap();
    assert_eq!(cleanup_targets(&state, None).unwrap(), [COLLECT, APPLY]);
    assert_eq!(
        cleanup_targets(&state, Some("Test label")).unwrap(),
        [COLLECT]
    );
    assert!(cleanup_targets(&state, Some("Other")).unwrap().is_empty());
    for header in ["Next: 0002", "Order: 0002,000B"] {
        let state = parse_boot_state(&format!("Boot{header}\n{entries}")).unwrap();
        assert!(cleanup_targets(&state, Some("Test label")).is_err());
        assert_eq!(
            cleanup_targets(&state, Some("formshift-apply")).unwrap(),
            [APPLY]
        );
    }
}

#[test]
fn parses_efibootmgr_v18_device_paths_and_rejects_partial_matches() {
    let output = concat!(
        "BootCurrent: 0003\n",
        "Timeout: 2 seconds\n",
        "BootOrder: 0003,0001\n",
        "Boot0000* formshift-collect\tHD(1,GPT,01234567-89ab-cdef-0123-456789abcdef,0x28,0x96000)/\\EFI\\formshift\\formshift-collect.efi\n",
        "      dp: 04 01 2a 00\n",
        "Boot0001* backup\tHD(1,GPT,01234567-89ab-cdef-0123-456789abcdef,0x28,0x96000)/\\EFI\\formshift\\formshift-collect.efi.bak\n",
        "Boot0002* nested\tHD(1,GPT,01234567-89ab-cdef-0123-456789abcdef,0x28,0x96000)/\\EFI\\other\\EFI\\formshift\\formshift-collect.efi\n",
        "Boot0004* formshift-apply\tHD(1,GPT,01234567-89ab-cdef-0123-456789abcdef,0x28,0x96000)/\\EFI\\formshift\\formshift-apply.efi\n",
    );
    let state = parse_boot_state(output).unwrap();
    assert_eq!(state.entries.len(), 4);
    assert!(state.entries[0].loads(COLLECT));
    assert!(!state.entries[0].loads(APPLY));
    assert!(!state.entries[1].loads(COLLECT));
    assert!(!state.entries[2].loads(COLLECT));
    assert!(state.entries[3].loads(APPLY));
}

// D6, F1 ← S1, S3. Real arm-apply validates the EFI binary before ESP/NVRAM access.
#[test]
fn apply_rejects_missing_or_invalid_efi_before_esp_access() {
    assert!(arm(Path::new("missing.efi"), None, None, false, true).is_err());
    let dir = TestDir::new();
    let bad_efi = dir.0.join("bad.efi");
    fs::write(&bad_efi, b"not-a-pe").unwrap();
    let error = arm(&bad_efi, None, None, false, true).unwrap_err();
    assert!(error.to_string().contains("DOS signature"));
}

// F1 ← D1, D3. Arming preflight reads the pending envelope with the shared decoder.
#[test]
fn apply_preview_requires_a_valid_patch() {
    let dir = TestDir::new();
    assert!(validate_patch(&dir.0).is_err());
    let envelope = PatchEnvelope {
        flags: 0,
        patch_id: [1; 16],
        expected_bios_fingerprint: [2; 32],
        ops: vec![formshift_common::PatchOp {
            kind: formshift_common::OpKind::VarPatch,
            write_strategy: formshift_common::WriteStrategy::SetVarOnly,
            guid: formshift_common::Guid([3; 16]),
            var_name: vec![u16::from(b'A')],
            var_offset: 0,
            expected_old: vec![1],
            new_value: vec![2],
            config_routing_name: Vec::new(),
        }],
    };
    let mut bytes = envelope.encode().unwrap();
    let patch = dir.0.join("patch.bin");
    fs::write(&patch, &bytes).unwrap();
    assert!(validate_patch(&dir.0).is_ok());
    *bytes.last_mut().unwrap() ^= 0xff;
    fs::write(patch, bytes).unwrap();
    assert!(
        validate_patch(&dir.0)
            .unwrap_err()
            .to_string()
            .contains("checksum")
    );
}
