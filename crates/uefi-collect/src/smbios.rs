// SPDX-License-Identifier: BSD-3-Clause

use core::{ptr, slice};
use formshift_common::BiosIdentity;
use formshift_common::smbios::{EntryPointKind, parse_structures};
use uefi::Status;
use uefi::boot::{self, MemoryType};
use uefi::mem::memory_map::MemoryMap;
use uefi::system;
use uefi::table::cfg::ConfigTableEntry;

// D2 ← S1, DMTF DSP0134 sections 5.2 and 7.1–7.2.
pub fn identity() -> Result<(BiosIdentity, &'static str), Status> {
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|error| error.status())?;
    system::with_config_table(|tables| {
        let mut status = Status::NOT_FOUND;
        for (guid, kind, source) in [
            (
                ConfigTableEntry::SMBIOS3_GUID,
                EntryPointKind::Smbios3,
                "SMBIOS3",
            ),
            (
                ConfigTableEntry::SMBIOS_GUID,
                EntryPointKind::Smbios2,
                "SMBIOS2",
            ),
        ] {
            if let Some(entry) = tables.iter().find(|entry| entry.guid == guid) {
                if let Some(identity) = read_entry(entry, kind, &map) {
                    return Ok((identity, source));
                }
                status = Status::COMPROMISED_DATA;
            }
        }
        Err(status)
    })
}

fn read_entry(
    entry: &ConfigTableEntry,
    kind: EntryPointKind,
    map: &impl MemoryMap,
) -> Option<BiosIdentity> {
    let start = entry.address.cast::<u8>();
    let minimum = kind.minimum_len();
    // SAFETY: The Configuration Table advertises firmware-owned SMBIOS
    // entry points. mapped_bytes also verifies their memory-map bounds.
    let prefix = unsafe { mapped_bytes(map, start, minimum)? };
    let len = kind.entry_point_len(prefix)?;
    // SAFETY: This is the same firmware-owned entry point and the requested
    // extension is checked by mapped_bytes.
    let header = unsafe { mapped_bytes(map, start, len.max(minimum))? };
    let table = kind.parse_entry_point(header)?;
    let start = ptr::with_exposed_provenance(usize::try_from(table.address).ok()?);
    // SAFETY: The validated entry point describes the firmware-owned SMBIOS
    // structure table. mapped_bytes rejects a null, unmapped, or oversized range.
    let bytes = unsafe { mapped_bytes(map, start, usize::try_from(table.size).ok()?)? };
    parse_structures(bytes)
}

/// The caller must supply a firmware-published pointer to stable table bytes.
unsafe fn mapped_bytes(map: &impl MemoryMap, start: *const u8, len: usize) -> Option<&[u8]> {
    if start.is_null() || len == 0 || len > isize::MAX as usize {
        return None;
    }
    let mut cursor = start.addr() as u64;
    let end = cursor.checked_add(len as u64)?;
    while cursor < end {
        cursor = map.entries().find_map(|descriptor| {
            if cursor < descriptor.phys_start
                || matches!(
                    descriptor.ty,
                    MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE | MemoryType::UNUSABLE
                )
            {
                return None;
            }
            let region_end = descriptor
                .phys_start
                .checked_add(descriptor.page_count.checked_mul(4096)?)?;
            (cursor < region_end).then_some(region_end)
        })?;
    }
    // SAFETY: The firmware owns and holds the bytes stable during parsing.
    // The range is nonnull, checked for overflow, and mapped without gaps.
    Some(unsafe { slice::from_raw_parts(start, len) })
}
