// SPDX-License-Identifier: BSD-3-Clause

//! Pure SMBIOS entry-point and identity parsing shared by firmware applications.

use crate::BiosIdentity;
use alloc::string::String;

// F1 ← D1, D3. Entry-point and structure layouts follow DMTF DSP0134.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryPointKind {
    Smbios2,
    Smbios3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructureTable {
    pub address: u64,
    /// Table length for SMBIOS2, maximum table length for SMBIOS3.
    pub size: u32,
}

impl EntryPointKind {
    /// Minimum readable bytes, including the intermediate SMBIOS2 checksum area.
    pub const fn minimum_len(self) -> usize {
        match self {
            Self::Smbios2 => 0x1f,
            Self::Smbios3 => 0x18,
        }
    }

    /// Declared entry-point length covered by the primary checksum.
    pub fn entry_point_len(self, prefix: &[u8]) -> Option<usize> {
        let offset = match self {
            Self::Smbios2 => 5,
            Self::Smbios3 => 6,
        };
        let len = usize::from(*prefix.get(offset)?);
        // Some SMBIOS 2.1 implementations report 0x1e due to a spec erratum.
        (len >= self.minimum_len() || (self == Self::Smbios2 && len == 0x1e)).then_some(len)
    }

    /// Validate the entry point and return the physical structure-table range.
    pub fn parse_entry_point(self, header: &[u8]) -> Option<StructureTable> {
        let len = self.entry_point_len(header)?;
        if !checksum(header.get(..len)?) {
            return None;
        }
        match self {
            Self::Smbios2 => {
                if !header.starts_with(b"_SM_")
                    || header.get(16..21)? != b"_DMI_"
                    || !checksum(header.get(16..31)?)
                {
                    return None;
                }
                Some(StructureTable {
                    address: u64::from(u32::from_le_bytes(header.get(24..28)?.try_into().ok()?)),
                    size: u32::from(u16::from_le_bytes(header.get(22..24)?.try_into().ok()?)),
                })
            }
            Self::Smbios3 => {
                if !header.starts_with(b"_SM3_") {
                    return None;
                }
                Some(StructureTable {
                    address: u64::from_le_bytes(header.get(16..24)?.try_into().ok()?),
                    size: u32::from_le_bytes(header.get(12..16)?.try_into().ok()?),
                })
            }
        }
    }
}

fn checksum(bytes: &[u8]) -> bool {
    bytes.iter().copied().fold(0_u8, u8::wrapping_add) == 0
}

/// Read BIOS and system identity from the first Type 0 and Type 1 structures.
pub fn parse_structures(mut table: &[u8]) -> Option<BiosIdentity> {
    let mut firmware = None;
    let mut system = None;
    loop {
        let &[kind, length, ..] = table else {
            return None;
        };
        if length < 4 || kind == 127 {
            return None;
        }
        let (record, trailing) = table.split_at_checked(usize::from(length))?;
        let end = trailing.windows(2).position(|pair| pair == [0, 0])?;
        let (strings, rest) = trailing.split_at_checked(end)?;
        table = rest.get(2..)?;

        match kind {
            0 if firmware.is_none() => {
                firmware = Some((
                    string_field(record, strings, 4)?,
                    string_field(record, strings, 5)?,
                    string_field(record, strings, 8)?,
                ));
            }
            1 if system.is_none() => {
                system = Some((
                    string_field(record, strings, 4)?,
                    string_field(record, strings, 5)?,
                ));
            }
            _ => {}
        }
        if firmware.is_some() && system.is_some() {
            let (bios_vendor, bios_version, bios_release_date) = firmware?;
            let (system_manufacturer, system_product) = system?;
            if bios_vendor.is_empty() || bios_version.is_empty() {
                return None;
            }
            return Some(BiosIdentity {
                bios_vendor,
                bios_version,
                bios_release_date,
                system_manufacturer,
                system_product,
            });
        }
    }
}

fn string_field(record: &[u8], strings: &[u8], offset: usize) -> Option<String> {
    let index = usize::from(*record.get(offset)?);
    if index == 0 {
        return Some(String::new());
    }
    let bytes = strings.split(|&byte| byte == 0).nth(index - 1)?;
    // A string set terminated immediately by two NULs has zero strings.
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(test)]
mod tests;
