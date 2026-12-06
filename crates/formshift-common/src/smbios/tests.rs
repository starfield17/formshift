// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const BIOS: &[u8] = b"\0\x09\0\0\x01\x02\0\0\x03Vendor\0Version\0Date\0\0";
const SYSTEM: &[u8] = b"\x01\x08\x01\0\x01\x02\0\0Maker\0Product\0\0";
const SYSTEM_WITHOUT_STRINGS: &[u8] = b"\x01\x08\x01\0\0\0\0\0\0\0";

fn set_checksum(bytes: &mut [u8], offset: usize) {
    bytes[offset] = 0;
    bytes[offset] = bytes.iter().copied().fold(0_u8, u8::wrapping_sub);
}

// F1 ← D1, D3
#[test]
fn parses_smbios3_entry_point_and_structure_table() {
    let kind = EntryPointKind::Smbios3;
    let mut header = [0; 25];
    header[..7].copy_from_slice(b"_SM3_\0\x19");
    header[7..11].copy_from_slice(&[3, 5, 0, 1]);
    header[12..16].copy_from_slice(&0x1_0020_u32.to_le_bytes());
    let address = 0x1_1234_5000_u64;
    header[16..24].copy_from_slice(&address.to_le_bytes());
    set_checksum(&mut header, 5);

    assert_eq!(
        kind.entry_point_len(&header[..kind.minimum_len()]),
        Some(25)
    );
    assert_eq!(
        kind.parse_entry_point(&header),
        Some(StructureTable {
            address,
            size: 0x1_0020
        })
    );
    assert_eq!(kind.parse_entry_point(&header[..24]), None);
    header[24] ^= 1;
    assert_eq!(kind.parse_entry_point(&header), None);
    header[0] = b'!';
    set_checksum(&mut header, 5);
    assert_eq!(kind.parse_entry_point(&header), None);

    let identity = parse_structures(&[BIOS, SYSTEM].concat()).unwrap();
    assert_eq!(identity.bios_vendor, "Vendor");
    assert_eq!(identity.bios_version, "Version");
    assert_eq!(identity.bios_release_date, "Date");
    assert_eq!(identity.system_manufacturer, "Maker");
    assert_eq!(identity.system_product, "Product");
}

// F1 ← D1, D3
#[test]
fn validates_both_smbios2_checksums_and_accepts_legacy_length() {
    let kind = EntryPointKind::Smbios2;
    let mut header = [0; 31];
    header[..9].copy_from_slice(b"_SM_\0\x1f\x02\x01\x20");
    header[16..21].copy_from_slice(b"_DMI_");
    header[22..24].copy_from_slice(&256_u16.to_le_bytes());
    header[24..28].copy_from_slice(&0xf123_4000_u32.to_le_bytes());
    header[30] = 0x21;
    set_checksum(&mut header[16..], 5);
    set_checksum(&mut header, 4);
    let range = Some(StructureTable {
        address: 0xf123_4000,
        size: 256,
    });
    assert_eq!(kind.parse_entry_point(&header), range);

    header[4] ^= 1;
    assert_eq!(kind.parse_entry_point(&header), None);
    header[30] ^= 1;
    set_checksum(&mut header, 4);
    assert_eq!(kind.parse_entry_point(&header), None);

    header[30] ^= 1;
    header[5] = 0x1e;
    set_checksum(&mut header[..30], 4);
    assert_eq!(kind.parse_entry_point(&header), range);
    assert_eq!(kind.parse_entry_point(&header[..30]), None);
}

// F1 ← D1, D3
#[test]
fn advances_past_structures_with_no_strings() {
    let empty_record: &[u8] = &[2, 4, 2, 0, 0, 0];
    let table = [empty_record, BIOS, SYSTEM_WITHOUT_STRINGS].concat();
    let identity = parse_structures(&table).unwrap();
    assert_eq!(identity.bios_vendor, "Vendor");
    assert!(identity.system_manufacturer.is_empty());
    assert!(identity.system_product.is_empty());
    assert!(parse_structures(&table[..table.len() - 1]).is_none());
}

// F1 ← D1, D3
#[test]
fn rejects_string_indices_outside_the_string_set() {
    for (system, index) in [(SYSTEM_WITHOUT_STRINGS, 1), (SYSTEM, 3)] {
        let mut table = [BIOS, system].concat();
        table[BIOS.len() + 4] = index;
        assert!(parse_structures(&table).is_none());
    }
}
