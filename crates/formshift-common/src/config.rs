// SPDX-License-Identifier: BSD-3-Clause

//! UEFI 2.10 §35.2.1 HII routing strings for a byte-addressed varstore.

use crate::Guid;
use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

/// Format the routing header and the one block requested from the driver.
pub fn block_request(guid: Guid, name: &[u16], path: &[u8], offset: u32, width: usize) -> String {
    let mut out = String::from("GUID=");
    for byte in guid.0 {
        let _ = write!(out, "{byte:02x}");
    }
    out.push_str("&NAME=");
    for unit in name {
        let _ = write!(out, "{unit:04x}");
    }
    out.push_str("&PATH=");
    for byte in path {
        let _ = write!(out, "{byte:02x}");
    }
    let _ = write!(out, "&OFFSET={offset:x}&WIDTH={width:x}");
    out
}

/// Format a NUL-terminated ConfigResp. GUID and PATH follow memory order.
/// NAME uses four hex digits per code unit. VALUE puts the most significant
/// byte first, as in the UEFI 2.10 §35.4.6 ConfigToBlock example.
pub fn block_response(
    guid: Guid,
    name: &[u16],
    path: &[u8],
    offset: u32,
    value: &[u8],
) -> Vec<u16> {
    let mut out = block_request(guid, name, path, offset, value.len());
    out.push_str("&VALUE=");
    for byte in value.iter().rev() {
        let _ = write!(out, "{byte:02x}");
    }
    out.encode_utf16().chain(core::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // D4 ← S1, S2. UEFI 2.10 §35.4.6 updates the block at offsets 3 and 0.
    #[test]
    fn config_to_block_example() {
        let guid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
        let path = [0x7f, 0xff, 4, 0];
        let name = [0x0041, 0x1234];
        let header = "GUID=33221100554477668899aabbccddeeff&NAME=00411234&PATH=7fff0400";
        for (offset, value, block) in [
            (3, &[0x07][..], "&OFFSET=3&WIDTH=1&VALUE=07"),
            (0, &[0x55, 0xaa][..], "&OFFSET=0&WIDTH=2&VALUE=aa55"),
        ] {
            let actual = block_response(guid, &name, &path, offset, value);
            let expected: Vec<_> = header
                .encode_utf16()
                .chain(block.encode_utf16())
                .chain(core::iter::once(0))
                .collect();
            assert_eq!(actual, expected);
        }
    }

    // D4 ← S1, S2. OFFSET and WIDTH are hexadecimal integers, and VALUE
    // preserves the leading zero byte needed for an exact-width update.
    #[test]
    fn multibyte_offset_width_and_value() {
        let value = [0x12; 0x10];
        let mut value = value;
        value[15] = 0;
        let result = block_response(
            Guid::default(),
            &[0x00e9],
            &[0x7f, 0xff, 4, 0],
            0x321,
            &value,
        );
        let text = String::from_utf16(&result[..result.len() - 1]).unwrap();
        assert!(text.ends_with("&OFFSET=321&WIDTH=10&VALUE=00121212121212121212121212121212"));
    }
}
