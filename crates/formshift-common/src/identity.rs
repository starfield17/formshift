// SPDX-License-Identifier: BSD-3-Clause

use alloc::string::String;
use core::{fmt, str::FromStr};
use sha2::{Digest, Sha256};

/// EFI_GUID bytes. The first three fields are little-endian in the wire image.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct Guid(pub [u8; 16]);

// Text presents the first three fields most-significant byte first.
const TEXT_ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, offset) in TEXT_ORDER.into_iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{:02x}", self.0[offset])?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseGuidError;

impl fmt::Display for ParseGuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a hyphenated GUID")
    }
}

impl core::error::Error for ParseGuidError {}

impl FromStr for Guid {
    type Err = ParseGuidError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut input = text.bytes();
        let mut bytes = [0; 16];
        for (index, offset) in TEXT_ORDER.into_iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) && input.next() != Some(b'-') {
                return Err(ParseGuidError);
            }
            let high = input.next().and_then(hex_digit).ok_or(ParseGuidError)?;
            let low = input.next().and_then(hex_digit).ok_or(ParseGuidError)?;
            bytes[offset] = (high << 4) | low;
        }
        if input.next().is_some() {
            return Err(ParseGuidError);
        }
        Ok(Self(bytes))
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BiosIdentity {
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_release_date: String,
    pub system_manufacturer: String,
    pub system_product: String,
}

impl BiosIdentity {
    /// F1 ← D1, D3. Hash each field in declaration order as a little-endian
    /// u64 byte length followed by its exact UTF-8 bytes.
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        for field in [
            &self.bios_vendor,
            &self.bios_version,
            &self.bios_release_date,
            &self.system_manufacturer,
            &self.system_product,
        ] {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field.as_bytes());
        }
        digest.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    // F1 ← D1, D3
    #[test]
    fn guid_text_and_wire_order() {
        let guid = Guid([
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        assert_eq!(guid.to_string(), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!("00112233-4455-6677-8899-AABBCCDDEEFF".parse(), Ok(guid));
        for invalid in [
            "",
            "00112233445566778899aabbccddeeff",
            "00112233_4455-6677-8899-aabbccddeeff",
            "00112233-4455-6677-8899-aabbccddeé",
            "00112233-4455-6677-8899-aabbccddeef",
            "00112233-4455-6677-8899-aabbccddeeff ",
        ] {
            assert_eq!(invalid.parse::<Guid>(), Err(ParseGuidError));
        }
    }

    // F1 ← D1, D3
    #[test]
    fn fingerprint_preserves_field_boundaries_and_utf8() {
        let mut first = BiosIdentity {
            bios_vendor: "ab".into(),
            bios_version: "c".into(),
            system_product: "é".into(),
            ..BiosIdentity::default()
        };
        let hash = first.fingerprint_sha256();
        let expected = Sha256::digest(
            b"\x02\0\0\0\0\0\0\0ab\x01\0\0\0\0\0\0\0c\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\0\xc3\xa9",
        );
        assert_eq!(hash, <[u8; 32]>::from(expected));
        first.bios_vendor = "a".into();
        first.bios_version = "bc".into();
        assert_ne!(hash, first.fingerprint_sha256());
    }
}
