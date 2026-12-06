// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use alloc::vec;

fn archive() -> VarsArchive {
    VarsArchive {
        entries: vec![VarEntry {
            guid: Guid([0x11; 16]),
            attrs: 0x7856_3412,
            name: vec![0x1234, 0xd83d, 0xde00],
            data: vec![0xfe, 0x00, 0xef],
        }],
    }
}

fn patch() -> PatchEnvelope {
    let op = PatchOp {
        kind: OpKind::VarPatch,
        write_strategy: WriteStrategy::RouteConfigThenSetVar,
        guid: Guid([0x22; 16]),
        var_name: vec![0x1234],
        var_offset: 8,
        expected_old: vec![0, 1],
        new_value: vec![2, 3],
        config_routing_name: vec![0x5678],
    };
    PatchEnvelope {
        flags: 0x1234,
        patch_id: [0x33; 16],
        expected_bios_fingerprint: [0x44; 32],
        ops: vec![
            op.clone(),
            PatchOp {
                write_strategy: WriteStrategy::SetVarOnly,
                var_offset: 6,
                config_routing_name: vec![],
                ..op
            },
        ],
    }
}

fn altered(bytes: &[u8], offset: usize, replacement: &[u8]) -> Vec<u8> {
    let mut body = bytes[..bytes.len() - DIGEST_LEN].to_vec();
    body[offset..offset + replacement.len()].copy_from_slice(replacement);
    seal(body)
}

// F1 ← D1, D3
#[test]
fn archive_round_trip_and_wire_layout() {
    let archive = archive();
    let bytes = archive.encode().unwrap();
    let mut body = b"FSVA\x01\0\x01\0\0\0".to_vec();
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(b"\x12\x34\x56\x78\x03\0\0\0\x03\0\0\0\x34\x12\x3d\xd8\0\xde\xfe\0\xef");
    assert_eq!(bytes, seal(body));
    assert_eq!(VarsArchive::decode(&bytes), Ok(archive));
    let empty = VarsArchive::default();
    assert_eq!(VarsArchive::decode(&empty.encode().unwrap()), Ok(empty));
}

// F1 ← D1, D3
#[test]
fn patch_round_trip_and_wire_layout() {
    let patch = patch();
    let bytes = patch.encode().unwrap();
    let mut body = b"FSPB\x01\0\x34\x12".to_vec();
    body.extend_from_slice(&[0x33; 16]);
    body.extend_from_slice(&[0x44; 32]);
    body.extend_from_slice(b"\x02\0\0\0\0\0\0\0");
    body.extend_from_slice(&[0x22; 16]);
    body.extend_from_slice(
        b"\x01\0\0\0\x08\0\0\0\x02\0\0\0\x34\x12\0\x01\x02\x03\x01\0\0\0\x78\x56",
    );
    body.extend_from_slice(b"\0\x01\0\0");
    body.extend_from_slice(&[0x22; 16]);
    body.extend_from_slice(b"\x01\0\0\0\x06\0\0\0\x02\0\0\0\x34\x12\0\x01\x02\x03\0\0\0\0");
    assert_eq!(bytes, seal(body));
    assert_eq!(PatchEnvelope::decode(&bytes), Ok(patch));
}

// F1 ← D1, D3
#[test]
fn archive_rejects_corruption_and_all_truncated_prefixes() {
    let mut bytes = archive().encode().unwrap();
    let body_len = bytes.len() - DIGEST_LEN;
    for end in 0..bytes.len() {
        assert!(VarsArchive::decode(&bytes[..end]).is_err(), "{end}");
    }
    for end in 0..body_len {
        assert_eq!(
            VarsArchive::decode(&seal(bytes[..end].to_vec())),
            Err(WireError::Truncated),
            "{end}"
        );
    }
    assert_eq!(
        VarsArchive::decode(&altered(&bytes, 0, b"NOPE")),
        Err(WireError::BadMagic)
    );
    assert_eq!(
        VarsArchive::decode(&altered(&bytes, 4, &[2, 0])),
        Err(WireError::UnsupportedVersion(2))
    );
    for offset in [6, 30, 34] {
        assert_eq!(
            VarsArchive::decode(&altered(&bytes, offset, &[0xff; 4])),
            Err(WireError::Truncated)
        );
    }
    let mut body = bytes[..body_len].to_vec();
    body.push(0);
    assert_eq!(
        VarsArchive::decode(&seal(body)),
        Err(WireError::TrailingBytes)
    );
    bytes[body_len] ^= 1;
    assert_eq!(VarsArchive::decode(&bytes), Err(WireError::BadChecksum));
    bytes[body_len] ^= 1;
    bytes[6..10].fill(0xff);
    assert_eq!(VarsArchive::decode(&bytes), Err(WireError::BadChecksum));
}

// F1 ← D1, D3
#[test]
fn envelope_headers_are_checked_before_checksum() {
    for magic in [VARS_MAGIC, PATCH_MAGIC] {
        let decode = |bytes: &[u8]| {
            if magic == VARS_MAGIC {
                VarsArchive::decode(bytes).map(|_| ())
            } else {
                PatchEnvelope::decode(bytes).map(|_| ())
            }
        };
        let mut bytes = header(magic);
        bytes.extend_from_slice(&[0xa5; DIGEST_LEN]);
        assert_eq!(decode(&bytes), Err(WireError::BadChecksum));
        bytes[4..6].copy_from_slice(&2_u16.to_le_bytes());
        assert_eq!(decode(&bytes), Err(WireError::UnsupportedVersion(2)));
        bytes[..4].copy_from_slice(b"NOPE");
        assert_eq!(decode(&bytes), Err(WireError::BadMagic));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), Err(WireError::Truncated));
    }
}

// F1 ← D1, D3
#[test]
fn archive_rejects_empty_and_nul_variable_names() {
    let mut archive = archive();
    let bytes = archive.encode().unwrap();
    archive.entries[0].name[1] = 0;
    assert_eq!(archive.encode(), Err(WireError::InvalidName));
    assert_eq!(
        VarsArchive::decode(&altered(&bytes, 40, &[0; 2])),
        Err(WireError::InvalidName)
    );

    archive.entries[0].name.clear();
    assert_eq!(archive.encode(), Err(WireError::InvalidName));
    let mut body = bytes[..bytes.len() - DIGEST_LEN].to_vec();
    body[30..34].fill(0);
    body.drain(38..44);
    assert_eq!(
        VarsArchive::decode(&seal(body)),
        Err(WireError::InvalidName)
    );
}

// F1 ← D1, D3
#[test]
fn patch_rejects_corruption_and_all_truncated_prefixes() {
    let mut bytes = patch().encode().unwrap();
    let body_len = bytes.len() - DIGEST_LEN;
    for end in 0..bytes.len() {
        assert!(PatchEnvelope::decode(&bytes[..end]).is_err(), "{end}");
    }
    for end in 0..body_len {
        assert_eq!(
            PatchEnvelope::decode(&seal(bytes[..end].to_vec())),
            Err(WireError::Truncated),
            "{end}"
        );
    }
    for (offset, field, error) in [
        (0, b"NOPE".as_slice(), WireError::BadMagic),
        (4, &[2, 0], WireError::UnsupportedVersion(2)),
        (56, &[0xff; 4], WireError::Truncated),
        (60, &[1], WireError::UnsupportedOpKind(1)),
        (61, &[2], WireError::UnsupportedWriteStrategy(2)),
        (62, &[1], WireError::NonzeroReserved),
        (80, &[0xff; 4], WireError::Truncated),
        (84, &[0xff; 4], WireError::LengthOverflow),
        (88, &[0xff; 4], WireError::Truncated),
        (98, &[0xff; 4], WireError::Truncated),
        (92, &[0; 2], WireError::InvalidName),
    ] {
        assert_eq!(
            PatchEnvelope::decode(&altered(&bytes, offset, field)),
            Err(error)
        );
    }
    let mut body = bytes[..body_len].to_vec();
    body.push(0);
    assert_eq!(
        PatchEnvelope::decode(&seal(body)),
        Err(WireError::TrailingBytes)
    );
    bytes[24] ^= 1;
    assert_eq!(PatchEnvelope::decode(&bytes), Err(WireError::BadChecksum));
}

// F1 ← D1, D3
#[test]
fn patch_rejects_overlapping_and_duplicate_ranges_on_both_paths() {
    let mut patch = patch();
    let bytes = patch.encode().unwrap();
    for offset in [7_u32, 8] {
        patch.ops[1].var_offset = offset;
        assert_eq!(patch.encode(), Err(WireError::OverlappingOps));
        assert_eq!(
            PatchEnvelope::decode(&altered(&bytes, 128, &offset.to_le_bytes())),
            Err(WireError::OverlappingOps)
        );
    }
    patch.ops[1].guid = Guid([0x99; 16]);
    assert!(patch.encode().is_ok());
    patch.ops[1].guid = patch.ops[0].guid;
    patch.ops[1].var_name = vec![0xabcd];
    assert!(patch.encode().is_ok());
}

// F1 ← D1, D3
#[test]
fn patch_encoder_rejects_invalid_cas_fields() {
    let mut patch = patch();
    patch.ops[0].var_offset = u32::MAX;
    assert_eq!(patch.encode(), Err(WireError::LengthOverflow));
    patch.ops[0].var_offset = 8;
    patch.ops[0].new_value.clear();
    assert_eq!(patch.encode(), Err(WireError::InvalidOpLength));
    patch.ops[0].expected_old.clear();
    assert_eq!(patch.encode(), Err(WireError::InvalidOpLength));
    patch.ops[0].var_name.clear();
    assert_eq!(patch.encode(), Err(WireError::InvalidName));
}
