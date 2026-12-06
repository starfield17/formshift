// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn package(kind: u8, bytes: &[u8]) -> Vec<u8> {
    let [lo, mid, hi, _] = u32::try_from(bytes.len() + 4).unwrap().to_le_bytes();
    [[lo, mid, hi, kind].as_slice(), bytes].concat()
}

fn string_package(language: &str, blocks: &[u8]) -> Vec<u8> {
    let size = 47 + u32::try_from(language.len()).unwrap();
    let mut body = Vec::new();
    body.extend(size.to_le_bytes());
    body.extend(size.to_le_bytes());
    for window in [
        0u16, 0x80, 0x100, 0x300, 0x2000, 0x2080, 0x2100, 0x3000, 0x80, 0xc0, 0x400, 0x600, 0x900,
        0x3040, 0x30a0, 0xff00,
    ] {
        body.extend(window.to_le_bytes());
    }
    body.extend([1, 0]);
    body.extend(language.as_bytes());
    body.push(0);
    body.extend(blocks);
    package(4, &body)
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn list(packages: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0x32; 16];
    let size = 24 + packages.iter().map(Vec::len).sum::<usize>();
    bytes.extend(u32::try_from(size).unwrap().to_le_bytes());
    for package in packages {
        bytes.extend(package);
    }
    bytes.extend([4, 0, 0, 0xdf]);
    bytes
}

fn op(opcodes: &mut Vec<u8>, opcode: u8, scoped: bool, body: &[u8]) {
    let length = u8::try_from(body.len() + 2).unwrap();
    assert!(length <= 127);
    opcodes.extend([opcode, length | (u8::from(scoped) << 7)]);
    opcodes.extend(body);
}

fn close(opcodes: &mut Vec<u8>) {
    op(opcodes, 0x29, false, &[]);
}

fn question(id: u16, varstore: u16, info: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = [3u16, 4, id, varstore, info]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    bytes.push(0);
    bytes.extend(body);
    bytes
}

fn set_body() -> Vec<u8> {
    [[0x11; 16].as_slice(), &[1, 0, 4, 0, 0]].concat()
}

pub(crate) fn example() -> Vec<u8> {
    const STORE_GUID: [u8; 16] = [0x55; 16];
    let mut forms = Vec::new();
    op(&mut forms, 0x0e, true, &set_body());
    let mut buffer = STORE_GUID.to_vec();
    buffer.extend([1, 0, 64, 0]);
    buffer.extend(b"Settings\0");
    op(&mut forms, 0x24, false, &buffer);
    let mut efi = [2, 0].to_vec();
    efi.extend(STORE_GUID);
    efi.extend(7u32.to_le_bytes());
    op(&mut forms, 0x26, false, &efi); // UEFI 2.3 (name is in the question)
    efi[0] = 3;
    efi.extend([8, 0]);
    efi.extend(b"Modern\0");
    op(&mut forms, 0x26, false, &efi); // UEFI 2.3.1+
    op(&mut forms, 0x01, true, &[1, 0, 2, 0]);
    op(&mut forms, 0x0a, true, &[]);
    op(&mut forms, 0x46, false, &[]); // TRUE
    op(&mut forms, 0x19, true, &[]);
    op(&mut forms, 0x47, false, &[]); // FALSE: record syntactic membership
    op(&mut forms, 0x1e, true, &[]);
    op(&mut forms, 0x46, false, &[]);
    op(&mut forms, 0xfe, true, &[0xff]); // Unknown scoped opcode
    op(
        &mut forms,
        0x05,
        true,
        &question(10, 1, 0, &[0x01, 0, 0, 255, 0, 1, 0]),
    );
    op(&mut forms, 0x09, false, &[5, 0, 0, 1, 1, 0]);
    op(&mut forms, 0x09, false, &[6, 0, 0, 1, 2, 0]);
    for _ in 0..4 {
        close(&mut forms); // one-of, unknown, disable, gray
    }
    op(&mut forms, 0x06, false, &question(11, 2, 7, &[0]));
    close(&mut forms); // suppress
    op(
        &mut forms,
        0x07,
        false,
        &question(12, 3, 4, &[0x21, 2, 0, 10, 0, 2, 0]),
    );
    close(&mut forms); // form
    let map = [[2, 0, 2, 0].as_slice(), &[0x24; 16]].concat();
    op(&mut forms, 0x5d, true, &map);
    op(&mut forms, 0x1c, false, &question(13, 1, 8, &[1, 8, 1]));
    op(&mut forms, 0x23, true, &question(14, 1, 32, &[4, 1]));
    op(&mut forms, 0x09, false, &[6, 0, 0, 1, 2, 0]);
    close(&mut forms); // ordered list
    close(&mut forms); // form map
    close(&mut forms); // set

    let mut blocks = vec![0x16, 7, 0];
    for text in [
        "Test Settings",
        "Tuning",
        "Socket Mode",
        "Firmware options",
        "Enabled",
        "Disabled",
        "Legacy",
    ] {
        blocks.extend(utf16(text));
    }
    blocks.push(0);
    list(&[
        string_package("fr-FR", b"\x10francais\0\0"),
        package(2, &forms),
        string_package("eng", b"\x10English\0\0"),
        string_package("en-US", &blocks),
    ])
}

// N6 ← UEFI 2.10 §33.3.8.
#[test]
fn scopes_stores_and_question_metadata() {
    let sets = parse(&example()).unwrap();
    let [set] = sets.as_slice() else {
        panic!("expected one form set")
    };
    assert_eq!(set.language.as_deref(), Some("en-US"));
    assert_eq!(set.title, "Test Settings");
    assert_eq!(set.help, "Firmware options");
    assert_eq!(set.varstores.len(), 3);
    assert_eq!(set.varstores[0].kind, StoreKind::Buffer);
    assert_eq!(set.varstores[0].name.as_deref(), Some("Settings"));
    assert_eq!(set.varstores[0].size, Some(64));
    assert_eq!(set.varstores[1].kind, StoreKind::LegacyEfi);
    assert_eq!(set.varstores[1].attributes, Some(7));
    assert_eq!(set.varstores[1].size, None);
    assert_eq!(set.varstores[2].kind, StoreKind::Efi);
    assert_eq!(set.varstores[2].name.as_deref(), Some("Modern"));
    assert_eq!(set.varstores[2].size, Some(8));
    let [one_of, checkbox, numeric] = set.forms[0].questions.as_slice() else {
        panic!("expected three scalar questions")
    };
    assert!(
        one_of.visibility.suppressed && one_of.visibility.grayed_out && one_of.visibility.disabled
    );
    assert_eq!(one_of.width, Some(2));
    assert_eq!(one_of.options[0].label, "Enabled");
    assert_eq!(one_of.options[1].value, Some(2));
    assert_eq!(one_of.varstore_name.as_deref(), Some("Settings"));
    assert!(checkbox.visibility.suppressed);
    assert!(!checkbox.visibility.grayed_out && !checkbox.visibility.disabled);
    assert_eq!(checkbox.varstore_name.as_deref(), Some("Legacy"));
    assert_eq!(checkbox.var_offset, Some(0));
    assert_eq!(checkbox.width, Some(1));
    assert!(!numeric.visibility.hidden());
    assert_eq!(numeric.var_offset, Some(4));
    assert!(matches!(
        numeric.kind,
        QuestionKind::Numeric {
            min: 2,
            max: 10,
            step: 2,
            display: DisplayFormat::Hex,
        }
    ));
    assert_eq!(set.forms[1].form_id, 2);
    assert_eq!(set.forms[1].title, "Tuning");
    let [string, ordered] = set.forms[1].questions.as_slice() else {
        panic!("expected string and ordered list questions")
    };
    assert!(matches!(
        string.kind,
        QuestionKind::String {
            min_size: 1,
            max_size: 8
        }
    ));
    assert_eq!(string.width, Some(16));
    assert!(matches!(
        ordered.kind,
        QuestionKind::OrderedList { max_containers: 4 }
    ));
    assert_eq!(ordered.width, Some(8));
}

// N6 ← UEFI 2.10 §33.3.6. Exercise each standard SIBT opcode with literal values.
#[test]
fn decodes_every_standard_string_block() {
    let mut blocks = vec![
        0x31, 0x40, 13, 0, 1, 12, 0, 0, 0, 0, 0, 0, 0, // EXT2 FONT
        0x10, b'A', 0, 0x11, 1, b'B', 0, 0x12, 2, 0, b'C', 0, b'D', 0, 0x13, 1, 2, 0, b'E', 0,
        b'F', 0,
    ];
    blocks.push(0x14);
    blocks.extend(utf16("G"));
    blocks.extend([0x15, 1]);
    blocks.extend(utf16("H"));
    blocks.extend([0x16, 2, 0]);
    blocks.extend(utf16("I"));
    blocks.extend(utf16("J"));
    blocks.extend([0x17, 1, 2, 0]);
    blocks.extend(utf16("K"));
    blocks.extend(utf16("L"));
    blocks.extend([
        0x20, 3, 0, // Duplicate C
        0x21, 2, 0, // Skip IDs 14 and 15
        0x22, 1, // Skip ID 16
        0x30, 0xa0, 4, 1, 0x31, 0xa1, 5, 0, 2, 0x32, 0xa2, 7, 0, 0, 0, 3, 0x10, b'Z', 0, 0,
    ]);
    let strings = strings::decode(&string_package("en-US", &blocks)).unwrap();
    let actual: Vec<_> = (1..=17).map(|id| strings.get(id)).collect();
    assert_eq!(
        actual,
        [
            "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "C", "", "", "", "Z"
        ]
    );
}

// N6 ← Unicode Technical Standard #6. SCSU commands can carry a zero byte.
#[test]
fn scsu_windows_unicode_and_font_controls() {
    let blocks = [
        0x12, 2, 0, 0x7f, 0, 0, 0x02, 0xa9, 0x03, 4, 0x12, 0x90, 0x18, 0xfc, 0x81, 0x0b, 0x01,
        0xec, 0x80, 0x0f, 0x4e, 0x00, 0xf0, 0xe0, 0x00, 0xe2, 0x90, 0, 0x0f, 0x4e, 0x8c, 0, 0, 0,
    ];
    let strings = strings::decode(&string_package("en-US", &blocks)).unwrap();
    assert_eq!(strings.get(1), "éĄАԱ😀一\u{e000}А");
    assert_eq!(strings.get(2), "二");
}

#[test]
fn tolerates_zero_padded_string_end_and_oem_pua_glyphs() {
    let mut blocks = vec![0x14];
    blocks.extend([0x41u16, 0xf001, 0].into_iter().flat_map(u16::to_le_bytes));
    blocks.extend([0x00, 0x00, 0x00]); // SIBT_END + 2-byte zero alignment padding
    let strings = strings::decode(&string_package("en-US", &blocks)).unwrap();
    assert_eq!(strings.get(1), "A\u{f001}");

    let mut bad = vec![0x10, b'A', 0, 0x00, 0x01]; // non-zero garbage after SIBT_END
    assert!(strings::decode(&string_package("en-US", &bad)).is_err());
    bad[4] = 0x00;
    assert!(strings::decode(&string_package("en-US", &bad)).is_ok());
}

// N6 ← UEFI 2.10 §§33.3.2, 33.3.6. Language selection is per package list.
#[test]
fn prefers_eng_then_falls_back_to_first_language() {
    let mut forms = Vec::new();
    op(&mut forms, 0x0e, true, &set_body());
    close(&mut forms);
    let mut export = list(&[
        string_package("fr-FR", b"\x10Premier\0\0"),
        string_package("eng", b"\x10English\0\0"),
        package(2, &forms),
    ]);
    export.extend(list(&[
        string_package("fr-FR", b"\x10Premier\0\0"),
        string_package("de-DE", b"\x10Erste\0\0"),
        package(2, &forms),
    ]));
    let sets = parse(&export).unwrap();
    assert_eq!(sets[0].title, "English");
    assert_eq!(sets[1].title, "Premier");
}

// N6 ← UEFI 2.10 §§33.3.2, 33.3.6, 33.3.8. Reject corrupt lengths and scopes.
#[test]
fn malformed_packages_and_opcodes_fail_cleanly() {
    let valid = example();
    for end in 1..valid.len() {
        assert!(parse(&valid[..end]).is_err(), "truncation at {end}");
    }
    for bad in [
        &[0xff, 0][..],
        &[0xff, 0x81],
        &[0xff, 0x85, 1],
        &[0xff, 0x82],
        &[0x29, 2],
        &[0x29, 0x82],
        &[0x0a, 2],
        &[0x0e, 0x83, 1, 0x29, 2],
    ] {
        assert!(parse(&list(&[package(2, bad)])).is_err(), "{bad:02x?}");
    }
    for blocks in [
        &[0x31, 0x40, 12, 0][..],
        &[0x20, 1, 0, 0],
        &[0x32, 0x88, 3, 0, 0, 0, 0],
        &[0x21, 0xff, 0xff, 0x10, b'x', 0, 0],
        &[0x14, b'A', 0, 0],
        &[0x10, 0x0b],
    ] {
        assert!(
            parse(&list(&[string_package("en-US", blocks)])).is_err(),
            "{blocks:02x?}"
        );
    }
    for length in [0usize, 1, 23, 25, 26, 27] {
        let mut forms = Vec::new();
        op(&mut forms, 0x0e, true, &set_body());
        op(
            &mut forms,
            0x26,
            false,
            &vec![0xff; length.saturating_sub(2)],
        );
        close(&mut forms);
        assert!(
            parse(&list(&[package(2, &forms)])).is_err(),
            "length {length}"
        );
    }
}
