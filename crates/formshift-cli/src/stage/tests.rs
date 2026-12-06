// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::test_support::TestDir;
use formshift_common::{BiosIdentity, Guid, VarEntry};
use serde_json::{Value, json};

fn fixture() -> (TestDir, Snapshot) {
    let dir = TestDir::new();
    let guid = Guid([0x55; 16]);
    let mut settings = vec![0; 64];
    settings[0] = 1;
    let archive = VarsArchive {
        entries: [
            ("Settings", settings),
            ("Legacy", vec![1]),
            ("Modern", vec![0, 0, 0, 0, 4, 0, 0, 0]),
            ("Ω", vec![0xaa, 0xbb, 0xc1]),
            ("Missing IFR", vec![0]),
        ]
        .into_iter()
        .map(|(name, data)| VarEntry {
            guid,
            name: name.encode_utf16().collect(),
            data,
            attrs: 7,
        })
        .collect(),
    };
    let vendor = "Test BIOS";
    let fingerprint = BiosIdentity {
        bios_vendor: vendor.into(),
        ..BiosIdentity::default()
    }
    .fingerprint_sha256();
    fs::write(dir.0.join("vars.bin"), archive.encode().unwrap()).unwrap();
    fs::write(dir.0.join("hii.bin"), crate::hii::tests::example()).unwrap();
    fs::write(dir.0.join("meta.json"), json!({
        "bios_vendor": vendor, "bios_version": "", "bios_release_date": "",
        "system_manufacturer": "", "system_product": "", "fingerprint_sha256": hex(&fingerprint),
    }).to_string()).unwrap();
    let snapshot = Snapshot::load(&dir.0).unwrap();
    (dir, snapshot)
}

fn patch(ops: Vec<Value>) -> PatchInput {
    serde_json::from_value(json!({ "ops": ops })).unwrap()
}

fn raw(offset: u32, old: &str, new: &str) -> Value {
    json!({
        "var_guid": Guid([0x55; 16]).to_string(),
        "var_name": "Ω", "var_offset": offset, "expected_old_hex": old, "new_value_hex": new,
        "write_strategy": "set_var_only", "config_routing_name": "",
    })
}

fn question(id: &str, value: u64) -> Value {
    json!({ "question_id": id, "new_value": value })
}

// F1 ← D1, D3. Resolve IFR and raw operations to one normalized CAS envelope.
#[test]
fn compiles_both_inputs_and_preserves_wire_values() {
    let (_dir, snapshot) = fixture();
    let input = patch(vec![
        question("0:0:000a", 2),
        question("0x000c", 10),
        raw(1, "BBC1", "1234"),
    ]);
    let (bytes, sidecar) = compile(input, &snapshot, [0x22; 16]).unwrap();
    let decoded = PatchEnvelope::decode(&bytes).unwrap();
    assert_eq!(decoded.patch_id, [0x22; 16]);
    assert_eq!(decoded.expected_bios_fingerprint, snapshot.fingerprint);
    assert_eq!(decoded.ops[0].expected_old, [1, 0]);
    assert_eq!(decoded.ops[0].new_value, [2, 0]);
    assert_eq!(
        decoded.ops[0].write_strategy,
        WriteStrategy::RouteConfigThenSetVar
    );
    assert_eq!(
        decoded.ops[0].config_routing_name,
        "Settings".encode_utf16().collect::<Vec<_>>()
    );
    assert_eq!(decoded.ops[1].write_strategy, WriteStrategy::SetVarOnly);
    assert_eq!(decoded.ops[1].expected_old, [4, 0]);
    assert_eq!(decoded.ops[1].var_offset, 4);
    assert_eq!(decoded.ops[2].var_name, [0x03a9]);
    assert_eq!(sidecar.ops[2].expected_old_hex, "bbc1");
    assert_eq!(sidecar.ops[2].new_value_hex, "1234");
    let normalized = serde_json::from_value(serde_json::to_value(sidecar).unwrap()).unwrap();
    assert_eq!(compile(normalized, &snapshot, [0x22; 16]).unwrap().0, bytes);
}

// F1 ← D3. CAS, fingerprint, numeric and IF option constraints all precede output.
#[test]
fn rejects_unsafe_or_invalid_patches() {
    let (_dir, snapshot) = fixture();
    for (ops, wanted) in [
        (vec![raw(1, "00", "aa")], "CAS mismatch"),
        (vec![raw(u32::MAX, "00", "aa")], "outside"),
        (vec![raw(0, "aa", "aabb")], "length"),
        (
            vec![raw(0, "aabb", "1234"), raw(1, "bb", "56")],
            "overlapping",
        ),
        (vec![question("10", 5)], "listed option"),
        (vec![question("10", 65536)], "width"),
        (vec![question("11", 2)], "0 or 1"),
        (vec![question("12", 1)], "numeric range"),
        (vec![question("12", 3)], "numeric step"),
        (vec![question("13", 0)], "scalar IFR"),
        (vec![question("1000", 0)], "unknown question"),
        (
            vec![json!({"question_id": "10", "new_value": 2, "expected_old_hex": "0000"})],
            "CAS mismatch",
        ),
        (vec![], "at least one"),
    ] {
        let error = compile(patch(ops), &snapshot, [0; 16])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(wanted), "{wanted:?} missing from {error:?}");
    }
    let mut input = patch(vec![question("10", 1)]);
    input.expected_bios_fingerprint = Some("0".repeat(64));
    assert!(
        compile(input, &snapshot, [0; 16])
            .err()
            .unwrap()
            .to_string()
            .contains("BIOS fingerprint")
    );
    assert!(
        serde_json::from_value::<PatchInput>(json!({
            "ops": [{"question_id": "10", "new_value": 1, "var_name": "Settings"}]
        }))
        .is_err()
    );
}

// N2 ← S1, D6. A raw CAS patch cannot indirectly write the global boot order.
#[test]
fn prohibits_staging_global_boot_order() {
    let (_dir, snapshot) = fixture();
    for field in ["var_name", "config_routing_name"] {
        let mut op = raw(0, "aa", "bb");
        op["var_guid"] = json!("8be4df61-93ca-11d2-aa0d-00e098032b8c");
        op[field] = json!("bootorder");
        let error = compile(patch(vec![op]), &snapshot, [0; 16]).err().unwrap();
        assert!(error.to_string().contains("global boot order"));
    }
}

// N6 ← UEFI 2.10 §33.3.8. Signed IFR limits are interpreted at storage width.
#[test]
fn signed_numeric_range_checks_the_bit_pattern() {
    assert!(check_numeric(0xfe, 0xfc, 2, 2, DisplayFormat::SignedDecimal, 1).is_ok());
    assert!(check_numeric(0xff, 0xfc, 2, 2, DisplayFormat::SignedDecimal, 1).is_err());
    assert!(check_numeric(3, 0xfc, 2, 2, DisplayFormat::SignedDecimal, 1).is_err());
}

// F1 ← D3. The catalog uses exact UTF-16 identities and keeps raw variables visible.
#[test]
fn catalog_roundtrip_search_and_fingerprint_validation() {
    let (dir, snapshot) = fixture();
    let catalog: crate::catalog::Catalog =
        serde_json::from_slice(&serde_json::to_vec(&snapshot.catalog).unwrap()).unwrap();
    let hits = catalog.search("SETTINGS options ENABLED", true);
    assert_eq!(hits.len(), 1);
    let q = catalog.questions().next().unwrap().2;
    assert_eq!(q.current_bytes_hex.as_deref(), Some("0100"));
    assert_eq!(q.current_value, Some(1));
    assert_eq!(q.current_option_label.as_deref(), Some("Enabled"));
    assert_eq!(catalog.variables.len(), 5);
    assert!(catalog.markdown().contains("Missing IFR"));
    let path = dir.0.join("meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    meta["bios_version"] = json!("changed");
    fs::write(path, meta.to_string()).unwrap();
    assert!(
        Snapshot::load(&dir.0)
            .err()
            .unwrap()
            .to_string()
            .contains("fingerprint mismatch")
    );
}

// D3 ← S2. A failed or repeated stage preserves the pending envelope and audit.
#[test]
fn publish_is_one_shot_until_the_pending_patch_is_consumed() {
    let dir = TestDir::new();
    publish(&dir.0, b"audit", b"wire").unwrap();
    assert!(publish(&dir.0, b"other audit", b"other wire").is_err());
    assert_eq!(fs::read(dir.0.join("patch.json")).unwrap(), b"audit");
    assert_eq!(fs::read(dir.0.join("patch.bin")).unwrap(), b"wire");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
}

// F1, F2 ← D3, D4. Rollback stages full-variable CAS against the current snapshot.
#[test]
fn rollback_uses_current_bytes_and_publishes_one_shot() {
    let (dir, snapshot) = fixture();
    let mut backup = snapshot.archive.clone();
    backup.entries[0].data[0] = 9;
    backup.entries[3].data[2] = 0x12;
    let backup_path = dir.0.join("backup.bin");
    fs::write(&backup_path, backup.encode().unwrap()).unwrap();
    let out = dir.0.join("rollback");
    let id = "0102030405060708090a0b0c0d0e0f10";
    rollback(&backup_path, &dir.0, &out, true, Some(id)).unwrap();
    assert!(!out.exists());
    rollback(&backup_path, &dir.0, &out, false, Some(id)).unwrap();
    let wire = fs::read(out.join("patch.bin")).unwrap();
    let decoded = PatchEnvelope::decode(&wire).unwrap();
    assert_eq!(hex(&decoded.patch_id), id);
    assert_eq!(decoded.expected_bios_fingerprint, snapshot.fingerprint);
    assert_eq!(decoded.ops.len(), 2);
    for (op, i) in decoded.ops.iter().zip([0, 3]) {
        assert_eq!(op.var_name, backup.entries[i].name);
        assert_eq!(op.expected_old, snapshot.archive.entries[i].data);
        assert_eq!(op.new_value, backup.entries[i].data);
        assert_eq!(op.var_offset, 0);
        assert_eq!(op.write_strategy, WriteStrategy::SetVarOnly);
        assert!(op.config_routing_name.is_empty());
    }
    let json = fs::read(out.join("patch.json")).unwrap();
    let request = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        compile(request, &snapshot, decoded.patch_id).unwrap().0,
        wire
    );
    assert!(rollback(&backup_path, &dir.0, &out, false, None).is_err());
    assert_eq!(fs::read(out.join("patch.bin")).unwrap(), wire);
    assert_eq!(fs::read(out.join("patch.json")).unwrap(), json);
}

// F1, F2, N2 ← D3, D4. An incompatible or unchanged backup produces no patch.
#[test]
fn rollback_rejects_missing_resized_duplicate_and_protected_variables() {
    let (_dir, snapshot) = fixture();
    let mut protected = snapshot.archive.entries[0].clone();
    protected.guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c".parse().unwrap();
    protected.name = concat!("Boot", "Order").encode_utf16().collect();
    let mut current = snapshot.archive;
    current.entries.push(protected);
    for (change, message) in [
        (None, "no backup variable differs"),
        (Some(0), "absent"),
        (Some(1), "length"),
        (Some(2), "duplicate"),
        (Some(3), "global boot order"),
    ] {
        let mut backup = current.clone();
        match change {
            Some(0) => backup.entries[0].name.push(u16::from(b'X')),
            Some(1) => backup.entries[0].data.push(0),
            Some(2) => backup.entries.push(backup.entries[0].clone()),
            Some(3) => backup.entries.last_mut().unwrap().data[0] ^= 1,
            _ => {}
        }
        let error = compile_rollback(&backup, &current, snapshot.fingerprint, [0; 16])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(message), "{error}");
    }
}
