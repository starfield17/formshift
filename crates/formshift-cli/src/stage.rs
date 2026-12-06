// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    Result,
    bytes::{fixed_hex, hex, unhex},
    catalog::{Snapshot, VarIndex, load_variable_snapshot, one_line, sign_extend, var_index},
    hii::{DisplayFormat, QuestionKind, StoreKind},
    invalid, read,
};
use formshift_common::{OpKind, PatchEnvelope, PatchOp, VarsArchive, WriteStrategy};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchInput {
    expected_bios_fingerprint: Option<String>,
    // A normalized sidecar is valid input. Its ID is audit metadata.
    #[serde(rename = "patch_id")]
    _previous_patch_id: Option<String>,
    ops: Vec<InputOp>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum InputOp {
    Question(QuestionOp),
    Raw(RawOp),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuestionOp {
    question_id: String,
    new_value: u64,
    expected_old_hex: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawOp {
    var_guid: String,
    var_name: String,
    var_offset: u32,
    expected_old_hex: String,
    new_value_hex: String,
    write_strategy: Strategy,
    config_routing_name: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Strategy {
    RouteConfigThenSetVar,
    SetVarOnly,
}

impl From<Strategy> for WriteStrategy {
    fn from(strategy: Strategy) -> Self {
        match strategy {
            Strategy::RouteConfigThenSetVar => Self::RouteConfigThenSetVar,
            Strategy::SetVarOnly => Self::SetVarOnly,
        }
    }
}

impl From<WriteStrategy> for Strategy {
    fn from(strategy: WriteStrategy) -> Self {
        match strategy {
            WriteStrategy::RouteConfigThenSetVar => Self::RouteConfigThenSetVar,
            WriteStrategy::SetVarOnly => Self::SetVarOnly,
        }
    }
}

#[derive(Serialize)]
struct Sidecar {
    expected_bios_fingerprint: String,
    patch_id: String,
    ops: Vec<RawOp>,
}

pub fn run(
    patch_json: &Path,
    snapshot: &Path,
    out_dir: &Path,
    dry_run: bool,
    id: Option<&str>,
) -> Result<()> {
    let input = serde_json::from_slice(&read(patch_json)?)?;
    let snapshot = Snapshot::load(snapshot)?;
    let (wire, sidecar) = compile(input, &snapshot, patch_id(id)?)?;
    finish(out_dir, dry_run, &wire, sidecar)
}

pub fn rollback(
    backup_bin: &Path,
    snapshot: &Path,
    out_dir: &Path,
    dry_run: bool,
    id: Option<&str>,
) -> Result<()> {
    // F1 ← D1, D3. Backups and snapshots share the same archive codec.
    let backup = VarsArchive::decode(&read(backup_bin)?)
        .map_err(|error| invalid(format!("{}: {error}", backup_bin.display())))?;
    let (_, fingerprint, current) = load_variable_snapshot(snapshot)?;
    let (wire, sidecar) = compile_rollback(&backup, &current, fingerprint, patch_id(id)?)?;
    finish(out_dir, dry_run, &wire, sidecar)
}

fn patch_id(id: Option<&str>) -> Result<[u8; 16]> {
    match id {
        Some(id) => fixed_hex(id),
        None => random_id(),
    }
}

fn finish(out_dir: &Path, dry_run: bool, wire: &[u8], sidecar: Sidecar) -> Result<()> {
    if !dry_run {
        let mut json = serde_json::to_vec_pretty(&sidecar)?;
        json.push(b'\n');
        publish(out_dir, &json, wire)?;
    }
    println!(
        "{} patch {} (BIOS {})",
        if dry_run { "Validated" } else { "Staged" },
        sidecar.patch_id,
        sidecar.expected_bios_fingerprint
    );
    for op in sidecar.ops {
        println!(
            "  {} {} +0x{:x}  {} -> {}",
            op.var_guid,
            one_line(&op.var_name),
            op.var_offset,
            op.expected_old_hex,
            op.new_value_hex
        );
    }
    Ok(())
}

// F1 ← D1, D3. Both inputs are resolved to the same checked CAS operation.
fn compile(input: PatchInput, snapshot: &Snapshot, id: [u8; 16]) -> Result<(Vec<u8>, Sidecar)> {
    if let Some(expected) = input.expected_bios_fingerprint
        && fixed_hex::<32>(&expected)? != snapshot.fingerprint
    {
        return Err(invalid("patch BIOS fingerprint does not match the snapshot").into());
    }
    if input.ops.is_empty() {
        return Err(invalid("patch requires at least one operation").into());
    }
    let entries = var_index(&snapshot.archive)?;
    let mut ops = Vec::new();
    for (index, op) in input.ops.into_iter().enumerate() {
        let checked = match op {
            InputOp::Question(op) => resolve_question(snapshot, op),
            InputOp::Raw(op) => Ok(op),
        }
        .and_then(|raw| verify_raw(raw, &entries))
        .map_err(|error| invalid(format!("patch operation {}: {error}", index + 1)))?;
        ops.push(checked);
    }
    encode_patch(ops, snapshot.fingerprint, id)
}

fn compile_rollback(
    backup: &VarsArchive,
    current: &VarsArchive,
    fingerprint: [u8; 32],
    id: [u8; 16],
) -> Result<(Vec<u8>, Sidecar)> {
    var_index(backup)?;
    let current = var_index(current)?;
    let mut ops = Vec::new();
    for entry in &backup.entries {
        let variable = || format!("{} {:?}", entry.guid, String::from_utf16_lossy(&entry.name));
        let observed = current
            .get(&(entry.guid, entry.name.as_slice()))
            .ok_or_else(|| {
                invalid(format!(
                    "backup variable {} is absent from the snapshot",
                    variable()
                ))
            })?;
        if observed.data.len() != entry.data.len() {
            return Err(invalid(format!(
                "backup variable {} length does not match the snapshot",
                variable()
            ))
            .into());
        }
        if observed.data != entry.data {
            let op = PatchOp {
                kind: OpKind::VarPatch,
                write_strategy: WriteStrategy::SetVarOnly,
                guid: entry.guid,
                var_name: entry.name.clone(),
                var_offset: 0,
                expected_old: observed.data.clone(),
                new_value: entry.data.clone(),
                config_routing_name: Vec::new(),
            };
            check_target(&op)?;
            ops.push(op);
        }
    }
    if ops.is_empty() {
        return Err(invalid("no backup variable differs from the snapshot").into());
    }
    encode_patch(ops, fingerprint, id)
}

fn encode_patch(
    ops: Vec<PatchOp>,
    fingerprint: [u8; 32],
    id: [u8; 16],
) -> Result<(Vec<u8>, Sidecar)> {
    let envelope = PatchEnvelope {
        flags: 0,
        patch_id: id,
        expected_bios_fingerprint: fingerprint,
        ops,
    };
    let bytes = envelope.encode()?;
    if PatchEnvelope::decode(&bytes)? != envelope {
        return Err(invalid("patch encoding round trip changed the envelope").into());
    }
    let ops = envelope
        .ops
        .iter()
        .map(|op| -> Result<RawOp> {
            Ok(RawOp {
                var_guid: op.guid.to_string(),
                var_name: String::from_utf16(&op.var_name)?,
                var_offset: op.var_offset,
                expected_old_hex: hex(&op.expected_old),
                new_value_hex: hex(&op.new_value),
                write_strategy: op.write_strategy.into(),
                config_routing_name: String::from_utf16(&op.config_routing_name)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok((
        bytes,
        Sidecar {
            expected_bios_fingerprint: hex(&fingerprint),
            patch_id: hex(&id),
            ops,
        },
    ))
}

fn resolve_question(snapshot: &Snapshot, op: QuestionOp) -> Result<RawOp> {
    let short_id = match op.question_id.strip_prefix("0x") {
        Some(hex) => u16::from_str_radix(hex, 16),
        None => op.question_id.parse(),
    }
    .ok();
    let mut matches = snapshot
        .catalog
        .questions()
        .filter(|(_, _, q)| q.question_id == op.question_id || short_id == Some(q.ifr_question_id));
    let (set, _, question) = matches
        .next()
        .ok_or_else(|| invalid(format!("unknown question ID {:?}", op.question_id)))?;
    if matches.next().is_some() {
        return Err(invalid(format!(
            "ambiguous question ID {:?}; use the full catalog ID",
            op.question_id
        ))
        .into());
    }
    if question.read_only {
        return Err(invalid("question is marked read-only by IFR").into());
    }
    if !question.kind.scalar() {
        return Err(
            invalid("question requires a scalar IFR value for question-based staging").into(),
        );
    }
    let width = question
        .width
        .filter(|width| matches!(width, 1 | 2 | 4 | 8))
        .ok_or_else(|| invalid("question has no supported numeric width"))?;
    if width < 8 && op.new_value >> (width * 8) != 0 {
        return Err(invalid("new value does not fit the question width").into());
    }
    match question.kind {
        QuestionKind::OneOf => {
            if !question
                .options
                .iter()
                .any(|option| option.value == Some(op.new_value))
            {
                return Err(invalid("new value is not a listed option").into());
            }
        }
        QuestionKind::Checkbox if op.new_value > 1 => {
            return Err(invalid("checkbox values are 0 or 1").into());
        }
        QuestionKind::Numeric {
            min,
            max,
            step,
            display,
        } => {
            check_numeric(op.new_value, min, max, step, display, width)?;
        }
        _ => {}
    }
    let observed = question
        .current_bytes_hex
        .as_ref()
        .ok_or_else(|| invalid("question has no in-bounds bytes in the snapshot"))?;
    if let Some(expected) = op.expected_old_hex
        && unhex(&expected)? != unhex(observed)?
    {
        return Err(invalid(format!(
            "CAS mismatch: expected {expected}, snapshot contains {observed}"
        ))
        .into());
    }
    let (Some(guid), Some(name), Some(offset)) = (
        &question.varstore_guid,
        &question.varstore_name,
        question.var_offset,
    ) else {
        return Err(invalid("question has no byte-addressable variable").into());
    };
    let direct = set
        .varstores
        .iter()
        .any(|store| store.varstore_id == question.varstore_id && store.kind != StoreKind::Buffer);
    let (strategy, routing_name) = if direct {
        (Strategy::SetVarOnly, String::new())
    } else {
        (Strategy::RouteConfigThenSetVar, name.clone())
    };
    Ok(RawOp {
        var_guid: guid.clone(),
        var_name: name.clone(),
        var_offset: u32::from(offset),
        expected_old_hex: observed.clone(),
        new_value_hex: hex(&op.new_value.to_le_bytes()[..width]),
        write_strategy: strategy,
        config_routing_name: routing_name,
    })
}

fn check_numeric(
    value: u64,
    min: u64,
    max: u64,
    step: u64,
    display: DisplayFormat,
    width: usize,
) -> Result<()> {
    let unpack = |raw| match display {
        DisplayFormat::SignedDecimal => i128::from(sign_extend(raw, width)),
        _ => i128::from(raw),
    };
    let [value, min, max] = [value, min, max].map(unpack);
    if matches!(display, DisplayFormat::Reserved) || !(min..=max).contains(&value) {
        return Err(invalid("new value is outside the supported IFR numeric range").into());
    }
    if step != 0 && (value - min) % i128::from(step) != 0 {
        return Err(invalid("new value is not aligned to the IFR numeric step").into());
    }
    Ok(())
}

fn check_target(op: &PatchOp) -> Result<()> {
    // N2 ← S1, D6
    if op.targets_boot_order() {
        return Err(invalid("patch targets the global boot order variable").into());
    }
    Ok(())
}

fn verify_raw(raw: RawOp, entries: &VarIndex<'_>) -> Result<PatchOp> {
    let op = PatchOp {
        kind: OpKind::VarPatch,
        write_strategy: raw.write_strategy.into(),
        guid: raw.var_guid.parse()?,
        var_name: raw.var_name.encode_utf16().collect(),
        var_offset: raw.var_offset,
        expected_old: unhex(&raw.expected_old_hex)?,
        new_value: unhex(&raw.new_value_hex)?,
        config_routing_name: raw.config_routing_name.encode_utf16().collect(),
    };
    check_target(&op)?;
    let entry = entries
        .get(&(op.guid, op.var_name.as_slice()))
        .ok_or_else(|| {
            invalid(format!(
                "variable {} {:?} is absent from the snapshot",
                op.guid, raw.var_name
            ))
        })?;
    if op.expected_old.is_empty() || op.expected_old.len() != op.new_value.len() {
        return Err(invalid("old and new byte strings must have the same nonzero length").into());
    }
    let start = op.var_offset as usize;
    let end = start
        .checked_add(op.expected_old.len())
        .ok_or_else(|| invalid("patch offset overflow"))?;
    let actual = entry
        .data
        .get(start..end)
        .ok_or_else(|| invalid("CAS byte range is outside the snapshot variable"))?;
    if actual != op.expected_old {
        return Err(invalid(format!(
            "CAS mismatch: expected {}, snapshot contains {}",
            raw.expected_old_hex,
            hex(actual)
        ))
        .into());
    }
    Ok(op)
}

pub(crate) fn random_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(id)
}

// D3 ← S2. Publish the binary last, with a flushed audit sidecar already in place.
fn publish(dir: &Path, json: &[u8], wire: &[u8]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let directory = File::open(dir)?;
    directory.lock()?;
    let patch_path = dir.join("patch.bin");
    match patch_path.symlink_metadata() {
        Ok(_) => {
            return Err(invalid("output directory already contains a pending patch.bin").into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let sidecar = TemporaryFile::write(dir, json)?;
    let patch = TemporaryFile::write(dir, wire)?;
    fs::rename(&sidecar.0, dir.join("patch.json"))?;
    directory.sync_all()?;
    fs::rename(&patch.0, patch_path)?;
    directory.sync_all()?;
    Ok(())
}

pub(crate) struct TemporaryFile(pub PathBuf);

impl TemporaryFile {
    pub fn write(dir: &Path, contents: &[u8]) -> Result<Self> {
        let path = dir.join(format!(".formshift-{}.tmp", hex(&random_id()?)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let temp = Self(path);
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(temp)
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests;
