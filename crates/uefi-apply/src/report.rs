// SPDX-License-Identifier: BSD-3-Clause

use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write as _};
use formshift_common::{AbortReason, ApplyOutcome, PatchOp};
use uefi::Status;

use crate::nvram::{Method, WriteResult};

#[derive(Default)]
pub struct Trace(pub String);

impl Trace {
    pub fn line(&mut self, args: fmt::Arguments<'_>) {
        let _ = writeln!(self.0, "{args}");
        uefi::println!("formshift: {args}");
    }
}

#[derive(Default)]
pub struct Report {
    pub patch_id: Option<String>,
    pub bios_fingerprint: Option<String>,
    pub backup_path: Option<String>,
    pub writes: Vec<(PatchOp, WriteResult)>,
}

impl Report {
    // N4 ← S2, D3. All JSON keys are fixed. Variable names are escaped as
    // code units, and IDs, fingerprints and paths contain only safe ASCII.
    pub fn json(&self, outcome: ApplyOutcome) -> String {
        let (outcome, reason) = match outcome {
            ApplyOutcome::Applied => ("applied", None),
            ApplyOutcome::Aborted(reason) => ("aborted", Some(reason_name(reason))),
            ApplyOutcome::PartialError => ("partial_error", None),
        };
        let mut out = String::new();
        let _ = write!(out, "{{\n  \"outcome\": \"{outcome}\",\n");
        for (key, value) in [
            ("abort_reason", reason),
            ("patch_id", self.patch_id.as_deref()),
            ("bios_fingerprint", self.bios_fingerprint.as_deref()),
            ("backup_path", self.backup_path.as_deref()),
        ] {
            if let Some(value) = value {
                let _ = writeln!(out, "  \"{key}\": \"{value}\",");
            } else {
                let _ = writeln!(out, "  \"{key}\": null,");
            }
        }
        out.push_str("  \"ops\": [");
        for (index, (op, result)) in self.writes.iter().enumerate() {
            if index != 0 {
                out.push(',');
            }
            let status = if result.status == Status::SUCCESS {
                "applied"
            } else {
                "failed"
            };
            let method = match result.method {
                Some(Method::RouteConfig) => "\"route_config\"",
                Some(Method::SetVariable) => "\"set_variable\"",
                None => "null",
            };
            let _ = write!(
                out,
                "\n    {{\"index\": {index}, \"var_guid\": \"{}\", \"var_name\": ",
                op.guid
            );
            push_json_name(&mut out, &op.var_name);
            let _ = write!(
                out,
                ", \"var_offset\": {}, \"status\": \"{status}\", \"method\": {method}, \"uefi_status\": \"{:?}\"}}",
                op.var_offset, result.status
            );
        }
        if !self.writes.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

fn push_json_name(out: &mut String, name: &[u16]) {
    out.push('"');
    for &unit in name {
        match unit {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(unit as u8)),
            _ => {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out.push('"');
}

fn reason_name(reason: AbortReason) -> &'static str {
    match reason {
        AbortReason::MissingPatch => "missing_patch",
        AbortReason::PatchReadFailed => "patch_read_failed",
        AbortReason::BadMagic => "bad_magic",
        AbortReason::UnsupportedVersion => "unsupported_version",
        AbortReason::ChecksumMismatch => "checksum_mismatch",
        AbortReason::InvalidPatch => "invalid_patch",
        AbortReason::FingerprintMismatch => "fingerprint_mismatch",
        AbortReason::CasMismatch => "cas_mismatch",
        AbortReason::BackupFailed => "backup_failed",
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
