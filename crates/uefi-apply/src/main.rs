// SPDX-License-Identifier: BSD-3-Clause

#![no_std]
#![no_main]

extern crate alloc;

mod esp;
mod nvram;
mod report;
mod routing;
// Share the firmware acquisition as well as the pure SMBIOS parser and hash.
#[path = "../../uefi-collect/src/smbios.rs"]
mod smbios;

use core::fmt;
use formshift_common::{
    AbortReason, ApplyEvent, ApplyPlan, ApplyStage, PatchEnvelope, PatchOp, WireError,
};
use nvram::VerifiedCas;
use report::{Report, Trace, hex};
use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol};
use uefi::fs::FileSystem;
use uefi::prelude::*;
use uefi::proto::ProtocolPointer;
use uefi::proto::media::file::Directory;
use uefi::runtime::{self, ResetType};
use uefi::{Handle, Status};

#[entry]
fn main() -> Status {
    if let Err(error) = uefi::helpers::init() {
        uefi::println!("formshift: initialization failed: {error:?}");
    } else {
        match esp::open() {
            Ok((fs, root)) => execute(fs, root),
            Err(status) => uefi::println!("formshift: cannot open loaded image ESP: {status:?}"),
        }
    }
    runtime::reset(ResetType::COLD, Status::SUCCESS, None);
}

fn open_protocol<P: ProtocolPointer + ?Sized>(handle: Handle) -> Result<ScopedProtocol<P>, Status> {
    // SAFETY: Firmware installs these protocols on live handles. The applier
    // uses them synchronously before reset and never disconnects their drivers.
    unsafe {
        boot::open_protocol::<P>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .map_err(|error| error.status())
}

fn execute(mut fs: FileSystem, mut root: Directory) {
    let mut plan = ApplyPlan::new();
    let mut report = Report::default();
    let mut trace = Trace::default();
    trace.line(format_args!("apply started"));
    let result = apply_steps(&mut fs, &mut root, &mut plan, &mut report, &mut trace)
        .and_then(|()| finish(&mut fs, &mut root, &mut plan, &report, &mut trace));
    if let Err(status) = result {
        trace.line(format_args!("apply executor failed: {status:?}"));
        if let Err(error) = fs.write(esp::LOG, trace.0.as_bytes()) {
            uefi::println!("formshift: cannot flush apply.log: {error:?}");
        }
    }
    drop(root);
    drop(fs);
    if result.is_ok() {
        let _ = advance(&mut plan, ApplyEvent::ResultWritten, &mut trace);
    }
}

fn finish(
    fs: &mut FileSystem,
    root: &mut Directory,
    plan: &mut ApplyPlan,
    report: &Report,
    trace: &mut Trace,
) -> Result<(), Status> {
    let ApplyStage::ConsumePatch(outcome) = plan.stage() else {
        return Err(Status::COMPROMISED_DATA);
    };
    trace.line(format_args!("consuming patch for {outcome:?}"));
    esp::consume(fs, root, outcome)?;
    advance(plan, ApplyEvent::PatchConsumed, trace)?;

    trace.line(format_args!("outcome: {outcome:?}"));
    fs.create_dir_all(esp::BASE).map_err(esp::fs_status)?;
    let log = fs.write(esp::LOG, trace.0.as_bytes());
    let result = fs.write(esp::RESULT, report.json(outcome).as_bytes());
    log.and(result).map_err(esp::fs_status)
}

// F2 ← S1, D4. An abort branches to consumption from its own phase.
// The only call to the writer follows the confirmed backup transition.
fn apply_steps(
    fs: &mut FileSystem,
    root: &mut Directory,
    plan: &mut ApplyPlan,
    report: &mut Report,
    trace: &mut Trace,
) -> Result<(), Status> {
    let raw = match esp::read(root, esp::PATCH) {
        Ok(raw) => raw,
        Err(status) => {
            let reason = if status == Status::NOT_FOUND {
                AbortReason::MissingPatch
            } else {
                AbortReason::PatchReadFailed
            };
            return abort(plan, reason, format_args!("{status:?}"), trace);
        }
    };
    advance(plan, ApplyEvent::PatchLoaded, trace)?;

    let envelope = match PatchEnvelope::decode(&raw) {
        Ok(envelope) => envelope,
        Err(error) => {
            let reason = match error {
                WireError::BadMagic => AbortReason::BadMagic,
                WireError::UnsupportedVersion(_) => AbortReason::UnsupportedVersion,
                WireError::BadChecksum => AbortReason::ChecksumMismatch,
                _ => AbortReason::InvalidPatch,
            };
            return abort(plan, reason, format_args!("{error}"), trace);
        }
    };
    drop(raw);
    let id = report.patch_id.insert(hex(&envelope.patch_id));
    // N2 ← S1, D6. Check independently of the Linux publisher.
    if envelope.ops.is_empty() || envelope.ops.iter().any(PatchOp::targets_boot_order) {
        return abort(
            plan,
            AbortReason::InvalidPatch,
            format_args!("empty patch or protected target"),
            trace,
        );
    }
    advance(plan, ApplyEvent::ChecksumVerified, trace)?;

    let (identity, source) = match smbios::identity() {
        Ok(identity) => identity,
        Err(status) => {
            return abort(
                plan,
                AbortReason::FingerprintMismatch,
                format_args!("SMBIOS: {status:?}"),
                trace,
            );
        }
    };
    let fingerprint = identity.fingerprint_sha256();
    report.bios_fingerprint = Some(hex(&fingerprint));
    if fingerprint != envelope.expected_bios_fingerprint {
        return abort(
            plan,
            AbortReason::FingerprintMismatch,
            format_args!("{source} fingerprint differed"),
            trace,
        );
    }
    advance(plan, ApplyEvent::FingerprintVerified, trace)?;

    let verified = match VerifiedCas::verify(&envelope.ops, trace) {
        Ok(verified) => verified,
        Err(status) => {
            return abort(
                plan,
                AbortReason::CasMismatch,
                format_args!("{status:?}"),
                trace,
            );
        }
    };
    advance(plan, ApplyEvent::AllCasVerified, trace)?;

    match esp::backup(fs, root, id, &verified.originals) {
        Ok(path) => report.backup_path = Some(path),
        Err(status) => {
            return abort(
                plan,
                AbortReason::BackupFailed,
                format_args!("{status:?}"),
                trace,
            );
        }
    }
    advance(plan, ApplyEvent::BackupFlushed, trace)?;
    trace.line(format_args!("verified full backup for patch {id}"));

    let writes = verified.write(trace);
    let completed = writes.iter().all(|write| write.status == Status::SUCCESS);
    for (index, result) in writes.iter().enumerate() {
        trace.line(format_args!(
            "op #{index} readback status: {:?}",
            result.status
        ));
    }
    report.writes = envelope.ops.into_iter().zip(writes).collect();
    let event = if completed {
        ApplyEvent::WritesCompleted
    } else {
        ApplyEvent::WritesFailed
    };
    advance(plan, event, trace)
}

fn abort(
    plan: &mut ApplyPlan,
    reason: AbortReason,
    details: fmt::Arguments<'_>,
    trace: &mut Trace,
) -> Result<(), Status> {
    trace.line(format_args!("aborting with {reason:?}: {details}"));
    advance(plan, ApplyEvent::Abort(reason), trace)
}

fn advance(plan: &mut ApplyPlan, event: ApplyEvent, trace: &mut Trace) -> Result<(), Status> {
    plan.transition(event).map(|_| ()).map_err(|error| {
        trace.line(format_args!("invalid apply transition: {error:?}"));
        Status::COMPROMISED_DATA
    })
}
