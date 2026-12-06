// SPDX-License-Identifier: BSD-3-Clause

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbortReason {
    MissingPatch,
    PatchReadFailed,
    BadMagic,
    UnsupportedVersion,
    ChecksumMismatch,
    InvalidPatch,
    FingerprintMismatch,
    CasMismatch,
    BackupFailed,
}

impl AbortReason {
    const fn stage(self) -> ApplyStage {
        match self {
            Self::MissingPatch | Self::PatchReadFailed => ApplyStage::LoadPatch,
            Self::BadMagic
            | Self::UnsupportedVersion
            | Self::ChecksumMismatch
            | Self::InvalidPatch => ApplyStage::VerifyChecksum,
            Self::FingerprintMismatch => ApplyStage::VerifyFingerprint,
            Self::CasMismatch => ApplyStage::VerifyAllCas,
            Self::BackupFailed => ApplyStage::BackupAllOriginals,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Applied,
    Aborted(AbortReason),
    PartialError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyStage {
    LoadPatch,
    VerifyChecksum,
    VerifyFingerprint,
    VerifyAllCas,
    BackupAllOriginals,
    ApplyWrites,
    ConsumePatch(ApplyOutcome),
    WriteResult(ApplyOutcome),
    Reboot(ApplyOutcome),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyEvent {
    PatchLoaded,
    ChecksumVerified,
    FingerprintVerified,
    AllCasVerified,
    BackupFlushed,
    WritesCompleted,
    WritesFailed,
    Abort(AbortReason),
    PatchConsumed,
    ResultWritten,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidTransition {
    pub stage: ApplyStage,
    pub event: ApplyEvent,
}

/// F2 ← S1, D4. An executor reports each completed step before accessing
/// the next. The only route to ApplyWrites requires BackupFlushed after
/// all validation. ApplyPlan performs no I/O.
#[derive(Debug, Eq, PartialEq)]
pub struct ApplyPlan {
    stage: ApplyStage,
}

impl Default for ApplyPlan {
    fn default() -> Self {
        Self::new()
    }
}

impl ApplyPlan {
    pub const fn new() -> Self {
        Self {
            stage: ApplyStage::LoadPatch,
        }
    }

    pub const fn stage(&self) -> ApplyStage {
        self.stage
    }

    /// PatchConsumed confirms the patch has been renamed for the outcome
    /// (or confirmed absent). ResultWritten confirms the result and log
    /// have been flushed. Without either confirmation, the caller must
    /// stay at the current step and can retry the cleanup.
    pub fn transition(&mut self, event: ApplyEvent) -> Result<ApplyStage, InvalidTransition> {
        use ApplyEvent::*;
        use ApplyStage::*;
        self.stage = match (self.stage, event) {
            (LoadPatch, PatchLoaded) => VerifyChecksum,
            (VerifyChecksum, ChecksumVerified) => VerifyFingerprint,
            (VerifyFingerprint, FingerprintVerified) => VerifyAllCas,
            (VerifyAllCas, AllCasVerified) => BackupAllOriginals,
            (BackupAllOriginals, BackupFlushed) => ApplyWrites,
            (ApplyWrites, WritesCompleted) => ConsumePatch(ApplyOutcome::Applied),
            (ApplyWrites, WritesFailed) => ConsumePatch(ApplyOutcome::PartialError),
            (stage, Abort(reason)) if stage == reason.stage() => {
                ConsumePatch(ApplyOutcome::Aborted(reason))
            }
            (ConsumePatch(outcome), PatchConsumed) => WriteResult(outcome),
            (WriteResult(outcome), ResultWritten) => Reboot(outcome),
            (stage, event) => return Err(InvalidTransition { stage, event }),
        };
        Ok(self.stage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    // F2 ← S1, D4
    #[test]
    fn every_stage_event_pair_obeys_validation_backup_and_cleanup_order() {
        use AbortReason::*;
        use ApplyEvent::*;
        use ApplyOutcome::*;
        use ApplyStage::*;

        let mut edges = vec![
            (LoadPatch, PatchLoaded, VerifyChecksum),
            (VerifyChecksum, ChecksumVerified, VerifyFingerprint),
            (VerifyFingerprint, FingerprintVerified, VerifyAllCas),
            (VerifyAllCas, AllCasVerified, BackupAllOriginals),
            (BackupAllOriginals, BackupFlushed, ApplyWrites),
            (ApplyWrites, WritesCompleted, ConsumePatch(Applied)),
            (ApplyWrites, WritesFailed, ConsumePatch(PartialError)),
        ];
        let failures = [
            (LoadPatch, MissingPatch),
            (LoadPatch, PatchReadFailed),
            (VerifyChecksum, BadMagic),
            (VerifyChecksum, UnsupportedVersion),
            (VerifyChecksum, ChecksumMismatch),
            (VerifyChecksum, InvalidPatch),
            (VerifyFingerprint, FingerprintMismatch),
            (VerifyAllCas, CasMismatch),
            (BackupAllOriginals, BackupFailed),
        ];
        let mut events: Vec<_> = edges.iter().map(|&(_, event, _)| event).collect();
        events.extend([PatchConsumed, ResultWritten]);
        let mut stages: Vec<_> = edges.iter().take(6).map(|&(stage, _, _)| stage).collect();
        for (stage, reason) in failures {
            let event = Abort(reason);
            events.push(event);
            edges.push((stage, event, ConsumePatch(Aborted(reason))));
        }

        let outcomes = [Applied, PartialError]
            .into_iter()
            .chain(failures.into_iter().map(|(_, reason)| Aborted(reason)));
        for outcome in outcomes {
            let consume = ConsumePatch(outcome);
            let result = WriteResult(outcome);
            let reboot = Reboot(outcome);
            stages.extend([consume, result, reboot]);
            edges.extend([
                (consume, PatchConsumed, result),
                (result, ResultWritten, reboot),
            ]);
        }

        assert_eq!(ApplyPlan::new().stage(), LoadPatch);
        for stage in stages {
            for &event in &events {
                let mut plan = ApplyPlan { stage };
                let next = edges
                    .iter()
                    .find(|&&(from, trigger, _)| (from, trigger) == (stage, event))
                    .map(|&(_, _, to)| to);
                assert_eq!(
                    plan.transition(event),
                    next.ok_or(InvalidTransition { stage, event }),
                    "{stage:?} × {event:?}"
                );
                assert_eq!(plan.stage(), next.unwrap_or(stage));
            }
        }
    }
}
