// SPDX-License-Identifier: BSD-3-Clause

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod apply;
pub mod config;
mod identity;
pub mod smbios;
mod wire;

pub use apply::{AbortReason, ApplyEvent, ApplyOutcome, ApplyPlan, ApplyStage, InvalidTransition};
pub use identity::{BiosIdentity, Guid, ParseGuidError};
pub use wire::{OpKind, PatchEnvelope, PatchOp, VarEntry, VarsArchive, WireError, WriteStrategy};
