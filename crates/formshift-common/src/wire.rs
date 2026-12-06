// SPDX-License-Identifier: BSD-3-Clause

use crate::Guid;
use alloc::vec::Vec;
use core::fmt;
use sha2::{Digest, Sha256};

// F1 ← D1, D3
const VARS_MAGIC: [u8; 4] = *b"FSVA";
const PATCH_MAGIC: [u8; 4] = *b"FSPB";
const VERSION: u16 = 1;
const DIGEST_LEN: usize = 32;
const VAR_ENTRY_FIXED_LEN: usize = 28;
const PATCH_OP_FIXED_LEN: usize = 36;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u16),
    BadChecksum,
    TrailingBytes,
    LengthOverflow,
    UnsupportedOpKind(u8),
    UnsupportedWriteStrategy(u8),
    NonzeroReserved,
    InvalidName,
    InvalidOpLength,
    OverlappingOps,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("truncated wire data"),
            Self::BadMagic => f.write_str("wrong wire magic"),
            Self::UnsupportedVersion(version) => write!(f, "unsupported wire version {version}"),
            Self::BadChecksum => f.write_str("SHA-256 checksum mismatch"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes"),
            Self::LengthOverflow => f.write_str("wire length or offset overflow"),
            Self::UnsupportedOpKind(kind) => write!(f, "unsupported patch op kind {kind}"),
            Self::UnsupportedWriteStrategy(strategy) => {
                write!(f, "unsupported write strategy {strategy}")
            }
            Self::NonzeroReserved => f.write_str("nonzero reserved patch op field"),
            Self::InvalidName => f.write_str("invalid variable or routing name"),
            Self::InvalidOpLength => f.write_str("empty or unequal patch byte ranges"),
            Self::OverlappingOps => f.write_str("duplicate or overlapping patch ranges"),
        }
    }
}

impl core::error::Error for WireError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VarEntry {
    pub guid: Guid,
    pub attrs: u32,
    /// Variable name without the UEFI terminator.
    pub name: Vec<u16>,
    pub data: Vec<u8>,
}

/// The shared container for vars.bin and backup.bin.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VarsArchive {
    pub entries: Vec<VarEntry>,
}

impl VarsArchive {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = header(VARS_MAGIC);
        push_u32(&mut out, wire_len(self.entries.len())?);
        for entry in &self.entries {
            validate_var_name(&entry.name)?;
            out.extend_from_slice(&entry.guid.0);
            push_u32(&mut out, entry.attrs);
            push_u32(&mut out, wire_len(entry.name.len())?);
            push_u32(&mut out, wire_len(entry.data.len())?);
            push_utf16(&mut out, &entry.name);
            out.extend_from_slice(&entry.data);
        }
        Ok(seal(out))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut input = Reader::open(bytes, VARS_MAGIC)?;
        let count = input.count(VAR_ENTRY_FIXED_LEN)?;
        let mut entries = Vec::new();
        for _ in 0..count {
            let guid = Guid(input.array()?);
            let attrs = input.u32()?;
            let name_units = input.u32()?;
            let data_len = to_usize(input.u32()?)?;
            let name = input.utf16(name_units)?;
            validate_var_name(&name)?;
            let data = input.take(data_len)?.to_vec();
            entries.push(VarEntry {
                guid,
                attrs,
                name,
                data,
            });
        }
        input.finish()?;
        Ok(Self { entries })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum OpKind {
    VarPatch = 0,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WriteStrategy {
    RouteConfigThenSetVar = 0,
    SetVarOnly = 1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchOp {
    pub kind: OpKind,
    pub write_strategy: WriteStrategy,
    pub guid: Guid,
    /// Variable name without the UEFI terminator.
    pub var_name: Vec<u16>,
    pub var_offset: u32,
    pub expected_old: Vec<u8>,
    pub new_value: Vec<u8>,
    /// Routing name without the UEFI terminator. May be empty.
    pub config_routing_name: Vec<u16>,
}

impl PatchOp {
    /// N2 ← S1, D6. Check both the runtime and HII routing names.
    pub fn targets_boot_order(&self) -> bool {
        const EFI_GLOBAL: Guid = Guid([
            0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03,
            0x2b, 0x8c,
        ]);
        self.guid == EFI_GLOBAL
            && [&self.var_name, &self.config_routing_name]
                .into_iter()
                .any(|name| {
                    name.len() == b"BootOrder".len()
                        && name.iter().zip(b"BootOrder").all(|(&unit, ch)| {
                            u8::try_from(unit).is_ok_and(|byte| byte.eq_ignore_ascii_case(ch))
                        })
                })
    }

    fn validate(&self) -> Result<(), WireError> {
        validate_var_name(&self.var_name)?;
        if self.config_routing_name.contains(&0) {
            return Err(WireError::InvalidName);
        }
        if self.expected_old.is_empty() || self.expected_old.len() != self.new_value.len() {
            return Err(WireError::InvalidOpLength);
        }
        self.end_offset()?;
        Ok(())
    }

    fn end_offset(&self) -> Result<u32, WireError> {
        self.var_offset
            .checked_add(wire_len(self.expected_old.len())?)
            .ok_or(WireError::LengthOverflow)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchEnvelope {
    /// Opaque v1 flags, preserved across encoding and decoding.
    pub flags: u16,
    pub patch_id: [u8; 16],
    pub expected_bios_fingerprint: [u8; 32],
    pub ops: Vec<PatchOp>,
}

impl PatchEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        validate_ops(&self.ops)?;
        let mut out = header(PATCH_MAGIC);
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.patch_id);
        out.extend_from_slice(&self.expected_bios_fingerprint);
        push_u32(&mut out, wire_len(self.ops.len())?);
        for op in &self.ops {
            out.push(op.kind as u8);
            out.push(op.write_strategy as u8);
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&op.guid.0);
            push_u32(&mut out, wire_len(op.var_name.len())?);
            push_u32(&mut out, op.var_offset);
            push_u32(&mut out, wire_len(op.expected_old.len())?);
            push_utf16(&mut out, &op.var_name);
            out.extend_from_slice(&op.expected_old);
            out.extend_from_slice(&op.new_value);
            push_u32(&mut out, wire_len(op.config_routing_name.len())?);
            push_utf16(&mut out, &op.config_routing_name);
        }
        Ok(seal(out))
    }

    /// Verify integrity, decode, and validate every CAS range before returning ops.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut input = Reader::open(bytes, PATCH_MAGIC)?;
        let flags = input.u16()?;
        let patch_id = input.array()?;
        let expected_bios_fingerprint = input.array()?;
        let count = input.count(PATCH_OP_FIXED_LEN)?;
        let mut ops = Vec::new();
        for _ in 0..count {
            ops.push(decode_op(&mut input)?);
        }
        input.finish()?;
        validate_ops(&ops)?;
        Ok(Self {
            flags,
            patch_id,
            expected_bios_fingerprint,
            ops,
        })
    }
}

fn decode_op(input: &mut Reader<'_>) -> Result<PatchOp, WireError> {
    let kind = match input.array()? {
        [0] => OpKind::VarPatch,
        [kind] => return Err(WireError::UnsupportedOpKind(kind)),
    };
    let write_strategy = match input.array()? {
        [0] => WriteStrategy::RouteConfigThenSetVar,
        [1] => WriteStrategy::SetVarOnly,
        [strategy] => return Err(WireError::UnsupportedWriteStrategy(strategy)),
    };
    if input.u16()? != 0 {
        return Err(WireError::NonzeroReserved);
    }
    let guid = Guid(input.array()?);
    let name_units = input.u32()?;
    let var_offset = input.u32()?;
    let len = to_usize(input.u32()?)?;
    let var_name = input.utf16(name_units)?;
    let old_and_new = input.take(len.checked_mul(2).ok_or(WireError::LengthOverflow)?)?;
    let (expected_old, new_value) = old_and_new.split_at(len);
    let routing_units = input.u32()?;
    let config_routing_name = input.utf16(routing_units)?;
    Ok(PatchOp {
        kind,
        write_strategy,
        guid,
        var_name,
        var_offset,
        expected_old: expected_old.to_vec(),
        new_value: new_value.to_vec(),
        config_routing_name,
    })
}

// Sort references so validation preserves patch order and checks a variable's
// adjacent ranges regardless of how the caller ordered the ops.
fn validate_ops(ops: &[PatchOp]) -> Result<(), WireError> {
    for op in ops {
        op.validate()?;
    }
    let mut sorted: Vec<_> = ops.iter().collect();
    sorted.sort_unstable_by(|a, b| {
        (&a.guid, &a.var_name, a.var_offset).cmp(&(&b.guid, &b.var_name, b.var_offset))
    });
    for pair in sorted.windows(2) {
        let [left, right] = pair else { continue };
        if left.guid == right.guid
            && left.var_name == right.var_name
            && left.end_offset()? > right.var_offset
        {
            return Err(WireError::OverlappingOps);
        }
    }
    Ok(())
}

fn header(magic: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::from(magic);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out
}

fn seal(mut bytes: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&bytes);
    bytes.extend_from_slice(&digest);
    bytes
}

fn wire_len(value: usize) -> Result<u32, WireError> {
    u32::try_from(value).map_err(|_| WireError::LengthOverflow)
}

fn to_usize(value: u32) -> Result<usize, WireError> {
    usize::try_from(value).map_err(|_| WireError::LengthOverflow)
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_utf16(out: &mut Vec<u8>, name: &[u16]) {
    for unit in name {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

fn validate_var_name(name: &[u16]) -> Result<(), WireError> {
    if name.is_empty() || name.contains(&0) {
        return Err(WireError::InvalidName);
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn open(bytes: &'a [u8], magic: [u8; 4]) -> Result<Self, WireError> {
        if bytes.len() < 6 + DIGEST_LEN {
            return Err(WireError::Truncated);
        }
        let (body, checksum) = bytes.split_at(bytes.len() - DIGEST_LEN);
        let mut reader = Self(body);
        if reader.array::<4>()? != magic {
            return Err(WireError::BadMagic);
        }
        let version = reader.u16()?;
        if version != VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        if Sha256::digest(body)[..] != *checksum {
            return Err(WireError::BadChecksum);
        }
        Ok(reader)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(WireError::Truncated)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.take(N)?.try_into().map_err(|_| WireError::Truncated)
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn utf16(&mut self, units: u32) -> Result<Vec<u16>, WireError> {
        let len = to_usize(units)?
            .checked_mul(2)
            .ok_or(WireError::LengthOverflow)?;
        Ok(self
            .take(len)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect())
    }

    fn count(&mut self, minimum_record_len: usize) -> Result<usize, WireError> {
        let count = to_usize(self.u32()?)?;
        if count > self.0.len() / minimum_record_len {
            return Err(WireError::Truncated);
        }
        Ok(count)
    }

    fn finish(self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests;
