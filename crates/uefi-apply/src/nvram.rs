// SPDX-License-Identifier: BSD-3-Clause

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::ops::Range;
use formshift_common::{Guid, PatchOp, VarEntry, VarsArchive, WriteStrategy};
use uefi::runtime::{self, VariableAttributes, VariableVendor};
use uefi::{CStr16, CString16, Status};

use crate::{Trace, routing};

pub struct VerifiedCas<'a> {
    pub originals: VarsArchive,
    groups: Vec<Group<'a>>,
    op_count: usize,
}

struct Group<'a> {
    name: CString16,
    vendor: VariableVendor,
    edits: Vec<Edit<'a>>,
}

struct Edit<'a> {
    index: usize,
    op: &'a PatchOp,
    range: Range<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
    RouteConfig,
    SetVariable,
}

#[derive(Clone, Copy)]
pub struct WriteResult {
    pub method: Option<Method>,
    pub status: Status,
}

impl<'a> VerifiedCas<'a> {
    // F2 ← S1, D4. Read every unique target once and verify every byte range
    // against that full preimage. The resulting groups retain envelope order.
    pub fn verify(ops: &'a [PatchOp], trace: &mut Trace) -> Result<Self, Status> {
        let mut indices = BTreeMap::<(Guid, &[u16]), usize>::new();
        let mut originals = VarsArchive::default();
        let mut groups = Vec::<Group<'_>>::new();
        for (index, op) in ops.iter().enumerate() {
            let identity = (op.guid, op.var_name.as_slice());
            let group = match indices.get(&identity) {
                Some(&group) => group,
                None => {
                    let mut name = op.var_name.clone();
                    name.push(0);
                    let name = CString16::try_from(name).map_err(|_| Status::INVALID_PARAMETER)?;
                    let vendor = VariableVendor(uefi::Guid::from_bytes(op.guid.0));
                    let (data, attrs) = read_variable(&name, &vendor)?;
                    let group = groups.len();
                    originals.entries.push(VarEntry {
                        guid: op.guid,
                        attrs: attrs.bits(),
                        name: op.var_name.clone(),
                        data,
                    });
                    groups.push(Group {
                        name,
                        vendor,
                        edits: Vec::new(),
                    });
                    indices.insert(identity, group);
                    group
                }
            };
            let start = usize::try_from(op.var_offset).map_err(|_| Status::BAD_BUFFER_SIZE)?;
            let end = start
                .checked_add(op.expected_old.len())
                .ok_or(Status::BAD_BUFFER_SIZE)?;
            let range = start..end;
            if originals.entries[group].data.get(range.clone()) != Some(op.expected_old.as_slice())
            {
                trace.line(format_args!("CAS failed for op #{index} ({})", op.guid));
                return Err(Status::COMPROMISED_DATA);
            }
            groups[group].edits.push(Edit { index, op, range });
        }
        Ok(Self {
            originals,
            groups,
            op_count: ops.len(),
        })
    }

    pub fn write(&self, trace: &mut Trace) -> Vec<WriteResult> {
        let mut results = vec![
            WriteResult {
                method: None,
                status: Status::NOT_READY,
            };
            self.op_count
        ];
        for (group, original) in self.groups.iter().zip(&self.originals.entries) {
            group.write(original, &mut results, trace);
        }
        results
    }
}

impl Group<'_> {
    fn read_back(&self, original: &VarEntry) -> Result<Vec<u8>, Status> {
        let (data, attrs) = read_variable(&self.name, &self.vendor)?;
        if attrs.bits() != original.attrs || data.len() != original.data.len() {
            return Err(Status::COMPROMISED_DATA);
        }
        Ok(data)
    }

    fn write(&self, original: &VarEntry, results: &mut [WriteResult], trace: &mut Trace) {
        let attrs = VariableAttributes::from_bits_retain(original.attrs);
        // A previous driver write may have changed another group. Refuse
        // to overwrite a variable that has changed since all-target CAS.
        let unchanged = self.read_back(original).and_then(|actual| {
            if actual == original.data {
                Ok(())
            } else {
                Err(Status::COMPROMISED_DATA)
            }
        });
        if let Err(status) = unchanged {
            trace.line(format_args!(
                "preimage changed before write ({}): {status:?}",
                original.guid
            ));
            for edit in &self.edits {
                results[edit.index].status = status;
            }
            return;
        }

        let mut patched = original.data.clone();
        for edit in &self.edits {
            // The range was checked against this same preimage by verify.
            patched[edit.range.clone()].copy_from_slice(&edit.op.new_value);
        }
        let mut needs_set = false;
        for edit in &self.edits {
            if edit.op.write_strategy == WriteStrategy::RouteConfigThenSetVar
                && !edit.op.config_routing_name.is_empty()
            {
                let index = edit.index;
                trace.line(format_args!("attempting RouteConfig for op #{index}"));
                let routed = routing::apply(edit.op, trace)
                    .and_then(|()| self.read_back(original))
                    .and_then(|actual| edit.verify(&actual));
                match routed {
                    Ok(()) => {
                        results[index] = WriteResult {
                            method: Some(Method::RouteConfig),
                            status: Status::SUCCESS,
                        };
                        continue;
                    }
                    Err(status) => trace.line(format_args!(
                        "RouteConfig op #{index}: {status:?}; falling back to SetVariable"
                    )),
                }
            }
            needs_set = true;
        }

        if !needs_set {
            if self
                .read_back(original)
                .is_ok_and(|actual| actual == patched)
            {
                return;
            }
            trace.line(format_args!(
                "RouteConfig group readback differed ({}); falling back to SetVariable",
                original.guid
            ));
            for edit in &self.edits {
                results[edit.index].method = None;
            }
        }
        let set_status = runtime::set_variable(&self.name, &self.vendor, attrs, &patched)
            .map_or_else(|error| error.status(), |()| Status::SUCCESS);
        trace.line(format_args!(
            "SetVariable ({}): {set_status:?}",
            original.guid
        ));
        let observed = self.read_back(original);
        for edit in &self.edits {
            let result = &mut results[edit.index];
            let method = result.method.unwrap_or(Method::SetVariable);
            result.method = Some(method);
            result.status = if method == Method::SetVariable && set_status != Status::SUCCESS {
                set_status
            } else {
                observed
                    .as_ref()
                    .map_err(|&status| status)
                    .and_then(|actual| edit.verify(actual))
                    .map_or_else(|status| status, |()| Status::SUCCESS)
            };
        }
    }
}

impl Edit<'_> {
    fn verify(&self, data: &[u8]) -> Result<(), Status> {
        if data.get(self.range.clone()) == Some(self.op.new_value.as_slice()) {
            Ok(())
        } else {
            Err(Status::COMPROMISED_DATA)
        }
    }
}

fn read_variable(
    name: &CStr16,
    vendor: &VariableVendor,
) -> Result<(Vec<u8>, VariableAttributes), Status> {
    let mut buffer = Vec::new();
    loop {
        match runtime::get_variable(name, vendor, &mut buffer) {
            Ok((data, attrs)) => {
                let len = data.len();
                buffer.truncate(len);
                return Ok((buffer, attrs));
            }
            Err(error) => {
                let required = error.data().ok_or(error.status())?;
                let additional = required
                    .checked_sub(buffer.len())
                    .filter(|&size| size != 0)
                    .ok_or(Status::COMPROMISED_DATA)?;
                buffer
                    .try_reserve_exact(additional)
                    .map_err(|_| Status::OUT_OF_RESOURCES)?;
                buffer.resize(required, 0);
            }
        }
    }
}
