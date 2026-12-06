// SPDX-License-Identifier: BSD-3-Clause

use alloc::vec::Vec;
use core::ptr::{self, NonNull};
use formshift_common::{PatchOp, config};
use uefi::boot::SearchType;
use uefi::proto::device_path::DevicePath;
use uefi::{Status, boot};
use uefi_raw::protocol::hii::config::{HiiConfigAccessProtocol, HiiConfigRoutingProtocol};

use crate::open_protocol;

#[repr(transparent)]
#[uefi::proto::unsafe_protocol(HiiConfigRoutingProtocol::GUID)]
struct HiiConfigRouting(HiiConfigRoutingProtocol);

#[repr(transparent)]
#[uefi::proto::unsafe_protocol(HiiConfigAccessProtocol::GUID)]
struct HiiConfigAccess(HiiConfigAccessProtocol);

struct Candidate {
    path: Vec<u8>,
    guid_match: bool,
    direct_match: bool,
}

// D4 ← S1, S2. UEFI 2.10 §35.2.1 requires a live driver device path.
// Prefer handles whose own HiiConfigAccess.ExtractConfig accepts the request
// (and whose device path carries the varstore GUID) to avoid ambiguity when
// firmware's HiiConfigRouting answers EFI varstore requests across paths.
pub fn apply(op: &PatchOp, trace: &mut crate::Trace) -> Result<(), Status> {
    let handle =
        boot::get_handle_for_protocol::<HiiConfigRouting>().map_err(|error| error.status())?;
    let routing = open_protocol::<HiiConfigRouting>(handle)?;
    let handles =
        boot::locate_handle_buffer(SearchType::ByProtocol(&HiiConfigAccessProtocol::GUID))
            .map_err(|error| error.status())?;
    let mut candidates = Vec::<Candidate>::new();
    let mut direct_count = 0usize;
    let mut routing_count = 0usize;
    let mut guid_count = 0usize;

    for &handle in handles.iter() {
        let Ok(device) = open_protocol::<DevicePath>(handle) else {
            continue;
        };
        let path = device.as_bytes();
        if candidates.iter().any(|existing| existing.path == path) {
            continue;
        }
        let direct_match = open_protocol::<HiiConfigAccess>(handle)
            .ok()
            .and_then(|access| matches_direct(&access.0, op, path).ok())
            .unwrap_or(false);
        let routing_match = if direct_match {
            true
        } else {
            matches_routing(&routing.0, op, path)?
        };
        if !routing_match {
            continue;
        }
        let guid_match = path.windows(16).any(|window| window == op.guid.0);
        if direct_match {
            direct_count += 1;
        } else {
            routing_count += 1;
        }
        if guid_match {
            guid_count += 1;
        }
        candidates.push(Candidate {
            path: path.to_vec(),
            guid_match,
            direct_match,
        });
    }

    trace.line(format_args!(
        "RouteConfig candidates: direct={direct_count} routing_only={routing_count} guid_match={guid_count}"
    ));
    if candidates.is_empty() {
        return Err(Status::NOT_FOUND);
    }

    // Try direct + GUID matches first, then direct matches, then GUID matches,
    // and finally at most one routing-only fallback path.
    candidates.sort_by_key(|c| (!c.direct_match, !c.guid_match));
    let mut last_status = Status::NOT_FOUND;
    let mut tried_fallback = false;
    for (attempt, candidate) in candidates.iter().enumerate() {
        if !candidate.direct_match && !candidate.guid_match {
            if tried_fallback {
                break;
            }
            tried_fallback = true;
        }
        let response = config::block_response(
            op.guid,
            &op.config_routing_name,
            &candidate.path,
            op.var_offset,
            &op.new_value,
        );
        let mut progress = ptr::null();
        // SAFETY: The live protocol and NUL-terminated UTF-16 response remain
        // valid throughout the synchronous call. Progress points into response.
        let status =
            unsafe { (routing.0.route_config)(&routing.0, response.as_ptr(), &mut progress) };
        trace.line(format_args!(
            "RouteConfig try #{attempt} (direct={} guid={}): {status:?}",
            candidate.direct_match, candidate.guid_match
        ));
        if status == Status::SUCCESS {
            if progress == response.as_ptr().wrapping_add(response.len() - 1) {
                return Ok(());
            }
            last_status = Status::COMPROMISED_DATA;
        } else {
            last_status = status;
        }
    }
    Err(last_status)
}

fn matches_direct(
    access: &HiiConfigAccessProtocol,
    op: &PatchOp,
    path: &[u8],
) -> Result<bool, Status> {
    let request = config::block_request(
        op.guid,
        &op.config_routing_name,
        path,
        op.var_offset,
        op.expected_old.len(),
    );
    let request: Vec<_> = request.encode_utf16().chain(core::iter::once(0)).collect();
    let mut progress = ptr::null();
    let mut response = ptr::null_mut();
    // SAFETY: The live protocol and NUL-terminated request remain valid
    // throughout the synchronous call; any returned pool buffer is freed below.
    let status =
        unsafe { (access.extract_config)(access, request.as_ptr(), &mut progress, &mut response) };
    if let Some(response) = NonNull::new(response) {
        // SAFETY: ExtractConfig returns an AllocatePool buffer owned by the caller.
        unsafe { boot::free_pool(response.cast()) }.map_err(|error| error.status())?;
    }
    Ok(status == Status::SUCCESS && progress == request.as_ptr().wrapping_add(request.len() - 1))
}

fn matches_routing(
    routing: &HiiConfigRoutingProtocol,
    op: &PatchOp,
    path: &[u8],
) -> Result<bool, Status> {
    let request = config::block_request(
        op.guid,
        &op.config_routing_name,
        path,
        op.var_offset,
        op.expected_old.len(),
    );
    let request: Vec<_> = request.encode_utf16().chain(core::iter::once(0)).collect();
    let mut progress = ptr::null();
    let mut response = ptr::null_mut();
    // SAFETY: The protocol and NUL-terminated request are live. The output
    // parameters accept the progress pointer and pool allocation.
    let status = unsafe {
        (routing.extract_config)(routing, request.as_ptr(), &mut progress, &mut response)
    };
    let Some(response) = NonNull::new(response) else {
        return Ok(false);
    };
    // SAFETY: ExtractConfig returns an AllocatePool buffer owned by the caller.
    unsafe { boot::free_pool(response.cast()) }.map_err(|error| error.status())?;
    Ok(status == Status::SUCCESS && progress == request.as_ptr().wrapping_add(request.len() - 1))
}
