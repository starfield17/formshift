<!-- SPDX-License-Identifier: BSD-3-Clause -->

# AGENTS.md — Repository Map, Boundaries & Checks

Read `SPEC.md` first. Every rule below cites a `SPEC.md` ID; never weaken a check to make code pass.

## Toolchain Facts
- Rust toolchain must come from `rustup` (matching `rust-toolchain.toml`) with both `x86_64-unknown-uefi` and `aarch64-unknown-uefi` targets installed.
- Python helper and QEMU verification scripts use standard Python 3 (`python3`).
- Single verification entry point: `./scripts/check.sh`.

## Workspace Ownership Map

| Path | Owner / Capability | Target | Allowed Workspace Deps |
|---|---|---|---|
| `crates/formshift-common` | `#![no_std]` wire formats (`vars.bin`, `patch.bin`, `backup.bin`), SHA-256, BIOS fingerprint, `ApplyPlan` state machine (`F1`, `F2`) | `x86_64` and `aarch64` Linux & UEFI | none (`no_std` + `alloc` only) |
| `crates/uefi-collect` | Strictly read-only headless UEFI HII + VarStore + SMBIOS collector (`D2`, `N1`) | `x86_64-unknown-uefi`, `aarch64-unknown-uefi` | `formshift-common` |
| `crates/uefi-apply` | Headless UEFI CAS verifier, backup writer, NVRAM applier (`D2`, `D4`, `N4`, `F2`) | `x86_64-unknown-uefi`, `aarch64-unknown-uefi` | `formshift-common` |
| `crates/formshift-cli` | Linux HII/IFR parser, catalog search, `patch.json`->`patch.bin` stager, `arm-collect`/`arm-apply`/`cleanup` (`D1`, `N2`, `N3`) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | `formshift-common` |
| `tests/qemu/` | Automated QEMU end-to-end & fault-injection oracle with OVMF and AAVMF (`S3`, `D5`) | host (Python + QEMU) | invokes built artifacts |
| `scripts/check.sh` | Unified build, unit test, clippy, and `SPEC.md` prohibition checker (`N1`–`N4`, `F1`) | host | — |
| `scripts/efiboot-tool.py` | Standalone ESP `BootNext` reference utility (`D6`) | host | — |

## On-Disk ESP Contract (`/EFI/formshift/`)
- `formshift-collect.efi` — read-only collector binary
- `formshift-apply.efi` — CAS applier binary
- `snapshot/hii.bin` — raw `ExportPackageLists(NULL, ...)` dump
- `snapshot/vars.bin` — `formshift-common` `VarsArchive` binary container
- `snapshot/meta.json` — SMBIOS vendor/version/date/product + fingerprint hex + counts
- `snapshot/collect.log` — ASCII execution trace
- `patch.json` — human/agent-audited patch sidecar
- `patch.bin` — `formshift-common` `PatchEnvelope` (consumed -> `patch.applied.bin` or `patch.aborted.bin`)
- `backups/<patch_id>/backup.bin` — full pre-write original variable blobs (`VarsArchive` format)
- `apply_result.json` — structured outcome (`applied` | `aborted` | `partial_error`), reason, per-op status
- `apply.log` — ASCII execution trace

## Organ Contracts (State & Wire Invariants)
- **Single wire owner (`F1 ← D1, D3`)**: All magic bytes, format versions, endianness (little-endian), checksums (SHA-256), and decoders live in `crates/formshift-common`. Bounds-check every slice length before indexing; no `unwrap()`/`expect()` on untrusted byte streams.
- **Apply phase ordering (`F2 ← S1, D4`)**: `ApplyStage` transitions must never skip validation or backup. Any mismatch in magic/version/SHA-256/BIOS fingerprint/CAS `expected_old` returns `AbortReason` with **zero** NVRAM writes, renames `patch.bin` -> `patch.aborted.bin`, writes `apply_result.json` + `apply.log`, then reboots/shuts down cleanly.
- **One-shot patch consumption**: `uefi-apply` refuses to act if `patch.bin` does not exist; after any run (applied OR aborted), `patch.bin` must no longer exist at `patch.bin`.
- **Backup before mutation**: For every target variable in `patch.bin`, read its full current bytes + attributes, flush `backups/<patch_id>/backup.bin` to ESP (flush volume/file), and verify write success BEFORE issuing any `RouteConfig` or `SetVariable` call.

## Check Policy
- Run `./scripts/check.sh` before reporting any milestone complete.
- Warnings in workspace crates are errors under `cargo clippy -- -D warnings`.
- Every check or test serving a `SPEC.md` ID cites it in a comment (`// N1 ← S1` or `# N1 ← S1`).
