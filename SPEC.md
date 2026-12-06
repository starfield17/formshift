# formshift

License: BSD-3-Clause (`SPDX-License-Identifier: BSD-3-Clause`)

## Soul
Is:      A BSD-3-Clause headless UEFI-to-Linux Setup bridge (`x86_64`) that exports live HII FormSets and VarStores to Linux for human+agent inspection, then safely injects CAS-verified patches back into firmware — craft & personal/open-source tool.
Is not:  An interactive UEFI GUI/TUI BIOS menu; an unattended auto-rebooting/auto-flashing agent tool; a proprietary ROM reverse-engineering or BIOS-image-patching utility.
S1 Structural safety over runtime convenience — rejects: a single `.efi` binary switching between Collect and Apply via a config flag (`formshift-collect.efi` compiles without any NVRAM write API).
S2 Keep complexity in Linux, keep UEFI minimal and deterministic — rejects: parsing untrusted JSON or running search inside `no_std` UEFI (human/agent review `patch.json`; Linux CLI compiles it into a SHA-256-verified fixed binary `patch.bin` for UEFI).
S3 Emulated verification before real hardware — rejects: running unverified UEFI code on physical hardware before passing automated QEMU+OVMF end-to-end and fault-injection tests.
Status:  building

## Spirit
Done when:
1. From a clean `git clone`, one build step produces `formshift-collect.efi`, `formshift-apply.efi`, and the Linux `formshift` CLI, and `./scripts/check.sh` passes.
2. In QEMU+OVMF (persistent `OVMF_VARS_4M.fd`), the automated suite proves the full round-trip: `formshift-collect.efi` exports real OVMF HII + VarStore + SMBIOS metadata -> `formshift` parses and searches the catalog -> stages `patch.json` + `patch.bin` -> `formshift-apply.efi` verifies fingerprint + CAS, writes backup, applies change, consumes patch -> a second `formshift-collect.efi` run confirms the new value persisted -> AND negative tests prove zero-write `ABORT` on: (a) BIOS fingerprint mismatch, (b) CAS `expected_old` mismatch, (c) corrupted `patch.bin` SHA-256, (d) re-running an already-consumed patch, plus (e) rollback from backup restores the original value.
3. On physical host `GM6HG0X` (AMI Aptio V, Ryzen 7 8745H), strictly read-only `formshift-collect.efi` exports live HII + VarStore snapshots and `formshift` lists/searches hidden options (no real-hardware NVRAM write until separately approved).

Delivery:
Clone repo -> build Rust workspace (`x86_64-unknown-linux-gnu` + `x86_64-unknown-uefi`) -> run `formshift arm-collect` (copies `formshift-collect.efi` to ESP, prints/sets one-shot `BootNext` without altering `BootOrder`) -> user manually reboots -> `formshift parse` / `formshift search` -> user + agent author `patch.json` -> `formshift stage patch.json` (validates against snapshot, emits `patch.bin` + sidecar `patch.json` to ESP) -> `formshift arm-apply` -> user manually reboots -> inspect `apply_result.json` & backup.

Decisions:
- D1 Single Rust Cargo workspace (`crates/formshift-common`, `crates/uefi-collect`, `crates/uefi-apply`, `crates/formshift-cli`) ← S1, S2 — eliminates cross-language wire-format drift and Python runtime requirements for GitHub users.
- D2 Two physically separate UEFI binaries: `formshift-collect.efi` (read-only) and `formshift-apply.efi` (CAS applier) ← S1 — makes read-only guarantee enforceable at compile time.
- D3 Binary wire envelope across UEFI↔Linux boundary (`vars.bin` out, SHA-256-verified `patch.bin` in, with `meta.json` / `patch.json` / `apply_result.json` human sidecars) ← S2 — minimizes `no_std` UEFI attack surface and makes parsing fuzz/unit-testable on Linux.
- D4 Write path prefers `EFI_HII_CONFIG_ROUTING_PROTOCOL.RouteConfig()` with explicit fallback to `SetVariable()` when no ConfigAccess driver backs the VarStore; every write first flushes full original variable bytes to `/EFI/formshift/backups/<id>/` and every apply run renames `patch.bin` -> `patch.applied.bin` or `patch.aborted.bin` before reboot ← S1, S2.
- D5 QEMU+OVMF harness (`tests/qemu/`) uses a real FAT32 ESP image (`mkfs.fat` / Python FAT or `mtools`) and an isolated copy of `OVMF_VARS_4M.fd` per test run ← S3.
- D6 Existing `scripts/efiboot-tool.py` stays as a standalone reference/utility while `formshift-cli` implements native `arm-collect` / `arm-apply` / `cleanup` using the same dynamic sysfs ESP resolution + `efibootmgr -C` + `BootNext` contract ← S1.

Open:
- Resolved in M4 on `GM6HG0X`: direct `BootNext` `ExportPackageLists(NULL, ...)` captured all 9 FormSets (`Setup`, `AMD CBS`, `AMD PBS`, `AMD Overclocking`, `PCI Subsystem Settings`, `Realtek`, `FixedBootOrder`; 455,870 B HII, 147 variables, 0 skipped) without requiring `ConnectController`.

Witnessed:
- Done-when #1: `./scripts/check.sh` + release host and dual-arch UEFI (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`) builds passed.
- Done-when #2: `tests/qemu/run_qemu_tests.py` passed all 6 scenarios (round-trip + rollback + 5 fault-injection zero-write aborts) on both `--arch x86_64` (OVMF) and `--arch aarch64` (AAVMF).
- Done-when #3: `GM6HG0X` (`MECHREVO Jiaolong16K Series GM6HG0X`, AMI `N.1.09MRO19`) read-only `formshift-collect.efi` exported 455,870 B HII + 147 variables (0 skipped); `formshift parse` / `search --hidden-only` decoded 1,418 questions (1,025 hidden/gated).

## Do not build
- N1 `crates/uefi-collect` must never call or reference NVRAM write APIs (`set_variable`, `route_config`, `EFI_HII_CONFIG_ROUTING_PROTOCOL`) ← S1, D2 — check: `./scripts/check.sh` (`! rg -i 'set_variable|route_config|ConfigRouting' crates/uefi-collect/src`)
- N2 Never mutate UEFI `BootOrder`; only create inactive entries (`efibootmgr -C`) + one-shot `BootNext` ← S1, D6 — check: `./scripts/check.sh` (unit tests + `! rg 'BootOrder|--bootorder|-o\b' crates/formshift-cli/src`)
- N3 Never invoke OS reboot (`reboot`, `systemctl reboot`, `shutdown -r`) from `formshift-cli`; user always triggers host reboot manually ← Is not — check: `./scripts/check.sh` (`! rg 'systemctl.*reboot|Command::new\("reboot"\)|Command::new\("shutdown"\)' crates/`)
- N4 `crates/uefi-apply` must not depend on `serde_json` or any general-purpose text/JSON parser ← S2, D3 — check: `./scripts/check.sh` (`! cargo tree -p uefi-apply | grep -q serde_json`)
- N5 Do not expose or run real-hardware `arm-apply` until QEMU+OVMF full round-trip + all 5 fault-injection tests pass and are audited ← S3 — review: Gemini milestone audit gate
- N6 Clean-room implementation from public UEFI Spec (Ch. 33-35 HII/IFR) and permissive open-source docs only; zero code copied from proprietary or non-BSD firmware utilities ← Is not, BSD-3-Clause — review: Gemini code review
- N7 No interactive UEFI UI/keyboard/mouse menu, no BIOS flash/SPI writing, no network/cloud sync ← Is not — review: crate dependency & diff review
- N9 When something missing or broken turns up outside this spec, append it to `Found · Not doing` and keep going. Do not implement it.

## Frame
- F1 `formshift-common` (`#![no_std]`) is the single source of truth for `vars.bin`, `patch.bin`, `backup.bin`, and BIOS fingerprint hashing; neither UEFI crate nor CLI defines duplicate binary layouts ← D1, D3 — check: `./scripts/check.sh` (workspace tests + boundary check)
- F2 `uefi-apply` state transition is strictly ordered: `LOAD_PATCH -> VERIFY_SHA256 -> VERIFY_FINGERPRINT -> VERIFY_ALL_CAS -> BACKUP_ALL_ORIGINALS -> APPLY_WRITES -> CONSUME_PATCH -> WRITE_RESULT -> REBOOT`; any failure in steps 1–5 aborts with zero NVRAM writes and still marks `patch.aborted.bin` + writes `apply_result.json` ← S1, D4 — check: enumerating state-machine tests in `formshift-common` + QEMU fault-injection suite
- Oracle: `./scripts/check.sh` + `tests/qemu/run_qemu_tests.py` (using OVMF real HII + persistent `OVMF_VARS_4M.fd`).

## Prior art
- Checked interactive UEFI TUI utilities (`Smokeless_UMAF`), vendor-closed setup editors (`AMISCE`/`SCELNX_64`), raw offset CLI tools (`setup_var.efi`), and export-only dumpers (`DumpHii`) — none provide a headless UEFI-to-Linux catalog + CAS-verified writeback loop.
- Reusing: UEFI Specification (HII/IFR/ConfigRouting), Rust `uefi` crate ecosystem, `efibootmgr` on Linux, OVMF in QEMU for verification.

## Found · Not doing
- The prohibition list jumps from N7 to N9.
- EDK II can encode bit-addressed IFR varstores. M2 surfaces those questions and leaves bit-level staging outside the standard IFR support.

## Amendments
- 2026-12-06: N5 gate satisfied and cleared for `formshift arm-apply` after audited M0–M3 QEMU+OVMF round-trip + fault-injection suite, M4 `GM6HG0X` read-only collect witness, and explicit user approval to run real-hardware apply.
- 2026-12-06: Extended UEFI build targets, CLI PE32+ host-arch validation, and QEMU verification oracle to cover `aarch64-unknown-uefi` (QEMU `virt` + AAVMF) alongside `x86_64-unknown-uefi` (QEMU + OVMF).
