# formshift

**Headless UEFI ↔ Linux HII Setup Bridge (`x86_64` & `aarch64`)**

[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD_3--Clause-blue.svg)](LICENSE)
[![UEFI Targets](https://img.shields.io/badge/UEFI-x86__64%20%7C%20aarch64-informational.svg)](#building--emulated-verification)
[![Language: Rust](https://img.shields.io/badge/Rust-no__std%20UEFI%20%2B%20Linux%20CLI-orange.svg)](#workspace-layout)

`formshift` moves UEFI HII `FormSet` inspection and configuration out of interactive pre-boot firmware menus and into regular Linux — enabling humans and AI agents to inspect hidden or suppressed firmware options, audit diffs, and inject Compare-And-Swap (CAS) verified changes safely back into NVRAM.

Licensed under the [BSD-3-Clause License](LICENSE).

---

## Why `formshift`?

- **Zero pre-boot interaction**: No UEFI keyboard, mouse, or laptop touchpad driver required. Both UEFI binaries run headlessly (~1–2s) and cold-reset automatically back to your OS.
- **Full HII visibility**: Exports the entire live UEFI HII database (`EFI_HII_DATABASE_PROTOCOL.ExportPackageLists`) and VarStore variables (including `BootServices`-only variables invisible to Linux `/sys/firmware/efi/efivars`), preserving options hidden via `EFI_IFR_SUPPRESS_IF`, `EFI_IFR_GRAY_OUT_IF`, `EFI_IFR_DISABLE_IF`, or unlinked FormSets.
- **Compile-time read-only collection**: `formshift-collect.efi` and `formshift-apply.efi` are two physically separate UEFI binaries. The collector does not link or reference any NVRAM write protocol (enforced in CI/policy checks).
- **Cross-architecture UEFI support**: Builds and tests native PE32+ EFI applications for both `x86_64-unknown-uefi` and `aarch64-unknown-uefi`, with host-architecture validation on `arm-collect` / `arm-apply`.
- **Deterministic safety gates**:
  - Humans/agents review readable `patch.json`; the Linux CLI compiles it into a SHA-256-verified binary envelope (`patch.bin`) for minimal `no_std` UEFI parsing (`uefi-apply` has zero JSON parser dependencies).
  - Before writing a single byte, `formshift-apply.efi` verifies SHA-256 integrity, SMBIOS BIOS fingerprint, and byte-for-byte CAS `expected_old` values for every target variable.
  - Full original variable blobs are flushed and read back from `/EFI/formshift/backups/<patch_id>/backup.bin` before mutation.
  - Every patch is one-shot: `patch.bin` is always renamed to `patch.applied.bin` or `patch.aborted.bin` before reboot.
  - Never mutates UEFI `BootOrder` (uses `efibootmgr -C` + one-shot `BootNext`) and never triggers an unattended OS reboot.

---

## Architecture & Workflow

```text
1. Build (Linux)
   ./scripts/check.sh -> debug builds of formshift-collect.efi, formshift-apply.efi, and formshift CLI

2. Collect (UEFI, strictly read-only, ~1–2s)
   sudo formshift arm-collect <formshift-collect.efi>   # copies to ESP, sets one-shot BootNext
   [User reboots] -> exports /EFI/formshift/snapshot/{hii.bin, vars.bin, meta.json, collect.log}
                  -> auto-reboots back to Linux

3. Inspect & Plan (Linux, Human + Agent)
   formshift parse /boot/efi/EFI/formshift/snapshot --out catalog.json
   formshift search catalog.json "UMA" --hidden-only
   [Author & review patch.json]
   sudo formshift stage patch.json --snapshot /boot/efi/EFI/formshift/snapshot --out-dir /boot/efi/EFI/formshift

4. Apply (UEFI, CAS-verified + backed up, ~1–2s)
   sudo formshift arm-apply <formshift-apply.efi>       # validates patch.bin, sets one-shot BootNext
   [User reboots] -> verifies SHA-256 + BIOS fingerprint + CAS expected_old
                  -> flushes & verifies backups/<patch_id>/backup.bin
                  -> writes via HiiConfigRouting.RouteConfig() (fallback SetVariable()) with readback check
                  -> consumes patch.bin -> patch.applied.bin (or patch.aborted.bin on abort)
                  -> writes apply_result.json + apply.log -> auto-reboots back to Linux

5. Inspect, Roll Back, or Clean Up (Linux)
   formshift inspect-result /boot/efi/EFI/formshift
   sudo formshift rollback <backup.bin> --snapshot <current_snapshot> --out-dir /boot/efi/EFI/formshift
   sudo formshift cleanup
```

---

## Workspace Layout

- `crates/formshift-common` — `#![no_std]` shared wire formats (`vars.bin`, `patch.bin`, `backup.bin`), SHA-256, SMBIOS2/3 parser & BIOS fingerprint, `ConfigReq`/`ConfigResp` formatter, and `ApplyPlan` state machine.
- `crates/uefi-collect` — Strictly read-only HII + VarStore + SMBIOS collector (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`).
- `crates/uefi-apply` — Headless CAS verifier, backup writer, and NVRAM applier (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`).
- `crates/formshift-cli` — Linux (`#![forbid(unsafe_code)]`) HII/IFR/SCSU parser, catalog searcher, CAS patch stager/rollback generator, and safe ESP `BootNext` helper.
- `tests/qemu/` — Automated end-to-end, rollback, and fault-injection verification with QEMU + OVMF (`x86_64`) and QEMU + AAVMF (`aarch64`).
- `scripts/check.sh` — Unified policy, unit-test, clippy (`-D warnings`), dual-arch UEFI build, and formatting gate.

---

## Building & Emulated Verification

Requires `rustup` with `x86_64-unknown-uefi` and `aarch64-unknown-uefi` (configured in `rust-toolchain.toml`). The policy checks use ripgrep when available and fall back to grep.

Emulated verification requires Python 3.9 or later, `mtools`, and the QEMU system emulator and firmware for the selected guest. Install `qemu-system-x86_64` with OVMF for x86_64 or `qemu-system-aarch64` with AAVMF (EDK II Arm) for aarch64. Live arming requires a Linux host booted in UEFI mode and the `efibootmgr` utility.

```bash
# Run policy checks, host tests, clippy (-D warnings), dual-arch UEFI builds, and fmt check
./scripts/check.sh

# Build release binaries (pick x86_64-unknown-uefi or aarch64-unknown-uefi for your target)
cargo build --release -p formshift-cli
cargo build --release --target x86_64-unknown-uefi -p uefi-collect -p uefi-apply
cargo build --release --target aarch64-unknown-uefi -p uefi-collect -p uefi-apply

# Run QEMU end-to-end, rollback, and fault-injection suites (no real hardware touched)
python3 tests/qemu/run_collect_smoke.py --arch x86_64
python3 tests/qemu/test_m2_parse_and_stage.py --arch x86_64
python3 tests/qemu/run_qemu_tests.py --arch x86_64

python3 tests/qemu/run_collect_smoke.py --arch aarch64
python3 tests/qemu/test_m2_parse_and_stage.py --arch aarch64
python3 tests/qemu/run_qemu_tests.py --arch aarch64
```

All three QEMU scripts default to `--arch x86_64 --profile debug`. Use `--profile release` to test release artifacts. The per-boot timeout is 45 seconds for x86_64 and 90 seconds for aarch64 under TCG. Use `--timeout SECONDS` on slower hosts.

The scripts look for a split non-Secure Boot firmware pair in QEMU's firmware descriptors and common distro locations. For a custom installation, provide both `--firmware-code PATH` and `--firmware-vars PATH`, or set `FORMSHIFT_UEFI_CODE` and `FORMSHIFT_UEFI_VARS`. CLI flags take precedence over the corresponding environment variables. Each test writes to its own copy of the variable-store template.

Both arming commands verify that the EFI application matches the running Linux host architecture. Use `--dry-run` to preview a different architecture. Repeated live arming reuses an unordered boot entry when its label, loader, and GPT partition match the current ESP.

### CLI Commands

- `formshift parse <snapshot_dir> [--out <catalog.json>] [--format json|markdown]` — Parse exported HII + VarStore + SMBIOS snapshots.
- `formshift search <snapshot_or_catalog> <query> [--hidden-only] [--json]` — Search menu questions, options, help text, and hidden entries.
- `formshift stage <patch.json> --snapshot <snapshot_dir> --out-dir <dir> [--dry-run]` — Validate CAS bytes against the snapshot and emit `patch.bin` + normalized `patch.json`.
- `formshift rollback <backup.bin> --snapshot <snapshot_dir> --out-dir <dir> [--dry-run]` — Build a CAS-verified restore patch from a pre-write backup archive.
- `formshift arm-collect <formshift-collect.efi> [--esp <path>] [--dry-run]` — Install the read-only collector on ESP and arm one-shot `BootNext` (never mutates `BootOrder` or triggers OS reboot).
- `formshift arm-apply <formshift-apply.efi> [--esp <path>] [--dry-run]` — Validate pending `patch.bin` and preview/arm one-shot `BootNext` for the applier.
- `formshift inspect-result <esp_formshift_dir>` — Inspect `apply_result.json` and inventory pre-write `backup.bin` archives.
- `formshift cleanup [--esp <path>] [--dry-run]` — Remove installed `.efi` loaders after their one-shot boot.

---

## Tested Platforms & Firmware Compatibility

`formshift` strictly uses documented, standard UEFI interfaces (`ExportPackageLists`, `GetVariable`, `HiiConfigRouting.RouteConfig`, and `SetVariable`) via one-shot `BootNext` without attempting to defeat firmware security boundaries.

| Platform / Firmware | Arch | Collect | Apply | Notes |
|---|---|---|---|---|
| **QEMU + OVMF (EDK II)** | `x86_64` | Pass | Pass | Full round-trip, rollback, and all 5 fault-injection zero-write aborts verified |
| **QEMU `virt` + AAVMF (EDK II)** | `aarch64` | Pass | Pass | Full round-trip, rollback, and all 5 fault-injection zero-write aborts verified |
| **MECHREVO Jiaolong 16K `GM6HG0X`** (AMI Aptio V `N.1.09MRO19`, Ryzen 7 8745H) | `x86_64` | Pass | Firmware-locked | Exported 455 KB HII + 147 vars (0 skipped; 1,418 questions / 1,025 hidden). Post-`EndOfDxe` writes cleanly rejected by firmware with `WRITE_PROTECTED` / `SECURITY_VIOLATION` |

### Understanding `WRITE_PROTECTED` / `SECURITY_VIOLATION`

- **Read-only collection (`formshift-collect.efi`)** works broadly across UEFI systems, including 2024+ OEM laptops, exporting both `BootServices`-only and `Runtime` variables along with hidden/suppressed HII options.
- **Write-back (`formshift-apply.efi`)** depends on whether the platform firmware keeps target Setup variables writable after BDS launches a `BootNext` application:
  - On firmware that leaves Setup VarStores writable before `ExitBootServices` (e.g., OVMF/AAVMF, many desktop/server boards, and unlocked OEM builds), `formshift-apply.efi` verifies CAS, backs up originals, and writes via `RouteConfig()` / `SetVariable()`.
  - On modern OEM laptops that enforce UEFI `VariablePolicy` / `EndOfDxe` / `ReadyToBoot` write locks or vendor NVRAM security filters (such as AMD `AmdVariableProtection`), firmware rejects external writes with **`EFI_WRITE_PROTECTED`** or **`EFI_SECURITY_VIOLATION`**. When this occurs, `formshift-apply.efi` preserves full pre-write backups, records every status code in `apply_result.json` and `apply.log`, consumes `patch.bin` to `patch.aborted.bin`, and reboots safely back to Linux without modifying NVRAM.
  - Because `formshift-apply.efi` always performs readback verification after `RouteConfig()`, firmware drivers that silently return `EFI_SUCCESS` without persisting changes are detected (`COMPROMISED_DATA`) and never misreported as applied.

---

## Contributing & Issues Welcome

Hardware firmware quirks are endlessly diverse — **issues, hardware compatibility reports, IFR parser edge cases, and PRs are very welcome!**

If you test `formshift` on a motherboard, laptop, server, or ARM64 board (even read-only `formshift-collect.efi`), please consider opening an issue with:
- Machine/motherboard model, CPU architecture (`x86_64` / `aarch64`), and BIOS vendor/version (`meta.json`)
- Your `collect.log` and (if applicable) `apply_result.json` / `apply.log`
- Any HII/IFR parsing warnings or unexpected options

> **Privacy note**: Do **not** attach raw `vars.bin` dumps to public issues — UEFI variable stores can contain device identifiers, Secure Boot keys, or vendor metadata.

---

## Warning

Modifying firmware NVRAM variables carries inherent hardware risk (e.g., disabling primary display output or applying unstable memory/voltage settings can prevent POST until CMOS reset). Always test in QEMU (`OVMF` / `AAVMF`) first, review `patch.json` carefully, and ensure you know how to clear CMOS on your target hardware.
