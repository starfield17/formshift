---
name: Hardware Compatibility Report
about: Share read-only collect or apply results from your UEFI hardware
title: "[Hardware] <Board/Laptop Model> (<Arch>)"
labels: hardware-report
---

## Platform
- **Device / Motherboard**:
- **CPU / Architecture**: `x86_64` / `aarch64`
- **BIOS Vendor / Version / Date** (from `meta.json`):
- **Linux Distro & `efibootmgr --version`**:

## Results
- **Read-only Collect (`formshift-collect.efi`)**: Pass / Fail
- **HII Parse & Search (`formshift parse` / `search`)**: Pass / Fail (FormSet & question counts if known)
- **Apply (`formshift-apply.efi`)**: Not tested / Pass / Firmware-locked (`WRITE_PROTECTED` / `SECURITY_VIOLATION`) / Fail

## Logs
Paste `collect.log` and/or `apply_result.json` + `apply.log` here:

```text
```

> **Note**: Please do **not** upload raw `vars.bin` files to public issues.
