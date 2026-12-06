#!/usr/bin/env python3
"""Reusable manager for launching standalone x86-64 UEFI (.efi) tools from Linux ESP.

Safely installs .efi applications (e.g. formshift-collect.efi, formshift-apply.efi)
into the system ESP (/boot/efi/EFI/tools/), registers an efibootmgr entry WITHOUT
altering BootOrder (`efibootmgr -C`), and triggers one-shot execution via BootNext.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ESP_CANDIDATES = ("/boot/efi", "/efi", "/boot")
TOOLS_SUBDIR = Path("EFI/tools")
LABEL_PREFIX = "UEFI-Tool:"

PE_MACHINE_AMD64 = 0x8664
PE_OPT_MAGIC_PE32PLUS = 0x020B
PE_SUBSYSTEM_EFI_APP = 10


@dataclass(frozen=True)
class EspInfo:
    mountpoint: Path
    part_dev: str   # e.g. /dev/nvme0n1p1
    disk_dev: str   # e.g. /dev/nvme0n1
    part_num: int   # e.g. 1
    part_uuid: str  # lowercase GPT PARTUUID (or empty)


@dataclass(frozen=True)
class BootEntry:
    boot_num: str   # 4-char uppercase hex, e.g. "0004"
    active: bool
    label: str
    raw_path: str


@dataclass(frozen=True)
class BootState:
    boot_current: str | None
    boot_next: str | None
    boot_order: list[str]
    entries: list[BootEntry]


def die(msg: str, code: int = 1) -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)
    sys.exit(code)


def check_root(dry_run: bool) -> None:
    if dry_run or os.geteuid() == 0:
        return
    quoted = " ".join(
        f'"{a}"' if " " in a else a for a in [sys.executable, *sys.argv]
    )
    die(f"Writing to the ESP or UEFI NVRAM requires root. Run:\n  sudo {quoted}")


def check_secure_boot() -> bool | None:
    """Return True if Secure Boot is enabled, False if disabled, None if unknown."""
    matches = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
    if not matches:
        return None
    try:
        raw = Path(matches[0]).read_bytes()
        if len(raw) >= 5:
            return raw[-1] == 1
    except OSError:
        return None
    return None


def validate_efi_binary(path: Path) -> None:
    if not path.is_file():
        die(f"EFI file not found: {path}")
    data = path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        die(f"Invalid PE/EFI executable (missing MZ header): {path}")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 + 70 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        die(f"Invalid or out-of-bounds PE header: {path}")

    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    subsystem = struct.unpack_from("<H", data, pe_off + 24 + 68)[0]

    if machine != PE_MACHINE_AMD64 or opt_magic != PE_OPT_MAGIC_PE32PLUS:
        die(
            "Expected an x86-64 PE32+ binary (0x8664/0x020b), "
            f"found 0x{machine:04x}/0x{opt_magic:04x}."
        )
    if subsystem != PE_SUBSYSTEM_EFI_APP:
        die(
            f"Expected EFI Application subsystem 10, found {subsystem} in {path}."
        )


def detect_esp(override_mount: str | None = None) -> EspInfo:
    if not Path("/sys/firmware/efi").is_dir():
        die("The host is not booted in UEFI mode (/sys/firmware/efi is missing).")

    candidates = (override_mount,) if override_mount else ESP_CANDIDATES
    mounts: dict[str, tuple[str, str]] = {}
    for line in Path("/proc/mounts").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            mounts[parts[1]] = (parts[0], parts[2])

    chosen_mp: str | None = None
    part_dev: str | None = None
    for mp in candidates:
        if mp and mp in mounts:
            dev, fstype = mounts[mp]
            if fstype == "vfat" and dev.startswith("/dev/"):
                chosen_mp = mp
                part_dev = os.path.realpath(dev)
                break

    if not chosen_mp or not part_dev:
        die(
            f"No mounted FAT32 ESP found at {', '.join(c for c in candidates if c)}. "
            "Use --esp to specify its mountpoint."
        )

    part_name = os.path.basename(part_dev)
    sys_part = Path(f"/sys/class/block/{part_name}")
    part_num_file = sys_part / "partition"
    if not part_num_file.is_file():
        die(f"Could not read the partition number from {part_num_file}.")

    part_num = int(part_num_file.read_text().strip())
    disk_name = os.path.basename(os.path.realpath(sys_part / ".."))
    disk_dev = f"/dev/{disk_name}"

    part_uuid = ""
    res = subprocess.run(
        ["lsblk", "-dno", "PARTUUID", part_dev],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        part_uuid = res.stdout.strip().lower()

    return EspInfo(
        mountpoint=Path(chosen_mp),
        part_dev=part_dev,
        disk_dev=disk_dev,
        part_num=part_num,
        part_uuid=part_uuid,
    )


def run_cmd(cmd: list[str], dry_run: bool = False) -> subprocess.CompletedProcess[str]:
    if dry_run:
        print(f"[DRY-RUN] {shlex.join(cmd)}")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        die(
            f"Command failed (exit {res.returncode}): {shlex.join(cmd)}\n"
            f"stdout: {res.stdout.strip()}\nstderr: {res.stderr.strip()}"
        )
    return res


def parse_boot_state() -> BootState:
    res = run_cmd(["efibootmgr"])
    boot_current: str | None = None
    boot_next: str | None = None
    boot_order: list[str] = []
    entries: list[BootEntry] = []

    entry_re = re.compile(r"^Boot([0-9A-Fa-f]{4})(\*?)\s+([^\t]+)(?:\t(.*))?$")
    for line in res.stdout.splitlines():
        line = line.rstrip("\r\n")
        if line.startswith("BootCurrent:"):
            boot_current = line.split(":", 1)[1].strip().upper()
        elif line.startswith("BootNext:"):
            boot_next = line.split(":", 1)[1].strip().upper()
        elif line.startswith("BootOrder:"):
            raw_order = line.split(":", 1)[1].strip()
            boot_order = [x.strip().upper() for x in raw_order.split(",") if x.strip()]
        else:
            m = entry_re.match(line)
            if m:
                entries.append(
                    BootEntry(
                        boot_num=m.group(1).upper(),
                        active=m.group(2) == "*",
                        label=m.group(3).strip(),
                        raw_path=(m.group(4) or "").strip(),
                    )
                )

    return BootState(
        boot_current=boot_current,
        boot_next=boot_next,
        boot_order=boot_order,
        entries=entries,
    )


def sanitize_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]", "-", name.strip())
    clean = clean.removesuffix(".efi").removesuffix(".EFI")
    if not clean:
        die("Invalid tool name.")
    return clean


def label_for(name: str) -> str:
    return f"{LABEL_PREFIX} {name}"


def loader_path_for(name: str) -> str:
    return f"\\EFI\\tools\\{name}.efi"


def find_matching_entries(state: BootState, name: str) -> list[BootEntry]:
    target_label = label_for(name).lower()
    bare_label = name.lower()
    target_loader = loader_path_for(name).lower()
    matched: list[BootEntry] = []
    for entry in state.entries:
        elabel = entry.label.lower()
        epath = entry.raw_path.lower()
        if elabel in (target_label, bare_label) or target_loader in epath:
            matched.append(entry)
    return matched


def do_install(
    esp: EspInfo,
    src_efi: Path,
    name: str,
    dry_run: bool,
) -> str:
    validate_efi_binary(src_efi)

    sb = check_secure_boot()
    if sb is True:
        print(
            "[WARN] Secure Boot is enabled. Firmware may block unsigned EFI applications.\n"
            "       Disable Secure Boot in UEFI setup before launching this tool.",
            file=sys.stderr,
        )

    tools_dir = esp.mountpoint / TOOLS_SUBDIR
    dst_efi = tools_dir / f"{name}.efi"
    loader = loader_path_for(name)
    label = label_for(name)

    if dry_run:
        print(f"[DRY-RUN] mkdir -p {tools_dir}")
        print(f"[DRY-RUN] copy {src_efi} -> {dst_efi}")
    else:
        tools_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_efi, dst_efi)
        os.sync()
        print(f"[OK] Copied the EFI application to {dst_efi}.")

    state = parse_boot_state()
    existing = find_matching_entries(state, name)

    # Reuse if single exact match on same ESP partition and loader path
    if len(existing) == 1:
        e = existing[0]
        same_loader = loader.lower() in e.raw_path.lower()
        same_part = (not esp.part_uuid) or (esp.part_uuid in e.raw_path.lower())
        if same_loader and same_part:
            print(f"[OK] Reusing existing entry Boot{e.boot_num} ({e.label}).")
            return e.boot_num

    # Remove stale/duplicate entries for this tool name
    for e in existing:
        print(f"[INFO] Removing stale entry Boot{e.boot_num} ({e.label}).")
        run_cmd(["efibootmgr", "-b", e.boot_num, "-B"], dry_run=dry_run)

    # Register with -C (--create-only): NEVER mutates BootOrder
    cmd = [
        "efibootmgr",
        "-C",
        "-d",
        esp.disk_dev,
        "-p",
        str(esp.part_num),
        "-L",
        label,
        "-l",
        loader,
    ]
    run_cmd(cmd, dry_run=dry_run)

    if dry_run:
        return "XXXX"

    new_state = parse_boot_state()
    created = find_matching_entries(new_state, name)
    if not created:
        die(f"Could not find the new entry for {label}. Run efibootmgr to inspect the boot entries.")
    boot_num = created[-1].boot_num
    print(
        f"[OK] Registered Boot{boot_num} ({label}) on {esp.part_dev} with loader {loader}.\n"
        f"     Current BootOrder: {','.join(new_state.boot_order)}"
    )
    return boot_num


def do_boot(name: str, reboot: bool, dry_run: bool, boot_num: str | None = None) -> None:
    if boot_num is None:
        state = parse_boot_state()
        matches = find_matching_entries(state, name)
        if not matches:
            die(
                f"No UEFI boot entry found for '{name}'. Use install or run to register it, "
                "or use list to inspect the boot entries."
            )
        boot_num = matches[-1].boot_num

    run_cmd(["efibootmgr", "-n", boot_num], dry_run=dry_run)
    print(f"[OK] Set BootNext to Boot{boot_num} for the next boot.")

    if reboot:
        print("[INFO] Rebooting...")
        run_cmd(["systemctl", "reboot"], dry_run=dry_run)
    else:
        print("[TIP] Run `systemctl reboot` when ready. Use `cancel` to clear BootNext.")


def do_list(esp: EspInfo) -> None:
    sb = check_secure_boot()
    sb_str = {True: "enabled (unsigned EFI applications may be blocked)", False: "disabled", None: "unknown"}[sb]
    print(f"ESP: {esp.mountpoint} ({esp.part_dev} -> disk={esp.disk_dev} part={esp.part_num})")
    print(f"Secure Boot: {sb_str}")

    tools_dir = esp.mountpoint / TOOLS_SUBDIR
    print(f"\nESP tools directory ({tools_dir})")
    if tools_dir.is_dir():
        efi_files = sorted(tools_dir.glob("*.efi"))
        if efi_files:
            for f in efi_files:
                size_kb = f.stat().st_size / 1024
                print(f"  - {f.name} ({size_kb:.1f} KiB)")
        else:
            print("  (empty)")
    else:
        print("  (directory missing)")

    state = parse_boot_state()
    print(f"\nBootCurrent : {state.boot_current or '-'}")
    print(f"BootNext    : {state.boot_next or '(unset)'}")
    print(f"BootOrder   : {','.join(state.boot_order) or '-'}")
    print("\nRegistered UEFI boot entries")
    for e in state.entries:
        star = "*" if e.active else " "
        mark = " <-- BootNext" if state.boot_next == e.boot_num else ""
        display_path = re.sub(r"(\.efi)[0-9a-fA-F]{16,}$", r"\1 (...)", e.raw_path, flags=re.I)
        print(f"  Boot{e.boot_num}{star}  {e.label:<28} {display_path}{mark}")


def do_cancel(dry_run: bool) -> None:
    state = parse_boot_state()
    if not state.boot_next:
        print("[INFO] BootNext is already unset.")
        return
    run_cmd(["efibootmgr", "-N"], dry_run=dry_run)
    print(f"[OK] Cleared BootNext (previously Boot{state.boot_next}).")


def do_remove(esp: EspInfo, name: str, dry_run: bool) -> None:
    state = parse_boot_state()
    matches = find_matching_entries(state, name)
    for e in matches:
        if state.boot_next == e.boot_num:
            run_cmd(["efibootmgr", "-N"], dry_run=dry_run)
        run_cmd(["efibootmgr", "-b", e.boot_num, "-B"], dry_run=dry_run)
        print(f"[OK] Removed Boot{e.boot_num} ({e.label}).")
    if not matches:
        print(f"[INFO] No UEFI boot entries match '{name}'.")

    dst_efi = esp.mountpoint / TOOLS_SUBDIR / f"{name}.efi"
    if dst_efi.exists():
        if dry_run:
            print(f"[DRY-RUN] rm {dst_efi}")
        else:
            dst_efi.unlink()
            os.sync()
            print(f"[OK] Removed {dst_efi}.")
    else:
        print(f"[INFO] No EFI application found at {dst_efi}.")


def build_parser() -> argparse.ArgumentParser:
    esp_help = "ESP mountpoint (default: auto-detect)"
    dry_run_help = "Preview actions without writing changes"
    file_help = "Path to the source .efi application"
    name_help = "Tool name (default: source filename without .efi)"
    reboot_help = "Reboot immediately after setting BootNext"
    tool_help = "Installed tool name (for example, formshift-collect)"
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--esp", default=argparse.SUPPRESS, help=esp_help)
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help=dry_run_help)

    p = argparse.ArgumentParser(
        description="Manage x86-64 EFI tools on the ESP and schedule one-shot launches with BootNext."
    )
    p.add_argument("--esp", default=None, help=esp_help)
    p.add_argument("--dry-run", action="store_true", default=False, help=dry_run_help)

    sub = p.add_subparsers(dest="cmd", required=True)

    p_inst = sub.add_parser("install", parents=[common], help="Validate and install an EFI tool on the ESP")
    p_inst.add_argument("efi_file", type=Path, help=file_help)
    p_inst.add_argument("--name", help=name_help)

    p_boot = sub.add_parser("boot", parents=[common], help="Set BootNext for an installed tool")
    p_boot.add_argument("name", help=tool_help)
    p_boot.add_argument("--reboot", action="store_true", help=reboot_help)

    p_run = sub.add_parser("run", parents=[common], help="Install an EFI tool and set BootNext")
    p_run.add_argument("efi_file", type=Path, help=file_help)
    p_run.add_argument("--name", help=name_help)
    p_run.add_argument("--reboot", action="store_true", help=reboot_help)

    sub.add_parser("list", parents=[common], help="List installed tools and UEFI boot entries")
    sub.add_parser("cancel", parents=[common], help="Clear a pending BootNext")

    p_rm = sub.add_parser("remove", parents=[common], help="Remove a tool's boot entries and EFI application")
    p_rm.add_argument("name", help=tool_help)

    return p


def main() -> None:
    args = build_parser().parse_args()
    esp = detect_esp(args.esp)

    if args.cmd == "list":
        do_list(esp)
        return

    check_root(args.dry_run)

    if args.cmd == "install":
        name = sanitize_name(args.name or args.efi_file.stem)
        do_install(esp, args.efi_file.expanduser().resolve(), name, args.dry_run)
    elif args.cmd == "boot":
        do_boot(sanitize_name(args.name), args.reboot, args.dry_run)
    elif args.cmd == "run":
        name = sanitize_name(args.name or args.efi_file.stem)
        boot_num = do_install(esp, args.efi_file.expanduser().resolve(), name, args.dry_run)
        do_boot(name, args.reboot, args.dry_run, boot_num=boot_num)
    elif args.cmd == "cancel":
        do_cancel(args.dry_run)
    elif args.cmd == "remove":
        do_remove(esp, sanitize_name(args.name), args.dry_run)


if __name__ == "__main__":
    main()
