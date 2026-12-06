#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Boot formshift-collect.efi in QEMU and verify the exported ESP snapshot."""

import argparse
from dataclasses import dataclass
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile


QEMU_TESTS = Path(__file__).resolve().parent
ROOT = QEMU_TESTS.parents[1]
WORK_ROOT = QEMU_TESTS / ".work"
TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target").resolve()
SNAPSHOT_FILES = ("hii.bin", "vars.bin", "meta.json", "collect.log")
COMMAND_ENV = dict(os.environ, LC_ALL="C")
DESCRIPTOR_DIRS = (Path("/usr/share/qemu/firmware"), Path("/etc/qemu/firmware"))
MTOOLS = ("mformat", "mcopy", "mmd", "mdir", "mattrib")

# D5 ← S3. Keep code and variable templates paired by package and flash layout.
FIRMWARE_PATHS = {
    "x86_64": (
        ("OVMF", "OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
        ("OVMF", "OVMF_CODE.fd", "OVMF_VARS.fd"),
        ("edk2/x64", "OVMF_CODE.4m.fd", "OVMF_VARS.4m.fd"),
        ("edk2-ovmf/x64", "OVMF_CODE.fd", "OVMF_VARS.fd"),
        ("edk2/ovmf", "OVMF_CODE.fd", "OVMF_VARS.fd"),
        ("edk2/ovmf", "OVMF_CODE_4M.qcow2", "OVMF_VARS_4M.qcow2"),
        ("qemu", "ovmf-x86_64-code.bin", "ovmf-x86_64-vars.bin"),
    ),
    "aarch64": (
        ("AAVMF", "AAVMF_CODE.no-secboot.fd", "AAVMF_VARS.fd"),
        ("AAVMF", "AAVMF_CODE.fd", "AAVMF_VARS.fd"),
        ("edk2/aarch64", "QEMU_CODE.fd", "QEMU_VARS.fd"),
        ("edk2/aarch64", "QEMU_EFI.fd", "QEMU_VARS.fd"),
        ("edk2/aarch64", "QEMU_EFI-pflash.raw", "vars-template-pflash.raw"),
        ("qemu", "aavmf-aarch64-code.bin", "aavmf-aarch64-vars.bin"),
    ),
}

QEMU_GUESTS = {
    "x86_64": ("::/EFI/BOOT/BOOTX64.EFI", ("-machine", "q35"), 45),
    "aarch64": ("::/EFI/BOOT/BOOTAA64.EFI", ("-machine", "virt", "-cpu", "cortex-a57"), 90),
}


@dataclass(frozen=True)
class FlashImage:
    path: Path
    format: str

    @classmethod
    def from_path(cls, path):
        return cls(path, "qcow2" if path.suffix.lower() == ".qcow2" else "raw")

    def available(self):
        try:
            return self.path.is_file() and self.path.stat().st_size > 0 and os.access(self.path, os.R_OK)
        except OSError:
            return False


@dataclass(frozen=True)
class Firmware:
    arch: str
    code: FlashImage
    vars_template: FlashImage
    boot_file: str
    machine_args: tuple[str, ...]
    profile: str
    timeout: int

    def binary(self, app):
        return TARGET_DIR / f"{self.arch}-unknown-uefi" / self.profile / f"formshift-{app}.efi"

    def require_binaries(self, *apps, host_cli=False):
        release = " --release" if self.profile == "release" else ""
        for app in apps:
            package = f"uefi-{app}"
            if not self.binary(app).is_file():
                raise SystemExit(f"Missing {self.binary(app)}. Run cargo build{release} "
                                 f"--target {self.arch}-unknown-uefi -p {package}.")
        if host_cli and not self.cli_binary.is_file():
            raise SystemExit(f"Missing {self.cli_binary}. Run cargo build{release} -p formshift-cli.")

    @property
    def cli_binary(self):
        return TARGET_DIR / self.profile / "formshift"

    def cli(self, *args):
        return run(self.cli_binary, *args, stdout=subprocess.PIPE, text=True).stdout


def descriptor_pair(path, arch, machines):
    try:
        descriptor = json.loads(path.read_text(encoding="utf-8"))
        if "uefi" not in descriptor["interface-types"]:
            return None
        if {"enrolled-keys", "requires-smm", "secure-boot"}.intersection(descriptor.get("features", [])):
            return None
        if not any(target["architecture"] == arch
                   and any(fnmatchcase(machine, pattern) for machine in machines
                           for pattern in target.get("machines", ["*"]))
                   for target in descriptor["targets"]):
            return None
        mapping = descriptor["mapping"]
        if mapping["device"] != "flash" or mapping.get("mode", "split") != "split":
            return None
        pair = tuple(FlashImage(Path(mapping[key]["filename"]), mapping[key].get("format", "raw"))
                     for key in ("executable", "nvram-template"))
        if all(image.format in ("raw", "qcow2") and image.available() for image in pair):
            return pair
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        # Ignore stale, unreadable or malformed descriptors and keep looking.
        pass
    return None


def discover_firmware(arch, machines):
    # Local descriptors override packaged files with the same basename.
    descriptors = {path.name: path for directory in DESCRIPTOR_DIRS for path in directory.glob("*.json")}
    for name in sorted(descriptors):
        pair = descriptor_pair(descriptors[name], arch, machines)
        if pair:
            return pair
    for directory, code, variables in FIRMWARE_PATHS[arch]:
        base = Path("/usr/share") / directory
        pair = (FlashImage.from_path(base / code), FlashImage.from_path(base / variables))
        if all(image.available() for image in pair):
            return pair
    return None


def parse_firmware(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--arch", choices=QEMU_GUESTS, default="x86_64",
                        help="guest UEFI architecture (default: %(default)s)")
    parser.add_argument("--profile", choices=("debug", "release"), default="debug",
                        help="Cargo build profile (default: %(default)s)")
    parser.add_argument("--timeout", type=int,
                        help="seconds per QEMU boot (default: 45 for x86_64, 90 for aarch64)")
    parser.add_argument("--firmware-code", type=Path, default=os.getenv("FORMSHIFT_UEFI_CODE") or None,
                        help="UEFI code image (overrides FORMSHIFT_UEFI_CODE)")
    parser.add_argument("--firmware-vars", type=Path, default=os.getenv("FORMSHIFT_UEFI_VARS") or None,
                        help="matching UEFI variable-store template (overrides FORMSHIFT_UEFI_VARS)")
    args = parser.parse_args()
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be a positive number of seconds")
    if (args.firmware_code is None) != (args.firmware_vars is None):
        parser.error("supply both firmware images using --firmware-code and --firmware-vars "
                     "or FORMSHIFT_UEFI_CODE and FORMSHIFT_UEFI_VARS")
    qemu = f"qemu-system-{args.arch}"
    missing = [command for command in (qemu, *MTOOLS) if shutil.which(command) is None]
    if missing:
        parser.error(f"missing required tools in PATH: {', '.join(missing)}. "
                     f"Install your distro's QEMU system emulator for {args.arch} and mtools.")
    boot_file, machine_args, default_timeout = QEMU_GUESTS[args.arch]
    if args.firmware_code is not None:
        pair = tuple(FlashImage.from_path(path.expanduser()) for path in (args.firmware_code, args.firmware_vars))
        for image in pair:
            if not image.available():
                parser.error(f"firmware image must be a readable, non-empty file: {image.path}")
    else:
        machine = machine_args[1]
        try:
            result = run(qemu, "-machine", "help", capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as error:
            parser.error(f"could not list machine types from {qemu}: {error}")
        alias = re.search(rf"^{machine}\s+.*\(alias of (\S+)\)", result.stdout, re.MULTILINE)
        machines = (machine, alias[1]) if alias else (machine,)
        pair = discover_firmware(args.arch, machines)
        if pair is None:
            parser.error(f"no readable non-Secure Boot UEFI code/template pair found for {args.arch}. "
                         f"Install your distro's {'OVMF' if args.arch == 'x86_64' else 'AAVMF or EDK II Arm'} "
                         "firmware package or set --firmware-code and --firmware-vars "
                         "(FORMSHIFT_UEFI_CODE and FORMSHIFT_UEFI_VARS).")
    return Firmware(args.arch, *pair, boot_file, machine_args, args.profile, args.timeout or default_timeout)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, env=COMMAND_ENV, **kwargs)


def drive(path, options):
    return f"{options},file=" + str(path).replace(",", ",,")


def boot(firmware, esp, nvram):
    # D5 ← S3. Use a private ESP and writable copy of the firmware variable store.
    if firmware.arch == "aarch64":
        disk_args = ("-drive", drive(esp, "if=none,id=esp,format=raw"),
                     "-device", "virtio-blk-pci,drive=esp")
    else:
        disk_args = ("-drive", drive(esp, "if=ide,format=raw"))
    try:
        return run(
            f"qemu-system-{firmware.arch}", *firmware.machine_args,
            "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-no-reboot", "-m", "512M", "-nic", "none", "-accel", "tcg",
            "-drive", drive(firmware.code.path, f"if=pflash,format={firmware.code.format},readonly=on"),
            "-drive", drive(nvram, f"if=pflash,format={firmware.vars_template.format}"),
            *disk_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=firmware.timeout,
        ).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        output = error.stdout or ""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        if output:
            print(output, file=sys.stderr)
        if isinstance(error, subprocess.TimeoutExpired):
            raise SystemExit(f"QEMU {firmware.arch} boot timed out after {firmware.timeout} seconds. "
                             "Increase --timeout if the host needs more time.") from None
        raise


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def read_archive(path):
    # F1 ← D1, D3. Use an independent reader for the on-disk header and digest.
    archive = path.read_bytes()
    require(len(archive) >= 42, f"{path.name} is missing its header or checksum")
    body, digest = archive[:-32], archive[-32:]
    magic, version, count = struct.unpack_from("<4sHI", body)
    require(magic == b"FSVA" and version == 1, f"{path.name} has an invalid header")
    require(hashlib.sha256(body).digest() == digest, f"{path.name} SHA-256 mismatch")
    require(count <= (len(body) - 10) // 28, f"{path.name} variable count exceeds available data")

    offset = 10
    variables = {}
    for _ in range(count):
        require(len(body) - offset >= 28, f"{path.name} has a truncated record")
        guid, attrs, name_units, data_len = struct.unpack_from("<16sIII", body, offset)
        name_start = offset + 28
        name_end = name_start + 2 * name_units
        offset = name_end + data_len
        require(name_units > 0 and offset <= len(body), f"{path.name} has an invalid variable length")
        name = body[name_start:name_end].decode("utf-16-le", errors="surrogatepass")
        require((guid, name) not in variables, f"{path.name} contains a duplicate variable")
        variables[guid, name] = attrs, body[name_end:offset]
    require(offset == len(body), f"{path.name} has unexpected trailing bytes")
    return variables


def verify_snapshot(work):
    hii_size = (work / "hii.bin").stat().st_size
    require(hii_size > 4096, f"hii.bin is too small: {hii_size} bytes")
    variables = read_archive(work / "vars.bin")
    count = len(variables)
    require(count > 5, f"vars.bin contains only {count} variables")
    # F1 ← D1, D3. Check a recognizable global variable and EFI_GUID byte order.
    global_guid = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
    require(any((global_guid, name) in variables for name in ("BootOrder", "LangCodes", "PlatformLang")),
            "vars.bin has no recognizable UEFI global variable")

    meta = json.loads((work / "meta.json").read_bytes())
    for field in ("bios_vendor", "bios_version"):
        require(isinstance(meta[field], str) and meta[field].strip(), f"meta.json has empty {field}")
    identity = hashlib.sha256()
    for field in ("bios_vendor", "bios_version", "bios_release_date", "system_manufacturer", "system_product"):
        value = meta[field].encode("utf-8")
        identity.update(struct.pack("<Q", len(value)))
        identity.update(value)
    fingerprint = meta["fingerprint_sha256"]
    require(isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint),
            "meta.json has an invalid BIOS fingerprint")
    require(identity.hexdigest() == fingerprint, "meta.json BIOS fingerprint mismatch")
    require(meta["variable_count"] == count, "meta.json variable count mismatch")
    require(meta["hii_bytes"] == hii_size, "meta.json HII byte count mismatch")

    trace = (work / "collect.log").read_text(encoding="ascii")
    require(trace.splitlines()[-1:] == ["collection success"], f"collector log:\n{trace}")
    print(f"[collect smoke] hii.bin: {hii_size} bytes")
    print(f"[collect smoke] vars.bin: {count} variables, FSVA v1 SHA-256 verified")
    print(f"[collect smoke] meta.json: {meta['bios_vendor']} / {meta['bios_version']}")
    print(f"[collect smoke] BIOS fingerprint: {fingerprint}")
    print("[collect smoke] collect.log: collection success")
    return {key: data for key, (_, data) in variables.items()}


def main():
    firmware = parse_firmware(__doc__)
    firmware.require_binaries("collect")
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="collect-", dir=WORK_ROOT) as directory:
        collect_snapshot(Path(directory), firmware)


def disk_pair(work, firmware):
    # D5 ← S3. Format a regular image using the same mtools suite used to copy files.
    esp = work / "esp.img"
    nvram = work / "nvram.img"
    with esp.open("xb") as image:
        image.truncate(64 * 1024 * 1024)
    run("mformat", "-i", esp, "-T", "131072", "-F", "::")
    run("mmd", "-i", esp, "::/EFI", "::/EFI/BOOT")
    shutil.copyfile(firmware.vars_template.path, nvram)
    return esp, nvram


def collect_snapshot(work, firmware):
    efi = firmware.binary("collect")
    esp, nvram = disk_pair(work, firmware)
    run("mcopy", "-i", esp, efi, firmware.boot_file)
    serial = boot(firmware, esp, nvram)
    try:
        run("mcopy", "-i", esp, *(f"::/EFI/formshift/snapshot/{name}" for name in SNAPSHOT_FILES), work)
        return verify_snapshot(work)
    except (OSError, ValueError, AssertionError, KeyError, subprocess.CalledProcessError):
        if serial:
            print(serial, file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
