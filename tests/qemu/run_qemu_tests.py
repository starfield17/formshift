#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""D5 ← S3. Exercise M3 against isolated, persistent OVMF or AAVMF variable stores."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
from run_collect_smoke import (
    COMMAND_ENV, SNAPSHOT_FILES, WORK_ROOT, boot, disk_pair, parse_firmware, read_archive, require, run,
)
from test_m2_parse_and_stage import EFI_GLOBAL, PATCH_ID, catalog_questions


FORM = "::/EFI/formshift/"
ROLLBACK_ID = "ffeeddccbbaa99887766554433221100"
TIMEOUT = EFI_GLOBAL.bytes_le, "Timeout"
PLATFORM_LANG = EFI_GLOBAL.bytes_le, "PlatformLang"
LANG = EFI_GLOBAL.bytes_le, "Lang"
PLATFORM_LANG_CODES = EFI_GLOBAL.bytes_le, "PlatformLangCodes"
LANG_CODES = EFI_GLOBAL.bytes_le, "LangCodes"
MONOTONIC_COUNTER = uuid.UUID("eb704011-1402-11d3-8e77-00a0c969723b").bytes_le, "MTC"


class Machine:
    def __init__(self, work, firmware):
        self.work = work
        self.firmware = firmware
        self.esp, self.nvram = disk_pair(work, firmware)

    def boot(self, app):
        run("mcopy", "-o", "-i", self.esp, self.firmware.binary(app), self.firmware.boot_file)
        return boot(self.firmware, self.esp, self.nvram)

    def put(self, file, dest):
        run("mcopy", "-o", "-i", self.esp, file, FORM + dest)

    def get(self, src, dest):
        run("mcopy", "-o", "-i", self.esp, FORM + src, dest)

    def exists(self, src):
        result = subprocess.run(
            ("mdir", "-b", "-i", self.esp, FORM + src),
            capture_output=True, text=True, env=COMMAND_ENV,
        )
        if result.returncode == 0:
            return True
        require("not found" in (result.stdout + result.stderr).lower(),
                f"mdir failed for {src}: {result.stdout}{result.stderr}")
        return False

    def collect(self, label):
        serial = self.boot("collect")
        require("formshift: collection success" in serial, serial)
        snapshot = self.work / label
        snapshot.mkdir()
        for file in SNAPSHOT_FILES:
            self.get("snapshot/" + file, snapshot)
        trace = (snapshot / "collect.log").read_text(encoding="ascii")
        require(trace.splitlines()[-1:] == ["collection success"], trace)
        return snapshot, read_archive(snapshot / "vars.bin")

    def apply(self, label):
        serial = self.boot("apply")
        require("formshift: apply started" in serial and "formshift: outcome:" in serial, serial)
        results = self.work / label
        results.mkdir()
        self.get("apply_result.json", results)
        self.get("apply.log", results)
        return results, json.loads((results / "apply_result.json").read_bytes())

    def require_consumed(self, label, wire, results):
        require(not self.exists("patch.bin"), "pending patch survived")
        marker = results / f"patch.{label}.bin"
        self.get(marker.name, marker)
        require(marker.read_bytes() == wire, f"wrong {marker.name} contents")


def raw_op(key, offset, old, new, route=False):
    guid, name = key
    return {
        "var_guid": str(uuid.UUID(bytes_le=guid)),
        "var_name": name,
        "var_offset": offset,
        "expected_old_hex": old.hex(),
        "new_value_hex": new.hex(),
        "write_strategy": "route_config_then_set_var" if route else "set_var_only",
        "config_routing_name": name if route else "",
    }


def changed_language(records):
    # D5 ← S3. PlatformLang persists across boots. EDK II builds with legacy
    # language support also keep Lang in sync with the selected language.
    current = records[PLATFORM_LANG][1]
    tags = records[PLATFORM_LANG_CODES][1].rstrip(b"\0").split(b";")
    legacy = None
    if LANG in records:
        require(LANG_CODES in records, "firmware has Lang without LangCodes")
        legacy = records[LANG_CODES][1].rstrip(b"\0")
        require(len(legacy) == 3 * len(tags), "firmware language tables disagree")
    for index, tag in enumerate(tags):
        alternate = tag + b"\0"
        if len(alternate) == len(current) and alternate != current:
            changes = {PLATFORM_LANG: alternate}
            if legacy is not None:
                changes[LANG] = legacy[3 * index:3 * index + 3] + b"\0"
            return changes
    raise AssertionError("firmware has no same-width alternate language")


def stage(machine, snapshot, ops):
    request = machine.work / "request.json"
    request.write_text(json.dumps({"ops": ops}), encoding="utf-8")
    out = machine.work / "staged"
    machine.firmware.cli("stage", request, "--snapshot", snapshot, "--out-dir", out, "--patch-id", PATCH_ID)
    return out


def stage_language(machine, snapshot, records, *, extra=()):
    op = raw_op(PLATFORM_LANG, 0, records[PLATFORM_LANG][1], changed_language(records)[PLATFORM_LANG])
    return stage(machine, snapshot, [op, *extra])


def install_patch(machine, staged):
    machine.put(staged / "patch.json", "patch.json")
    machine.put(staged / "patch.bin", "patch.bin")
    return (staged / "patch.bin").read_bytes()


def require_nvram(before, after, *, language=None):
    # D5 ← S3. EDK II increments the persistent monotonic counter on each
    # firmware boot. Everything else with EFI_VARIABLE_NON_VOLATILE must match.
    def durable(records):
        return {key: record for key, record in records.items()
                if record[0] & 1 and key != MONOTONIC_COUNTER}

    want = durable(before)
    if language is not None:
        for key, value in language.items():
            want[key] = before[key][0], value
    got = durable(after)
    changed = [key[1] for key in want.keys() | got.keys() if want.get(key) != got.get(key)]
    require(not changed, f"unexpected persistent variable changes: {sorted(changed)}")


def check_applied(machine, staged, results, outcome, wire, fingerprint, original, ops):
    require(outcome["outcome"] == "applied" and outcome["abort_reason"] is None, outcome)
    require(outcome["bios_fingerprint"] == fingerprint, outcome)
    patch_id = json.loads((staged / "patch.json").read_bytes())["patch_id"]
    path = f"backups/{patch_id}/backup.bin"
    require(outcome["patch_id"] == patch_id and outcome["backup_path"] == path, outcome)
    statuses = [(op["index"], op["var_offset"], op["status"], op["method"], op["uefi_status"])
                for op in outcome["ops"]]
    require(statuses == [(i, offset, "applied", "set_variable", "SUCCESS")
                         for i, offset in enumerate(ops)], outcome)
    machine.require_consumed("applied", wire, results)
    backup = results / path
    backup.parent.mkdir(parents=True)
    machine.get(path, backup)
    require(read_archive(backup) == {PLATFORM_LANG: original}, "backup lacks full original bytes or attributes")
    inventory = json.loads(machine.firmware.cli("inspect-result", results))
    require(inventory["apply_result"] == outcome, inventory)
    require(inventory["backups"] == [{
        "path": path,
        "variables": [{"guid": str(EFI_GLOBAL), "name": PLATFORM_LANG[1],
                       "attributes": original[0], "size": len(original[1])}],
    }], inventory)
    return backup


def round_trip(machine):
    # S3, D5, F2. Apply two ranges in one variable, then restore the full backup.
    snapshot, before = machine.collect("collect-1")
    cli = machine.firmware.cli
    catalog = machine.work / "catalog.json"
    cli("parse", snapshot, "--out", catalog)
    questions = catalog_questions(json.loads(catalog.read_bytes()))
    require(questions, "expected decoded firmware questions in named form sets")
    formset, _, question = questions[0]
    prompt = question["prompt"]
    hits = json.loads(cli("search", catalog, prompt, "--json"))
    require(any(hit["formset_title"] == formset["title"] and hit["prompt"] == prompt
                and hit["question_id"] == question["question_id"] for hit in hits),
            f"configuration search missed {prompt!r} in {formset['title']!r}")
    fingerprint = json.loads((snapshot / "meta.json").read_bytes())["fingerprint_sha256"]

    old = before[PLATFORM_LANG][1]
    language = changed_language(before)
    new = language[PLATFORM_LANG]
    end = len(old) - 1
    staged = stage(machine, snapshot, [
        raw_op(PLATFORM_LANG, 0, old[:end], new[:end], route=True),
        raw_op(PLATFORM_LANG, end, old[end:], new[end:]),
    ])
    wire = install_patch(machine, staged)
    results, outcome = machine.apply("apply-1")
    backup = check_applied(machine, staged, results, outcome, wire, fingerprint, before[PLATFORM_LANG], [0, end])
    trace = (results / "apply.log").read_text(encoding="ascii")
    require("attempting RouteConfig for op #0" in trace
            and "falling back to SetVariable" in trace, trace)
    require(trace.count("SetVariable (") == 1, trace)
    require(trace.index("verified full backup") < trace.index("attempting RouteConfig"), trace)

    current, modified = machine.collect("collect-2")
    require_nvram(before, modified, language=language)
    rollback = machine.work / "rollback"
    cli("rollback", backup, "--snapshot", current, "--out-dir", rollback, "--patch-id", ROLLBACK_ID)
    wire = install_patch(machine, rollback)
    results, outcome = machine.apply("apply-2")
    check_applied(machine, rollback, results, outcome, wire, fingerprint, modified[PLATFORM_LANG], [0])
    trace = (results / "apply.log").read_text(encoding="ascii")
    require("attempting RouteConfig" not in trace and trace.count("SetVariable (") == 1, trace)
    _, restored = machine.collect("collect-3")
    require_nvram(before, restored)
    print("[M3] PASS round-trip: routing fallback and direct rollback verified")


def inject(wire, fault):
    # F1 ← D3. Mutate the artifact from the normal stage entry point. Re-seal
    # validation faults so the applier must reach the targeted check.
    body, digest = bytearray(wire[:-32]), wire[-32:]
    require(hashlib.sha256(body).digest() == digest, "staged digest is invalid")
    if fault == "checksum_mismatch":
        return wire[:-1] + bytes([wire[-1] ^ 1])
    if fault == "fingerprint_mismatch":
        body[struct.calcsize("<4sHH16s")] ^= 1
    elif fault == "cas_mismatch":
        op_header = struct.Struct("<BBH16sIII")
        offset = struct.calcsize("<4sHH16s32sI")
        _, _, _, _, units, _, width = op_header.unpack_from(body, offset)
        routing_units_at = offset + op_header.size + 2 * units + 2 * width
        routing_units, = struct.unpack_from("<I", body, routing_units_at)
        offset = routing_units_at + 4 + 2 * routing_units
        _, _, _, guid, units, _, width = op_header.unpack_from(body, offset)
        require(guid == EFI_GLOBAL.bytes_le and width == 1, "unexpected CAS fixture op")
        body[offset + op_header.size + 2 * units] ^= 1
    else:
        raise ValueError(fault)
    return bytes(body) + hashlib.sha256(body).digest()


def require_abort(results, outcome, reason):
    require(outcome["outcome"] == "aborted" and outcome["abort_reason"] == reason, outcome)
    require(outcome["backup_path"] is None and outcome["ops"] == [], outcome)
    trace = (results / "apply.log").read_text(encoding="ascii")
    require("attempting RouteConfig" not in trace and "SetVariable (" not in trace, trace)


def validation_fault(machine, reason):
    # F2 ← S1, D4. The CAS case has a valid first target and a mismatched
    # second target, so a write-before-all-CAS implementation would fail.
    snapshot, before = machine.collect("before")
    extra = []
    if reason == "cas_mismatch":
        timeout = before[TIMEOUT][1][:1]
        extra.append(raw_op(TIMEOUT, 0, timeout, timeout))
    staged = stage_language(machine, snapshot, before, extra=extra)
    binary = staged / "patch.bin"
    wire = inject(binary.read_bytes(), reason)
    binary.write_bytes(wire)
    if reason == "fingerprint_mismatch":
        stale = machine.work / "stale.bin"
        stale.write_bytes(b"stale aborted patch with a different length")
        machine.put(stale, "patch.aborted.bin")
    install_patch(machine, staged)
    if reason == "fingerprint_mismatch":
        run("mattrib", "-i", machine.esp, "+r", FORM + "patch.bin", FORM + "patch.aborted.bin")
    results, outcome = machine.apply("apply")
    require_abort(results, outcome, reason)
    machine.require_consumed("aborted", wire, results)
    require(not machine.exists("backups"), "validation abort created a backup")
    _, after = machine.collect("after")
    require_nvram(before, after)
    print(f"[M3] PASS {reason}: patch consumed with no backup or NVRAM changes")


def missing_patch(machine):
    # F2 ← S1, D4. A consumed patch's archive is never used as new input.
    snapshot, before = machine.collect("initial")
    staged = stage_language(machine, snapshot, before)
    wire = install_patch(machine, staged)
    results, outcome = machine.apply("apply")
    fingerprint = json.loads((snapshot / "meta.json").read_bytes())["fingerprint_sha256"]
    backup = check_applied(machine, staged, results, outcome, wire, fingerprint, before[PLATFORM_LANG], [0])
    _, modified = machine.collect("before")
    require_nvram(before, modified, language=changed_language(before))

    results, outcome = machine.apply("re-run")
    require_abort(results, outcome, "missing_patch")
    machine.require_consumed("applied", wire, results)
    require(not machine.exists("patch.aborted.bin"), "missing patch created an abort archive")
    copied = results / "backup.bin"
    machine.get(f"backups/{PATCH_ID}/backup.bin", copied)
    require(copied.read_bytes() == backup.read_bytes(), "missing patch replaced the prior backup")
    _, after = machine.collect("after")
    require_nvram(modified, after)
    print("[M3] PASS missing_patch: prior archive and persistent variables preserved")


def backup_failure(machine):
    # F2 ← S1, D4. A preexisting backup blocks NVRAM writes and is preserved.
    snapshot, before = machine.collect("before")
    staged = stage_language(machine, snapshot, before)
    wire = install_patch(machine, staged)
    path = f"backups/{PATCH_ID}/backup.bin"
    run("mmd", "-i", machine.esp, FORM + "backups", FORM + f"backups/{PATCH_ID}")
    machine.put(snapshot / "vars.bin", path)
    results, outcome = machine.apply("apply")
    require_abort(results, outcome, "backup_failed")
    machine.require_consumed("aborted", wire, results)
    backup = results / "backup.bin"
    machine.get(path, backup)
    require(backup.read_bytes() == (snapshot / "vars.bin").read_bytes(), "prior backup changed")
    _, after = machine.collect("after")
    require_nvram(before, after)
    print("[M3] PASS backup_failed: prior backup preserved with no NVRAM changes")


def main():
    firmware = parse_firmware(__doc__)
    firmware.require_binaries("collect", "apply", host_cli=True)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    cases = [
        ("round-trip", round_trip, ()),
        ("fingerprint", validation_fault, ("fingerprint_mismatch",)),
        ("cas", validation_fault, ("cas_mismatch",)),
        ("checksum", validation_fault, ("checksum_mismatch",)),
        ("missing-patch", missing_patch, ()),
        ("backup-failure", backup_failure, ()),
    ]
    for label, case, args in cases:
        with tempfile.TemporaryDirectory(prefix=f"m3-{label}-", dir=WORK_ROOT) as directory:
            case(Machine(Path(directory), firmware), *args)
    print(f"[M3] ALL {len(cases)} SCENARIOS PASSED ({firmware.arch})")


if __name__ == "__main__":
    main()
