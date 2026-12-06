#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""D5 ← S3. Collect in QEMU and exercise Linux parsing, search, and CAS staging."""

import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
from run_collect_smoke import WORK_ROOT, collect_snapshot, parse_firmware, require

PATCH_ID = "00112233445566778899aabbccddeeff"
EFI_GLOBAL = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")


def catalog_questions(catalog):
    # D5 ← S3. Firmware builds can expose different named forms and prompts.
    return [
        (formset, form, question)
        for formset in catalog["formsets"]
        for form in formset["forms"]
        for question in form["questions"]
        if formset["title"].strip() and question["prompt"].strip()
    ]


def verify_patch(out_dir, catalog, op):
    # F1 ← D3. Independent wire oracle checks the exact staged CAS op and digest.
    wire = (out_dir / "patch.bin").read_bytes()
    body, digest = wire[:-32], wire[-32:]
    require(hashlib.sha256(body).digest() == digest, "patch.bin SHA-256 mismatch")
    magic, version, flags, patch_id, fingerprint, count = struct.unpack_from("<4sHH16s32sI", body)
    require((magic, version, flags, count) == (b"FSPB", 1, 0, 1), "invalid envelope header")
    require(patch_id.hex() == PATCH_ID, "wrong patch ID")
    require(fingerprint.hex() == catalog["meta"]["fingerprint_sha256"], "wrong BIOS fingerprint")
    fields = struct.Struct("<BBH16sIII")
    kind, strategy, reserved, guid, units, offset, width = fields.unpack_from(body, 60)
    require((kind, strategy, reserved) == (0, 1, 0), "wrong operation type or strategy")
    require(uuid.UUID(bytes_le=guid) == EFI_GLOBAL, "wrong variable GUID")
    require((offset, width) == (0, 2), "wrong CAS range")
    start = 60 + fields.size
    end = start + 2 * units
    require(body[start:end].decode("utf-16-le") == op["var_name"], "wrong variable name")
    require(body[end:end + width].hex() == op["expected_old_hex"], "wrong original bytes")
    require(body[end + width:end + 2 * width].hex() == op["new_value_hex"], "wrong replacement bytes")
    require(body[end + 2 * width:] == bytes(4), "unexpected config routing name or trailing bytes")
    sidecar = json.loads((out_dir / "patch.json").read_bytes())
    require(sidecar == {
        "patch_id": PATCH_ID,
        "expected_bios_fingerprint": fingerprint.hex(),
        "ops": [op],
    }, "sidecar differs from staged envelope")


def main():
    firmware = parse_firmware(__doc__)
    firmware.require_binaries("collect", host_cli=True)
    cli = firmware.cli
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m2-", dir=WORK_ROOT) as directory:
        work = Path(directory)
        variables = collect_snapshot(work, firmware)
        catalog_path = work / "catalog.json"
        cli("parse", work, "--out", catalog_path)
        catalog = json.loads(catalog_path.read_bytes())
        questions = catalog_questions(catalog)
        require(len(catalog["formsets"]) >= 3, "expected multiple firmware form sets")
        require(len(questions) >= 4, "expected firmware questions with decoded prompts")
        require(len(catalog["variables"]) == len(variables), "incomplete raw variable catalog")
        sample = [(s, f, q) for s, f, q in questions if q["kind"] in {"one_of", "numeric"}]
        require(sample, "no real numeric or one-of questions")
        for formset, form, question in sample[:4]:
            print(f"[M2] {formset['title']} / {form['title']} / "
                  f"{question['prompt']} [{question['kind']}, {question['question_id']}]")
        formset, _, question = sample[0]
        query = f"{formset['title'].split()[0].upper()} {question['prompt'].split()[0].lower()}"
        rows = json.loads(cli("search", catalog_path, query, "--json"))
        require(any(row["question_id"] == question["question_id"] for row in rows),
                "catalog search missed a cross-field match")
        require(question["question_id"] in cli("search", work, query), "snapshot search missed the question")
        require(question["prompt"] in cli("parse", work, "--format", "markdown"), "Markdown missed the question")

        # Clean firmware images expose transient HII-backed settings. Stage the
        # real global Timeout variable from the archive using the raw CAS input.
        old = variables[EFI_GLOBAL.bytes_le, "Timeout"]
        require(len(old) == 2, "firmware Timeout is not a UINT16")
        new = (1 if old == b"\x00\x00" else 0).to_bytes(2, "little")
        op = {
            "var_guid": str(EFI_GLOBAL),
            "var_name": "Timeout",
            "var_offset": 0,
            "expected_old_hex": old.hex(),
            "new_value_hex": new.hex(),
            "write_strategy": "set_var_only",
            "config_routing_name": "",
        }
        patch = work / "request.json"
        patch.write_text(json.dumps({"ops": [op]}), encoding="utf-8")
        out = work / "staged"
        stage_args = ("stage", patch, "--snapshot", work, "--out-dir", out, "--patch-id", PATCH_ID)
        cli(*stage_args, "--dry-run")
        require(not out.exists(), "dry-run created an output directory")
        print(cli(*stage_args), end="")
        verify_patch(out, catalog, op)
        print("[M2] patch.bin SHA-256, exact CAS bytes, and normalized sidecar verified")

        backup = out / "backups" / PATCH_ID / "backup.bin"
        backup.parent.mkdir(parents=True)
        shutil.copyfile(work / "vars.bin", backup)
        outcome = {"status": "applied"}
        (out / "apply_result.json").write_text(json.dumps(outcome), encoding="utf-8")
        inspected = json.loads(cli("inspect-result", out))
        require(inspected["apply_result"] == outcome, "wrong apply result")
        require(inspected["backups"] == [{
            "path": str(backup.relative_to(out)),
            "variables": catalog["variables"],
        }], "incorrect backup inventory")


if __name__ == "__main__":
    main()
