#!/usr/bin/env python3
"""Portable read-only verifier for published keyboard translator evidence.

Default mode checks the public ``components/keyboard/`` publication: exact
tested-file hashes, the sanitized gated evidence content, exact ordered
test-list plus source-order identities, failure classifications, and the
explicit caveat excluding the disputed post-run run4 snapshot.

``--local`` additionally binds the publication to the preserved sibling
evidence lanes under ``.bloodos/work/`` (run1..run6, repro run1, pre-correction
snapshots, and the run4 provenance caveat).  ``--fixture`` skips historical
mtimes and Git checks for relocated fixtures.  ``--self-test`` builds a
disposable fixture below ``TMPDIR`` and verifies negative controls.

No compiler/build, Blood invocation, QEMU, scope, hardware, Git write,
worktree, external scratch, or delegation occurs.  Originals are read-only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

PUBLISHED_COMMIT = "b94d95bc8522a518d69a1d08c68c11cfd36308be71447bfb1f352f8a72d56cd7"
BASELINE_COMMIT = "f74f5ac72dacf1c81fb2d95017f9dccb58bfd84035ff02aebb8e4b6374847137"

CORRECTED_HASHES = {
    "blood-lint.json": "4251ac839f98f855d6b66d64e37f674da2bb1cca5c24bba0705706bd2026e4ac",
    "demo.blood": "0f08c213e616dd1b0b1d59afa244fecf8ae0c435fb3ed3d9b9da52ac42084d16",
    "keyboard.blood": "ae2ba5c152856fc8e356351b8374cda7902a784b0d90740deb117821f14ec5d6",
    "keyboard_tests.blood": "73b493c8249a7d8dd93aeaa1476696a115e1ba1dcdac76fe67c5a1e4ba2ae227",
    "package.blood": "f4f785b6812d55b71852ded8a5c50836b9ea6ef74069bf3b6dfb4072ebd1ac9d",
}
BASELINE_HASHES = {
    "demo.blood": "8d1dea630684f2ce0b90a39822418c13710c45725534e7607f0fcc5159455576",
    "keyboard.blood": "01cc3c5e67c1ac24b0ba81df02351cd9bddff6855ae5e97c107f9ab2bff6a6d8",
    "keyboard_tests.blood": "ecb52dc42b9e70e7ff3d593f98e82ad24f593b6f6eb01e2d1f06cb43449f349d",
    "package.blood": "f4f785b6812d55b71852ded8a5c50836b9ea6ef74069bf3b6dfb4072ebd1ac9d",
}
BASELINE_TESTS = BASELINE_HASHES["keyboard_tests.blood"]
CORRECTED_TESTS = CORRECTED_HASHES["keyboard_tests.blood"]
DEMO_BIN = "9e426e985e64ac0e452ad47147b02932a5ece62e20ee6c4cc402b87e08f34cb0"
RUN5_DEMO_BIN = "3cf85b64197908b9205ae7d39d33d0bc86a6fdcad599d2a69c5db98cdef0d50a"
PUBLISHED_EVIDENCE = "1c8c6338ca52594badf5bf351053763d7f1be01ed08af3e1bc45383863b25f1d"
CLASSIFICATION_SHA256 = "2414b62f18ddfc87bdba6801662dbd2404cdb63c1df62f6c09218c9b8a2280cd"
PREP_SCRATCH = "eebb17459a55d5c7da6849eb78fb3bdfaaacf6481e766642885f2bba9bbe6176"
STAGE_CORRECTED_PRE_RUN4 = "5555dd19e5e06da8eea156d2bab8ab7541cc2caaa428712fa145a572590b6735"
STAGE_CORRECTED_PRE_RUN5 = "fd9f438f53967bc25b3cae5474d8bef49c2def0a2817b3bc8217dc8bf30a96e4"
RUN3_STAGE_JSON = "8ed9c4457dcf30b3fc8ea7ff82e281250967da2d678b8b29e983b4bfc5fb4394"
RUN4_STAGE_JSON = "a8c66a088ba9b432447e8272f0565a88a9222356502b2e49b450df01ae507d91"
RUN5_STAGE_JSON = "a62ab28a29b37b6c60baaf0361a0c90c60ea3b343de876f6486010b72c6d01d1"

RUN_MANIFESTS = {
    "run1": "2fc2e0048cf0fa05d263b97c642c37dd7ba77b66b34a6cd8ba3e664eaa156318",
    "run2": "2fc2e0048cf0fa05d263b97c642c37dd7ba77b66b34a6cd8ba3e664eaa156318",
    "run3": "00ddc631a7f526511e57ffd15143ebea9ceef85a1f13d32980def5e4dd3e7c06",
    "run4": "479eb5917e91952a6ecd6e7dbfbcc68aa24ba639403758dbb23b55e4e492f2a1",
    "run5": "5bdc22270c4063caf23c2a7861b71064bf578f0c684c0f08f19b0b9b1dffc207",
    "run6": "d903ba3d6e4ae0c471cf51d2ebdbe321cece5129150487d120ed076b40e4a5f5",
    "repro_run1": "16dd64d47cd9e9cbc685d70715850cb7b334656ea2ba27a6b762495467ae5d79",
}

EXACT_ORDERED_TEST_NAMES = [
    "keyboard.tests.US ASCII translation honors shift, caps lock and num lock",
    "keyboard.tests.backpressure capacity one retries exact remaining suffix",
    "keyboard.tests.backpressure capacity zero and exact capacity",
    "keyboard.tests.backpressure retries non-event and malformed prefixes",
    "keyboard.tests.batch counters equal translator deltas across retries",
    "keyboard.tests.batch counters include malformed reprocessed bytes",
    "keyboard.tests.batch translation stops at caller output capacity",
    "keyboard.tests.capacity one resumes with remaining extended break bytes",
    "keyboard.tests.chunked retries conserve consumed bytes and batch counters",
    "keyboard.tests.empty chunks preserve stream state and counters",
    "keyboard.tests.empty input and exact output capacity conserve accounting",
    "keyboard.tests.every single split boundary matches full stream",
    "keyboard.tests.every three-way split matches full stream",
    "keyboard.tests.extended sequences, fake shifts and print screen",
    "keyboard.tests.malformed prefixes recover and reprocess the next byte",
    "keyboard.tests.normal make and break translate with modifier snapshots",
    "keyboard.tests.pause sequence consumes six bytes without toggling modifiers",
    "keyboard.tests.protocol bytes are ignored while 0xAA remains left shift break",
    "keyboard.tests.reset clears pending prefix, modifiers and counters",
    "keyboard.tests.retry capacity one and two reproduce full stream",
    "keyboard.tests.zero capacity and empty input preserve accounting",
]
SOURCE_ORDER_TEST_NAMES = [
    "keyboard.tests.normal make and break translate with modifier snapshots",
    "keyboard.tests.extended sequences, fake shifts and print screen",
    "keyboard.tests.pause sequence consumes six bytes without toggling modifiers",
    "keyboard.tests.malformed prefixes recover and reprocess the next byte",
    "keyboard.tests.batch translation stops at caller output capacity",
    "keyboard.tests.US ASCII translation honors shift, caps lock and num lock",
    "keyboard.tests.protocol bytes are ignored while 0xAA remains left shift break",
    "keyboard.tests.reset clears pending prefix, modifiers and counters",
    "keyboard.tests.batch counters include malformed reprocessed bytes",
    "keyboard.tests.capacity one resumes with remaining extended break bytes",
    "keyboard.tests.every single split boundary matches full stream",
    "keyboard.tests.every three-way split matches full stream",
    "keyboard.tests.backpressure capacity zero and exact capacity",
    "keyboard.tests.backpressure capacity one retries exact remaining suffix",
    "keyboard.tests.backpressure retries non-event and malformed prefixes",
    "keyboard.tests.retry capacity one and two reproduce full stream",
    "keyboard.tests.batch counters equal translator deltas across retries",
    "keyboard.tests.zero capacity and empty input preserve accounting",
    "keyboard.tests.empty chunks preserve stream state and counters",
    "keyboard.tests.empty input and exact output capacity conserve accounting",
    "keyboard.tests.chunked retries conserve consumed bytes and batch counters",
]

CAVEAT_SENTENCES = [
    "A claimed pre-correction run4 snapshot is internally inconsistent with its "
    "recorded metadata (its current `keyboard_tests.blood` is the corrected "
    "`73b493c8...` byte sequence while its metadata records the baseline "
    "`ecb52dc4...`).",
    "Those files are uncertain, are **not attributed to run4**, and are "
    "excluded from the evidence chain above; originals are preserved unchanged "
    "for separate historical investigation.",
    "This boundary does not affect the corrected run6/reproduction identities: "
    "both corrected stages and the published files above independently match "
    "byte-for-byte, including the corrected test assertion and all 21 identities.",
]
CAVEAT_HEADING = "### Disputed historical snapshot caveat"
NON_CLAIMS_HEADING = "## Non-claims"
FAILURES_HEADING = "## Earliest failures preserved and classified"
CAVEAT_CONTRADICTIONS = [
    "included as pre-fix",
    "included in the evidence chain",
    "attributed to run4 as",
    "pre-fix test in `evidence/pre_correction/run4-stage/`",
]

FAILURE_INTRO = (
    "Historical lanes preserve their earliest failures and were not modified by "
    "this publication. The failure causes are classified as:"
)
FAILURE_EXACT_BODIES = {
    "Runtime run1:": (
        "Runtime run1: compiler rejected lane cache as inside the checkout "
        "because the harness scratch lacked an isolated `.git` boundary marker. "
        "Harness scratch-isolation defect; fixed with a private marker and "
        "regression."
    ),
    "Runtime run2:": (
        "Runtime run2: six helpers declared as free `priv fn` were called with "
        "dot syntax. Isolated Blood source defect; 15 call sites corrected and "
        "regression added."
    ),
    "Runtime run3:": (
        "Runtime run3: missing component `blood-lint.json` produced lint warnings "
        "on the public API and preserved test local `s1`. Packaging/config "
        "omission; minimal config added, runner rejects any `warning lint[`, "
        "regression added."
    ),
    "Runtime run4:": (
        "Runtime run4: native test asserted `r.malformed == 0u64` for E0/1E "
        "but `MalformedRecovered` yields `malformed=1`. Test assertion defect; "
        "assertion corrected and regression added."
    ),
    "Runtime run5:": (
        "Runtime run5: standalone demo failed with exit 11 because it fed bare "
        "`C8` expecting Up break; translated Set 1 requires `E0 C8`. Demo defect; "
        "`E0` prefix added and regression added."
    ),
    "Reproduction lightweight-run1:": (
        "Reproduction lightweight-run1: a lane test expected a separate "
        "`export XDG_CACHE_HOME=...` line while the runner exported `HOME` and "
        "`XDG_CACHE_HOME` together. Lane test assertion mismatch; runner line "
        "split and existing regression passed."
    ),
}

FAILURE_BINDINGS = {
    "Runtime run1:": {
        "cause": "Harness scratch-isolation defect",
        "terms": ["cache", "inside the checkout", ".git", "regression"],
    },
    "Runtime run2:": {
        "cause": "Isolated Blood source defect",
        "terms": ["dot syntax", "free `priv fn`", "15 call sites", "regression"],
    },
    "Runtime run3:": {
        "cause": "Packaging/config omission",
        "terms": ["blood-lint.json", "`s1`", "warning lint[", "regression"],
    },
    "Runtime run4:": {
        "cause": "Test assertion defect",
        "terms": ["r.malformed == 0u64", "malformed=1", "assertion", "regression"],
    },
    "Runtime run5:": {
        "cause": "Demo defect",
        "terms": ["exit 11", "`C8`", "`E0 C8`", "regression"],
    },
    "Reproduction lightweight-run1:": {
        "cause": "Lane test assertion mismatch",
        "terms": ["XDG_CACHE_HOME", "`HOME`", "runner line split", "regression"],
    },
}
OTHER_CAUSES = {v["cause"] for v in FAILURE_BINDINGS.values()}

EXPECTED_STATUS = {
    "run1": ("check", "2"),
    "run2": ("check", "1"),
    "run3": ("lint", "1"),
    "run4": ("test-vm", "1"),
    "run5": ("standalone", "1"),
}
EXPECTED_ORIGINAL_PUBLISHED = {
    "PROVENANCE.md",
    "README.md",
    "REFERENCES.md",
    "blood-lint.json",
    "demo.blood",
    "evidence/README.md",
    "evidence/test-run.txt",
    "keyboard.blood",
    "keyboard_tests.blood",
    "package.blood",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def norm(text: str) -> str:
    return " ".join(text.split())


def find_root(start: Path) -> Path:
    for parent in [start, *start.parents]:
        if (parent / "PROJECT.md").is_file() and (
                parent / "components" / "keyboard" / "PROVENANCE.md").is_file():
            return parent
    raise RuntimeError(f"cannot locate checkout root from {start}")


def paths(root: Path) -> dict[str, Path]:
    work = root / ".bloodos" / "work"
    return {
        "root": root,
        "published": root / "components" / "keyboard",
        "runtime": work / "team-keyboard-runtime",
        "stage_lane": work / "team-keyboard-runtime-stage",
        "repro": work / "team-keyboard-repro",
        "audit": work / "team-keyboard-run4-audit",
    }


def parse_test_list(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        if line.startswith("keyboard.tests.") and " (depth " in line:
            names.append(line.split(" (depth ", 1)[0])
    return names


def parse_source_order(text: str) -> list[str]:
    return [f"keyboard.tests.{name}"
            for name in re.findall(r'^test "([^"]+)" \{', text, re.M)]


def parse_digest_lines(text: str) -> list[tuple[str, str]]:
    return re.findall(r"^([0-9a-f]{64})  (\S+)$", text, re.M)


def parse_manifest(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if match:
            out[match.group(2)] = match.group(1)
    return out


def parse_provenance_table(text: str) -> dict[str, str]:
    rows = {}
    for name, digest in re.findall(
            r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|", text, re.M):
        rows[name] = digest
    return rows


def parse_provenance_ordered(text: str) -> list[str]:
    return re.findall(r"^\d+\. `(keyboard\.tests\.[^`]+)`$", text, re.M)


def section(text: str, heading: str, end_heading: str) -> str:
    start = text.index(heading) + len(heading)
    end = text.index(end_heading, start)
    return text[start:end]


def evidence_section(text: str, marker: str, next_marker: str) -> str:
    start = text.index(marker) + len(marker)
    end = text.index(next_marker, start)
    return text[start:end]


def validate_evidence_text(text: str) -> list[tuple[bool, str, str]]:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add("no QEMU/guest/hardware/cold claim" in text
        and "== blood check . ==" in text,
        "evidence_header_scope")
    add("<lane-scratch>/art/keyboard-demo-x64" in text
        and "/home/" not in text and "/Users/" not in text,
        "evidence_path_sanitized")

    version = evidence_section(text, "== version ==\n", "== blood check . ==").strip()
    add(version == "blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)",
        "evidence_version", version)
    check = evidence_section(text, "== blood check . ==\n",
                             "== blood lint . ==").strip()
    add(check == "ok: check", "evidence_check_ok", check)

    lint = evidence_section(text, "== blood lint . ==\n",
                            "== blood test --list . ==").splitlines()
    lint = [line for line in lint if line.strip()]
    add(len(lint) == 1 and "advice lint[unmarked_copy]" in lint[0]
        and "warning lint[" not in text,
        "evidence_lint_exact_one_advice_no_warning", f"lines={len(lint)}")

    test_list = evidence_section(text, "== blood test --list . ==\n",
                                 "== identity check ==")
    names = parse_test_list(test_list)
    add(names == EXACT_ORDERED_TEST_NAMES,
        "evidence_exact_ordered_test_names", f"count={len(names)}")
    add(len(names) == len(set(names)) == 21,
        "evidence_test_names_unique_21")
    add("ok listed=21 picked=21 executed=0 passed=0 failed=0 skipped=0 refused=0"
        in test_list, "evidence_test_list_summary")

    identity = evidence_section(text, "== identity check ==\n",
                                "== blood test --engine vm . ==").strip()
    add(identity == "PASS test-list identities=21 summary=ok listed=21 picked=21 "
        "executed=0 passed=0 failed=0 skipped=0 refused=0",
        "evidence_identity_check", identity)
    vm = evidence_section(text, "== blood test --engine vm . ==\n",
                          "== vm summary check ==").strip()
    add(vm == "ok listed=0 picked=21 executed=21 passed=21 failed=0 skipped=0 "
        "refused=0", "evidence_vm_summary", vm)
    vm_check = evidence_section(text, "== vm summary check ==\n",
                                "== standalone direct-x64 build ==").strip()
    add(vm_check == "PASS VM tests=21 summary=ok listed=0 picked=21 executed=21 "
        "passed=21 failed=0 skipped=0 refused=0",
        "evidence_vm_summary_check", vm_check)
    build = evidence_section(text, "== standalone direct-x64 build ==\n",
                             "== standalone binary properties and host run ==").strip()
    add(build == "ok: built keyboard.demo.main -> "
        "<lane-scratch>/art/keyboard-demo-x64",
        "evidence_standalone_build", build)

    standalone = evidence_section(
        text, "== standalone binary properties and host run ==\n",
        "== package source sha256 ==")
    add("statically linked, stripped" in standalone
        and "There is no dynamic section in this file." in standalone
        and "not a dynamic executable" in standalone
        and "ldd_exit=1" in standalone
        and "standalone_run_exit=0" in standalone,
        "evidence_standalone_static_and_exit_0")
    add(not re.search(r"^\s*LOAD\b.*\bRW\b", standalone, re.M)
        and len(re.findall(r"^\s*LOAD\b", standalone, re.M)) == 2
        and "GNU_STACK" in standalone,
        "evidence_standalone_segments")
    add("libc.so" not in standalone and "ld-linux" not in standalone,
        "evidence_standalone_no_libc_strings_in_record")
    standalone_sha_lines = re.findall(
        r"^([0-9a-f]{64})  (<lane-scratch>/art/\S+)$", standalone, re.M)
    add(standalone_sha_lines == [(DEMO_BIN, "<lane-scratch>/art/keyboard-demo-x64")],
        "evidence_standalone_exact_sha_line", f"count={len(standalone_sha_lines)}")
    add(RUN5_DEMO_BIN not in standalone and BASELINE_HASHES["demo.blood"] not in standalone,
        "evidence_standalone_no_mixed_run_demo")

    pkg_text = evidence_section(text, "== package source sha256 ==\n",
                                "== demo binary sha256 ==")
    pkg = parse_digest_lines(pkg_text)
    expected_pkg = [
        (CORRECTED_HASHES["demo.blood"], "demo.blood"),
        (CORRECTED_HASHES["keyboard.blood"], "keyboard.blood"),
        (CORRECTED_HASHES["keyboard_tests.blood"], "keyboard_tests.blood"),
        (CORRECTED_HASHES["package.blood"], "package.blood"),
    ]
    add(pkg == expected_pkg, "evidence_pkg_exact_lines", f"lines={len(pkg)}")
    add(BASELINE_TESTS not in pkg_text and BASELINE_HASHES["keyboard.blood"] not in pkg_text,
        "evidence_pkg_no_baseline_digest")

    demo_sha = evidence_section(text, "== demo binary sha256 ==\n",
                                "== status ==").strip()
    add(demo_sha == DEMO_BIN, "evidence_demo_binary_sha256", demo_sha)
    status = text[text.index("== status ==") + len("== status =="):].strip()
    add(status == ("status=PASS\ndemo_exit=0\nnative_identities=21\n"
                   "saturation_invariants=host-static-model-only\nscratch=cleaned"),
        "evidence_status_exact", status.replace("\n", "|"))
    return checks


def _caveat_exact_bounded(text: str) -> tuple[bool, str]:
    if text.count(CAVEAT_HEADING) != 1:
        return False, f"headings={text.count(CAVEAT_HEADING)}"
    if text.count(NON_CLAIMS_HEADING) != 1:
        return False, f"non_claims_headings={text.count(NON_CLAIMS_HEADING)}"
    try:
        caveat = section(text, CAVEAT_HEADING, NON_CLAIMS_HEADING)
    except ValueError:
        return False, "bounded_section_missing"
    expected = norm(" ".join(CAVEAT_SENTENCES))
    actual = norm(caveat)
    if actual != expected:
        return False, f"actual={actual[:80]!r}"
    return True, ""


def _parse_failure_bullets(failures_section: str
                           ) -> tuple[str, list[tuple[str, str]], list[str]]:
    """Parse intro and top-level bullets without overwriting duplicate labels.

    Returns (normalized intro, ordered [(label, normalized body)], stray lines).
    Continuation lines must be indented under the current recognized bullet;
    any other nonblank line outside the leading intro is stray prose.
    """
    intro_lines: list[str] = []
    bullets: list[tuple[str, str]] = []
    stray_lines: list[str] = []
    seen_bullet = False
    current_label: str | None = None
    current_parts: list[str] = []

    def flush() -> None:
        nonlocal current_label, current_parts
        if current_label is not None:
            bullets.append((current_label, norm(" ".join(current_parts))))
        current_label = None
        current_parts = []

    for line in failures_section.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if line.startswith("- "):
            flush()
            seen_bullet = True
            body = line[2:]
            label = next((key for key in FAILURE_BINDINGS
                          if body.startswith(key)), None)
            if label is None:
                stray_lines.append(stripped)
                continue
            current_label = label
            current_parts = [body]
        elif line.startswith((" ", "\t")):
            if current_label is not None:
                current_parts.append(stripped)
            else:
                stray_lines.append(stripped)
        else:
            if not seen_bullet:
                intro_lines.append(stripped)
            else:
                flush()
                stray_lines.append(stripped)
    flush()
    return norm(" ".join(intro_lines)), bullets, stray_lines


def validate_provenance_text(text: str) -> list[tuple[bool, str, str]]:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(parse_provenance_table(text) == CORRECTED_HASHES,
        "provenance_file_table_exact", f"rows={len(parse_provenance_table(text))}")
    ordered = parse_provenance_ordered(text)
    add(ordered == EXACT_ORDERED_TEST_NAMES,
        "provenance_exact_ordered_test_names", f"count={len(ordered)}")
    add(len(ordered) == len(set(ordered)) == 21,
        "provenance_ordered_names_unique_21")
    add(PUBLISHED_EVIDENCE in text, "provenance_evidence_hash_claim")
    add(CLASSIFICATION_SHA256 in text
        and "none=2, protocol=8, normal=172, unknown=74" in text,
        "provenance_classification_claim")
    add(CORRECTED_TESTS in text and BASELINE_TESTS[:8] in text,
        "provenance_corrected_and_baseline_identity")
    add("No QEMU/guest boot" in text and "release claim" in text,
        "provenance_non_claims_preserved")

    try:
        failures_section = section(text, FAILURES_HEADING, CAVEAT_HEADING)
    except ValueError:
        failures_section = ""
        add(False, "provenance_failure_no_stray_prose",
            "failures_section_missing")
    intro, bullets, stray_lines = _parse_failure_bullets(failures_section)
    add(intro == norm(FAILURE_INTRO) and not stray_lines,
        "provenance_failure_no_stray_prose",
        f"intro_ok={intro == norm(FAILURE_INTRO)} stray={len(stray_lines)}")
    labels = [label for label, _body in bullets]
    duplicates = sorted({label for label in labels if labels.count(label) > 1})
    add(not duplicates, "provenance_failure_no_duplicate_labels",
        ",".join(duplicates))
    unique_labels = list(dict.fromkeys(labels))
    add(unique_labels == list(FAILURE_BINDINGS),
        "provenance_failure_exact_order",
        f"labels={len(unique_labels)}")
    by_label: dict[str, str] = {}
    for label, body in bullets:
        by_label.setdefault(label, body)
    for key, spec in FAILURE_BINDINGS.items():
        body = by_label.get(key, "")
        expected_body = norm(FAILURE_EXACT_BODIES[key])
        add(body == expected_body,
            f"provenance_failure_exact_text:{key}",
            "" if body == expected_body else "body_mismatch")
        add(key in by_label, f"provenance_failure_bullet_present:{key}")
        add(spec["cause"] in body,
            f"provenance_failure_binding:{key}",
            spec["cause"])
        add(all(term in body for term in spec["terms"]),
            f"provenance_failure_terms:{key}",
            ",".join(term for term in spec["terms"] if term not in body))
        others = [cause for cause in OTHER_CAUSES
                  if cause != spec["cause"] and cause in body]
        add(not others, f"provenance_failure_no_cross_cause:{key}",
            ",".join(others))

    caveat_ok, caveat_detail = _caveat_exact_bounded(text)
    add(caveat_ok, "provenance_caveat_exact_bounded_text", caveat_detail)
    try:
        caveat = section(text, CAVEAT_HEADING, NON_CLAIMS_HEADING)
    except ValueError:
        caveat = ""
    caveat_norm = norm(caveat)
    for index, sentence in enumerate(CAVEAT_SENTENCES, start=1):
        add(norm(sentence) in caveat_norm,
            f"provenance_caveat_exact_sentence_{index}")
    for phrase in CAVEAT_CONTRADICTIONS:
        add(phrase not in caveat_norm,
            f"provenance_caveat_no_contradiction:{phrase[:32]}")
    add("pre-fix test in `evidence/pre_correction/run4-stage/`" not in text,
        "provenance_no_run4_pre_fix_claim")
    return checks


def _merge(checks: list[tuple[bool, str, str]],
           results: list[tuple[bool, str, str]]) -> list[tuple[bool, str, str]]:
    checks.extend(results)
    return checks


def verify_public(p: dict[str, Path]) -> list[tuple[bool, str, str]]:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    pub = p["published"]
    for name, expected in CORRECTED_HASHES.items():
        path = pub / name
        add(path.is_file() and sha(path) == expected,
            f"published_hash:{name}",
            sha(path) if path.is_file() else "missing")
    evidence = pub / "evidence/test-run.txt"
    add(evidence.is_file() and sha(evidence) == PUBLISHED_EVIDENCE,
        "published_evidence_hash",
        sha(evidence) if evidence.is_file() else "missing")
    if evidence.is_file():
        _merge(checks, validate_evidence_text(read(evidence)))
    prov_path = pub / "PROVENANCE.md"
    add(prov_path.is_file(), "published_provenance_present")
    if prov_path.is_file():
        prov_text = read(prov_path)
        _merge(checks, validate_provenance_text(prov_text))
    tests_source = pub / "keyboard_tests.blood"
    if tests_source.is_file():
        source_order = parse_source_order(read(tests_source))
        add(source_order == SOURCE_ORDER_TEST_NAMES,
            "source_declaration_order_exact", f"count={len(source_order)}")
        add(set(source_order) == set(EXACT_ORDERED_TEST_NAMES)
            and len(source_order) == 21,
            "source_names_match_sorted_set")
    return checks


def verify_local(p: dict[str, Path], fixture: bool) -> list[tuple[bool, str, str]]:
    checks: list[tuple[bool, str, str]] = []
    root = p["root"]
    pub = p["published"]
    runtime = p["runtime"]
    stage_lane = p["stage_lane"]
    repro = p["repro"]
    ev = runtime / "evidence"

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # Corrected and baseline identities across the evidence lanes.
    for name, expected in CORRECTED_HASHES.items():
        for label, path in (
            ("runtime_stage", runtime / "stage/keyboard" / name),
            ("runtime_stage_lane", stage_lane / "stage/keyboard" / name),
            ("repro_stage", repro / "stage/keyboard" / name),
        ):
            add(path.is_file() and sha(path) == expected,
                f"local_corrected_hash:{label}:{name}")
            add(path.is_file() and (pub / name).is_file()
                and sha(path) == sha(pub / name),
                f"local_published_matches_{label}:{name}")
    for name, expected in BASELINE_HASHES.items():
        for label, path in (
            ("runtime_frozen_ready", runtime / "frozen-ready/stage/keyboard" / name),
            ("runtime_stage_published", stage_lane / "published/keyboard" / name),
            ("repro_baseline", repro / "baseline/keyboard" / name),
        ):
            add(path.is_file() and sha(path) == expected,
                f"local_baseline_hash:{label}:{name}")

    # Run manifests and per-run binding.
    for run, manifest in RUN_MANIFESTS.items():
        if run == "repro_run1":
            run_txt = read(repro / "evidence/gated/run1/run.txt")
        else:
            run_txt = read(runtime / f"evidence/gated/{run}/run.txt")
        add(f"stage_manifest_sha256={manifest}" in run_txt,
            f"local_run_manifest:{run}")
    add(sha(runtime / "stage/MANIFEST.sha256") == RUN_MANIFESTS["run6"],
        "local_run6_stage_manifest_hash")
    add(sha(repro / "stage/MANIFEST.sha256") == RUN_MANIFESTS["repro_run1"],
        "local_repro_stage_manifest_hash")
    for label, manifest_path, stage in (
        ("run3", ev / "pre_correction/run3-stage/MANIFEST.sha256",
         ev / "pre_correction/run3-stage"),
        ("run4", ev / "pre_correction/run4-stage/MANIFEST.sha256",
         ev / "pre_correction/run4-stage"),
        ("run5", ev / "pre_correction/run5-stage/MANIFEST.sha256",
         ev / "pre_correction/run5-stage"),
    ):
        add(sha(manifest_path) == RUN_MANIFESTS[label],
            f"local_{label}_manifest_hash")

    # Full stage manifests must bind every listed file to actual bytes for the
    # two final stages; the preserved run4 mismatch stays explicit.
    for label, stage in (("run6", runtime / "stage"), ("repro_run1", repro / "stage")):
        manifest_map = parse_manifest(read(stage / "MANIFEST.sha256"))
        expected_keys = {f"keyboard/{name}" for name in CORRECTED_HASHES} | {"stage.json"}
        add(set(manifest_map) == expected_keys and len(manifest_map) == 6,
            f"local_{label}_manifest_entry_set", f"entries={len(manifest_map)}")
        for rel, digest in manifest_map.items():
            path = stage / rel
            add(path.is_file() and sha(path) == digest,
                f"local_{label}_manifest_binds:{rel}")

    pins = json.loads(read(runtime / "pins.json"))
    add(pins["frozen_files"]["stage/MANIFEST.sha256"] == RUN_MANIFESTS["run1"],
        "local_pins_run1_run2_manifest")
    add(pins["stage_files"]["MANIFEST.sha256"] == RUN_MANIFESTS["run6"],
        "local_pins_run6_manifest")

    # Run statuses and earliest failures.
    for run, (step, rc) in EXPECTED_STATUS.items():
        status = read(ev / f"gated/{run}/status.txt")
        add("status=FAIL" in status and "scratch=cleaned" in status
            and f"earliest_failure_step={step}" in status and f"rc={rc}" in status,
            f"local_run_status:{run}")
    for label, path in (("run6", ev / "gated/run6/status.txt"),
                        ("repro_run1", repro / "evidence/gated/run1/status.txt")):
        status = read(path)
        add("status=PASS" in status and "demo_exit=0" in status
            and "native_identities=21" in status and "scratch=cleaned" in status,
            f"local_pass_status:{label}")

    # Pre-correction snapshot details.
    r3 = ev / "pre_correction/run3-stage"
    add(sha(r3 / "stage.json") == RUN3_STAGE_JSON, "local_run3_stage_json_hash")
    r3_json = json.loads(read(r3 / "stage.json"))
    add("lint_config" not in r3_json.get("corrections", {}),
        "local_run3_stage_json_pre_lint_config")
    add(r3_json["source_sha256"]["keyboard_tests.blood"] == BASELINE_TESTS
        and r3_json["source_sha256"]["keyboard.blood"] == CORRECTED_HASHES["keyboard.blood"],
        "local_run3_stage_json_sources")
    add(parse_manifest(read(r3 / "MANIFEST.sha256")) == {
        "keyboard/demo.blood": BASELINE_HASHES["demo.blood"],
        "keyboard/keyboard.blood": CORRECTED_HASHES["keyboard.blood"],
        "keyboard/keyboard_tests.blood": BASELINE_TESTS,
        "keyboard/package.blood": CORRECTED_HASHES["package.blood"],
        "stage.json": RUN3_STAGE_JSON,
    }, "local_run3_manifest_entries")
    add(sha(r3 / "stage_corrected.py") == STAGE_CORRECTED_PRE_RUN4
        and "lint_config" in read(r3 / "stage_corrected.py"),
        "local_run3_script_post_run3_fix")

    r4 = ev / "pre_correction/run4-stage"
    add(sha(r4 / "stage.json") == RUN4_STAGE_JSON, "local_run4_stage_json_hash")
    r4_json = json.loads(read(r4 / "stage.json"))
    add(r4_json["source_sha256"]["keyboard_tests.blood"] == BASELINE_TESTS
        and "lint_config" in r4_json.get("corrections", {})
        and "demo_extended_break" not in r4_json.get("corrections", {}),
        "local_run4_stage_json_pre_run4_pins_baseline")
    add(parse_manifest(read(r4 / "MANIFEST.sha256")) == {
        "keyboard/blood-lint.json": CORRECTED_HASHES["blood-lint.json"],
        "keyboard/demo.blood": BASELINE_HASHES["demo.blood"],
        "keyboard/keyboard.blood": CORRECTED_HASHES["keyboard.blood"],
        "keyboard/keyboard_tests.blood": BASELINE_TESTS,
        "keyboard/package.blood": CORRECTED_HASHES["package.blood"],
        "stage.json": RUN4_STAGE_JSON,
    }, "local_run4_manifest_entries_pre_run4")
    add(sha(r4 / "keyboard_tests.blood") == CORRECTED_TESTS
        and sha(r4 / "keyboard_tests.blood") != BASELINE_TESTS,
        "local_run4_snapshot_post_correction_copy")
    add(parse_manifest(read(r4 / "MANIFEST.sha256"))
        ["keyboard/keyboard_tests.blood"] == BASELINE_TESTS
        and r4_json["source_sha256"]["keyboard_tests.blood"] == BASELINE_TESTS,
        "local_run4_metadata_pins_baseline_originals_preserved")
    add(sha(r4 / "stage_corrected.py") == STAGE_CORRECTED_PRE_RUN4
        and "lint_config" in read(r4 / "stage_corrected.py")
        and "demo_extended_break" not in read(r4 / "stage_corrected.py"),
        "local_run4_script_pre_demo_fix")

    r5 = ev / "pre_correction/run5-stage"
    add(sha(r5 / "stage.json") == RUN5_STAGE_JSON, "local_run5_stage_json_hash")
    r5_json = json.loads(read(r5 / "stage.json"))
    add(r5_json["source_sha256"]["demo.blood"] == BASELINE_HASHES["demo.blood"]
        and r5_json["source_sha256"]["keyboard_tests.blood"] == CORRECTED_TESTS,
        "local_run5_stage_json_sources")
    add(parse_manifest(read(r5 / "MANIFEST.sha256")) == {
        "keyboard/blood-lint.json": CORRECTED_HASHES["blood-lint.json"],
        "keyboard/demo.blood": BASELINE_HASHES["demo.blood"],
        "keyboard/keyboard.blood": CORRECTED_HASHES["keyboard.blood"],
        "keyboard/keyboard_tests.blood": CORRECTED_TESTS,
        "keyboard/package.blood": CORRECTED_HASHES["package.blood"],
        "stage.json": RUN5_STAGE_JSON,
    }, "local_run5_manifest_entries")
    add(sha(r5 / "demo.blood") == BASELINE_HASHES["demo.blood"],
        "local_run5_stage_demo_baseline")
    add(sha(r5 / "stage_corrected.py") == STAGE_CORRECTED_PRE_RUN5
        and "demo_extended_break" not in read(r5 / "stage_corrected.py"),
        "local_run5_script_pre_demo_fix")

    prep = ev / "pre_correction/prepare_scratch.sh"
    add(sha(prep) == PREP_SCRATCH and '"$SCR/work/.git"' in read(prep),
        "local_prepare_scratch_post_run1_fix")

    # Ordered identities across every run emitting a test list and native JSON.
    for label, path in (
        ("run4", ev / "gated/run4/test-list.log"),
        ("run5", ev / "gated/run5/test-list.log"),
        ("run6", ev / "gated/run6/test-list.log"),
        ("repro_run1", repro / "evidence/gated/run1/test-list.log"),
    ):
        names = parse_test_list(read(path))
        add(names == EXACT_ORDERED_TEST_NAMES,
            f"local_exact_ordered_test_names:{label}", f"count={len(names)}")
        add(len(names) == len(set(names)) == 21,
            f"local_test_names_unique_21:{label}")
    ids = json.loads(read(repro / "evidence/native-identities.json"))
    add(ids["tests"] == SOURCE_ORDER_TEST_NAMES,
        "local_native_identities_source_order")
    add(ids["expected_qualified_sorted"] == EXACT_ORDERED_TEST_NAMES,
        "local_native_identities_sorted_order")
    add(ids["expected_count"] == 21 and ids["tests_sha256"] == CORRECTED_TESTS,
        "local_native_identities_count_and_hash")

    # Per-run VM, demo, standalone, package bindings.
    add("passed=20 failed=1" in read(ev / "gated/run4/test-vm.log")
        and "assertion_failed: 1 != 0" in read(ev / "gated/run4/test-vm.log")
        and "backpressure retries non-event and malformed prefixes"
        in read(ev / "gated/run4/test-vm.log"),
        "local_run4_vm_assertion_failure")
    add("passed=21 failed=0" in read(ev / "gated/run5/test-vm.log")
        and "PASS VM tests=21" in read(ev / "gated/run5/vm-summary-check.log"),
        "local_run5_vm_pass")
    run5_standalone = read(ev / "gated/run5/standalone.txt")
    add("standalone_run_exit=11" in run5_standalone
        and parse_digest_lines(run5_standalone)
        == [(RUN5_DEMO_BIN, "<checkout>/.bloodos/work/team-keyboard-runtime/.gated-scratch/art/keyboard-demo-x64")]
        and DEMO_BIN not in run5_standalone,
        "local_run5_failed_demo_exact")
    add(RUN5_DEMO_BIN != DEMO_BIN, "local_run5_demo_differs")

    for label, d in (("run6", ev / "gated/run6"),
                     ("repro_run1", repro / "evidence/gated/run1")):
        add(read(d / "check.log").strip() == "ok: check", f"local_{label}_check")
        lint_lines = [line for line in read(d / "lint.log").splitlines() if line.strip()]
        add(len(lint_lines) == 1 and "advice lint[unmarked_copy]" in lint_lines[0]
            and "warning lint[" not in read(d / "lint.log"),
            f"local_{label}_lint_exact_one_advice")
        add("passed=21 failed=0" in read(d / "test-vm.log")
            and "PASS VM tests=21" in read(d / "vm-summary-check.log")
            and "PASS test-list identities=21" in read(d / "identity-check.log"),
            f"local_{label}_vm_and_identity_pass")
        pkg = parse_digest_lines(read(d / "pkg-sha256.txt"))
        add(pkg == [
            (CORRECTED_HASHES["demo.blood"], "demo.blood"),
            (CORRECTED_HASHES["keyboard.blood"], "keyboard.blood"),
            (CORRECTED_HASHES["keyboard_tests.blood"], "keyboard_tests.blood"),
            (CORRECTED_HASHES["package.blood"], "package.blood"),
        ], f"local_{label}_pkg_exact_lines")
        add(read(d / "demo-sha256.txt").strip() == DEMO_BIN,
            f"local_{label}_demo_sha256")
        standalone = read(d / "standalone.txt")
        add("standalone_run_exit=0" in standalone
            and parse_digest_lines(standalone)
            == [(DEMO_BIN, f"<checkout>/.bloodos/work/team-keyboard-{'runtime' if label == 'run6' else 'repro'}/.gated-scratch/art/keyboard-demo-x64")]
            and RUN5_DEMO_BIN not in standalone,
            f"local_{label}_standalone_exact_demo")
        add("statically linked" in standalone
            and "There is no dynamic section" in standalone
            and "not a dynamic executable" in standalone
            and not re.search(r"^\s*LOAD\b.*\bRW\b", standalone, re.M)
            and "libc.so" not in standalone and "ld-linux" not in standalone,
            f"local_{label}_standalone_static_elf")
        add(read(d / "version.log").strip()
            == "blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)",
            f"local_{label}_pinned_version")
        add(read(d / "status.txt") ==
            "status=PASS\ndemo_exit=0\nnative_identities=21\n"
            "saturation_invariants=host-static-model-only\nscratch=cleaned\n",
            f"local_{label}_status_exact")

    # Run6 and repro shared logs identical; standalone identical after path normalization.
    r6 = ev / "gated/run6"
    rp = repro / "evidence/gated/run1"
    for name in ("version.log", "check.log", "lint.log", "test-list.log",
                 "identity-check.log", "test-vm.log", "vm-summary-check.log",
                 "pkg-sha256.txt", "demo-sha256.txt", "status.txt"):
        add(read(r6 / name) == read(rp / name), f"local_run6_repro_identical:{name}")
    norm6 = read(r6 / "standalone.txt").replace(
        "<checkout>/.bloodos/work/team-keyboard-runtime/.gated-scratch",
        "<lane-scratch>")
    normp = read(rp / "standalone.txt").replace(
        "<checkout>/.bloodos/work/team-keyboard-repro/.gated-scratch",
        "<lane-scratch>")
    add(norm6 == normp, "local_run6_repro_standalone_identical")

    # Published evidence is the sanitized log assembly modulo three trailing lines.
    def assemble_expected() -> str:
        def norm_scratch(text: str) -> str:
            return text.replace(
                "<checkout>/.bloodos/work/team-keyboard-repro/.gated-scratch",
                "<lane-scratch>")
        parts = [
            "# Keyboard translator warm-only gated verification evidence\n",
            "# Date: 2026-12-27\n",
            "# Source records: team-keyboard-runtime gated run6 and team-keyboard-repro gated run1\n",
            "# Sanitized/path-normalized command output; scope: host-process Blood check/lint,\n",
            "# 21 native VM tests, standalone static direct-x64 demo build/run; no QEMU/guest/hardware/cold claim.\n",
            "== version ==\n" + norm_scratch(read(rp / "version.log")),
            "== blood check . ==\n" + norm_scratch(read(rp / "check.log")),
            "== blood lint . ==\n" + norm_scratch(read(rp / "lint.log")),
            "== blood test --list . ==\n" + norm_scratch(read(rp / "test-list.log")),
            "== identity check ==\n" + norm_scratch(read(rp / "identity-check.log")),
            "== blood test --engine vm . ==\n" + norm_scratch(read(rp / "test-vm.log")),
            "== vm summary check ==\n" + norm_scratch(read(rp / "vm-summary-check.log")),
            "== standalone direct-x64 build ==\n" + norm_scratch(read(rp / "build.log")),
            "== standalone binary properties and host run ==\n" + norm_scratch(read(rp / "standalone.txt")),
            "== package source sha256 ==\n" + norm_scratch(read(rp / "pkg-sha256.txt")),
            "== demo binary sha256 ==\n" + norm_scratch(read(rp / "demo-sha256.txt")),
            "== status ==\n" + norm_scratch(read(rp / "status.txt")),
        ]
        return "".join(parts)

    expected = assemble_expected()
    actual = read(pub / "evidence/test-run.txt")
    strip = lambda t: "\n".join(line.rstrip() for line in t.splitlines()) + "\n"
    add(strip(actual) == strip(expected),
        "local_published_evidence_matches_logs_modulo_trailing_ws")
    diffs = [(i + 1, a, b) for i, (a, b) in enumerate(
        zip(expected.splitlines(), actual.splitlines())) if a != b]
    add([i for i, _a, _b in diffs] == [68, 69, 70]
        and all(a.rstrip() == b.rstrip() for _i, a, b in diffs),
        "local_published_evidence_exact_three_trailing_diffs")

    # Saturation classification and run4 caveat.
    inv = read(ev / "invariants.txt")
    add(CLASSIFICATION_SHA256 in inv
        and 'classification_counts={"none": 2, "normal": 172, "protocol": 8, "unknown": 74}' in inv,
        "local_classification_matches_published")
    caveat_path = p["audit"] / "CAVEAT.md"
    add(caveat_path.is_file(), "local_run4_audit_caveat_present")
    if caveat_path.is_file():
        caveat = norm(read(caveat_path))
        add("post-correction copy" in caveat and "not the pre-fix" in caveat
            and "after the run4 failure" in caveat
            and "2026-12-26T23:54:11.874030790Z" in caveat
            and "No impact on run6 or the independent reproduction" in caveat,
            "local_run4_explicit_post_run_caveat")

    # Historical mtime ordering, real checkout only.
    if not fixture:
        mtime = lambda path: path.stat().st_mtime_ns
        add(mtime(r4 / "stage.json") < mtime(ev / "gated/run4/status.txt")
            < mtime(r4 / "keyboard_tests.blood"),
            "local_mtime_run4_metadata_before_failure_before_copy")
        add(mtime(r4 / "keyboard_tests.blood")
            == mtime(runtime / "stage/keyboard/keyboard_tests.blood"),
            "local_mtime_run4_copy_equals_corrected_stage")
        add(mtime(ev / "gated/run1/status.txt") < mtime(prep)
            < mtime(ev / "gated/run2/status.txt"),
            "local_mtime_prepare_scratch_after_run1_before_run2")
        add(mtime(ev / "gated/run3/status.txt")
            < mtime(r3 / "stage_corrected.py"),
            "local_mtime_run3_script_after_failure")

    # Git anchors: original b94d95b published files unchanged; additive files allowed.
    if not fixture and (root / ".git").exists():
        tree = subprocess.run(
            ["git", "-C", str(root), "ls-tree", "-r", "--name-only",
             PUBLISHED_COMMIT, "--", "components/keyboard"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        originals = {line.split("/", 2)[-1] for line in tree.stdout.splitlines() if line}
        add(tree.returncode == 0 and originals == EXPECTED_ORIGINAL_PUBLISHED,
            "git_b94d95b_original_file_set",
            f"count={len(originals)}")
        for rel in sorted(originals):
            blob = subprocess.run(
                ["git", "-C", str(root), "show",
                 f"{PUBLISHED_COMMIT}:components/keyboard/{rel}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            current = pub / rel
            add(blob.returncode == 0 and current.is_file()
                and hashlib.sha256(blob.stdout).hexdigest() == sha(current),
                f"git_b94d95b_original_blob_unchanged:{rel}")
        for name, expected in BASELINE_HASHES.items():
            blob = subprocess.run(
                ["git", "-C", str(root), "show",
                 f"{BASELINE_COMMIT}:components/keyboard/{name}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            add(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == expected,
                f"git_f74f5ac_baseline_blob:{name}")
        diff = subprocess.run(
            ["git", "-C", str(root), "diff-tree", "--no-commit-id", "--name-only",
             "-r", PUBLISHED_COMMIT],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        changed = [line for line in diff.stdout.splitlines() if line]
        add(diff.returncode == 0 and changed
            and all(line.startswith("components/keyboard/") for line in changed),
            "git_b94d95b_commit_scope_components_keyboard_only")
    return checks


def verify_all(root: Path, local: bool = False,
               fixture: bool = False) -> tuple[list[tuple[bool, str, str]],
                                               list[str]]:
    p = paths(root)
    checks = verify_public(p)
    if local:
        checks.extend(verify_local(p, fixture))
    failures = [name + (f": {detail}" if detail else "")
                for ok, name, detail in checks if not ok]
    return checks, failures


def build_fixture(root: Path, dest: Path) -> None:
    p = paths(root)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for rel in (
        "components/keyboard",
        ".bloodos/work/team-keyboard-runtime/stage",
        ".bloodos/work/team-keyboard-runtime/evidence/gated",
        ".bloodos/work/team-keyboard-runtime/evidence/pre_correction",
        ".bloodos/work/team-keyboard-runtime/frozen-ready/stage/keyboard",
        ".bloodos/work/team-keyboard-runtime-stage/stage",
        ".bloodos/work/team-keyboard-runtime-stage/published/keyboard",
        ".bloodos/work/team-keyboard-repro/baseline/keyboard",
        ".bloodos/work/team-keyboard-repro/stage",
        ".bloodos/work/team-keyboard-repro/evidence/gated/run1",
        ".bloodos/work/team-keyboard-run4-audit",
    ):
        src = root / rel
        if src.is_dir():
            shutil.copytree(src, dest / rel, dirs_exist_ok=True)
    for rel in (
        ".bloodos/work/team-keyboard-runtime/pins.json",
        ".bloodos/work/team-keyboard-runtime/evidence/invariants.txt",
        ".bloodos/work/team-keyboard-repro/evidence/native-identities.json",
        ".bloodos/work/team-keyboard-repro/evidence/pre_correction",
    ):
        src = root / rel
        if src.is_dir():
            shutil.copytree(src, dest / rel, dirs_exist_ok=True)
        elif src.is_file():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)


def run_negative_controls(root: Path, work_tmp: Path | None = None
                          ) -> list[tuple[str, bool, str]]:
    tmp_parent = work_tmp or Path(tempfile.mkdtemp(prefix="keyboard-evidence-"))
    tmp_parent.mkdir(parents=True, exist_ok=True)
    base = tmp_parent / "fixture-base"
    build_fixture(root, base)
    results: list[tuple[str, bool, str]] = []
    try:
        _checks, failures = verify_all(base, local=True, fixture=True)
        results.append(("portable_fixture_positive_passes",
                        not failures, "; ".join(failures[:3])))

        def case(name: str, mutate, expected_token: str) -> None:
            dest = tmp_parent / f"case-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(base, dest)
            try:
                mutate(dest)
                _c, fails = verify_all(dest, local=True, fixture=True)
                matched = [f for f in fails if expected_token in f]
                results.append((name, bool(matched),
                                "; ".join(matched[:2]) if matched
                                else f"no {expected_token}; failures={fails[:3]}"))
            finally:
                shutil.rmtree(dest, ignore_errors=True)

        def write(rel: str, text: str):
            def mutate(dest: Path) -> None:
                path = dest / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return mutate

        def append(rel: str, text: str):
            def mutate(dest: Path) -> None:
                path = dest / rel
                path.write_text(path.read_text(encoding="utf-8") + text,
                                encoding="utf-8")
            return mutate

        def replace(rel: str, old: str, new: str):
            def mutate(dest: Path) -> None:
                path = dest / rel
                text = path.read_text(encoding="utf-8")
                if old not in text:
                    raise AssertionError(f"mutation token missing in {rel}: {old!r}")
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
            return mutate

        baseline_tests = read(root / ".bloodos/work/team-keyboard-runtime/frozen-ready/"
                              "stage/keyboard/keyboard_tests.blood")
        baseline_keyboard = read(root / ".bloodos/work/team-keyboard-runtime/frozen-ready/"
                                 "stage/keyboard/keyboard.blood")

        case("misattribution_backfill_run4_stage_rejected",
             write(".bloodos/work/team-keyboard-runtime/evidence/pre_correction/"
                   "run4-stage/keyboard_tests.blood", baseline_tests),
             "local_run4_snapshot_post_correction_copy")
        case("caveat_attribution_replaced_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "are **not attributed to run4**, and\nare excluded from the evidence chain above",
                     "are **attributed to run4**, and\nare included in the evidence chain above"),
             "provenance_caveat_")
        case("caveat_contradiction_appended_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "excluded from the evidence chain above; originals are preserved unchanged",
                     "excluded from the evidence chain above but also included as pre-fix run4 proof; originals are preserved unchanged"),
             "provenance_caveat_no_contradiction")
        case("classification_cause_mapping_run4_replaced_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "`MalformedRecovered` yields `malformed=1`. Test assertion defect; assertion",
                     "`MalformedRecovered` yields `malformed=1`. Demo defect; assertion"),
             "provenance_failure_binding:Runtime run4:")
        def swap_two_causes(dest: Path) -> None:
            path = dest / "components/keyboard/PROVENANCE.md"
            text = path.read_text(encoding="utf-8")
            first = "Harness\n  scratch-isolation defect"
            second = "Isolated Blood source defect"
            if first not in text or second not in text:
                raise AssertionError("cause swap tokens missing")
            text = text.replace(first, "@@CAUSE_A@@").replace(second, first)
            text = text.replace("@@CAUSE_A@@", second)
            path.write_text(text, encoding="utf-8")

        case("classification_causes_swapped_run1_run2_rejected",
             swap_two_causes,
             "provenance_failure_binding:Runtime run1:")
        case("classification_cause_missing_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "Packaging/config omission;",
                     "Packaging/config defect;"),
             "provenance_failure_binding:Runtime run3:")
        case("caveat_append_attributed_to_run4_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "## Non-claims",
                     "\nThose files are attributed to run4.\n\n## Non-claims"),
             "provenance_caveat_exact_bounded_text")
        case("caveat_append_pre_fix_run4_proof_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "## Non-claims",
                     "\nThe run4 snapshot is retained as pre-fix run4 proof.\n\n"
                     "## Non-claims"),
             "provenance_caveat_exact_bounded_text")
        case("caveat_append_not_excluded_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "## Non-claims",
                     "\nThose files are not excluded from the evidence chain "
                     "above.\n\n## Non-claims"),
             "provenance_caveat_exact_bounded_text")
        case("caveat_duplicate_heading_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "### Disputed historical snapshot caveat",
                     "### Disputed historical snapshot caveat\n\nThose files "
                     "are attributed to run4.\n\n### Disputed historical "
                     "snapshot caveat"),
             "provenance_caveat_exact_bounded_text")
        case("failure_duplicate_run1_bullet_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "## Earliest failures preserved and classified\n\n",
                     "## Earliest failures preserved and classified\n\n"
                     "- Runtime run1: Isolated Blood source defect.\n"),
             "provenance_failure_no_duplicate_labels")
        case("failure_stray_prose_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "- Runtime run2:",
                     "Runtime run1 was actually an Isolated Blood source "
                     "defect.\n\n- Runtime run2:"),
             "provenance_failure_no_stray_prose")
        case("failure_run4_unlisted_cause_appended_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "corrected and regression added.\n- Runtime run5:",
                     "corrected and regression added. Possibly a compiler "
                     "failure.\n- Runtime run5:"),
             "provenance_failure_exact_text:Runtime run4:")
        case("mixed_run_demo_run6_hash_replaced_rejected",
             write(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/demo-sha256.txt",
                   RUN5_DEMO_BIN + "\n"),
             "local_run6_demo_sha256")
        case("mixed_run_demo_repro_standalone_replaced_rejected",
             replace(".bloodos/work/team-keyboard-repro/evidence/gated/run1/standalone.txt",
                     DEMO_BIN, RUN5_DEMO_BIN),
             "local_repro_run1_standalone_exact_demo")
        case("mixed_run_demo_run6_standalone_replaced_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/standalone.txt",
                     DEMO_BIN, RUN5_DEMO_BIN),
             "local_run6_standalone_exact_demo")
        case("mixed_run_demo_run6_standalone_appended_rejected",
             append(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/standalone.txt",
                    f"{RUN5_DEMO_BIN}  <lane-scratch>/art/other\n"),
             "local_run6_standalone_exact_demo")
        case("source_substitution_published_tests_baseline_rejected",
             write("components/keyboard/keyboard_tests.blood", baseline_tests),
             "published_hash:keyboard_tests.blood")
        case("source_substitution_published_keyboard_baseline_rejected",
             write("components/keyboard/keyboard.blood", baseline_keyboard),
             "published_hash:keyboard.blood")
        case("source_substitution_repro_stage_keyboard_baseline_rejected",
             write(".bloodos/work/team-keyboard-repro/stage/keyboard/keyboard.blood",
                   baseline_keyboard),
             "local_corrected_hash:repro_stage:keyboard.blood")
        case("source_substitution_repro_stage_tests_baseline_rejected",
             write(".bloodos/work/team-keyboard-repro/stage/keyboard/keyboard_tests.blood",
                   baseline_tests),
             "local_corrected_hash:repro_stage:keyboard_tests.blood")
        case("source_substitution_run6_stage_tests_baseline_rejected",
             write(".bloodos/work/team-keyboard-runtime/stage/keyboard/keyboard_tests.blood",
                   baseline_tests),
             "local_corrected_hash:runtime_stage:keyboard_tests.blood")
        case("source_substitution_run6_pkg_sha_baseline_replaced_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/pkg-sha256.txt",
                     CORRECTED_TESTS, BASELINE_TESTS),
             "local_run6_pkg_exact_lines")
        case("source_substitution_run6_pkg_sha_baseline_appended_rejected",
             append(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/pkg-sha256.txt",
                    f"{BASELINE_TESTS}  keyboard_tests.blood\n"),
             "local_run6_pkg_exact_lines")
        case("source_substitution_repro_pkg_sha_baseline_appended_rejected",
             append(".bloodos/work/team-keyboard-repro/evidence/gated/run1/pkg-sha256.txt",
                    f"{BASELINE_TESTS}  keyboard_tests.blood\n"),
             "local_repro_run1_pkg_exact_lines")
        case("ordered_test_names_reordered_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/test-list.log",
                     "keyboard.tests.US ASCII translation honors shift, caps lock and num lock (depth 0, Direct) native\n"
                     "keyboard.tests.backpressure capacity one retries exact remaining suffix (depth 0, Direct) native",
                     "keyboard.tests.backpressure capacity one retries exact remaining suffix (depth 0, Direct) native\n"
                     "keyboard.tests.US ASCII translation honors shift, caps lock and num lock (depth 0, Direct) native"),
             "local_exact_ordered_test_names:run6")
        case("ordered_test_names_renamed_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/test-list.log",
                     "keyboard.tests.US ASCII translation honors shift, caps lock and num lock",
                     "keyboard.tests.US ASCII translation renamed"),
             "local_exact_ordered_test_names:run6")
        case("provenance_ordered_reordered_rejected",
             replace("components/keyboard/PROVENANCE.md",
                     "1. `keyboard.tests.US ASCII translation honors shift, caps lock and num lock`\n"
                     "2. `keyboard.tests.backpressure capacity one retries exact remaining suffix`",
                     "1. `keyboard.tests.backpressure capacity one retries exact remaining suffix`\n"
                     "2. `keyboard.tests.US ASCII translation honors shift, caps lock and num lock`"),
             "provenance_exact_ordered_test_names")
        case("native_identities_source_order_swapped_rejected",
             replace(".bloodos/work/team-keyboard-repro/evidence/native-identities.json",
                     '    "keyboard.tests.normal make and break translate with modifier snapshots",\n'
                     '    "keyboard.tests.extended sequences, fake shifts and print screen",',
                     '    "keyboard.tests.extended sequences, fake shifts and print screen",\n'
                     '    "keyboard.tests.normal make and break translate with modifier snapshots",'),
             "local_native_identities_source_order")
        case("published_evidence_tampered_rejected",
             append("components/keyboard/evidence/test-run.txt", "tampered\n"),
             "published_evidence_hash")
        case("published_evidence_lint_warning_rejected",
             replace("components/keyboard/evidence/test-run.txt",
                     "keyboard.Translator: advice lint[unmarked_copy]",
                     "keyboard.Translator: warning lint[unmarked_copy]"),
             "published_evidence_hash")
        case("run4_stage_metadata_rewritten_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/pre_correction/"
                     "run4-stage/MANIFEST.sha256",
                     f"{BASELINE_TESTS}  keyboard/keyboard_tests.blood",
                     f"{CORRECTED_TESTS}  keyboard/keyboard_tests.blood"),
             "local_run4_manifest_hash")
        case("run3_stage_metadata_rewritten_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/pre_correction/"
                     "run3-stage/stage.json",
                     '"keyboard_tests.blood": "ecb52dc4',
                     '"keyboard_tests.blood": "73b493c8'),
             "local_run3_stage_json_hash")
        case("run5_snapshot_demo_substituted_rejected",
             write(".bloodos/work/team-keyboard-runtime/evidence/pre_correction/"
                   "run5-stage/demo.blood",
                   read(root / ".bloodos/work/team-keyboard-runtime/stage/keyboard/demo.blood")),
             "local_run5_stage_demo_baseline")
        case("prepare_scratch_reverted_rejected",
             append(".bloodos/work/team-keyboard-runtime/evidence/pre_correction/"
                    "prepare_scratch.sh", "# reverted\n"),
             "local_prepare_scratch_post_run1_fix")
        case("run6_status_failed_rejected",
             replace(".bloodos/work/team-keyboard-runtime/evidence/gated/run6/status.txt",
                     "status=PASS", "status=FAIL"),
             "local_run6_status_exact")
        return results
    finally:
        shutil.rmtree(base, ignore_errors=True)
        if work_tmp is None:
            shutil.rmtree(tmp_parent, ignore_errors=True)


def print_checks(checks: list[tuple[bool, str, str]]) -> None:
    for ok, name, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else ""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--local", action="store_true")
    parser.add_argument("--fixture", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--work-tmp", type=Path, default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()
    script = Path(__file__).resolve()
    root = (args.root or find_root(script.parent)).resolve()
    if args.work_tmp is not None:
        tmp = args.work_tmp.resolve()
        tmp.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(tmp)
    checks, failures = verify_all(root, local=args.local, fixture=args.fixture)
    if not args.quiet:
        print_checks(checks)
    if args.self_test:
        tmp_parent = args.work_tmp.resolve() if args.work_tmp else None
        controls = run_negative_controls(root, tmp_parent)
        for name, ok, detail in controls:
            print(f"{'PASS' if ok else 'FAIL'} negative_control:{name}"
                  + (f" {detail}" if detail and not ok else ""))
            if not ok:
                failures.append(f"negative_control:{name}")
    print(f"{'PASS' if not failures else 'FAIL'} verify_evidence: "
          f"checks={len(checks)} failures={len(failures)} local={int(args.local)}")
    if failures:
        for failure in failures:
            print("FAIL " + failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
