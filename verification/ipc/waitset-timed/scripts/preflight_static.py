#!/usr/bin/env python3
"""Read-only static preflight for the isolated timed-waitset runtime lane.

Verifies pins, stage bytes, identities, contract, and cancellation invariants
without writing evidence or running the Blood compiler. Host-static only.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_contract as cc  # noqa: E402
import check_identities as ci  # noqa: E402
import check_invariants as inv  # noqa: E402
import make_pins  # noqa: E402
import stage as stage_script  # noqa: E402
import timed_common as tc  # noqa: E402


def main() -> int:
    errors: list[str] = []
    pins = make_pins.build_pins()
    pins_text = pins_text_file = tc.PINS.read_text(encoding="utf-8")
    if pins_text_file != __import__("json").dumps(pins, indent=2, sort_keys=True) + "\n":
        errors.append("pins_drift")
    if tc.SCRATCH_PREFIX in pins_text:
        errors.append("pins_host_path")
    info = stage_script.verify()
    if len(info.get("files", {})) != 8 or len(list(tc.STAGE.iterdir())) != 10:
        errors.append("stage_shape")
    ident_errors, ident_details = ci.audit_corrected()
    errors.extend(ident_errors)
    if ident_details.get("local_test_identity_count") != 8:
        errors.append("local_test_identity_count")
    contract = cc.audit("corrected")
    if contract.get("errors"):
        errors.append("contract:" + ";".join(str(e) for e in contract["errors"][:3]))
    if contract.get("details", {}).get("native_tests") != cc.EXPECTED_TESTS:
        errors.append("native_test_identities")
    invariants = inv.run_checks()
    if not invariants.get("ok"):
        errors.append("invariants:" + ",".join(invariants.get("failed", [])))
    for name in ("waitset_deadlines.blood", "waitset_deadlines_tests.blood",
                 "demo.blood", "package.blood"):
        path = tc.STAGE / name
        if path.is_file() and "next_order" in path.read_text(encoding="utf-8"):
            errors.append(f"private_next_order_in_stage:{name}")
    if errors:
        print("STATIC_PREFLIGHT_FAIL " + " ".join(errors))
        return 1
    print(
        "STATIC_PREFLIGHT_PASS pins={} stage_files={} stage_entries={} "
        "local_tests={} published_tests={} invariants={}/{} "
        "next_order_stage_absent=true".format(
            len(pins["reviewed_source_pins"]),
            len(info["files"]),
            len(list(tc.STAGE.iterdir())),
            ident_details["local_test_identity_count"],
            ident_details["published_test_identity_count"],
            invariants["checks_run"],
            invariants["checks_run"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
