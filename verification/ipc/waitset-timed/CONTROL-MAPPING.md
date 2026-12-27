# Control mapping — 73 binding-review controls to waitset-timed package controls

Date: 2026-12-27. Source baseline: independent binding-review
`evidence/negative_controls.txt` (73 controls, SHA-256
`ac83da9aace16a7e6af56928f7cde04c5ef33eaac795b71f20860cfa793730f4`).
Mapping is static documentation; every original control is accounted for below.

Package permanent controls were 49 in the now-retired Python
`scripts/negative_controls.py` (`evidence/negative_controls.txt`): 15 original
contract/privacy/stage cases, 6 accepted run2/manifest baselines, and 28
gate/demo/native mutation controls. Retired unit tests (`tests/test_ready.py`)
exercised the same contract functions and regressions. Repro-contract behavior
is a frozen reproduction-lane snapshot, not shipped by this package; the
package historically shipped the strengthened corrected contract and
log-acceptance/rejection behavior verified by the audit mapping and package
controls. On 2026-12-27 those Python controls/tests were removed; active shell
`scripts/gate_contract.sh` retains gated log-contract validation only (reduced
coverage). This table is preserved as historical mapping evidence.

| # | Original binding control | Package mapping | Status |
|---|---|---|---|
| 1 | `baseline_repro_run2_check_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 2 | `baseline_repro_run2_check_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_check`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 3 | `baseline_repro_run2_lint_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 4 | `baseline_repro_run2_lint_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_lint`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 5 | `baseline_repro_run2_test-list_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 6 | `baseline_repro_run2_test-list_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_test-list`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 7 | `baseline_repro_run2_test-vm_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 8 | `baseline_repro_run2_test-vm_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_test-vm`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 9 | `baseline_repro_run2_binary_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 10 | `baseline_repro_run2_binary_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_binary`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 11 | `baseline_repro_run2_pkg-sha256_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 12 | `baseline_repro_run2_pkg-sha256_corrected_accepted` | `scripts/gate_contract.py` (`repro_run2_pkg-sha256`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 13 | `baseline_runtime_run2_check_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 14 | `baseline_runtime_run2_check_corrected_accepted` | `scripts/gate_contract.py` (`runtime_run2_check`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 15 | `baseline_runtime_run2_lint_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 16 | `baseline_runtime_run2_lint_corrected_accepted` | `scripts/gate_contract.py` (`runtime_run2_lint`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 17 | `baseline_runtime_run2_test-list_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 18 | `baseline_runtime_run2_test-list_corrected_accepted` | `scripts/gate_contract.py` (`runtime_run2_test-list`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 19 | `baseline_runtime_run2_test-vm_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 20 | `baseline_runtime_run2_test-vm_corrected_accepted` | `scripts/gate_contract.py` (`runtime_run2_test-vm`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 21 | `baseline_runtime_run2_binary_repro_accepted` | binding review reproduction-contract snapshot; not shipped by this package (package ships strengthened corrected contract); equivalent source log acceptance checked by `gate_contract.py` in audit mapping `compare_73` | mapped (repro contract not applicable; corrected log verified) |
| 22 | `baseline_runtime_run2_binary_corrected_accepted` | `scripts/gate_contract.py` (`runtime_run2_binary`) accepts log; permanent package baseline equivalents in `scripts/negative_controls.py` and unit tests | mapped/accepted |
| 23 | `repro_mutated_demo_sha256_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_mutated_demo_sha256_rejected` | mapped (repro snapshot behavior; package rejects) |
| 24 | `corrected_mutated_demo_sha256_expected_reject` | `scripts/negative_controls.py::gate_mutated_demo_sha256_rejected` (rejects) | tested/rejected |
| 25 | `repro_mutated_demo_basename_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_mutated_demo_basename_rejected` | mapped (repro snapshot behavior; package rejects) |
| 26 | `corrected_mutated_demo_basename_expected_reject` | `scripts/negative_controls.py::gate_mutated_demo_basename_rejected` (rejects) | tested/rejected |
| 27 | `repro_interp_program_header_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_interp_program_header_rejected` | mapped (repro snapshot behavior; package rejects) |
| 28 | `corrected_interp_program_header_expected_reject` | `scripts/negative_controls.py::gate_interp_program_header_rejected` (rejects) | tested/rejected |
| 29 | `repro_mutated_test_depth_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_mutated_test_depth_rejected` | mapped (repro snapshot behavior; package rejects) |
| 30 | `corrected_mutated_test_depth_expected_reject` | `scripts/negative_controls.py::gate_mutated_test_depth_rejected` (rejects) | tested/rejected |
| 31 | `repro_duplicate_test_summary_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_duplicate_test_summary_rejected` | mapped (repro snapshot behavior; package rejects) |
| 32 | `corrected_duplicate_test_summary_expected_reject` | `scripts/negative_controls.py::gate_duplicate_test_summary_rejected` (rejects) | tested/rejected |
| 33 | `repro_extra_query_v2_line_expected_accept` | binding review reproduction-contract snapshot accepts mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_extra_query_line_rejected` | mapped (repro snapshot behavior; package rejects) |
| 34 | `corrected_extra_query_v2_line_expected_reject` | `scripts/negative_controls.py::gate_extra_query_line_rejected` (rejects) | tested/rejected |
| 35 | `repro_missing_native_test_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_missing_native_test_rejected` | mapped (repro snapshot behavior; package rejects) |
| 36 | `corrected_missing_native_test_expected_reject` | `scripts/negative_controls.py::gate_missing_native_test_rejected` (rejects) | tested/rejected |
| 37 | `repro_duplicate_native_test_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_duplicate_native_test_rejected` | mapped (repro snapshot behavior; package rejects) |
| 38 | `corrected_duplicate_native_test_expected_reject` | `scripts/negative_controls.py::gate_duplicate_native_test_rejected` (rejects) | tested/rejected |
| 39 | `repro_extra_native_test_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_extra_native_test_rejected` | mapped (repro snapshot behavior; package rejects) |
| 40 | `corrected_extra_native_test_expected_reject` | `scripts/negative_controls.py::gate_extra_native_test_rejected` (rejects) | tested/rejected |
| 41 | `repro_next_order_in_test_list_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_next_order_test_list_rejected` | mapped (repro snapshot behavior; package rejects) |
| 42 | `corrected_next_order_in_test_list_expected_reject` | `scripts/negative_controls.py::gate_next_order_test_list_rejected` (rejects) | tested/rejected |
| 43 | `repro_cache_fallback_test_list_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_cache_fallback_test_list_rejected` | mapped (repro snapshot behavior; package rejects) |
| 44 | `corrected_cache_fallback_test_list_expected_reject` | `scripts/negative_controls.py::gate_cache_fallback_test_list_rejected` (rejects) | tested/rejected |
| 45 | `repro_writable_load_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_wide_writable_load_rejected` | mapped (repro snapshot behavior; package rejects) |
| 46 | `corrected_writable_load_expected_reject` | `scripts/negative_controls.py::gate_wide_writable_load_rejected` (rejects) | tested/rejected |
| 47 | `repro_wrapped_writable_load_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_writable_load_rejected` | mapped (repro snapshot behavior; package rejects) |
| 48 | `corrected_wrapped_writable_load_expected_reject` | `scripts/negative_controls.py::gate_writable_load_rejected` (rejects) | tested/rejected |
| 49 | `repro_dynamic_section_present_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_dynamic_section_missing_rejected` | mapped (repro snapshot behavior; package rejects) |
| 50 | `corrected_dynamic_section_present_expected_reject` | `scripts/negative_controls.py::gate_dynamic_section_missing_rejected` (rejects) | tested/rejected |
| 51 | `repro_lint_zero_findings_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_lint_zero_findings_rejected` | mapped (repro snapshot behavior; package rejects) |
| 52 | `corrected_lint_zero_findings_expected_reject` | `scripts/negative_controls.py::gate_lint_zero_findings_rejected` (rejects) | tested/rejected |
| 53 | `repro_lint_extra_finding_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_lint_extra_finding_rejected` | mapped (repro snapshot behavior; package rejects) |
| 54 | `corrected_lint_extra_finding_expected_reject` | `scripts/negative_controls.py::gate_lint_extra_finding_rejected` (rejects) | tested/rejected |
| 55 | `repro_lint_cache_fallback_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_lint_cache_fallback_rejected` | mapped (repro snapshot behavior; package rejects) |
| 56 | `corrected_lint_cache_fallback_expected_reject` | `scripts/negative_controls.py::gate_lint_cache_fallback_rejected` (rejects) | tested/rejected |
| 57 | `repro_check_extra_line_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_check_extra_line_rejected` | mapped (repro snapshot behavior; package rejects) |
| 58 | `corrected_check_extra_line_expected_reject` | `scripts/negative_controls.py::gate_check_extra_line_rejected` (rejects) | tested/rejected |
| 59 | `repro_test_vm_extra_line_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_test_vm_extra_line_rejected` | mapped (repro snapshot behavior; package rejects) |
| 60 | `corrected_test_vm_extra_line_expected_reject` | `scripts/negative_controls.py::gate_test_vm_extra_line_rejected` (rejects) | tested/rejected |
| 61 | `repro_pkg_missing_file_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_pkg_missing_file_rejected` | mapped (repro snapshot behavior; package rejects) |
| 62 | `corrected_pkg_missing_file_expected_reject` | `scripts/negative_controls.py::gate_pkg_missing_file_rejected` (rejects) | tested/rejected |
| 63 | `repro_pkg_failed_file_expected_reject` | binding review reproduction-contract snapshot rejects mutation (not shipped); package strengthened contract rejects via `scripts/negative_controls.py::gate_pkg_failed_file_rejected` | mapped (repro snapshot behavior; package rejects) |
| 64 | `corrected_pkg_failed_file_expected_reject` | `scripts/negative_controls.py::gate_pkg_failed_file_rejected` (rejects) | tested/rejected |
| 65 | `demo_catch_baseline_accepted` | `scripts/check_contract.py` corrected audit PASS (`contract_corrected`, `test_corrected_contract_and_test_identities`) | mapped/accepted |
| 66 | `demo_catch_missing_deadline_overflow_rejected` | `scripts/negative_controls.py::demo_main_missing_catch_variant_rejected` | tested/rejected |
| 67 | `demo_catch_wildcard_rejected` | `scripts/negative_controls.py::demo_main_wildcard_catch_rejected` | tested/rejected |
| 68 | `demo_catch_duplicate_variant_rejected` | `scripts/negative_controls.py::demo_main_duplicate_catch_variant_rejected` | tested/rejected |
| 69 | `demo_main_missing_try_run_rejected` | `scripts/negative_controls.py::demo_main_missing_try_run_rejected` | tested/rejected |
| 70 | `native_test_baseline_accepted` | `scripts/check_contract.py` corrected audit PASS (`contract_corrected`, `test_corrected_contract_and_test_identities`) | mapped/accepted |
| 71 | `native_test_missing_rejected` | `scripts/negative_controls.py::missing_native_test_rejected` | tested/rejected |
| 72 | `native_test_duplicate_rejected` | `scripts/negative_controls.py::duplicate_native_test_rejected` | tested/rejected |
| 73 | `native_test_renamed_rejected` | `scripts/negative_controls.py::native_test_renamed_rejected` | tested/rejected |
