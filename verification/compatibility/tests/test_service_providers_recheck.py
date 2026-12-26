#!/usr/bin/env python3
"""Independent recheck tests for compatibility/service-providers/.

Run: python3 -B -m unittest discover -s verification/compatibility/tests -v
Read-only; does not execute package code.
"""
from __future__ import annotations

import ast
import collections
import gzip
import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[3]
COMPAT = ROOT / "compatibility"
SP = COMPAT / "service-providers"
DIST = SP / "dist"
EVID = HERE.parent.parent / "service-providers-evidence"


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def rjson(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def rjsonl_gz(p: Path):
    with gzip.open(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def load_privacy_check():
    spec = importlib.util.spec_from_file_location(
        "compat_sp_privacy_check", HERE.parent.parent / "privacy_redaction_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ServiceProvidersRecheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_lock = rjson(DIST / "build.lock.json")
        cls.summary = rjson(DIST / "summary.json")
        cls.coverage = rjson(DIST / "coverage.json")
        cls.resolutions = rjson(DIST / "resolutions.json")
        cls.targets = {t["target_path"]: t for t in cls.resolutions["targets"]}
        cls.target_doc = rjson(SP / "targets.json")
        cls.providers = rjsonl_gz(DIST / "providers.jsonl.gz")
        cls.payload = rjsonl_gz(DIST / "payload_index.jsonl.gz")
        cls.payload_by = {(p["inventory_id"], p["path"]): p for p in cls.payload}
        cls.licenses = rjsonl_gz(DIST / "licenses.jsonl.gz")
        cls.base_files = rjsonl_gz(COMPAT / "dist" / "files.jsonl.gz")
        cls.base_by_key = {(f["inventory_id"], f["path"]): f for f in cls.base_files}
        cls.base_summary = rjson(COMPAT / "dist" / "summary.json")
        cls.base_services = rjsonl_gz(COMPAT / "dist" / "services.jsonl.gz")
        cls.base_services_by = {(s["inventory_id"], s["path"], s["kind"]): s for s in cls.base_services}

    def test_prior_verification_evidence_preserved(self):
        manifest = EVID / "prior-verification-hashes.sha256"
        self.assertTrue(manifest.is_file(), manifest)
        privacy = load_privacy_check()
        results = privacy.verify_manifest(ROOT, manifest, privacy.load_mapping())
        self.assertGreaterEqual(len(results), 20)
        failed = [(rel, reason) for rel, ok, reason in results if not ok]
        self.assertEqual([], failed)

    def test_etc_modules_reconciliation_and_unit_conditions(self):
        # actual baseline symlink record and resolved target
        rec = self.base_by_key[("systemd|259.9-0ubuntu0.1|amd64", "/etc/modules-load.d/modules.conf")]
        self.assertEqual(rec["type"], "symlink")
        self.assertEqual(rec["link_target"], "../modules")
        self.assertEqual(
            __import__("posixpath").normpath("/etc/modules-load.d/../modules"),
            "/etc/modules",
        )
        tdoc = next(t for t in self.target_doc["targets"] if t["target_path"] == "/etc/modules")
        self.assertEqual(tdoc["source_service_path"], "/etc/modules-load.d/modules.conf")
        self.assertEqual(tdoc["source_link_target"], "../modules")
        mod = self.targets["/etc/modules"]
        self.assertEqual(mod["kind"], "config_link")
        self.assertEqual(mod["status"], "conditional_site_local_unresolved")
        self.assertEqual(mod["referencing_services"][0]["resolved_target"], "/etc/modules")
        self.assertFalse(mod["proven_absent_from_archive"])
        self.assertFalse(mod["absence_evidence"]["path_proven_absent_from_archive"])
        self.assertFalse(mod["absence_evidence"]["selected_payload_has_path"])
        self.assertFalse(mod["absence_evidence"]["candidate_payloads_checked"][0]["has_target_path"])
        # target path absent in baseline and provider payloads; typo absent from docs/data
        self.assertFalse(any(f["path"] in ("/etc/modules", "/etc/missing_modules") for f in self.base_files))
        self.assertFalse(any(p["path"] in ("/etc/modules", "/etc/missing_modules") for p in self.payload))
        self.assertNotIn("/etc/missing_modules", json.dumps(self.resolutions))
        for p in [SP / "README.md", SP / "GAPS.md", SP / "targets.json", SP / "scripts" / "build_providers.py"]:
            self.assertNotIn("/etc/missing_modules", p.read_text())
        # unit conditions in baseline services records: modules-load gates directory, not /etc/modules
        unit = self.base_services_by[("systemd|259.9-0ubuntu0.1|amd64",
                                      "/usr/lib/systemd/system/systemd-modules-load.service",
                                      "systemd-unit")]
        sec = unit["sections"]["Unit"]
        self.assertEqual(sec["ConditionCapability"], ["CAP_SYS_MODULE"])
        self.assertIn("|/etc/modules-load.d", sec["ConditionDirectoryNotEmpty"])
        self.assertIn("|modules-load", sec["ConditionKernelCommandLine"])
        cond_values = [v for k, vals in sec.items() if k.startswith("Condition") for v in vals]
        self.assertFalse(any(v == "/etc/modules" or "missing_modules" in v for v in cond_values))
        self.assertEqual(unit["exec_start"], ["/usr/lib/systemd/systemd-modules-load"])
        # kmod.service alias raw record
        alias = self.base_by_key[("systemd|259.9-0ubuntu0.1|amd64", "/usr/lib/systemd/system/kmod.service")]
        self.assertEqual(alias["type"], "symlink")
        self.assertEqual(alias["link_target"], "systemd-modules-load.service")

    def test_six_executable_providers_resolved_from_payloads(self):
        expected = {
            "/bin/kill": ("procps|2:4.0.4-9ubuntu1|amd64", "/usr/bin/kill"),
            "/usr/bin/gjs": ("gjs|1.88.0-1|amd64", "/usr/bin/gjs-console"),
            "/usr/bin/gnome-extensions-app": ("gnome-shell-extension-prefs|50.1-0ubuntu1.5|amd64",
                                              "/usr/bin/gnome-extensions-app"),
            "/usr/sbin/agetty": ("util-linux|2.41.3-3ubuntu2.4|amd64", "/usr/sbin/agetty"),
            "/usr/bin/kmod": ("kmod|34.2-2ubuntu2|amd64", "/usr/bin/kmod"),
            "/usr/sbin/quotaon": ("quota|4.09-1build1|amd64", "/usr/sbin/quotaon"),
        }
        for target, (iid, rp) in expected.items():
            t = self.targets[target]
            self.assertEqual(t["status"], "resolved_provider_payload", target)
            self.assertEqual(t["provider_inventory_ids"], [iid], target)
            cand = t["candidate_providers"][0]
            self.assertTrue(cand["matched"], target)
            self.assertEqual(cand["resolved_payload_path"], rp, target)
            self.assertEqual(cand["resolved_payload_type"], "regular", target)
            payload_rec = self.payload_by[(iid, rp)]
            self.assertEqual(payload_rec["type"], "regular")
            self.assertTrue(int(payload_rec["mode"], 8) & 0o111, (target, payload_rec["mode"]))
            self.assertEqual(cand["resolved_payload_sha256"], payload_rec["sha256"], target)
            self.assertEqual(cand["matched_payload"]["sha256"], payload_rec["sha256"], target)
        # gjs indirect symlink
        gjs_link = self.payload_by[("gjs|1.88.0-1|amd64", "/usr/bin/gjs")]
        self.assertEqual(gjs_link["type"], "symlink")
        self.assertEqual(gjs_link["link_target"], "gjs-console")
        # kill baseline /bin symlink resolution step
        kill = self.targets["/bin/kill"]
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["path"], "/bin")
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["link_target"], "usr/bin")
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["source"], "baseline")
        # 7 provider packages; libkmod2 license-only, not a target provider
        ids = {p["inventory_id"] for p in self.providers}
        self.assertEqual(len(ids), 7)
        self.assertIn("libkmod2|34.2-2ubuntu2|amd64", ids)
        self.assertFalse(any("libkmod2" in t.get("provider_inventory_ids", []) for t in self.resolutions["targets"]))
        # providers are additional to baseline selection
        base_ids = {e["inventory_id"] for e in rjson(COMPAT / "selection.json")["packages"]}
        self.assertTrue(base_ids.isdisjoint(ids))

    def test_14_reference_coverage_and_conditions(self):
        base_refs = self.base_summary["counts"]["service_exec_references"]["unresolved_references"]
        self.assertEqual(len(base_refs), 14)
        base_set = {(r["service_inventory_id"], r["service_path"], r["exec_path"], r["service_kind"]) for r in base_refs}
        res_refs = []
        counts = {}
        for t in self.resolutions["targets"]:
            if t["kind"] != "exec":
                continue
            counts[t["target_path"]] = len(t["referencing_services"])
            for r in t["referencing_services"]:
                res_refs.append((r["service_inventory_id"], r["service_path"], r["exec_path"], r["service_kind"]))
                br = r["baseline_reference"]
                self.assertEqual(br["exec_path"], r["exec_path"])
                self.assertEqual(br["service_inventory_id"], r["service_inventory_id"])
                self.assertEqual(br["service_path"], r["service_path"])
                # conditions / failure prefix match baseline services record
                svc = self.base_services_by[(r["service_inventory_id"], r["service_path"], r["service_kind"])]
                if r["service_kind"] == "systemd-unit":
                    conds = {}
                    for sec in svc.get("sections", {}).values():
                        for k, vals in sec.items():
                            if k.startswith("Condition"):
                                conds[k] = list(vals)
                    self.assertEqual(r["conditions"], conds, r["service_path"])
                    res_flag = any(v.strip().startswith("-") for v in svc.get("exec_start", []))
                    self.assertEqual(r["failure_ignored_exec_prefix"], res_flag, r["service_path"])
                    self.assertIn(r["exec_path"], svc.get("exec_paths", []))
                self.assertEqual(r["sha256"], svc.get("sha256"))
        self.assertEqual(len(res_refs), 14)
        self.assertEqual(set(res_refs), base_set)
        self.assertEqual(counts, {
            "/bin/kill": 1, "/usr/bin/gjs": 4, "/usr/bin/gnome-extensions-app": 1,
            "/usr/sbin/agetty": 4, "/usr/bin/kmod": 1, "/usr/sbin/quotaon": 2,
            "/etc/rc.local": 1,
        })
        self.assertNotIn("/etc/modules", counts)
        rc = self.targets["/etc/rc.local"]
        self.assertEqual(rc["status"], "conditional_admin_created")
        self.assertEqual(rc["provider_inventory_ids"], [])
        self.assertEqual(rc["conditions"][0]["conditions"], {"ConditionFileIsExecutable": ["/etc/rc.local"]})
        self.assertEqual(rc["absence_evidence"]["inventory_binary_package_records_for_initscripts"], [])
        self.assertTrue(any(v["declares_initscripts"] for v in rc["absence_evidence"]["source_declarations"].values()))
        # summary counts
        c = self.summary["counts"]
        self.assertEqual(c["resolved_provider_payload"], 6)
        self.assertEqual(c["conditional_admin_created"], 1)
        self.assertEqual(c["conditional_site_local_unresolved"], 1)
        self.assertEqual(c["proven_absent_unresolved"], 0)
        self.assertEqual(c["unresolved_not_proven_absent"], 1)
        self.assertEqual(c["target_activation_contexts"], {
            "conditional_admin_created": 1, "conditional_provider_payload": 3,
            "conditional_site_local_unresolved": 1, "unconditional_provider_payload": 3,
        })

    def test_locks_payloads_licenses_and_no_execution(self):
        lock = rjson(DIST / "build.lock.json")
        for rel, ent in lock["outputs"].items():
            p = DIST / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(sha_file(p), ent["sha256"], rel)
            self.assertEqual(p.stat().st_size, ent["bytes"], rel)
        self.assertEqual(
            {str(p.relative_to(DIST)) for p in DIST.rglob("*") if p.is_file()},
            set(lock["outputs"]) | {"build.lock.json"},
        )
        self.assertFalse(lock["package_code_executed"])
        self.assertEqual(len(self.providers), 7)
        self.assertEqual(len(self.payload), 542)
        self.assertEqual(len(self.payload_by), 542)
        self.assertEqual(self.summary["counts"]["provider_payload_files"], 542)
        self.assertEqual(self.summary["counts"]["provider_deb_bytes"], 2277108)
        self.assertEqual(self.summary["counts"]["provider_payload_file_types"], {"regular": 508, "symlink": 34})
        self.assertEqual([g["id"] for g in self.coverage["gaps"]], [
            "E-GAP-CONTENTS-01", "E-GAP-ABSENCE-01", "E-GAP-PROVIDER-CLOSURE-01",
            "E-GAP-BEHAVIOR-01", "E-GAP-LICENSE-01",
        ])
        self.assertFalse(self.coverage["package_code_executed"])
        self.assertFalse(self.coverage["metrics"]["behavioral_tests_executed"])
        # licenses: 6 direct copyrights, kmod resolves to libkmod2
        self.assertEqual(len(self.licenses), 6)
        kmod = next(p for p in self.providers if p["package"] == "kmod")
        self.assertEqual(kmod["counts"]["license_files"], 0)
        self.assertEqual(kmod["counts"]["resolved_license_files"], 1)
        self.assertEqual(kmod["license_files"][0]["source_package"], "libkmod2")
        self.assertEqual(kmod["license_files"][0]["via_doc_symlink"], "/usr/share/doc/kmod")
        for l in self.licenses:
            stored = DIST / l["stored_path"]
            self.assertTrue(stored.is_file())
            self.assertEqual(stored.stat().st_size, l["bytes"])
            self.assertEqual(sha_file(stored), l["sha256"])
        common = {f["path"] for f in self.base_files if f["path"].startswith("/usr/share/common-licenses/")}
        refs = set()
        for l in self.licenses:
            txt = (DIST / l["stored_path"]).read_text(errors="replace")
            for m in re.finditer(r"/usr/share/common-licenses/[A-Za-z0-9._+-]+", txt):
                refs.add(m.group(0).rstrip(".,;:)]"))
        self.assertTrue(refs <= common, sorted(refs - common))
        # no code-execution imports / dpkg tool invocations in lane scripts; no pycache
        for name in ("fetch_providers.py", "build_providers.py"):
            src = (SP / "scripts" / name).read_text()
            tree = ast.parse(src)
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.assertNotIn(a.name.split(".")[0], {"subprocess", "pty", "multiprocessing"})
                if isinstance(n, ast.ImportFrom):
                    self.assertNotIn((n.module or "").split(".")[0], {"subprocess", "pty", "multiprocessing"})
            self.assertNotIn("extractall", src)
            self.assertNotIn("dpkg-deb", src)
            self.assertNotIn("dpkg-query", src)
        self.assertFalse(list(SP.rglob("__pycache__")))
        self.assertFalse(list(SP.rglob("*.pyc")))


if __name__ == "__main__":
    unittest.main()
