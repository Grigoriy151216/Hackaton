import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
os.environ.setdefault("SECURITY_QUEST_LOG_DIR", tempfile.mkdtemp(prefix="sq_logs_"))

import backup_validator as bv
import crypto_report as cr
import remediation as rm
import renga_client as rc
from fake_renga import ENCRYPTION_DECOY, ENCRYPTION_GUID, SECURITY_GUID, FakeProject, quest_project

TOP_SECRET = [100016, 100017, 100019, 100021]
VULNERABLE = [100016, 100017]


def quiet(func, *args, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        result = func(*args, **kwargs)
    return result, out.getvalue()


def report_of(project):
    return cr.build_report(rc.audit_project(project).objects)


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.report = self.tmp / "report.json"
        self.hash = self.tmp / "report.sha256"
        self._artifacts, bv.ARTIFACTS_DIR = bv.ARTIFACTS_DIR, self.tmp / "artifacts"

    def tearDown(self):
        bv.ARTIFACTS_DIR = self._artifacts
        self._tmp.cleanup()

    def verify(self):
        return quiet(cr.verify_integrity, self.report, self.hash)


class TestInventory(unittest.TestCase):
    def test_finds_top_secret_ignoring_duplicate_properties(self):
        result = rc.audit_project(quest_project())
        self.assertEqual(result.security_guid, SECURITY_GUID)
        self.assertEqual(result.encryption_guid, ENCRYPTION_GUID)
        self.assertEqual([o.id for o in result.top_secret], TOP_SECRET)

    def test_missing_property_does_not_crash(self):
        result = rc.audit_project(FakeProject([(1, "Стена", {})], registered=[]))
        self.assertEqual(result.top_secret, [])

    def test_no_project_open(self):
        class App:
            Project = None

            def HasProject(self):
                return False

        with self.assertRaises(rc.ProjectNotOpenError):
            rc.get_project(App())

    def test_empty_name_fallback(self):
        project = FakeProject([(42, "   ", {SECURITY_GUID: "Top_Secret"})])
        self.assertEqual(report_of(project)["top_secret"], [{"id": 42, "name": "Object_42"}])


class TestVulnerabilities(unittest.TestCase):
    def test_vulnerability_rules(self):
        for value in (None, "", "   ", "None", "none", " NONE ", "\t"):
            self.assertTrue(cr.is_vulnerable_encryption(value), repr(value))
        for value in ("AES-256", "aes-128", "Nonee", "N/A"):
            self.assertFalse(cr.is_vulnerable_encryption(value), repr(value))

    def test_report_matches_contract(self):
        report = report_of(quest_project())
        cr.validate_report_schema(report)
        self.assertEqual([e["id"] for e in report["top_secret"]], TOP_SECRET)
        self.assertEqual([e["id"] for e in report["vulnerable_objects"]], VULNERABLE)
        self.assertTrue(all(e["issue"] == "Missing Encryption" for e in report["vulnerable_objects"]))

    def test_absent_property_is_vulnerable(self):
        project = FakeProject([(7, "Стена", {SECURITY_GUID: "Top_Secret"})])
        self.assertEqual([e["id"] for e in report_of(project)["vulnerable_objects"]], [7])

    def test_schema_rejects_bad_reports(self):
        good = {"top_secret": [{"id": 1, "name": "a"}],
                "vulnerable_objects": [{"id": 1, "name": "a", "issue": "Missing Encryption"}]}
        cr.validate_report_schema(good)
        bad = [
            [],
            {"top_secret": []},
            {**good, "extra": 1},
            {**good, "top_secret": [{"id": "1", "name": "a"}]},
            {**good, "top_secret": [{"id": True, "name": "a"}]},
            {**good, "top_secret": [{"id": 1, "name": " "}]},
            {**good, "vulnerable_objects": [{"id": 1, "name": "a", "issue": "Other"}]},
            {**good, "vulnerable_objects": [{"id": 2, "name": "b", "issue": "Missing Encryption"}]},
            {**good, "top_secret": [{"id": 1, "name": "a"}, {"id": 1, "name": "a"}]},
        ]
        for case in bad:
            with self.assertRaises(cr.ReportValidationError, msg=repr(case)):
                cr.validate_report_schema(case)


class TestIntegrity(TempDirTest):
    REPORT = {"vulnerable_objects": [{"name": "Стена", "issue": "Missing Encryption", "id": 5}],
              "top_secret": [{"name": "Стена", "id": 5}]}

    def test_canonical_form(self):
        data = cr.canonical_bytes(self.REPORT)
        self.assertTrue(data.startswith(b'{"top_secret":[{"id":5,"name":"'))
        self.assertNotIn(b", ", data)
        self.assertNotIn(b"\xef\xbb\xbf", data)
        self.assertIn("Стена".encode("utf-8"), data)

    def test_hash_file_and_verification(self):
        digest = cr.save_report(self.REPORT, self.report, self.hash)
        self.assertRegex(self.hash.read_text(encoding="ascii"), r"^[0-9a-f]{64}$")
        self.assertEqual(digest, cr.sha256_hex(self.report.read_bytes()))
        ok, out = self.verify()
        self.assertTrue(ok)
        self.assertNotIn(cr.SECURITY_ALERT, out)

    def test_any_tampering_triggers_exact_alert(self):
        cr.save_report(self.REPORT, self.report, self.hash)
        original = self.report.read_bytes()
        tampered = {
            "changed id": original.replace(b'"id":5', b'"id":6'),
            "extra space": original.replace(b",", b", ", 1),
            "bom": b"\xef\xbb\xbf" + original,
            "broken json": original[:-1],
            "pretty printed": json.dumps(json.loads(original), ensure_ascii=False, indent=2).encode("utf-8"),
        }
        for label, payload in tampered.items():
            self.report.write_bytes(payload)
            ok, out = self.verify()
            self.assertFalse(ok, label)
            self.assertIn("[SECURITY ALERT] Отчет был скомпрометирован!", out, label)

    def test_missing_files_trigger_alert(self):
        ok, out = self.verify()
        self.assertFalse(ok)
        self.assertIn(cr.SECURITY_ALERT, out)


class TestRemediation(TempDirTest):
    def prepare(self, project):
        cr.save_report(report_of(project), self.report, self.hash)

    def fix(self, project, **kwargs):
        return quiet(rm.remediate, project, self.report, self.hash, backup=False, save=False, **kwargs)[0]

    def save_forged(self, obj_id):
        forged = {"top_secret": [{"id": obj_id, "name": "x"}],
                  "vulnerable_objects": [{"id": obj_id, "name": "x", "issue": "Missing Encryption"}]}
        cr.save_report(forged, self.report, self.hash)

    def test_fixes_only_vulnerable_objects_in_one_operation(self):
        project = quest_project()
        self.prepare(project)
        result = self.fix(project)
        self.assertEqual(result.code, rm.OK)
        self.assertEqual(sorted(result.changed), VULNERABLE)
        for obj_id in VULNERABLE:
            self.assertEqual(project.value(obj_id), "AES-256")
        self.assertEqual(project.value(100023), "None")
        self.assertIsNone(project.value(100016, ENCRYPTION_DECOY))
        self.assertEqual(len(project.operations), 1)
        self.assertTrue(project.operations[0].applied)

    def test_idempotent_second_run(self):
        project = quest_project()
        self.prepare(project)
        self.fix(project)
        second = self.fix(project)
        self.assertEqual(second.code, rm.OK)
        self.assertEqual(second.changed, [])
        self.assertEqual(sorted(second.skipped), VULNERABLE)
        self.assertEqual(len(project.operations), 1)

    def test_tampered_report_refused(self):
        project = quest_project()
        self.prepare(project)
        self.report.write_bytes(self.report.read_bytes().replace(b"100017", b"100023"))
        self.assertEqual(self.fix(project).code, rm.REFUSED)
        self.assertEqual(project.operations, [])
        self.assertEqual(project.value(100016), "None")

    def test_forged_report_with_valid_hash_refused(self):
        project = quest_project()
        self.save_forged(100023)
        self.assertEqual(self.fix(project).code, rm.REFUSED)
        self.assertEqual(project.operations, [])

    def test_unknown_id_refused(self):
        self.save_forged(999)
        self.assertEqual(self.fix(quest_project()).code, rm.REFUSED)

    def test_com_failure_rolls_back(self):
        project = quest_project()
        self.prepare(project)
        project.fail_on_set = True
        result = self.fix(project)
        self.assertEqual(result.code, rm.RENGA_ERROR)
        self.assertTrue(project.operations[0].rolled_back)
        self.assertFalse(project.operations[0].applied)
        self.assertEqual(project.value(100016), "None")
        self.assertIsNone(project.value(100017))

    def test_active_operation_blocks_changes(self):
        project = quest_project()
        self.prepare(project)
        project.operation_active = True
        self.assertEqual(self.fix(project).code, rm.RENGA_ERROR)

    def test_dry_run_changes_nothing(self):
        project = quest_project()
        self.prepare(project)
        self.assertEqual(self.fix(project, dry_run=True).code, rm.OK)
        self.assertEqual(project.operations, [])
        self.assertEqual(project.value(100016), "None")


class TestModelValidator(unittest.TestCase):
    def test_detects_new_object_and_manual_change(self):
        project = quest_project()
        baseline = bv.take_snapshot(project)
        project.add(100099, "Новая стена", {SECURITY_GUID: "Top_Secret"})
        project.obj(100019).props[SECURITY_GUID].value = "Public"
        issues = bv.compare_snapshots(baseline, bv.take_snapshot(project))
        self.assertTrue(any("Новый объект id=100099" in i for i in issues))
        self.assertTrue(any("id=100019 security_level" in i for i in issues))

    def test_remediation_change_is_allowed(self):
        project = quest_project()
        baseline = bv.take_snapshot(project)
        project.obj(100016).props[ENCRYPTION_GUID].value = "AES-256"
        current = bv.take_snapshot(project)
        self.assertEqual(bv.compare_snapshots(baseline, current, {100016}), [])
        self.assertEqual(len(bv.compare_snapshots(baseline, current)), 1)

    def test_report_vs_model(self):
        project = quest_project()
        report = report_of(project)
        self.assertEqual(bv.compare_report_with_model(report, bv.take_snapshot(project)), [])
        project.obj(100021).props[SECURITY_GUID].value = "Public"
        self.assertTrue(bv.compare_report_with_model(report, bv.take_snapshot(project)))


class TestLiveRenga(unittest.TestCase):
    def test_matches_answer_key(self):
        key_path = ROOT.parent / "detail" / "answer_key.json"
        if not key_path.is_file():
            self.skipTest("answer_key.json не найден")
        try:
            project = rc.get_project()
        except rc.RengaError as exc:
            self.skipTest(str(exc))
        key = json.loads(key_path.read_text(encoding="utf-8"))
        report = report_of(project)
        self.assertEqual(sorted(e["id"] for e in report["top_secret"]), sorted(e["id"] for e in key["top_secret"]))
        vulnerable = sorted(e["id"] for e in report["vulnerable_objects"])
        if vulnerable:
            self.assertEqual(vulnerable, sorted(e["id"] for e in key["vulnerable_objects"]))


if __name__ == "__main__":
    unittest.main()
