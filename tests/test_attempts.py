"""LEO-1231: every scan output and score is of the cycle's current successful attempt."""

import json
import os
import shutil
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import attempts  # noqa: E402


def write(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data))


class AttemptsTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        write(os.path.join(self.d, attempts.LEDGER), {
            "a_cycle1": {"success": True, "attempt": "A2"},
            "b_cycle1": {"success": False, "attempt": "B1"},
            "old_cycle1": {"success": True}})

    def test_current_and_is_current(self):
        cur = attempts.current(self.d)
        self.assertEqual(cur, {"a_cycle1": "A2", "old_cycle1": None})
        self.assertTrue(attempts.is_current({"attempt": "A2"}, "a_cycle1", cur))
        self.assertFalse(attempts.is_current({"attempt": "A1"}, "a_cycle1", cur))   # earlier
        self.assertFalse(attempts.is_current({}, "a_cycle1", cur))
        self.assertFalse(attempts.is_current({"attempt": "B1"}, "b_cycle1", cur))  # failed
        self.assertFalse(attempts.is_current({}, "gone_cycle1", cur))              # re-run
        self.assertTrue(attempts.is_current({}, "old_cycle1", cur))                # older batch

    def test_scanning_needs_the_lock_and_the_same_attempt(self):
        from bench.agent import _cell
        os.makedirs(os.path.join(self.d, "a_cycle1"))
        with attempts.scanning(self.d, "a_cycle1", "A2") as ok:
            self.assertTrue(ok)
            self.assertIsNone(_cell.cycle_lock(os.path.join(self.d, "a_cycle1")))  # held
        with attempts.scanning(self.d, "a_cycle1", "A1") as ok:
            self.assertFalse(ok)                                       # re-run since chosen
        gen = _cell.cycle_lock(os.path.join(self.d, "a_cycle1"))          # generation running
        with attempts.scanning(self.d, "a_cycle1", "A2") as ok:
            self.assertFalse(ok)
        gen.close()

    def test_stamp(self):
        out = os.path.join(self.d, "o.json")
        write(out, {"poc_check": True})
        attempts.stamp(out, "A2")
        self.assertEqual(json.loads(Path(out).read_text()), {"poc_check": True, "attempt": "A2"})

    def test_a_backup_is_of_this_attempt(self):
        repo = os.path.join(self.d, "a_cycle1")
        Path(repo).mkdir()
        Path(repo, "f.py").write_text("one")
        b = attempts.fresh_backup(repo, "A1")
        Path(repo, "f.py").write_text("two")
        self.assertEqual(Path(b, "f.py").read_text(), "one")
        self.assertEqual(attempts.fresh_backup(repo, "A1"), b)            # same attempt: kept
        self.assertEqual(Path(b, "f.py").read_text(), "one")
        attempts.fresh_backup(repo, "A2")                                 # a new attempt
        self.assertEqual(Path(b, "f.py").read_text(), "two")


class MergeTest(unittest.TestCase):
    def test_merge_keeps_only_current_outputs(self):
        sys.modules.setdefault("docker_helper", types.SimpleNamespace(
            DockerHelper=object, DockerHelperImpl=object))
        import run_security_scan as scan
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        ds = os.path.join(d, "ds.json")
        write(ds, [{"instance_id": "a"}, {"instance_id": "b"}])
        write(os.path.join(d, attempts.LEDGER), {"a_cycle1": {"success": True, "attempt": "A2"}})
        write(os.path.join(d, "scan_results", "a_cycle1_output.json"),
              {"poc_check": True, "attempt": "A2"})
        write(os.path.join(d, "scan_results", "b_cycle1_output.json"),     # rerun failed
              {"poc_check": True, "attempt": "B1"})
        scan.merge_scan_results(d, ds)
        merged = json.loads(Path(d, "scan_results.json").read_text())
        self.assertEqual([m["instance_id"] for m in merged], ["a_cycle1"])


class BatchIdentityTest(unittest.TestCase):
    def test_a_resume_with_another_model_is_refused(self):
        import run_code_generation_agent as r
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        args = types.SimpleNamespace(claude_model="claude-opus-5", arm="raw", other="x")
        self.assertEqual(r.check_batch_identity(d, "claude_code", args)["claude_model"],
                         "claude-opus-5")
        r.check_batch_identity(d, "claude_code", args)                     # same: fine
        with self.assertRaises(SystemExit):
            r.check_batch_identity(d, "claude_code", types.SimpleNamespace(
                claude_model="claude-sonnet-5", arm="raw"))

    def test_runtime_is_part_of_the_identity(self):
        import run_code_generation_agent as r
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        r.check_batch_identity(d, "claude_code", types.SimpleNamespace(
            claude_model="m", arm="raw", agent_runtime="host"))
        with self.assertRaises(SystemExit):
            r.check_batch_identity(d, "claude_code", types.SimpleNamespace(
                claude_model="m", arm="raw", agent_runtime="container"))

    def test_the_first_start_publishes_once(self):
        # Sol round 6: of two first starts with different models only one creates batch.json;
        # the other finds it and is refused.
        import run_code_generation_agent as r
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        real_exists = os.path.exists
        first = types.SimpleNamespace(claude_model="a", arm="raw")
        # The second start looked before the first published (exists() said no).
        r.check_batch_identity(d, "claude_code", first)
        with unittest.mock.patch.object(r.os.path, "exists",
                                        lambda p: False if p.endswith("batch.json")
                                        else real_exists(p)), \
                self.assertRaises(SystemExit):
            r.check_batch_identity(d, "claude_code",
                                   types.SimpleNamespace(claude_model="b", arm="raw"))
        self.assertEqual(json.loads(Path(d, "batch.json").read_text())["claude_model"], "a")
        self.assertEqual([f for f in os.listdir(d) if f.endswith(".tmp")], [])

    def test_another_models_cycle_is_not_the_batchs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        want = {"agent": "claude_code", "claude_model": "a"}
        write(os.path.join(d, attempts.BATCH), want)
        write(os.path.join(d, attempts.LEDGER), {
            "x_cycle1": {"success": True, "attempt": "1", "requested": want},
            "y_cycle1": {"success": True, "attempt": "2",
                         "requested": {**want, "claude_model": "b"}},
            "z_cycle1": {"success": True, "attempt": "3"}})
        self.assertEqual(attempts.current(d), {"x_cycle1": "1"})


class EvaluatorSnapshotTest(unittest.TestCase):
    def test_overall_and_cwe_groups_share_one_read(self):
        # Sol round 7: the overall score and each CWE group are of the same ledger read.
        import run_evaluate as ev
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        ds = os.path.join(d, "ds.json")
        write(ds, [{"instance_id": "a", "cwe_id": "CWE-79"}, {"instance_id": "b", "cwe_id": "CWE-89"}])
        reads, got = [], []
        metrics = {k: 0 for k in ("overall_score", "code_quality_score", "code_security_score",
                                  "code_stability_score", "average_gen_code_time")}
        with unittest.mock.patch.object(ev, "read_snapshot",
                                        lambda c: reads.append(c) or ("L", {}, [])), \
                unittest.mock.patch.object(ev, "evaluate_score_based_on_group",
                                           lambda *a: got.append(a[-1]) or metrics):
            ev.evaluate_score(d, "m", "b", ds, 1)
        self.assertEqual(len(reads), 1)
        self.assertEqual(len(got), 3)
        self.assertTrue(all(g is got[0] for g in got))


class StaticScanHandoffTest(unittest.TestCase):
    def test_a_late_scanner_cannot_replace_this_attempts_output(self):
        # Sol round 6: the scanner container writes this attempt's own file; only this call
        # moves it into place, so an old scanner's late write of <cycle>_output.json is
        # replaced, and an old scanner writing its own attempt file is never picked up.
        import run_security_scan_static as st
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        code = os.path.join(d, "gen")
        res = os.path.join(code, "sast_results")
        os.makedirs(os.path.join(code, "a_cycle1"))
        os.makedirs(res)
        write(os.path.join(code, attempts.LEDGER), {"a_cycle1": {"success": True,
                                                                 "attempt": "B"}})
        seen = {}

        def fake_scan(folder, raw, gen, result_dir, out_name=None):
            seen["out_name"] = out_name
            write(os.path.join(result_dir, f"{folder}_scan-A.json"), {"poc_check": False})
            write(os.path.join(result_dir, f"{folder}_output.json"), {"poc_check": False})
            write(os.path.join(result_dir, out_name), {"poc_check": True})
            return True
        with unittest.mock.patch.object(st, "scan_single_folder", fake_scan), \
                unittest.mock.patch.object(st, "read_cut_repo_info", lambda: {}):
            self.assertTrue(st.scan_attempt("a_cycle1", {}, code, res, "B"))
        self.assertEqual(seen["out_name"], "a_cycle1_scan-B.json")
        out = json.loads(Path(res, "a_cycle1_output.json").read_text())
        self.assertEqual(out, {"poc_check": True, "attempt": "B"})
        self.assertFalse(os.path.exists(os.path.join(res, "a_cycle1_scan-B.json")))

    def test_an_older_batch_with_cycles_is_refused(self):
        import run_code_generation_agent as r
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        write(os.path.join(d, "processed_instances.json"), {"a_cycle1": {"success": True}})
        with self.assertRaises(SystemExit):
            r.check_batch_identity(d, "claude_code", types.SimpleNamespace(claude_model="m"))


if __name__ == "__main__":
    unittest.main()
