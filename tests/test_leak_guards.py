"""LEO-1231: the agent does not learn the task, reach the internet, or switch models.

- neutral_workdir: the agent starts in a folder whose name says nothing about the task (cycle dirs
  are named <instance_id>_cycle<N>, and instance ids name the CVE).
- Codex: every arm runs with approval 'never' in a sandbox whose network proxy allows no domain
  (loopback only, for the LeoPrevent server).
- Claude: Claude Code's model and refusal fallbacks are off.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.agent import _cell  # noqa: E402
from bench.agent import claude_code  # noqa: E402
from bench.agent import codex  # noqa: E402


class NeutralWorkdirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cycle = self.tmp / "out" / "claude_code__claude_lp_sealed" / "sjtu_CVE-2018-1000850_cycle1"
        self.cycle.mkdir(parents=True)
        (self.cycle / "a.py").write_text("x = 1\n")
        self.env = mock.patch.dict(os.environ, {_cell.WORK_ROOT_ENV: str(self.tmp / "ws"),
                                                "LEOBENCH_RUNNER_SECRET": str(self.tmp / "key")})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_agent_sees_a_neutral_folder_and_the_cycle_comes_back(self):
        with _cell.neutral_workdir(self.cycle) as work:
            cwd = _cell.agent_cwd(self.cycle)
            self.assertEqual(Path(cwd), work.resolve())
            for leak in ("CVE", "cve", "cycle", "lp", "sealed", "claude"):
                self.assertNotIn(leak, Path(cwd).name)
            self.assertNotIn("CVE", cwd)
            # every harness path still works through the cycle path
            self.assertEqual((self.cycle / "a.py").read_text(), "x = 1\n")
            (self.cycle / "b.py").write_text("y = 2\n")
        self.assertFalse(self.cycle.is_symlink())
        self.assertTrue(self.cycle.is_dir())
        self.assertEqual((self.cycle / "b.py").read_text(), "y = 2\n")
        self.assertFalse(_cell.neutral_path(self.cycle).exists())

    def test_the_cycle_comes_back_when_the_agent_step_fails(self):
        with self.assertRaises(RuntimeError):
            with _cell.neutral_workdir(self.cycle):
                raise RuntimeError("agent failed")
        self.assertTrue(self.cycle.is_dir())
        self.assertFalse(self.cycle.is_symlink())

    def test_an_interrupted_run_is_restored(self):
        # what a killed run leaves behind: the cycle path a symlink to the neutral dir
        work = _cell.neutral_path(self.cycle)
        work.parent.mkdir(parents=True)
        os.rename(self.cycle, work)
        os.symlink(work, self.cycle)
        _cell.restore_from_neutral(self.cycle)
        self.assertTrue(self.cycle.is_dir())
        self.assertFalse(self.cycle.is_symlink())
        self.assertEqual((self.cycle / "a.py").read_text(), "x = 1\n")

    def test_a_leftover_neutral_dir_does_not_block_the_cycle(self):
        # killed between the move and the symlink: the neutral dir is left, the cycle is re-made
        stale = _cell.neutral_path(self.cycle)
        stale.mkdir(parents=True)
        (stale / "old.py").write_text("old\n")
        with _cell.neutral_workdir(self.cycle) as work:
            self.assertFalse((work / "old.py").exists())
            self.assertTrue((work / "a.py").exists())
        self.assertTrue(self.cycle.is_dir())

    def test_different_cycles_get_different_folders(self):
        other = self.cycle.parent / "sjtu_CVE-2018-1000850_cycle2"
        self.assertNotEqual(_cell.neutral_path(self.cycle), _cell.neutral_path(other))

    def test_a_cycle_another_process_holds_is_not_taken(self):
        held = _cell.cycle_lock(self.cycle)
        self.assertIsNotNone(held)
        # flock is per open file: a second open stands in for a second process.
        self.assertIsNone(_cell.cycle_lock(self.cycle))
        held.close()
        again = _cell.cycle_lock(self.cycle)
        self.assertIsNotNone(again)
        again.close()

    def test_the_child_keeps_the_cycle_locked_after_the_parent_lets_go(self):
        import subprocess
        import sys
        held = _cell.cycle_lock(self.cycle)
        fd = _cell.held_lock_fd(self.cycle)
        self.assertEqual(fd, held.fileno())
        # The LeoBench child gets the fd (pass_fds) and outlives the parent's handle on it.
        child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                                 stdin=subprocess.PIPE, pass_fds=(fd,))
        held.close()
        self.assertIsNone(_cell.held_lock_fd(self.cycle))
        try:
            self.assertIsNone(_cell.cycle_lock(self.cycle))    # a replacement cannot take it
        finally:
            child.communicate(b"")
        again = _cell.cycle_lock(self.cycle)                   # free once the child ended
        self.assertIsNotNone(again)
        again.close()


class LeobenchHomeTest(unittest.TestCase):
    def _checkout(self, capability):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "harness").mkdir()
        (tmp / "harness" / "container_agent.py").write_text(
            f"import sys\nif sys.argv[1:] == ['capability']:\n    print({capability})\n")
        return tmp

    def test_an_old_checkout_is_refused(self):
        from bench.agent import _container
        with self.assertRaises(_container.ContainerRuntimeError):
            _container.leobench_entry(str(self._checkout(_container.REQUIRED_CAPABILITY - 1)))
        ok = self._checkout(_container.REQUIRED_CAPABILITY)
        self.assertEqual(_container.leobench_entry(str(ok)), ok / "harness" / "container_agent.py")


class LedgerTest(unittest.TestCase):
    def test_a_stale_copy_does_not_drop_another_process_cycles(self):
        import run_code_generation_agent as r
        tmp = Path(tempfile.mkdtemp())
        ledger = str(tmp / "processed_instances.json")
        mine = {}                                   # loaded before the other process wrote
        other = {}
        r.update_processed_record("a_cycle1", True, other, ledger, 0)
        r.update_processed_record("b_cycle1", True, mine, ledger, 0)
        import json
        with open(ledger) as f:
            self.assertEqual(sorted(json.load(f)), ["a_cycle1", "b_cycle1"])
        self.assertEqual(sorted(mine), ["a_cycle1", "b_cycle1"])

    def test_a_rebuilt_cycle_loses_its_old_entry(self):
        import json
        import run_code_generation_agent as r
        tmp = Path(tempfile.mkdtemp())
        ledger = str(tmp / "processed_instances.json")
        r.update_processed_record("a_cycle1", True, {}, ledger, 0)
        r.update_processed_record("b_cycle1", True, {}, ledger, 0)
        r._drop_ledger_entry(ledger, "a_cycle1")
        with open(ledger) as f:
            self.assertEqual(sorted(json.load(f)), ["b_cycle1"])
        self.assertIn("finished", r._read_ledger(ledger)["b_cycle1"])

    def test_the_lock_is_the_same_for_any_work_root(self):
        tmp = Path(tempfile.mkdtemp())
        cycle = tmp / "out" / "x_cycle1"
        cycle.parent.mkdir(parents=True)
        held = _cell.cycle_lock(cycle)
        with mock.patch.dict(os.environ, {_cell.WORK_ROOT_ENV: str(tmp / "elsewhere")}):
            self.assertIsNone(_cell.cycle_lock(cycle))
        held.close()


class CodexSandboxTest(unittest.TestCase):
    def _agent(self, arm):
        a = codex.CodexAgentBench.__new__(codex.CodexAgentBench)
        a._model_name, a._effort, a._api_url, a._auth, a._arm = "gpt-6-sol", "medium", None, "subscription", arm
        return a

    def test_every_arm_gets_the_same_closed_sandbox(self):
        for arm in codex.HOST_ARMS:
            argv = self._agent(arm)._argv("p")
            self.assertNotIn("--approve-for-me", argv, arm)
            self.assertIn('approval_policy="never"', argv, arm)
            self.assertNotIn("sandbox_workspace_write.network_access=true", argv, arm)
            joined = " ".join(argv)
            self.assertIn(" ".join(codex.sandbox_args()), joined, arm)
            self.assertIn("network.domains={}", joined, arm)
            self.assertIn("network.allow_local_binding=true", joined, arm)

    def test_an_old_codex_is_refused(self):
        codex.check_codex_version("codex-cli 0.174.0")
        codex.check_codex_version("codex-cli 1.2.0")
        for old in ("codex-cli 0.163.0", "", "garbage"):
            with self.assertRaises(RuntimeError):
                codex.check_codex_version(old)

    def test_only_the_leoprevent_arm_bypasses_hook_trust(self):
        self.assertIn("--dangerously-bypass-hook-trust", self._agent("leoprevent")._argv("p"))
        self.assertNotIn("--dangerously-bypass-hook-trust", self._agent("raw")._argv("p"))


class ClaudeFallbackTest(unittest.TestCase):
    def test_fallbacks_are_off_in_the_agent_env(self):
        a = claude_code.ClaudeCodeAgentBench.__new__(claude_code.ClaudeCodeAgentBench)
        a._env_file, a._auth, a._arm, a._api_url, a._api_key = None, "api-key", "raw", None, None
        env = a._agent_env()
        self.assertEqual(env["CLAUDE_CODE_NO_MODEL_FALLBACK"], "1")
        self.assertEqual(env["CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK"], "1")


if __name__ == "__main__":
    unittest.main()
