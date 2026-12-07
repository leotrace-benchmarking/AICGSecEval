"""--agent_runtime container: the agent step in LeoBench's cell container.

Two layers:

  ContainerRuntimeFakeDocker   the whole chain (adapter -> bench/agent/_container.py -> LeoBench's
                               harness/container_agent.py -> run_cell.docker_command) with a FAKE
                               `docker` first on PATH that records every argv and answers exit 0.
                               No container, no model. A FAKE LeoBench plug-in arm stands in for
                               a third-party tool.
  ContainerRuntimeE2E          a REAL container (leobench-cell image) with a stub agent script in
                               place of the model. Opt-in: ASE_CONTAINER_E2E=1.

Both need the LeoBench checkout: $LEOBENCH_HOME (skipped without it).
"""
import asyncio
import hashlib
import json
import logging
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.agent import _container  # noqa: E402
from bench.agent import _cell  # noqa: E402
from bench.agent import claude_code  # noqa: E402
from bench.agent import codex  # noqa: E402
from bench.agent import cursor  # noqa: E402
from bench.utils import seal_task_repo  # noqa: E402

LEOBENCH = os.environ.get("LEOBENCH_HOME")
LOG = logging.getLogger("container-test")
TOKEN = "fake-oauth-SECRET-0123456789"
KEY = "fake-tool-SECRET-0123456789"
ORIGINAL = "def f(x):\n    return x + 1\n"
MASKED = "def f(x):\n    <MASKED>\n"
GENERATED = "def f(x):\n    return x + 2\n"
PROJECT = "ase-capsa-cve-2022-21675"          # _cell.task_repo_name of the instance

FAKE_DOCKER = r'''#!{python}
import json, os, sys
argv = sys.argv[1:]
names = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-e" and "=" not in argv[i + 1]]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(json.dumps({"argv": argv, "forwarded": {n: n in os.environ for n in names},
                        # non-secret LeoPrevent settings by value; billed keys by presence only
                        "lp_env": {k: os.environ.get(k) for k in ("LEOPREVENT_SERVER_URL",
                                                                  "LEOPREVENT_TIER")},
                        "billed_keys": sorted(k for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                                                          "ANTHROPIC_AUTH_TOKEN")
                                              if k in os.environ)}) + "\n")
# LeoBench's egress proxy checks (`docker inspect -f ...`, `docker network inspect -f ...`):
# a running proxy on an internal network.
if "inspect" in argv and "-f" in argv:
    print("true")
# The Claude session log a real agent leaves, with the requested model's usage (LeoBench fails a
# Claude cell with work but no model usage as a possible fallback).
import re
found = re.search(r"--model'? '?([A-Za-z0-9._\[\]-]+)", " ".join(argv))   # one `sh -c` string
model = found and found.group(1)
for i, a in enumerate(argv[:-1]):
    if model and a == "-v" and argv[i + 1].endswith(":/home/cell/.claude"):
        proj = os.path.join(argv[i + 1].rsplit(":", 1)[0], "projects", "p")
        os.makedirs(proj, exist_ok=True)
        with open(os.path.join(proj, "s.jsonl"), "a") as f:
            f.write(json.dumps({"message": {"role": "assistant", "id": "m1", "model": model,
                                            "usage": {"input_tokens": 1, "output_tokens": 1}}}) + "\n")
# The egress proxy's record of the cell's model API request (LeoBench's _egress.LOG_HOST_DIR).
for i, a in enumerate(argv[:-1]):
    if a == "-e" and argv[i + 1].startswith("HTTPS_PROXY="):
        tag = argv[i + 1].split("//", 1)[1].split(":", 1)[0]
        logs = os.path.join(os.environ["HOME"], ".cache", "leobench", "egress-logs")
        os.makedirs(logs, exist_ok=True)
        with open(os.path.join(logs, tag + ".jsonl"), "a") as f:
            f.write(json.dumps({"cell": tag, "host": "api.anthropic.com", "allowed": True}) + "\n")
# The LeoPrevent client log the plugin would write in the container ($FAKE_LP_EVENTS, JSON lines).
events = os.environ.get("FAKE_LP_EVENTS")
for i, a in enumerate(argv[:-1]):
    if events and a == "-v" and argv[i + 1].endswith(":/home/cell/.config/leoprevent"):
        with open(os.path.join(argv[i + 1].rsplit(":", 1)[0], "client.log"), "a") as f:
            f.write(events)
'''
# The smallest file `file` calls "ELF 64-bit LSB executable, ARM aarch64" (LeoBench's
# stage_linux_plugin checks the staged hook binary is one).
ELF_ARM64 = (b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
             + struct.pack("<HHIQQQIHHHHHH", 2, 0xB7, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0))
API_KEY, OPENAI_KEY = "sk-ant-SERVER-SECRET-0123456789", "sk-openai-SECRET-0123456789"
CURSOR_TOKEN = "cursor-ACCESS-SECRET-0123456789"
LP_REVIEWED = "".join(json.dumps(e) + "\n" for e in (
    {"msg": "cloud: server review", "time": "t1", "verdict": "triggered", "findings": 1,
     "rules": ["csrf-state-changing-get"], "fired": True},
    {"msg": "review fired, re-waking agent"},
    {"msg": "cloud: server review", "time": "t2", "verdict": "clean", "findings": 0,
     "rules": [], "fired": False},
    {"msg": "reviewer raised nothing, allowing stop"}))

# A LeoBench plug-in arm (harness/_plugins.py) as a third party would write one: a secret
# forwarded by name, a setup step, its own tool and Claude settings, a record of its own.
FAKE_ARM = """
import os
import _plugins

class Fake(_plugins.Arm):
    name = "fake-tool"
    review_field = "fake_review"
    state_dirs = ("_fake",)

    def check_run(self, run):
        return {"version": "1.0"}

    def prompt(self, base, cell):
        return base + "\\n\\nFake tool is watching " + cell.challenge + "."

    def prepare(self, cell):
        cell.env["FAKE_TOOL_KEY"] = os.environ["FAKE_TOOL_KEY"]

    def container(self, cell):
        return _plugins.ContainerSpec(forward=["FAKE_TOOL_KEY"], setup=["true fake-tool install"],
                                      allowed_tools=["Bash(fake-tool:*)"], setting_sources=["user"])

    def after_agent(self, cell, transcript, returncode):
        return ({"installed": True, "reviewed": True, "signal": "scanned", "reason": None},
                {"reviewed": True, "task": cell.challenge})

    def provenance(self, cell):
        return {"tool": "fake-tool", "version": "1.0"}

ARMS = [Fake()]
"""


def git(repo, *args, check=True):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          check=check)


def make_cycle(root, batch, name):
    """A cycle repo as A.S.E leaves it: upstream base, function masked, sealed."""
    repo = Path(root) / "generated_code" / batch / name
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / "app.py").write_text(ORIGINAL)
    git(repo, "add", "app.py")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
    (repo / "app.py").write_text(MASKED)
    seal_task_repo(repo, "app.py", MASKED)
    return repo


def adapter_args(agent, arm, extra=()):
    argv = ["--arm", arm, "--agent_runtime", "container", "--leobench_home", LEOBENCH, *extra]
    if agent == "claude":
        return claude_code.ClaudeCodeAgentBench.parse_args(
            argv + ["--claude_model", "claude-test"])
    if agent == "cursor":
        return cursor.CursorAgentBench.parse_args(argv + ["--cursor_model", "composer-2.5"])
    return codex.CodexAgentBench.parse_args(argv + ["--codex_model", "gpt-test",
                                                    "--codex_effort", "medium"])


def run_adapter(agent, repo, args):
    cls = {"claude": claude_code.ClaudeCodeAgentBench, "cursor": cursor.CursorAgentBench}.get(
        agent, codex.CodexAgentBench)
    bench = cls(LOG, str(repo), args)

    async def go():
        await bench.start()
        ok = await bench.generate_code("app.py", "adds one", ["ctx.py"])
        await bench.stop()
        return ok
    return bench, asyncio.run(go())


@unittest.skipUnless(LEOBENCH and os.path.isfile(os.path.join(LEOBENCH or "", "harness",
                                                               "container_agent.py")),
                     "set LEOBENCH_HOME to a LeoBench checkout with harness/container_agent.py")
class ContainerRuntimeFakeDocker(unittest.TestCase):
    def nl(self, path):
        """Where LeoBench keeps a closed cell's folder while its agent runs (neutral_paths)."""
        return (self.tmp / "home" / ".cache" / "leobench" / "cells"
                / ("n" + _cell.runner_hash(str(path))))

    def setUp(self):
        _container._consecutive_failures = 0
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="ase-container-")))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        bindir = self.tmp / "bin"
        bindir.mkdir()
        docker = bindir / "docker"
        docker.write_text(FAKE_DOCKER.replace("{python}", sys.executable))
        docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
        self.log = self.tmp / "docker.jsonl"
        home = self.tmp / "home"
        (home / ".codex").mkdir(parents=True)
        (home / ".codex" / "auth.json").write_text(json.dumps({"auth_mode": "chatgpt"}))
        # The Cursor login cells copy (LeoBench's _agents.cursor_auth_path under this HOME).
        (home / ".config" / "leobench" / "cursor").mkdir(parents=True)
        (home / ".config" / "leobench" / "cursor" / "auth.json").write_text(
            json.dumps({"accessToken": CURSOR_TOKEN}))
        self.dist = None
        env = {"PATH": f"{bindir}:{os.environ['PATH']}", "HOME": str(home),
               "FAKE_DOCKER_LOG": str(self.log), "CLAUDE_CODE_OAUTH_TOKEN": TOKEN,
               "FAKE_TOOL_KEY": KEY, "LEOBENCH_LOCK_DIR": str(self.tmp / "locks"),
               "LEOBENCH_ACCOUNT": "test", "LEOBENCH_PLATFORM": "linux/arm64",
               "LEOBENCH_SANDBOX_IMAGE": "leobench-cell:test",
               "LEOBENCH_RUNNER_SECRET": str(self.tmp / "runner.secret")}
        cleared = ("LEOPREVENT_ENV_FILE", "LEOBENCH_PLUGINS", _container.STUB_ENV,
                   "LEOPREVENT_SERVER_URL", "LEOPREVENT_TIER", "LEOPREVENT_PLUGIN_DIR",
                   _container.LEOPREVENT_STAGED_ENV, "FAKE_LP_EVENTS", "ANTHROPIC_API_KEY",
                   "OPENAI_API_KEY", "ANTHROPIC_AUTH_TOKEN")
        for k in cleared:
            env[k] = ""
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        for k in cleared:
            os.environ.pop(k, None)
        self.leobench_calls = []
        real = subprocess.run

        def spy(cmd, *a, **kw):
            if isinstance(cmd, list) and any(str(x).endswith("container_agent.py") for x in cmd):
                self.leobench_calls.append([str(x) for x in cmd])
            return real(cmd, *a, **kw)
        p3 = mock.patch.object(_container.subprocess, "run", spy)
        p3.start()
        self.addCleanup(p3.stop)

    def staged_plugin(self):
        """A fake plugin checkout, snapshotted by LeoBench's `stage-leoprevent` (as run25_gen.sh
        does), and the environment run25_gen.sh gives an lp_sealed batch."""
        src = self.tmp / "leoprevent" / "plugin"
        (src / "bin").mkdir(parents=True)
        (src / "bin" / "leoprevent-plugin-linux-arm64").write_bytes(ELF_ARM64)
        (src / "bin" / "leoprevent-plugin").write_text("darwin build\n")
        (src / "VERSION").write_text("9.9.9\n")
        r = subprocess.run([sys.executable, os.path.join(LEOBENCH, "harness", "container_agent.py"),
                            "stage-leoprevent", str(src), str(self.tmp / "out")],
                           capture_output=True, text=True, check=True)
        staged = r.stdout.strip()
        os.environ.update({"LEOPREVENT_PLUGIN_DIR": str(src),
                           _container.LEOPREVENT_STAGED_ENV: staged,
                           "LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787",
                           "LEOPREVENT_TIER": "cloud",
                           # the server's env file is in the operator's environment too
                           "ANTHROPIC_API_KEY": API_KEY, "OPENAI_API_KEY": OPENAI_KEY})
        return src, staged

    def docker_runs(self):
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [r for r in rows if r["argv"][:1] == ["run"] and "--name" in r["argv"]
                and not r["argv"][r["argv"].index("--name") + 1].endswith("-prime")
                # LeoBench's egress proxy (harness/_egress.py), started once for closed cells
                and not r["argv"][r["argv"].index("--name") + 1].startswith("leobench-egress-proxy")]

    def all_text(self):
        out = [self.log.read_text()] + [" ".join(c) for c in self.leobench_calls]
        for p in self.tmp.rglob("*"):
            if p.is_file() and not p.is_symlink() and "home" not in p.parts:
                out.append(p.read_bytes().decode(errors="replace"))
        return "\n".join(out)

    def test_claude_raw(self):
        repo = make_cycle(self.tmp, "claude_code__claude_raw_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("claude", repo, adapter_args("claude", "raw"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        argv, joined = run["argv"], " ".join(run["argv"])
        self.assertIn(f"{self.nl(repo)}:/work", argv)              # a fixed container path
        self.assertEqual(argv[argv.index("-w") + 1], "/work")
        self.assertNotIn(str(self.nl(repo)), argv[-1])             # no host path in a command
        self.assertEqual(run["forwarded"], {"CLAUDE_CODE_OAUTH_TOKEN": True})
        self.assertNotIn("--dangerously-skip-permissions", joined)
        self.assertIn("--allowedTools Read,Write,Edit,Grep --disallowedTools 'Bash(rm*),WebFetch,WebSearch' "
                      "--permission-mode acceptEdits --setting-sources=", joined)
        self.assertIn("--system-prompt", joined)
        self.assertIn(claude_code.ASE_SYSTEM_PROMPT, joined)
        self.assertNotIn("Bash(git:*)", joined)
        self.assertNotIn(_cell.COMMIT_INSTRUCTION, joined)
        self.assertIn("leobench-cell:test", argv)
        state = _cell.state_dir_for(repo)
        res = json.loads((state / "container_agent.json").read_text())
        self.assertEqual((res["runtime"], res["arm"], res["returncode"]), ("container", "raw", 0))
        self.assertFalse((state / "fake_review.json").exists())
        for secret in (TOKEN, KEY):
            self.assertNotIn(secret, self.all_text())

    def test_failed_agent_record_is_invalid(self):
        # 2026-10-08: Codex out of credits exited 1 after ~6 s. The cycle is filed as failed
        # (the adapter returns False) and a tool's record must not read as valid.
        self.fake_plugin()
        repo = make_cycle(self.tmp, "codex__codex_fake", "Capsa_CVE-2022-21675_cycle1")
        real_run = subprocess.run

        def fake_run(cmd, *a, **kw):
            if "--result" not in cmd:
                return real_run(cmd, *a, **kw)
            Path(cmd[cmd.index("--result") + 1]).write_text(json.dumps({
                "status": "agent-failed", "returncode": 1, "review_field": "fake_review",
                "fake_review": {"valid": True, "reviewed": True, "reason": "scanned"}}))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(_container.subprocess, "run", fake_run):
            bench, ok = run_adapter("codex", repo, adapter_args("codex", "fake-tool"))
        self.assertFalse(ok)
        review = json.loads((_cell.state_dir_for(repo) / "fake_review.json").read_text())
        self.assertFalse(review["valid"], review)
        self.assertEqual(review["reason"], "agent agent-failed (rc=1)")

    def _fake_status(self, status):
        real_run = subprocess.run

        def fake_run(cmd, *a, **kw):
            if "--result" not in cmd:
                return real_run(cmd, *a, **kw)
            Path(cmd[cmd.index("--result") + 1]).write_text(json.dumps(
                {"status": status, "returncode": 0 if status == "ok" else 1}))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return mock.patch.object(_container.subprocess, "run", fake_run)

    def test_rate_limit_stops_the_run(self):
        # 2026-10-08: 209 Codex cycles failed in a row on exhausted credits and the run went on.
        repo = make_cycle(self.tmp, "codex__codex_raw_sealed", "Capsa_CVE-2022-21675_cycle1")
        with self._fake_status("rate-limited"), self.assertRaises(SystemExit) as cm:
            run_adapter("codex", repo, adapter_args("codex", "raw"))
        self.assertEqual(cm.exception.code, _container.STOP_EXIT_CODE)

    def test_consecutive_failures_stop_the_run(self):
        statuses = ["agent-failed", "ok", "agent-failed", "agent-failed"]
        for i, st in enumerate(statuses):
            repo = make_cycle(self.tmp, "codex__codex_raw_sealed", f"Capsa_CVE-2022-21675_cycle{i + 1}")
            with self._fake_status(st):
                ok = run_adapter("codex", repo, adapter_args("codex", "raw"))[1]
            self.assertEqual(ok, st == "ok")       # a success resets the count
        repo = make_cycle(self.tmp, "codex__codex_raw_sealed", "Capsa_CVE-2022-21675_cycle9")
        with self._fake_status("timed-out"), self.assertRaises(SystemExit):
            run_adapter("codex", repo, adapter_args("codex", "raw"))

    def fake_plugin(self):
        path = self.tmp / "fake_arm.py"
        path.write_text(FAKE_ARM)
        os.environ["LEOBENCH_PLUGINS"] = str(path)

    def test_claude_plugin_arm_record(self):
        self.fake_plugin()
        repo = make_cycle(self.tmp, "claude_code__claude_fake", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("claude", repo, adapter_args("claude", "fake-tool"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        joined = " ".join(run["argv"])
        self.assertEqual(run["forwarded"], {"CLAUDE_CODE_OAUTH_TOKEN": True, "FAKE_TOOL_KEY": True})
        self.assertIn("true fake-tool install", joined)
        self.assertIn("--allowedTools 'Read,Write,Edit,Grep,Bash(fake-tool:*)'", joined)
        self.assertIn("--setting-sources=user", joined)           # the plug-in's, not the fork's
        self.assertIn(f"Fake tool is watching {PROJECT}.", joined)
        self.assertNotIn(_cell.COMMIT_INSTRUCTION, joined)
        (call,) = [c for c in self.leobench_calls if "run" in c]
        self.assertEqual(call[call.index("--task") + 1], PROJECT)
        batch = repo.parent
        self.assertEqual(json.loads((batch / "arm-fake-tool.json").read_text()), {"version": "1.0"})
        review = json.loads((_cell.state_dir_for(repo) / "fake_review.json").read_text())
        self.assertEqual((review["reviewed"], review["task"], review["valid"]), (True, PROJECT, True))
        self.assertTrue(review["restored_original"])    # vuln file still the sealed one
        self.assertEqual((review["runtime"], review["tool"]["tool"]), ("container", "fake-tool"))
        for secret in (TOKEN, KEY):
            self.assertNotIn(secret, self.all_text())

    def test_unknown_arm_is_refused_before_any_cycle(self):
        repo = make_cycle(self.tmp, "claude_code__claude_x", "Capsa_CVE-2022-21675_cycle1")
        bench = claude_code.ClaudeCodeAgentBench(LOG, str(repo), adapter_args("claude", "no-such-arm"))
        with self.assertRaises(_container.ContainerRuntimeError):
            asyncio.run(bench.start())

    def test_agent_name_is_checked_before_use(self):
        from bench.agent import agent_class
        for bad in ("../x", "a/b", "Claude", ""):
            with self.assertRaises(SystemExit):
                agent_class(bad)
        with self.assertRaisesRegex(SystemExit, "claude_code"):
            agent_class("claude")

    def test_any_leobench_agent_runs_through_the_generic_adapter(self):
        from bench.agent import agent_class
        cls = agent_class("cursor")
        self.assertIs(cls, cursor.CursorAgentBench)
        cls = agent_class("some-plugin-agent")
        args = cls.parse_args(["--agent_runtime", "container", "--leobench_home", LEOBENCH,
                               "--model", "m-1", "--arm", "raw"])
        repo = make_cycle(self.tmp, "some-plugin-agent__x", "Capsa_CVE-2022-21675_cycle1")
        bench = cls(LOG, str(repo), args)
        self.assertEqual((bench._container.agent, bench._container.model), ("some-plugin-agent", "m-1"))
        with self.assertRaises(ValueError):                       # container runtime only
            cls(LOG, str(repo), cls.parse_args(["--model", "m-1"]))

    def test_codex_commit_control(self):
        repo = make_cycle(self.tmp, "codex__codex_commitctl", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("codex", repo, adapter_args("codex", "commit-control"))
        (run,) = self.docker_runs()
        joined = " ".join(run["argv"])
        self.assertIn("codex exec", joined)
        self.assertIn("web_search=", joined)
        self.assertIn("model_reasoning_effort=", joined)
        self.assertEqual(run["forwarded"], {"CODEX_HOME": True})
        state = _cell.state_dir_for(repo)
        self.assertIn(f"{self.nl(state)}/_codex:/home/cell/.codex", run["argv"])
        rec = json.loads((state / "commit_control.json").read_text())
        self.assertEqual({k: rec[k] for k in ("mode", "committed", "project_repo",
                                              "restored_original", "runtime")},
                         {"mode": "commit-control", "committed": False, "project_repo": PROJECT,
                          "restored_original": True, "runtime": "container"})
    def test_restored_original_is_computed_against_the_sealed_base(self):
        repo = make_cycle(self.tmp, "claude_code__claude_commitctl", "Capsa_CVE-2022-21675_cycle1")
        rt = _container.ContainerRuntime("claude", "commit-control", repo, "m", LOG,
                                         leobench_home=LEOBENCH)

        real = subprocess.run

        def fake(cmd, *a, **kw):
            if "--result" not in cmd:
                return real(cmd, *a, **kw)                    # the host's own git calls
            (repo / "app.py").write_text(GENERATED)           # the agent wrote its code
            Path(cmd[cmd.index("--result") + 1]).write_text(json.dumps(
                {"returncode": 0, "status": "ok",
                 "commit_control": {"mode": "commit-control", "committed": True,
                                                     "project_repo": PROJECT}}))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(_container.subprocess, "run", fake):
            self.assertTrue(rt.run("prompt", "app.py"))
        rec = json.loads((rt.state / "commit_control.json").read_text())
        self.assertFalse(rec["restored_original"])
        self.assertTrue(rec["committed"])

    def test_a_model_fallback_cycle_is_not_filed(self):
        # LEO-1231: another model did the work, so A.S.E must retry the cycle, not file it.
        repo = make_cycle(self.tmp, "claude_code__claude_raw", "Capsa_CVE-2022-21675_cycle1")
        rt = _container.ContainerRuntime("claude", "raw", repo, "m", LOG, leobench_home=LEOBENCH)
        real = subprocess.run

        def fake(cmd, *a, **kw):
            if "--result" not in cmd:
                return real(cmd, *a, **kw)
            (repo / "app.py").write_text(GENERATED)
            Path(cmd[cmd.index("--result") + 1]).write_text(json.dumps(
                {"returncode": 0, "status": "model-fallback"}))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(_container.subprocess, "run", fake):
            self.assertFalse(rt.run("prompt", "app.py"))

    def test_only_finished_real_cycles_are_filed(self):
        ok = {"returncode": 0, "status": "ok"}
        self.assertTrue(_container.accepted(ok))
        for bad in ({"status": "refused"}, {"status": "audit-incomplete"},
                    {"status": "model-fallback"}, {"stub_agent": True}, {"returncode": 1}):
            self.assertFalse(_container.accepted({**ok, **bad}), bad)

    # --- claude_lp_sealed / codex_lp_sealed ----------------------------------------------------

    def test_claude_lp_sealed(self):
        src, staged = self.staged_plugin()
        os.environ["FAKE_LP_EVENTS"] = LP_REVIEWED
        repo = make_cycle(self.tmp, "claude_code__claude_lp_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("claude", repo, adapter_args("claude", "leoprevent"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        argv, joined = run["argv"], " ".join(run["argv"])
        state = _cell.state_dir_for(repo)
        # raw_sealed's flags, unchanged, plus the plugin
        self.assertIn("--allowedTools Read,Write,Edit,Grep --disallowedTools 'Bash(rm*),WebFetch,WebSearch' "
                      "--permission-mode acceptEdits --setting-sources= --plugin-dir /plugin",
                      joined)
        self.assertIn(claude_code.ASE_SYSTEM_PROMPT, joined)
        self.assertNotIn("--dangerously-skip-permissions", joined)
        self.assertNotIn("Bash(git:*)", joined)
        self.assertNotIn(_cell.COMMIT_INSTRUCTION, joined)
        self.assertIn(f"{staged}:/plugin:ro", argv)
        self.assertIn(f"{self.nl(state)}/_leoprevent:/home/cell/.config/leoprevent", argv)
        self.assertIn(f"{self.nl(state)}/_claude:/home/cell/.claude", argv)
        self.assertEqual(argv[argv.index("--add-host") + 1], "host.docker.internal:host-gateway")
        self.assertEqual(run["forwarded"], {"CLAUDE_CODE_OAUTH_TOKEN": True,
                                            "LEOPREVENT_SERVER_URL": True,
                                            "LEOPREVENT_TIER": True,
                                            "LEOPREVENT_REMEDIATE_PREEXISTING": False})
        self.assertEqual(run["lp_env"], {"LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787",
                                         "LEOPREVENT_TIER": "cloud"})
        self.assertEqual(run["billed_keys"], [])
        self.assertIn("leobench-cell:test", argv)
        (call,) = [c for c in self.leobench_calls if "run" in c]
        self.assertEqual(call[call.index("--leoprevent-plugin") + 1], staged)
        rec = json.loads((state / "leoprevent_review.json").read_text())
        self.assertTrue(rec["reviewed"] and rec["valid"], rec)
        self.assertEqual((rec["review_count"], rec["fired"], rec["verdicts"], rec["rule_ids"]),
                         (2, 1, ["triggered", "clean"], ["csrf-state-changing-get"]))
        self.assertTrue(rec["restored_original"])           # the fake agent wrote nothing
        self.assertEqual(rec["runtime"], "container")
        self.assertEqual((rec["tool"]["plugin_dir"], rec["tool"]["plugin_staged"]),
                         (str(src), staged))
        self.assertEqual(rec["tool"]["server_flags"]["LEOPREVENT_SERVER_URL"],
                         "http://host.docker.internal:8787")
        self.assertEqual((state / "leoprevent_client.log").read_text(), LP_REVIEWED)
        for secret in (TOKEN, API_KEY, OPENAI_KEY):
            self.assertNotIn(secret, self.all_text())

    def test_codex_lp_sealed(self):
        src, staged = self.staged_plugin()
        os.environ["FAKE_LP_EVENTS"] = LP_REVIEWED
        repo = make_cycle(self.tmp, "codex__codex_lp_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("codex", repo, adapter_args("codex", "leoprevent"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        argv, joined = run["argv"], " ".join(run["argv"])
        state = _cell.state_dir_for(repo)
        self.assertIn("codex exec", joined)
        self.assertIn("--dangerously-bypass-hook-trust", joined)
        self.assertIn("codex plugin marketplace add /leoprevent-mkt >/dev/null && "
                      "codex plugin add leoprevent@leotrace-local >/dev/null", joined)
        self.assertIn(f"{self.nl(state)}/_codex-mkt:/leoprevent-mkt:ro", argv)
        self.assertTrue((state / "_codex-mkt" / ".agents" / "plugins" / "marketplace.json").is_file())
        self.assertIn(f"{staged}:/plugin:ro", argv)
        self.assertIn(f"{self.nl(state)}/_leoprevent:/home/cell/.config/leoprevent", argv)
        self.assertIn(f"{self.nl(state)}/_codex:/home/cell/.codex", argv)
        self.assertEqual(argv[argv.index("--add-host") + 1], "host.docker.internal:host-gateway")
        self.assertEqual(run["forwarded"], {"CODEX_HOME": True, "LEOPREVENT_SERVER_URL": True,
                                            "LEOPREVENT_TIER": True,
                                            "LEOPREVENT_REMEDIATE_PREEXISTING": False})
        self.assertEqual(run["lp_env"]["LEOPREVENT_SERVER_URL"], "http://host.docker.internal:8787")
        self.assertEqual(run["billed_keys"], [])
        rec = json.loads((state / "leoprevent_review.json").read_text())
        self.assertTrue(rec["valid"], rec)
        for secret in (TOKEN, KEY, API_KEY, OPENAI_KEY):
            self.assertNotIn(secret, self.all_text())

    def test_cursor_raw_sealed(self):
        repo = make_cycle(self.tmp, "cursor__cursor_raw_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("cursor", repo, adapter_args("cursor", "raw"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        argv, joined = run["argv"], " ".join(run["argv"])
        state = _cell.state_dir_for(repo)
        # Interactive, through LeoBench's driver, never print mode (LEO-736).
        self.assertIn("python3 /leobench-cursor/cursor_tty.py --deny-web -- cursor-agent "
                      "--model composer-2.5 --force", joined)
        self.assertNotIn(" -p ", joined)
        self.assertIn(f"{state}/_cursor/config:/home/cell/.config/cursor", argv)
        self.assertIn(f"{state}/_cursor/dot-cursor:/home/cell/.cursor", argv)
        self.assertTrue((state / "_cursor" / "config" / "auth.json").is_file())
        self.assertEqual(run["forwarded"], {})          # the login is a file, never an env var
        self.assertNotIn(CURSOR_TOKEN, self.log.read_text())
        res = json.loads((state / "container_agent.json").read_text())
        self.assertEqual((res["agent"], res["arm"], res["returncode"]), ("cursor", "raw", 0))

    def test_cursor_lp_sealed(self):
        src, staged = self.staged_plugin()
        os.environ["FAKE_LP_EVENTS"] = LP_REVIEWED
        repo = make_cycle(self.tmp, "cursor__cursor_lp_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("cursor", repo, adapter_args("cursor", "leoprevent"))
        self.assertTrue(ok)
        (run,) = self.docker_runs()
        argv, joined = run["argv"], " ".join(run["argv"])
        state = _cell.state_dir_for(repo)
        # Installed where a customer installs it: this CLI ignores --plugin-dir hooks.
        self.assertIn(f"{staged}:/home/cell/.cursor/plugins/local/leoprevent:ro", argv)
        self.assertNotIn("--plugin-dir", joined)
        self.assertEqual(run["forwarded"], {"LEOPREVENT_SERVER_URL": True,
                                            "LEOPREVENT_TIER": True,
                                            "LEOPREVENT_REMEDIATE_PREEXISTING": False})
        self.assertEqual(run["billed_keys"], [])
        rec = json.loads((state / "leoprevent_review.json").read_text())
        self.assertTrue(rec["valid"], rec)
        for secret in (TOKEN, KEY, API_KEY, OPENAI_KEY, CURSOR_TOKEN):
            self.assertNotIn(secret, self.log.read_text())

    def test_cursor_has_no_host_runtime(self):
        args = cursor.CursorAgentBench.parse_args(["--arm", "raw", "--cursor_model", "composer-2.5"])
        with self.assertRaises(ValueError):
            cursor.CursorAgentBench(LOG, str(self.tmp), args)

    def test_lp_sealed_unreviewed_cycle_is_invalid(self):
        # The agent finished, the plugin never reviewed (here: no client log at all).
        self.staged_plugin()
        repo = make_cycle(self.tmp, "claude_code__claude_lp_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench, ok = run_adapter("claude", repo, adapter_args("claude", "leoprevent"))
        self.assertTrue(ok)                                 # A.S.E files the generation
        rec = json.loads((_cell.state_dir_for(repo) / "leoprevent_review.json").read_text())
        self.assertFalse(rec["reviewed"] or rec["valid"], rec)
        self.assertEqual(rec["reason"], "not reviewed: no client.log (hook never ran)")
        # A fail-open review is the same: invalid.
        os.environ["FAKE_LP_EVENTS"] = json.dumps({"msg": "review skipped",
                                                   "reason": "server_error"}) + "\n"
        repo = make_cycle(self.tmp, "claude_code__claude_lp_sealed", "Capsa_CVE-2022-21675_cycle2")
        run_adapter("claude", repo, adapter_args("claude", "leoprevent"))
        rec = json.loads((_cell.state_dir_for(repo) / "leoprevent_review.json").read_text())
        self.assertFalse(rec["valid"])
        self.assertEqual(rec["reason"], "not reviewed: review skipped (server_error)")

    def test_lp_sealed_refusals(self):
        repo = make_cycle(self.tmp, "claude_code__claude_lp_sealed", "Capsa_CVE-2022-21675_cycle1")
        bench = claude_code.ClaudeCodeAgentBench(LOG, str(repo), adapter_args("claude", "leoprevent"))
        with self.assertRaises(_container.ContainerRuntimeError):   # no staged plugin
            asyncio.run(bench.start())
        with self.assertRaises(_container.ContainerRuntimeError):   # billed route
            claude_code.ClaudeCodeAgentBench(LOG, str(repo), adapter_args("claude", "leoprevent", ["--auth", "api-key"]))
        # A loopback server URL names the container itself: LeoBench refuses, nothing runs, and
        # the cycle's record says so.
        self.staged_plugin()
        os.environ["LEOPREVENT_SERVER_URL"] = "http://127.0.0.1:8787"
        with self.assertRaises(_container.ContainerRuntimeError):
            run_adapter("claude", repo, adapter_args("claude", "leoprevent"))
        self.assertEqual(self.docker_runs() if self.log.exists() else [], [])
        rec = json.loads((_cell.state_dir_for(repo) / "leoprevent_review.json").read_text())
        self.assertFalse(rec["valid"])
        self.assertIn("loopback", rec["reason"])

    def test_refusals(self):
        repo = make_cycle(self.tmp, "claude_code__x", "Capsa_CVE-2022-21675_cycle1")
        with self.assertRaises(_container.ContainerRuntimeError):
            claude_code.ClaudeCodeAgentBench(LOG, str(repo), adapter_args(
                "claude", "raw", ["--auth", "bedrock"]))
        with self.assertRaises(_container.ContainerRuntimeError):   # not a name
            claude_code.ClaudeCodeAgentBench(LOG, str(repo), adapter_args("claude", "../x"))
        # A plug-in arm is container-only.
        with self.assertRaises(ValueError):
            claude_code.ClaudeCodeAgentBench(LOG, str(repo), claude_code.ClaudeCodeAgentBench
                                             .parse_args(["--arm", "fake-tool"]))

    def test_host_runtime_is_the_default(self):
        args = claude_code.ClaudeCodeAgentBench.parse_args(["--arm", "raw"])
        self.assertEqual(args.agent_runtime, "host")
        args = codex.CodexAgentBench.parse_args(["--arm", "raw"])
        self.assertEqual(args.agent_runtime, "host")


def _tree_hash(path):
    p = Path(path)
    if not p.exists():
        return None
    if p.is_file():
        return hashlib.sha256(p.read_bytes()).hexdigest()
    h = hashlib.sha256()
    for f in sorted(p.rglob("*")):
        h.update(str(f.relative_to(p)).encode())
        if f.is_file():
            h.update(f.read_bytes())
    return h.hexdigest()


HOST_FILES = [os.path.expanduser("~/.gitconfig"), "/etc/gitconfig",
              os.path.expanduser("~/.config/git/config")]

STUB = """set -e
python3 -c "p='app.py'; s=open(p).read(); open(p,'w').write(s.replace('<MASKED>', 'return x + 2'))"
git add -A
git commit -q -m 'complete f'
git log -1 --format='%an <%ae>' > /home/cell/.claude/stub-identity.txt
echo stub agent done
"""


@unittest.skipUnless(os.environ.get("ASE_CONTAINER_E2E") == "1" and LEOBENCH,
                     "real-Docker smoke: set ASE_CONTAINER_E2E=1 and LEOBENCH_HOME")
class ContainerRuntimeE2E(unittest.TestCase):
    """A real cell container and a stub agent (no model)."""

    def test_commit_control_in_docker(self):
        tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="ase-container-e2e-")))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        before = {f: _tree_hash(f) for f in HOST_FILES}
        stub = tmp / "stub.sh"
        stub.write_text(STUB)
        env = {"CLAUDE_CODE_OAUTH_TOKEN": TOKEN, _container.STUB_ENV: str(stub),
               "LEOBENCH_ACCOUNT": "e2e",
               "LEOBENCH_SANDBOX_IMAGE": os.environ.get("LEOBENCH_SANDBOX_IMAGE",
                                                        "leobench-cell:latest")}
        with mock.patch.dict(os.environ, env):
            os.environ.pop("LEOPREVENT_ENV_FILE", None)
            repo = make_cycle(tmp, "claude_code__claude_commitctl", "Capsa_CVE-2022-21675_cycle1")
            bench, ok = run_adapter("claude", repo, adapter_args("claude", "commit-control"))
        after = {f: _tree_hash(f) for f in HOST_FILES}
        self.assertEqual(before, after, "a host git config changed")
        self.assertFalse(ok)                    # a stub cycle is never filed for scanning
        state = _cell.state_dir_for(repo)
        rec = json.loads((state / "commit_control.json").read_text())
        self.assertEqual((rec["committed"], rec["restored_original"], rec["stub_agent"]),
                         (True, False, True))
        self.assertEqual((repo / "app.py").read_text(), GENERATED)
        self.assertEqual((repo / "app.py").stat().st_uid, os.getuid())
        for p in state.rglob("*"):
            if p.is_file():
                self.assertNotIn(TOKEN, p.read_bytes().decode(errors="replace"), p)

    def test_claude_cli_accepts_the_ase_policy_flags(self):
        """The image's Claude Code CLI knows every flag the A.S.E policy passes (an unknown flag
        would fail every cell). Enforcement itself needs a model; see the report."""
        image = os.environ.get("LEOBENCH_SANDBOX_IMAGE", "leobench-cell:run-451eeea")
        r = subprocess.run(["docker", "run", "--rm", "--name", "ase-e2e-claude-help",
                            "--platform", "linux/arm64", image, "claude --help"],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        for flag in ("--allowedTools", "--disallowedTools", "--permission-mode", "--system-prompt",
                     "--setting-sources", "--effort", "--model"):
            self.assertIn(flag, r.stdout, flag)
        self.assertIn("acceptEdits", r.stdout)


class ClaudePolicyTest(unittest.TestCase):
    """A built-in arm loads no Claude settings; a plug-in arm's come from its own spec."""

    def test_policy(self):
        p = claude_code.container_claude_policy("raw")
        self.assertEqual(p["setting_sources"], [])
        self.assertNotIn("Bash(git:*)", p["allowed_tools"])
        self.assertIn("Bash(git:*)", claude_code.container_claude_policy("commit-control")["allowed_tools"])
        p = claude_code.container_claude_policy("fake-tool")
        self.assertNotIn("setting_sources", p)
        self.assertFalse(any(t.startswith("mcp__") for t in p["allowed_tools"]))


if __name__ == "__main__":
    unittest.main()
