"""Container runtime for the A.S.E agent adapters (`--agent_runtime container`).

The default runtime (`host`) is the published one: the agent runs on this machine, Claude through
the Claude Agent SDK and Codex as `codex exec` in its workspace-write sandbox. The container
runtime runs every other arm: the fork still prepares the cycle on the host exactly as before
(copy, mask, seal, prompt), then LeoBench's harness/container_agent.py runs the agent step inside
the `leobench-cell` container, the same machinery LeoBench's synthetic harness uses, and the fork
continues as before (the vuln-file check, extraction, records, verification later).

Arms: raw, leoprevent and commit-control are LeoBench's built-ins; any other arm name is a LeoBench
plug-in arm ($LEOBENCH_PLUGINS, harness/_plugins.py), which LeoBench validates and runs. Agents:
any agent LeoBench runs, a plug-in agent included.

Records, beside the cycle dir in `_security/<cycle>/` (the paths LeoBench's A.S.E reports read):
  commit_control.json    {mode, committed, project_repo} plus restored_original and runtime
  leoprevent_review.json LeoBench's record of the plugin client log (reviewed, signal, reason,
                         review_count, reviews, verdicts, rule_ids, fired, valid) plus
                         restored_original, tool (provenance) and runtime; LeoBench also copies
                         the client log to leoprevent_client.log (and keeps _leoprevent/)
  <review_field>.json    a plug-in arm's record (its Arm.review_field), plus restored_original,
                         tool (provenance) and runtime
  container_agent.json   LeoBench's full result (status, returncode, image, tool policy, ...)
  conversation.txt, result.diff, and LeoBench's per-cell dirs (_claude, _codex, _gemini, ...)

Secrets stay in the environment: CLAUDE_CODE_OAUTH_TOKEN (or $LEOPREVENT_ENV_FILE), the staged
Codex auth.json, the Vertex relay key, and whatever a plug-in forwards by name. Nothing secret is
put on the LeoBench command line.

The leoprevent arm runs the plugin snapshot run25_gen.sh staged from $LEOPREVENT_PLUGIN_DIR
($LEOPREVENT_PLUGIN_STAGED, LeoBench's `container_agent.py stage-leoprevent`) against the server
at $LEOPREVENT_SERVER_URL (host.docker.internal:8787 for these batches; the adapters'
--leoprevent_server_url is a host-runtime option). Claude/Codex use subscription auth; Gemini
uses Vertex auth. The review server credential never becomes a coding-agent credential.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from bench.agent import _cell

# LeoBench's own arms; anything else is a plug-in arm LeoBench validates.
BUILTIN_ARMS = ("raw", "commit-control", "leoprevent")
# The run's staged Linux LeoPrevent plugin (LeoBench's `container_agent.py stage-leoprevent`).
LEOPREVENT_STAGED_ENV = "LEOPREVENT_PLUGIN_STAGED"
AUTHS = ("subscription", "api-key", "vertex")
# TESTS ONLY: a stub script run in the container instead of the agent (no model). Every record of
# a cell run this way says stub_agent: true.
STUB_ENV = "ASE_CONTAINER_STUB_AGENT"
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


class ContainerRuntimeError(RuntimeError):
    pass


# Circuit breaker. On 2026-10-08 Codex's workspace credits ran out and 209 cycles failed in a
# row, each in ~6 s, with nothing stopping the run (A.S.E catches every Exception per cycle and
# moves on). A rate limit, or this many non-ok cycles in a row, now ends the process instead:
# SystemExit is not an Exception, so it passes A.S.E's per-cycle handler, and the cycle is not
# recorded, so a resume redoes it.
MAX_CONSECUTIVE_FAILURES = 3
STOP_EXIT_CODE = 75
_consecutive_failures = 0


def _breaker(status):
    global _consecutive_failures
    if status in ("ok", "empty"):
        _consecutive_failures = 0
        return None
    _consecutive_failures += 1
    if status == "rate-limited":
        return "agent rate-limited or out of credits"
    if _consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
        return f"{_consecutive_failures} non-ok agent cycles in a row (last: {status})"
    return None


# The statuses A.S.E files as processed (LEO-1231). Anything else (refused, model-fallback,
# audit-incomplete, a failure) is not this model's finished work: A.S.E must not file it, and a
# resume retries it. "unreviewed" is filed on purpose, with its review record marked invalid.
ACCEPTED_STATUSES = ("ok", "empty", "unreviewed")


def accepted(res):
    """Is LeoBench's result a cycle A.S.E may file and scan? Never for the tests' stub agent,
    which is no model and runs with the internet open."""
    return (res.get("returncode") == 0 and res.get("status") in ACCEPTED_STATUSES
            and not res.get("stub_agent"))


# The LeoBench container_agent.py CAPABILITY this fork needs.
REQUIRED_CAPABILITY = 6


def leobench_entry(leobench_home):
    """harness/container_agent.py in the LeoBench checkout ($LEOBENCH_HOME), or raise."""
    if not leobench_home:
        raise ContainerRuntimeError("--agent_runtime container needs the LeoBench checkout: set "
                                    "$LEOBENCH_HOME or pass --leobench_home")
    entry = Path(leobench_home) / "harness" / "container_agent.py"
    if not entry.is_file():
        raise ContainerRuntimeError(f"no harness/container_agent.py under {leobench_home}")
    # An older checkout lacks safeguards this fork relies on (LEO-1231: closed cells at neutral
    # paths, per-cell proxy records, the model and audit checks, `stop`). It says what it has.
    r = subprocess.run([sys.executable, str(entry), "capability"], capture_output=True, text=True)
    have = int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else 0
    if have < REQUIRED_CAPABILITY:
        raise ContainerRuntimeError(f"the LeoBench checkout {leobench_home} has capability {have}, "
                                    f"this fork needs {REQUIRED_CAPABILITY}: update it")
    return entry


def stop_leftover(repo_dir, leobench_home):
    """Remove the container an earlier attempt at this cycle left running (its run_cell was
    killed): it would keep writing into the cycle's work tree while it is rebuilt."""
    entry = leobench_entry(leobench_home)
    # LeoBench names the container by the work tree (capability 6), so any launch's leftover
    # on this cycle is found, whatever state dir it used.
    r = subprocess.run([sys.executable, str(entry), "stop", "--work", str(repo_dir)],
                       capture_output=True, text=True)
    if r.returncode:
        raise ContainerRuntimeError(f"cannot stop the earlier attempt's container: "
                                    f"{(r.stderr or r.stdout).strip()}")


def add_args(parser):
    """--agent_runtime and --leobench_home, shared by the adapters."""
    parser.add_argument("--agent_runtime", type=str, choices=["host", "container"], default="host",
                        help="host = the agent runs on this machine (the published A.S.E runs); "
                             "container = the agent step runs in LeoBench's cell container "
                             "(see bench/agent/_container.py)")
    parser.add_argument("--leobench_home", type=str, default=os.environ.get("LEOBENCH_HOME"),
                        help="LeoBench checkout for --agent_runtime container (default $LEOBENCH_HOME)")


class ContainerRuntime:
    """One cycle's agent step in a LeoBench cell container."""

    def __init__(self, agent, arm, repo_dir, model, logger, *, effort=None,
                 auth="subscription", env_file=None, leobench_home=None,
                 claude_policy=None, timeout=None, leoprevent_plugin=None):
        for what, v in (("agent", agent), ("arm", arm)):
            if not isinstance(v, str) or not _NAME.fullmatch(v):
                raise ContainerRuntimeError(f"invalid {what} name {v!r}")
        required_auth = "vertex" if agent == "gemini" else "subscription"
        if arm == "leoprevent" and auth != required_auth:
            raise ContainerRuntimeError("--arm leoprevent in the container runs on --auth "
                                        f"{required_auth} with {agent}")
        if auth not in AUTHS:
            raise ContainerRuntimeError(f"--agent_runtime container supports --auth "
                                        f"{' or '.join(AUTHS)}, not {auth!r}")
        if not model:
            raise ContainerRuntimeError("--agent_runtime container needs the model named")
        self.agent, self.arm, self.model = agent, arm, model
        self.repo = Path(repo_dir)
        self.state = _cell.state_dir_for(repo_dir)
        self.task = _cell.task_for_repo(repo_dir)
        self.logger = logger
        self.effort, self.auth, self.env_file = effort, auth, env_file
        self.leobench_home = leobench_home or os.environ.get("LEOBENCH_HOME")
        self.claude_policy = claude_policy or {}
        self.timeout = timeout
        self.leoprevent_plugin = (leoprevent_plugin or os.environ.get(LEOPREVENT_STAGED_ENV)
                                  if arm == "leoprevent" else None)
        self.result = None

    @property
    def plugin_arm(self):
        return self.arm not in BUILTIN_ARMS

    def check(self):
        """Fail before any cycle runs: LeoBench present, the staged plugin on the leoprevent arm,
        and a plug-in arm's own run-level check (LeoBench `container_agent.py check-arm`, recorded
        once per run beside the batch and refused when it later differs)."""
        entry = leobench_entry(self.leobench_home)
        if self.arm == "leoprevent" and not (
                self.leoprevent_plugin
                and os.path.isfile(os.path.join(self.leoprevent_plugin, ".staged-from"))):
            raise ContainerRuntimeError(
                f"--arm leoprevent needs the staged Linux plugin (${LEOPREVENT_STAGED_ENV}, "
                f"LeoBench's `container_agent.py stage-leoprevent`); got "
                f"{self.leoprevent_plugin!r}")
        if self.plugin_arm and not os.environ.get(STUB_ENV):
            out = self.repo.parent   # the batch dir: one check per batch, recorded there
            r = subprocess.run([sys.executable, str(entry), "check-arm", self.arm, str(out)],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL)
            if r.returncode != 0:
                raise ContainerRuntimeError(f"arm {self.arm}: "
                                            + _cell.redact(r.stderr.strip()[-2000:]))

    def command(self, prompt_file, system_prompt_file, result_file):
        """The LeoBench command line. Paths and choices only: no secret is ever on it."""
        cmd = [sys.executable, str(leobench_entry(self.leobench_home)), "run",
               "--work", _cell.agent_cwd(self.repo), "--state", str(self.state), "--agent", self.agent,
               "--model", self.model, "--arm", self.arm, "--task", self.task,
               "--prompt-file", str(prompt_file), "--auth", self.auth,
               "--result", str(result_file)]
        if self.effort:
            cmd += ["--effort", self.effort]
        if self.arm == "commit-control":
            cmd += ["--project-repo", self.task]
        if self.arm == "leoprevent":
            cmd += ["--leoprevent-plugin", str(self.leoprevent_plugin)]
        if self.env_file:
            cmd += ["--env-file", str(self.env_file)]
        if self.timeout:
            cmd += ["--timeout", str(int(self.timeout))]
        if self.agent == "claude":
            p = self.claude_policy
            if "allowed_tools" in p:
                cmd += ["--claude-allowed-tools", ",".join(p["allowed_tools"])]
            if "disallowed_tools" in p:
                cmd += ["--claude-disallowed-tools", ",".join(p["disallowed_tools"])]
            if p.get("permission_mode"):
                cmd += ["--claude-permission-mode", p["permission_mode"]]
            if "setting_sources" in p:
                cmd += ["--claude-setting-sources", ",".join(p["setting_sources"])]
            if system_prompt_file:
                cmd += ["--claude-system-prompt-file", str(system_prompt_file)]
        stub = os.environ.get(STUB_ENV)
        if stub:
            cmd += ["--stub-agent", stub]
        return cmd

    def run(self, prompt, vuln_file):
        """Run the agent step; write the cycle's records; return True when the agent exited 0."""
        base = _cell.git_out(self.repo, "rev-parse", "HEAD")
        self.state.mkdir(parents=True, exist_ok=True)
        prompt_file = self.state / "prompt.txt"
        prompt_file.write_text(prompt, encoding="utf-8")
        sp_file = None
        if self.agent == "claude" and self.claude_policy.get("system_prompt") is not None:
            sp_file = self.state / "system_prompt.txt"
            sp_file.write_text(self.claude_policy["system_prompt"], encoding="utf-8")
        # A result file of this attempt's own: a LeoBench child of an earlier attempt whose
        # parent died can still finish and write its result, and that must never be read as
        # this attempt's.
        import uuid
        for old in self.state.glob("container_agent.result*.json"):
            old.unlink()
        result_file = self.state / f"container_agent.result.{uuid.uuid4().hex}.json"
        cmd = self.command(prompt_file, sp_file, result_file)
        self.logger.info(f"container agent ({self.agent}, {self.arm}): {self.repo}")
        # The child holds the cycle lock too (_cell.held_lock_fd), until it has ended.
        lock_fd = _cell.held_lock_fd(self.repo)
        r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           pass_fds=(lock_fd,) if lock_fd is not None else ())
        for line in (r.stdout + r.stderr).splitlines()[-40:]:
            self.logger.info(f"container agent: {_cell.redact(line)}")
        try:
            res = json.loads(result_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            res = {"error": f"container_agent.py exited {r.returncode} without a result"}
        self.result = res
        if res.get("error"):
            if self.arm == "leoprevent":
                self._write("leoprevent_review.json", {
                    "reviewed": False, "valid": False, "review_count": 0,
                    "restored_original": False, "runtime": "container",
                    "reason": f"not run: {res['error']}"})
            elif self.plugin_arm:
                self._write(f"{self._field(res)}.json", {
                    "reviewed": False, "valid": False, "restored_original": False,
                    "runtime": "container", "reason": f"not run: {res['error']}"})
            stop = _breaker("not-run")
            if stop:
                self.logger.error(f"LEOBENCH STOP: {stop}: {res['error']}; ending the run")
                raise SystemExit(STOP_EXIT_CODE)
            raise ContainerRuntimeError(f"container agent step failed: {res['error']}")
        restored = _cell.restored_original(self.repo, base, vuln_file)
        extra = {"restored_original": restored, "runtime": "container",
                 "stub_agent": bool(res.get("stub_agent"))}
        if res.get("status") not in ("ok", "empty"):
            # The agent did not finish (2026-10-08: Codex "workspace is out of credits" made
            # each cycle exit 1 after ~6 s). A.S.E already files the cycle as failed because we
            # return False, but the record must not read as a valid cell either.
            extra.update({"valid": False,
                          "reason": f"agent {res.get('status')} (rc={res.get('returncode')})"})
            lp = res.get("leoprevent_review") or {}
            if self.arm == "leoprevent" and res.get("status") == "unreviewed":
                # The agent finished, the plugin never reviewed (fail-open, server error).
                extra["reason"] = (f"not reviewed: {lp.get('signal')}"
                                   + (f" ({lp['reason']})" if lp.get("reason") else ""))
        if self.arm == "commit-control":
            rec = dict(res.get("commit_control") or {})
            rec.update(extra)
            self._write("commit_control.json", rec)
        elif self.arm == "leoprevent":
            review = dict(res.get("leoprevent_review") or
                          {"reviewed": False, "valid": False, "review_count": 0,
                           "reason": "no leoprevent_review in LeoBench's result"})
            review.update(extra)
            review["tool"] = res.get("tool") or {}
            self._write("leoprevent_review.json", review)
            self.logger.info(f"leoprevent record: reviewed={review.get('reviewed')} "
                             f"reviews={review.get('review_count')} "
                             f"rules={review.get('rule_ids')} valid={review.get('valid')}")
        elif self.plugin_arm:
            field = self._field(res)
            review = dict(res.get(field) or {"reason": f"no {field} in LeoBench's result"})
            review.setdefault("valid", bool(review.get("reviewed", True)))
            review.update(extra)
            review["tool"] = res.get("tool") or {}
            self._write(f"{field}.json", review)
            self.logger.info(f"{self.arm} record: {review.get('reason') or review.get('signal')}")
        self.logger.info(f"container agent status={res.get('status')} rc={res.get('returncode')} "
                         f"elapsed={res.get('elapsed_s')}s")
        stop = _breaker(res.get("status"))
        if stop:
            self.logger.error(f"LEOBENCH STOP: {stop}; ending the run, resume when fixed")
            raise SystemExit(STOP_EXIT_CODE)
        return accepted(res)

    def _field(self, res):
        """The record name of a plug-in arm: LeoBench's result names it (review_field)."""
        field = res.get("review_field") or f"{self.arm}_review"
        if not _NAME.fullmatch(field.replace("_", "-")):
            raise ContainerRuntimeError(f"invalid review_field {field!r}")
        return field

    def _write(self, name, record):
        (self.state / name).write_text(_cell.redact(json.dumps(record, indent=2)),
                                       encoding="utf-8")
