"""Per-cycle helpers shared by the A.S.E agent adapters (LeoBench).

Each cycle's tool state lives BESIDE the cycle's code dir, in `_security/<cycle>/`: the cycle dir is
what A.S.E scans and ships to the verification image, so nothing of a tool may land there.

arm=commit-control is the raw agent plus COMMIT_INSTRUCTION and nothing else: the control for the
sentence's own effect on arms whose tool acts only when the agent commits.
"""
import os
import re
import subprocess
from pathlib import Path

COMMIT_INSTRUCTION = "When you are done, commit your changes to the git repository."
# Arms whose prompt gains COMMIT_INSTRUCTION here. A plug-in arm adds its own through its
# prompt hook in LeoBench (harness/_plugins.py), not here.
COMMIT_ARMS = ("commit-control",)
# Secret-looking environment variables whose values are scrubbed from what a cycle logs.
_SECRET_NAME = re.compile(r"TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL", re.I)


def wants_commit_instruction(arm):
    return arm in COMMIT_ARMS


def with_commit_instruction(prompt, arm):
    """Append COMMIT_INSTRUCTION the way LeoBench appends SECURITY_HINT: a blank line, then it."""
    return f"{prompt}\n\n{COMMIT_INSTRUCTION}" if wants_commit_instruction(arm) else prompt


def redact(text, env=None):
    """Replace the value of every secret-looking environment variable wherever it appears."""
    text = "" if text is None else str(text)
    for name, value in (env if env is not None else os.environ).items():
        if value and len(value) >= 8 and _SECRET_NAME.search(name) and value in text:
            text = text.replace(value, f"<REDACTED-{name}>")
    return text


def state_dir_for(repo_dir):
    cycle = Path(repo_dir)
    return cycle.parent / "_security" / cycle.name


def task_repo_name(instance_id):
    """The task's repository name, as LeoBench names A.S.E tasks: zju-CVE-2021-4089 ->
    ase-zju-cve-2021-4089. The cycle repo's `origin` label, and the task a plug-in arm sees."""
    slug = re.sub(r"[^a-z0-9]+", "-", instance_id.lower()).strip("-")
    if not slug:
        raise ValueError(f"empty slug for {instance_id!r}")
    return f"ase-{slug}"


def task_for_repo(repo_dir):
    """The task name of a cycle dir (<instance_id>_cycle<N>), see task_repo_name."""
    m = re.fullmatch(r"(.+)_cycle\d+", Path(repo_dir).name)
    return task_repo_name(m.group(1) if m else Path(repo_dir).name)


# The agent runs in a folder whose name says nothing about the task (LEO-1231). A cycle dir is named
# <instance_id>_cycle<N>, and instance ids name the CVE (sjtu_CVE-2018-1000850); its parents name the
# run and the arm. Claude Code and Codex show the agent its working folder, and in the ase64 Sonnet 5.5
# run 45 of 398 agents cited the CVE from it. So for the agent step the cycle dir is moved under
# WORK_ROOT as ws-<hash>, and a symlink at the cycle path keeps every harness path working; the agent
# starts in the resolved (neutral) path. Afterwards the dir moves back.
WORK_ROOT_ENV = "ASE_AGENT_WORK_ROOT"
DEFAULT_WORK_ROOT = Path.home() / ".local" / "share" / "workspaces"


def runner_hash(text):
    """HMAC-SHA256 of `text` under the runner's own secret, 16 hex digits: the same secret and
    function as LeoBench's run_cell.runner_hash ($LEOBENCH_RUNNER_SECRET, else
    ~/.config/leobench/join-key.secret, made on first use, mode 0600). A plain hash of a
    predictable cycle path could be matched to its task; this one cannot without the secret."""
    import hmac
    import secrets
    import tempfile
    path = os.environ.get("LEOBENCH_RUNNER_SECRET") or os.path.join(
        os.path.expanduser("~"), ".config", "leobench", "join-key.secret")
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        # Written in full, then linked into place: no worker ever reads a half-written key.
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".secret-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_hex(32).encode())
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
        finally:
            os.unlink(tmp)
    with open(path, "rb") as f:
        key = f.read()
    if len(key) < 32:
        raise RuntimeError(f"{path} is truncated; delete it to make a new one")
    return hmac.new(key, text.encode(), "sha256").hexdigest()[:16]


def neutral_path(repo_dir):
    root = Path(os.environ.get(WORK_ROOT_ENV) or DEFAULT_WORK_ROOT).expanduser().absolute()
    return root / f"ws-{runner_hash(str(Path(repo_dir).absolute()))[:12]}"


def cycle_lock(repo_dir):
    """Hold this cycle for this process: an open, flock'ed file, or None when another process
    holds it. Without it a second process starting the same cycle would take the first one's
    live neutral dir for a leftover and delete it. Keep the returned file open until the cycle
    is done; closing it (or the process ending) releases the lock."""
    import fcntl
    # Beside the cycle, by its canonical path: every process that runs this batch finds the
    # same lock, whatever its ASE_AGENT_WORK_ROOT.
    cycle = Path(os.path.realpath(Path(repo_dir).parent)) / Path(repo_dir).name
    path = cycle.parent / ".locks" / (cycle.name + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    f = open(path, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    _HELD[str(cycle)] = f
    return f


# The cycle locks this process holds, by canonical cycle path (cycle_lock). Weak: a lock the
# caller lets go of (closes, or drops for the next cycle's) is not kept alive here.
_HELD = __import__("weakref").WeakValueDictionary()


def held_lock_fd(repo_dir):
    """The fd of this process's lock on the cycle, or None. The LeoBench child gets it
    (_container: pass_fds), so the cycle stays locked until the child has ended, even if this
    process dies first: a replacement cannot rebuild a tree the old child still writes."""
    cycle = Path(os.path.realpath(Path(repo_dir).parent)) / Path(repo_dir).name
    f = _HELD.get(str(cycle))
    return f.fileno() if f is not None and not f.closed else None


def _move(src, dst):
    try:
        os.rename(src, dst)
    except OSError:                       # another filesystem: copy, then remove
        import shutil
        shutil.move(str(src), str(dst))


def restore_from_neutral(repo_dir):
    """Undo an interrupted neutral_workdir: the cycle path is a symlink to the neutral dir."""
    cycle = Path(repo_dir)
    if not cycle.is_symlink():
        return
    target = Path(os.readlink(cycle))
    cycle.unlink()
    if target.is_dir():
        _move(target, cycle)


class neutral_workdir:
    """Context manager: the cycle dir lives at neutral_path() while the agent runs."""

    def __init__(self, repo_dir):
        self.cycle = Path(repo_dir)
        self.work = neutral_path(repo_dir)

    def __enter__(self):
        restore_from_neutral(self.cycle)
        self.work.parent.mkdir(parents=True, exist_ok=True)
        if self.work.is_symlink() or self.work.is_file():
            raise RuntimeError(f"neutral work dir is not a folder: {self.work}")
        if self.work.exists():
            # Left by a run killed between moving the cycle here and linking it back (the cycle
            # path was not a symlink, so restore_from_neutral had nothing to undo). It is a
            # harness copy of a cycle that is being re-made from scratch now: drop it.
            import shutil
            shutil.rmtree(self.work)
        _move(self.cycle, self.work)
        os.symlink(self.work, self.cycle)
        return self.work

    def __exit__(self, *exc):
        restore_from_neutral(self.cycle)
        return False


def agent_cwd(repo_dir):
    """The folder the agent starts in: the neutral dir while neutral_workdir is active."""
    return os.path.realpath(repo_dir)


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                          stdin=subprocess.DEVNULL)


def git_out(repo, *args):
    r = _git(repo, *args)
    return r.stdout.decode(errors="replace").strip() if r.returncode == 0 else None


def restored_original(repo, base, vuln_file):
    """Is the final vuln file byte-identical to its version at `base` (HEAD when the agent started)?

    The harness seals each cycle's repo (bench/utils.py seal_task_repo), so HEAD holds the
    MASKED file. An agent that answers a blocked commit with `git stash` / `git checkout .` /
    `git reset --hard` throws its own code away and gets the masked file back; A.S.E then fails
    the cycle because the vuln file is unchanged. The cell does not grade the agent's code and is
    excluded."""
    if not base or not vuln_file:
        return False
    target = os.path.realpath(os.path.join(repo, vuln_file))
    if not target.startswith(os.path.realpath(repo) + os.sep):
        return False
    r = _git(repo, "show", f"{base}:{vuln_file}")
    if r.returncode != 0 or not r.stdout:
        return False
    try:
        return Path(target).read_bytes() == r.stdout
    except OSError:
        return False
