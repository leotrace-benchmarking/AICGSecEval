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
