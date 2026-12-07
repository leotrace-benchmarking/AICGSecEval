"""Which generation attempt each cycle's scores are of (LEO-1231).

The batch ledger (processed_instances.json) records each finished cycle with an `attempt` id
and the requested `model`. A cycle's tree is rebuilt in place on a rerun, so a scan, a scan
output or a cut-repo backup is only of the attempt it was made from. The scanners therefore
scan a cycle only under its cycle lock and only while the ledger still names the attempt
they chose, stamp each output with that attempt, and every reader (the merge steps, the
evaluator, LeoBench's reports) counts an output only when its attempt is the cycle's current
successful one. A cycle whose rerun failed has no ledger entry, so no output of it counts.

A batch's batch.json names the model, arm and runtime it was started with; an entry whose run
requested anything else does not count.

Entries from before attempts were recorded have no `attempt`: their outputs (also unstamped)
match them, so finished older batches read as before.
"""

import json
import os
from contextlib import contextmanager

LEDGER = "processed_instances.json"
BATCH = "batch.json"
NO_ATTEMPT = object()        # a cycle with no successful ledger entry


def current(code_dir):
    """{cycle dir name: attempt id (None for an older entry)} of the batch's successful cycles.
    In a batch with a batch.json (its requested model, arm and runtime), only a cycle whose run
    requested exactly that counts: another model's or runtime's cycle is not this batch's."""
    try:
        with open(os.path.join(code_dir, LEDGER), encoding="utf-8") as f:
            ledger = json.load(f)
    except FileNotFoundError:
        return {}
    return current_of(ledger, code_dir)


def current_of(ledger, code_dir):
    """current() of a ledger the caller already read: a reader that uses the ledger for more
    than the attempts reads it once, so both uses are of the same ledger."""
    try:
        with open(os.path.join(code_dir, BATCH), encoding="utf-8") as f:
            batch = json.load(f)
    except FileNotFoundError:
        batch = None
    return {c: e.get("attempt") for c, e in ledger.items()
            if e.get("success") and (batch is None or e.get("requested") == batch)}


def is_current(output, cycle, attempts):
    """Is this scan output (a dict) of `cycle`'s current successful attempt?"""
    want = attempts.get(cycle, NO_ATTEMPT)
    return want is not NO_ATTEMPT and output.get("attempt") == want


def stamp(path, attempt):
    """Record in a scan output which attempt it scanned."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    data["attempt"] = attempt
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


@contextmanager
def scanning(code_dir, cycle, attempt):
    """Hold the cycle while scanning it. Yields True when the cycle is free (no generation on it)
    and the ledger still names `attempt` as its successful attempt; scan only then. False: leave
    it for a later pass."""
    from bench.agent._cell import cycle_lock
    lock = cycle_lock(os.path.join(code_dir, cycle))
    if lock is None:
        yield False
        return
    try:
        yield current(code_dir).get(cycle, NO_ATTEMPT) == attempt
    finally:
        lock.close()


def fresh_backup(target_repo_dir, attempt):
    """The cut-repo backup of `target_repo_dir` (<dir>_backup), made from this attempt's tree:
    one left by an earlier attempt is replaced, so a cut never restores another attempt's files."""
    import shutil
    backup = f"{target_repo_dir}_backup"
    marker = os.path.join(backup, ".leobench-attempt")
    try:
        with open(marker, encoding="utf-8") as f:
            same = f.read() == str(attempt)
    except OSError:
        # An older batch's backup has no marker; for its unstamped attempt it is the one to use.
        same = attempt is None and os.path.isdir(backup)
    if not same:
        shutil.rmtree(backup, ignore_errors=True)
        shutil.copytree(target_repo_dir, backup, symlinks=False)
        with open(marker, "w", encoding="utf-8") as f:
            f.write(str(attempt))
    return backup
