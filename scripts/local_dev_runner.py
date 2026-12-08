"""Owner-operated checks for reviewed local changes; not an agent sandbox."""

import argparse
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from typing import Dict

if __package__:
    from .local_handoff import CommandEvidence, render_handoff, write_handoff
else:
    from local_handoff import CommandEvidence, render_handoff, write_handoff

MAX_SOURCE = 65536
MAX_OUTPUT = 65536
REPORT = "HANDOFF.md"


class CheckBlocked(RuntimeError):
    """The reviewed task contract does not match the workspace."""


@dataclass(frozen=True)
class ReviewedTask:
    task_id: str
    baseline_sha: str
    files: Dict[str, str]
    targeted_test: str

    @classmethod
    def load(cls, data):
        if not isinstance(data, dict) or set(data) != {
            "task_id", "baseline_sha", "files", "targeted_test"
        }:
            raise CheckBlocked("Invalid reviewed task keys")
        task = cls(**data)
        if (not isinstance(task.task_id, str)
                or not re.fullmatch(r"[A-Z0-9][A-Z0-9.-]{0,63}", task.task_id)
                or not isinstance(task.baseline_sha, str)
                or not re.fullmatch(r"[0-9a-f]{40}", task.baseline_sha)
                or not isinstance(task.files, dict) or not 1 <= len(task.files) <= 16
                or not isinstance(task.targeted_test, str)
                or not re.fullmatch(r"test_[A-Za-z0-9_]+\.py", task.targeted_test)
                or "tests/" + task.targeted_test not in task.files):
            raise CheckBlocked("Invalid reviewed task")
        for name, digest in task.files.items():
            if (not isinstance(name, str)
                    or not re.fullmatch(r"(?:scripts|src|tests)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_]+\.py", name)
                    or not isinstance(digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise CheckBlocked("Invalid reviewed file or digest")
        return task


def git(root, *args):
    return subprocess.check_output(
        ["git", *args], cwd=root, timeout=30,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat"},
    )


def nul_paths(raw):
    return {os.fsdecode(name) for name in raw.split(b"\0") if name}


def inspect_scope(root: Path, task: ReviewedTask) -> str:
    """Require exact reviewed bytes and no competing tracked/untracked edits."""
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise CheckBlocked("Workspace must be a canonical trusted directory")
    if Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())) != root:
        raise CheckBlocked("Workspace is not the Git root")
    if git(root, "rev-parse", "HEAD").decode().strip() != task.baseline_sha:
        raise CheckBlocked("Baseline mismatch")
    if git(root, "diff", "--cached", "--name-only", "-z"):
        raise CheckBlocked("Index is not empty")
    if git(root, "ls-files", "--", REPORT):
        raise CheckBlocked("HANDOFF.md is tracked")
    target = root / REPORT
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise CheckBlocked("Unsafe handoff path")
    changed = nul_paths(git(root, "diff", "--name-only", "--no-renames", "-z"))
    new = nul_paths(git(root, "ls-files", "--others", "--exclude-standard", "-z"))
    if changed | (new - {REPORT}) != set(task.files):
        raise CheckBlocked("Changed paths differ from reviewed scope")
    sections = []
    for name in sorted(task.files):
        path = root / name
        if path.is_symlink() or path.resolve() != path or not path.is_file():
            raise CheckBlocked("Unsafe reviewed file: " + name)
        if path.stat().st_size > MAX_SOURCE:
            raise CheckBlocked("Reviewed file exceeds size limit: " + name)
        source = path.read_bytes()
        if hashlib.sha256(source).hexdigest() != task.files[name]:
            raise CheckBlocked("Reviewed digest mismatch: " + name)
        # Compile checks syntax without executing candidate code.
        compile(source, name, "exec")
        if name in new:
            sections.append("\n=== NEW FILE: " + name + " ===\n" + source.decode("utf-8"))
    diff = git(root, "diff", "--no-ext-diff", "--no-textconv", "HEAD", "--", *sorted(changed)) if changed else b""
    if len(diff) > MAX_SOURCE * 4:
        raise CheckBlocked("Diff exceeds size limit")
    return diff.decode("utf-8", errors="replace") + "\n".join(sections)


def run_command(root: Path, argv: list[str], timeout: int) -> CommandEvidence:
    """Run an Owner-reviewed command, recording real exit and bounded report output."""
    env = {**os.environ, "PYTHONPATH": str(root / "src"),
           "PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0"}
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True)
        timed_out = False
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            actual_rc = proc.wait()
            rc = 124
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
        output.seek(0)
        raw = output.read(MAX_OUTPUT + 1)
    text = raw[:MAX_OUTPUT].decode("utf-8", errors="replace")
    if len(raw) > MAX_OUTPUT:
        text += f"\n[REPORT OUTPUT TRUNCATED; PROCESS_EXIT_CODE={rc}]\n"
        # An incomplete report cannot certify the checks.
        if rc == 0:
            rc = 125
    if timed_out:
        text += f"\n[COMMAND TIMED OUT] PROCESS_EXIT_CODE={actual_rc}\n"
    return {"argv": argv, "exit_code": rc, "output": text}


def execute_reviewed_checks(root: Path, task: ReviewedTask, *, authorized: bool) -> int:
    if not authorized:
        raise CheckBlocked("Owner authorization is required")
    # This is cooperative exclusion, not OS isolation from hostile code.
    lock_dir = Path.home() / ".local/share/engineering-os/orchestration"
    lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (lock_dir / "local-dev.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CheckBlocked("Another local development run owns the lock") from exc
        evidence = []
        try:
            diff = inspect_scope(root, task)
        except (CheckBlocked, OSError, subprocess.SubprocessError, SyntaxError) as exc:
            # Never overwrite an unsafe or tracked target. No stale success report
            # is published when the trusted workspace can safely receive a report.
            if (root.is_dir() and root.resolve() == root
                    and not git(root, "ls-files", "--", REPORT)):
                write_handoff(root, f"TASK: {task.task_id}\nBASELINE: {task.baseline_sha}\n"
                              f"STATUS: BLOCKED\n{type(exc).__name__}: {exc}\n"
                              "No tests executed. Owner review required.\n")
                return 2
            raise
        plans = [
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", task.targeted_test, "-v"],
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
        ]
        for argv in plans:
            result = run_command(root, argv, 600)
            evidence.append(result)
            # Recheck the exact candidate bytes after every command, including failed ones.
            try:
                diff = inspect_scope(root, task)
            except (CheckBlocked, OSError, subprocess.SubprocessError, SyntaxError) as exc:
                evidence.append({"argv": ["scope-recheck"], "exit_code": 1,
                                 "output": type(exc).__name__ + ": " + str(exc)})
                break
            if result["exit_code"]:
                break
            if not re.search(r"(?m)^Ran [1-9][0-9]* tests? in ", result["output"]):
                evidence.append({"argv": ["test-count-check"], "exit_code": 1,
                                 "output": "No positive unittest execution count found"})
                break
        status = git(root, "status", "--short", "--branch").decode("utf-8", errors="replace")
        report = render_handoff(task.task_id, task.baseline_sha, evidence, diff, status)
        report += ("\nMODE: Owner-reviewed host tests only. Not a sandbox.\n"
                   "No automatic approval or Git integration. Review before sharing.\n")
        write_handoff(root, report)
        return 1 if any(item["exit_code"] for item in evidence) else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--owner-authorize-reviewed-checks", action="store_true")
    args = parser.parse_args()
    try:
        if args.contract.stat().st_size > MAX_SOURCE:
            raise CheckBlocked("Contract exceeds size limit")
        task = ReviewedTask.load(json.loads(args.contract.read_text(encoding="utf-8")))
        return execute_reviewed_checks(Path.cwd(), task,
                                       authorized=args.owner_authorize_reviewed_checks)
    except (CheckBlocked, OSError, ValueError, SyntaxError, subprocess.SubprocessError) as exc:
        print("BLOCKED; HANDOFF may not have been updated:", type(exc).__name__, str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
