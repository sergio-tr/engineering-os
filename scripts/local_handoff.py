"""Render collected local development evidence; no execution or approval."""

import json
import os
from pathlib import Path
import tempfile
from typing import TypedDict


class CommandEvidence(TypedDict):
    argv: list[str]
    exit_code: int
    output: str


def render_handoff(task_id: str, baseline_sha: str,
                   commands: list[CommandEvidence], diff: str,
                   status: str) -> str:
    """Render evidence; status is the observed Git status, not a verdict."""
    sections = []
    codes = []
    for command in commands:
        argv = command["argv"]
        code = command["exit_code"]
        output = command["output"]
        if (not isinstance(argv, list) or not argv
                or any(not isinstance(arg, str) for arg in argv)
                or type(code) is not int or not isinstance(output, str)):
            raise ValueError("Invalid command evidence")
        codes.append(code)
        sections.append(
            "ARGV: " + json.dumps(argv, ensure_ascii=False)
            + f"\nEXIT_CODE: {code}\nOUTPUT:\n{output}\n"
        )
    verdict = ("FAILED" if any(code != 0 for code in codes)
               else "CHECKS_PASSED" if codes else "NOT_TESTED")
    return (
        f"TASK: {task_id}\nBASELINE: {baseline_sha}\nSTATUS: {verdict}\n"
        "\n=== COMMAND EVIDENCE ===\n" + "\n".join(sections)
        + f"\n=== GIT DIFF ===\n{diff}\n=== GIT STATUS ===\n{status}\n"
        + "\nTechnical acceptance requires Owner review.\n"
    )


def write_handoff(workspace: Path, report: str) -> Path:
    """Atomically replace HANDOFF.md in a trusted, Owner-selected workspace."""
    workspace = Path(workspace)
    if workspace.is_symlink() or not workspace.is_dir():
        raise ValueError("Workspace must be a non-symlink directory")
    target = workspace / "HANDOFF.md"
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError("HANDOFF.md must not be a symlink or non-regular file")
    fd, name = tempfile.mkstemp(prefix=".handoff-", suffix=".tmp", dir=workspace)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(report)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return target
