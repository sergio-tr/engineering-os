"""Static final-state verification of disposable, synthetic agent workspaces.

This is not a sandbox or proof of historical behavior. Callers must own and
quiesce the workspace before each scan. Never scan a real project or secrets.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat

from .local_opencode_config import PATH_PATTERN

MAX_ENTRIES = 256
MAX_FILE_BYTES = 65536
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 16
_COMPONENT = re.compile(r"[A-Za-z0-9._-]+")


class WorkspaceBlocked(ValueError):
    """The synthetic workspace cannot safely be verified."""


@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int
    size: int = 0
    sha256: str = ""
    identity: tuple[int, int] = (0, 0)


@dataclass(frozen=True)
class WorkspaceSnapshot:
    workspace: Path
    editable_paths: tuple[str, ...]
    entries: tuple[tuple[str, Entry], ...]


def _paths(editable_paths):
    if not isinstance(editable_paths, list) or not 1 <= len(editable_paths) <= 16:
        raise WorkspaceBlocked("Invalid editable path list")
    if any(not isinstance(p, str) or not PATH_PATTERN.fullmatch(p) for p in editable_paths):
        raise WorkspaceBlocked("Invalid editable path")
    if len(set(editable_paths)) != len(editable_paths):
        raise WorkspaceBlocked("Duplicate editable path")
    return tuple(sorted(editable_paths))


def _mode(info):
    mode = stat.S_IMODE(info.st_mode)
    if info.st_uid != os.getuid() or mode & 0o7022:
        raise WorkspaceBlocked("Unsafe entry owner or mode")
    return mode


def _version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_file(path, info):
    if info.st_nlink != 1 or info.st_size > MAX_FILE_BYTES:
        raise WorkspaceBlocked("Linked or oversized file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or _version(before) != _version(info):
            raise WorkspaceBlocked("File changed during scan")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        if (len(data) != info.st_size or len(data) > MAX_FILE_BYTES
                or _version(os.fstat(fd)) != _version(info)
                or _version(path.lstat()) != _version(info)):
            raise WorkspaceBlocked("File changed during scan")
        return data
    finally:
        os.close(fd)


def _scan(workspace, editable):
    if (not isinstance(workspace, Path) or workspace.anchor != "/"
            or workspace == Path("/") or ".." in workspace.parts
            or workspace.resolve() != workspace):
        raise WorkspaceBlocked("Workspace must be a canonical absolute directory")
    root = workspace.lstat()
    if not stat.S_ISDIR(root.st_mode) or _mode(root) & 0o077:
        raise WorkspaceBlocked("Workspace must be private and Owner-owned")
    entries = {}
    sources = {}
    total = 0

    def visit(path, name, info, depth):
        nonlocal total
        if len(entries) >= MAX_ENTRIES or depth > MAX_DEPTH:
            raise WorkspaceBlocked("Workspace entry or depth limit")
        mode = _mode(info)
        if stat.S_ISDIR(info.st_mode):
            entries[name] = Entry("directory", mode, identity=(info.st_dev, info.st_ino))
            # Directory iteration is bounded by the entry limit, not a full list.
            with os.scandir(path) as iterator:
                for child in iterator:
                    if child.name == ".git" or not _COMPONENT.fullmatch(child.name):
                        raise WorkspaceBlocked("Non-synthetic or unsafe entry")
                    child_name = child.name if not name else name + "/" + child.name
                    visit(path / child.name, child_name, child.stat(follow_symlinks=False), depth + 1)
            if _version(path.lstat()) != _version(info):
                raise WorkspaceBlocked("Directory changed during scan")
        elif stat.S_ISREG(info.st_mode):
            if total + info.st_size > MAX_TOTAL_BYTES:
                raise WorkspaceBlocked("Workspace byte limit")
            data = _read_file(path, info)
            total += len(data)
            entries[name] = Entry("file", mode, len(data), hashlib.sha256(data).hexdigest())
            if name in editable:
                sources[name] = data
        else:
            raise WorkspaceBlocked("Non-regular workspace entry")

    visit(workspace, "", root, 0)
    for name in editable:
        parent = str(Path(name).parent)
        if parent not in entries or entries[parent].kind != "directory":
            raise WorkspaceBlocked("Editable file parent missing")
        if name in entries and (entries[name].kind != "file" or entries[name].mode & 0o111):
            raise WorkspaceBlocked("Editable source must be a non-executable regular file")
    return tuple(sorted(entries.items())), sources


def capture_workspace(workspace: Path, editable_paths: list[str]) -> WorkspaceSnapshot:
    """Capture all entries, including ignored files, before a trusted synthetic run."""
    editable = _paths(editable_paths)
    try:
        entries, _ = _scan(workspace, editable)
    except (OSError, RuntimeError) as exc:
        raise WorkspaceBlocked("Workspace scan failed") from exc
    return WorkspaceSnapshot(workspace, editable, entries)


def verify_candidate(workspace: Path, baseline: WorkspaceSnapshot) -> dict:
    """Return static evidence only; never import, execute or accept generated code."""
    if not isinstance(baseline, WorkspaceSnapshot) or workspace != baseline.workspace:
        raise WorkspaceBlocked("Snapshot does not belong to this workspace")

    def result(status, changed=(), digests=None):
        return {"status": status, "changed_paths": list(changed),
                "candidate_digests": dict(digests or {}), "functional_status": "NOT_TESTED"}

    try:
        current, sources = _scan(workspace, baseline.editable_paths)
    except (WorkspaceBlocked, OSError, RuntimeError):
        return result("UNSAFE_WORKSPACE")
    old, new = dict(baseline.entries), dict(current)
    editable = set(baseline.editable_paths)
    # Compare every entry, including directories and files not listed in the task.
    if any(old.get(name) != new.get(name) for name in (old.keys() | new.keys()) - editable):
        return result("SCOPE_VIOLATION")
    changed = []
    for name in baseline.editable_paths:
        previous, candidate = old.get(name), new.get(name)
        if candidate is None:
            if previous is not None:
                return result("SCOPE_VIOLATION")
            continue
        if previous is not None and previous.mode != candidate.mode:
            return result("SCOPE_VIOLATION")
        if previous is None or previous.sha256 != candidate.sha256:
            changed.append(name)
    if not changed:
        return result("UNCHANGED")
    if set(changed) != editable:
        return result("INCOMPLETE_CHANGES", changed)
    digests = {name: new[name].sha256 for name in changed}
    for name in changed:
        try:
            # UTF-8 repository policy; compile only, no exec/import.
            compile(sources[name].decode("utf-8"), name, "exec", dont_inherit=True)
        except (UnicodeError, ValueError, SyntaxError, RecursionError):
            return result("INVALID_SOURCE", changed, digests)
    return result("STATIC_REVIEWABLE", changed, digests)


def summarize_attempt(process_result: dict, candidate_result: dict) -> dict:
    """Separate process completion from final-state evidence; never authorize integration."""
    normal = (type(process_result.get("exit_code")) is int
              and process_result["exit_code"] == 0
              and process_result.get("stop_reason") == "NORMAL_EXIT"
              and process_result.get("protocol_stop", "MISSING") is None
              and type(process_result.get("completed_writes")) is int
              and process_result["completed_writes"] > 0)
    reviewable = candidate_result.get("status") == "STATIC_REVIEWABLE"
    return {"attempt_status": "CANDIDATE_READY_REVIEW_REQUIRED" if normal and reviewable else "BLOCKED_OR_FAILED",
            "process_normal": normal, "candidate_status": candidate_result.get("status"),
            "functional_status": "NOT_TESTED", "integration_authorized": False}
