"""Trusted disposable workspace preparation for sandboxed executions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
import os
import re
import shutil
import stat
import tempfile

from engineering_os.domain.models import utc_now
from engineering_os.infrastructure.evidence import ERROR, SYNTHETIC


FORBIDDEN_WORKSPACE_MARKERS = (
    "/home/",
    "/root/",
    ".ssh",
    ".cursor",
    "docker.sock",
    "podman.sock",
    ".git-credentials",
    "EOS_GITHUB_TOKEN",
)


@dataclass
class WorkspaceSpec:
    workspace_id: str
    execution_id: str
    project_id: str
    host_path: str
    container_path: str = "/workspace"
    size_limit_bytes: int = 64 * 1024 * 1024
    read_only_project_snapshot: bool = True
    allow_git_push: bool = False
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
            "execution_id": self.execution_id,
            "project_id": self.project_id,
            "host_path": self.host_path,
            "container_path": self.container_path,
            "size_limit_bytes": self.size_limit_bytes,
            "read_only_project_snapshot": self.read_only_project_snapshot,
            "allow_git_push": self.allow_git_push,
            "created_at": self.created_at,
        }


class WorkspacePrepError(RuntimeError):
    def __init__(self, message: str, *, code: str = "workspace_error") -> None:
        super().__init__(message)
        self.code = code


def default_workspace_root() -> Path:
    return Path(tempfile.gettempdir()).resolve() / "eos-workspaces"


def validate_workspace_path(path: str, *, root: Optional[Path] = None) -> List[str]:
    errors: List[str] = []
    candidate = Path(path)
    try:
        resolved = candidate.resolve()
        base = root or default_workspace_root()
        if not candidate.is_absolute() or resolved == base or not resolved.is_relative_to(base):
            errors.append("workspace_outside_allowlist")
        if candidate != resolved:
            errors.append("path_escape")
    except (OSError, RuntimeError, ValueError):
        return ["path_escape"]
    for marker in FORBIDDEN_WORKSPACE_MARKERS:
        if marker in str(resolved):
            errors.append(f"forbidden_marker:{marker}")
    if ".." in candidate.parts or any(char in path for char in ",\n\r\x00"):
        errors.append("path_escape")
    return sorted(set(errors))


def _owned_path(path: Path, expected_kind: int) -> bool:
    info = path.lstat()
    return (
        stat.S_IFMT(info.st_mode) == expected_kind
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
    )


def _check_workspace_root(root: Path) -> None:
    temp_root = Path(tempfile.gettempdir()).resolve()
    if root == temp_root or not root.is_relative_to(temp_root):
        raise WorkspacePrepError("workspace_root_outside_allowlist")
    for path in (root, *root.parents):
        if path == temp_root:
            break
        if not _owned_path(path, stat.S_IFDIR):
            raise WorkspacePrepError("workspace_root_untrusted")


def _workspace_record(execution_id: str, project_id: str) -> str:
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value) for value in (
        execution_id, project_id,
    )):
        raise WorkspacePrepError("workspace_identity_invalid")
    return f"execution_id={execution_id}\nproject_id={project_id}\n"


def verify_workspace_binding(spec: WorkspaceSpec, *, root: Optional[Path] = None) -> Path:
    """Resolve the exact host allocation authenticated by the launch identity."""
    base = root or default_workspace_root()
    expected_id = f"ws-{spec.execution_id[-12:]}"
    record = _workspace_record(spec.execution_id, spec.project_id)
    target = base / expected_id
    if (
        spec.workspace_id != expected_id
        or Path(spec.host_path) != target
        or validate_workspace_path(spec.host_path, root=base)
    ):
        raise WorkspacePrepError("workspace_source_mismatch")
    try:
        _check_workspace_root(base)
        marker = target / ".eos-workspace"
        if not _owned_path(target, stat.S_IFDIR) or not _owned_path(marker, stat.S_IFREG):
            raise WorkspacePrepError("workspace_storage_untrusted")
        with marker.open(encoding="utf-8") as stream:
            if stream.read(len(record) + 1) != record:
                raise WorkspacePrepError("workspace_identity_mismatch")
    except (OSError, UnicodeError) as exc:
        raise WorkspacePrepError("workspace_allocation_unavailable") from exc
    return target


class WorkspacePreparer:
    def __init__(self, *, root: Optional[Path] = None) -> None:
        self.root = (root or default_workspace_root()).absolute()
        temp_root = Path(tempfile.gettempdir()).resolve()
        if self.root == temp_root or not self.root.is_relative_to(temp_root) or ".." in self.root.parts:
            raise WorkspacePrepError("workspace_root_outside_allowlist")
        for part in reversed(self.root.parents):
            if part != temp_root and part.is_relative_to(temp_root):
                part.mkdir(mode=0o700, exist_ok=True)
                _check_workspace_root(part)
        self.root.mkdir(mode=0o700, exist_ok=True)
        _check_workspace_root(self.root)

    def readiness(self) -> Dict[str, Any]:
        return {
            "status": "READY",
            "ok": True,
            "root": str(self.root),
            "size_limit_bytes": 64 * 1024 * 1024,
            "cross_project_mounts": False,
            "host_home_access": False,
            "github_credential_mounts": False,
            "podman_socket_access": False,
            "git_push_from_sandbox": False,
            "evidence_class": SYNTHETIC,
        }

    def prepare(
        self,
        *,
        execution_id: str,
        project_id: str,
        size_limit_bytes: int = 64 * 1024 * 1024,
    ) -> WorkspaceSpec:
        workspace_id = f"ws-{execution_id[-12:]}"
        host_path = self.root / workspace_id
        record = _workspace_record(execution_id, project_id)
        _check_workspace_root(self.root)
        if validate_workspace_path(str(host_path), root=self.root):
            raise WorkspacePrepError("workspace_source_mismatch")
        try:
            host_path.mkdir(mode=0o755)
        except FileExistsError:
            pass
        else:
            with (host_path / ".eos-workspace").open("x", encoding="utf-8") as stream:
                stream.write(record)
        spec = WorkspaceSpec(workspace_id, execution_id, project_id, str(host_path),
                             size_limit_bytes=size_limit_bytes)
        verify_workspace_binding(spec, root=self.root)
        return spec

    def cleanup(self, spec: WorkspaceSpec) -> Dict[str, Any]:
        try:
            path = verify_workspace_binding(spec, root=self.root)
        except WorkspacePrepError as exc:
            return {"cleaned": False, "reason": str(exc), "evidence_class": ERROR}
        shutil.rmtree(path, ignore_errors=False)
        return {"cleaned": True, "workspace_id": spec.workspace_id}
