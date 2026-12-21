"""Typed deny-by-default sandbox security policy shared by OCI launchers.

Argv construction is not enforcement proof. Callers must still inspect the
runtime and collect behavioral evidence. Missing mandatory controls fail closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence
import re

def _launch_error(code: str) -> Exception:
    from engineering_os.infrastructure.runtime.oci.podman_launch import PodmanLaunchError

    return PodmanLaunchError(code)


POLICY_ID = "eos.sandbox.policy.v1"
EVIDENCE_SCHEMA = "eos.sandbox.evidence.v2"

FORBIDDEN_FLAGS = frozenset(
    {
        "--privileged",
        "--privileged=true",
        "--env-host",
        "--pid=host",
        "--ipc=host",
        "--network=host",
        "--userns=host",
        "--uts=host",
        "--cgroupns=host",
    }
)
FORBIDDEN_MARKERS = (
    "docker.sock",
    "podman.sock",
    "/.ssh",
    ".ssh/",
    "EOS_GITHUB_TOKEN",
    "GITHUB_TOKEN=",
    "GH_TOKEN=",
    "SSH_AUTH_SOCK=",
)
_SIZE = re.compile(r"[1-9][0-9]*[kKmMgG]?")
_TMPFS = re.compile(
    r"^(/[A-Za-z0-9._/-]+):(rw|ro)(,[A-Za-z0-9=_-]+)*$"
)


@dataclass(frozen=True)
class SandboxSecurityPolicy:
    """Mandatory controls for disposable synthetic OCI workloads."""

    rootless_required: bool = True
    pull_never: bool = True
    read_only_root: bool = True
    network_mode: str = "none"
    userns: str = "keep-id"
    cap_drop: str = "ALL"
    no_new_privileges: bool = True
    pid_namespace: str = "private"
    ipc_namespace: str = "private"
    env_host: bool = False
    http_proxy: bool = False
    workspace_quota_required_for_writes: bool = True
    fail_closed: bool = True

    def mandatory_run_flags(self, *, memory: str, cpus: str, pids: int) -> tuple[str, ...]:
        if self.network_mode != "none":
            raise _launch_error("unapproved_network_access")
        if not (
            _SIZE.fullmatch(memory)
            and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", cpus)
            and float(cpus) > 0
            and type(pids) is int
            and pids > 0
        ):
            raise _launch_error("invalid_launch_resource_limits")
        return (
            "--env-host=false",
            "--http-proxy=false",
            "-i",
            "--pull=never",
            "--log-driver=none",
            "--read-only",
            "--network",
            "none",
            "--userns=keep-id",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pid=private",
            "--ipc=private",
            "--memory",
            memory,
            "--memory-swap",
            memory,
            "--cpus",
            cpus,
            "--pids-limit",
            str(pids),
        )


DEFAULT_POLICY = SandboxSecurityPolicy()


def workspace_tmpfs_option(size: str) -> str:
    if not _SIZE.fullmatch(size):
        raise _launch_error("invalid_workspace_quota")
    return f"/workspace:rw,nosuid,nodev,size={size}"


def validate_tmpfs_entry(value: str) -> None:
    if not isinstance(value, str) or "size=" not in value:
        raise _launch_error("tmpfs_size_required")
    if any(char in value for char in " \t\r\n\x00"):
        raise _launch_error("invalid_tmpfs_option")
    path, _, options = value.partition(":")
    if not path.startswith("/") or ".." in path or not options:
        raise _launch_error("invalid_tmpfs_path")
    size = options.split("size=", 1)[1].split(",", 1)[0]
    if not _SIZE.fullmatch(size):
        raise _launch_error("invalid_tmpfs_size")


def scan_forbidden_argv(argv: Sequence[str]) -> list[str]:
    issues: list[str] = []
    tokens = [str(token) for token in argv]
    joined = " ".join(token for token in tokens if token != "--env-host=false")
    for flag in sorted(FORBIDDEN_FLAGS):
        if flag in tokens or f"{flag}=" in joined:
            issues.append(f"forbidden_flag:{flag}")
    for marker in FORBIDDEN_MARKERS:
        if marker in joined:
            issues.append(f"forbidden_marker:{marker}")
    if "--pid" in tokens:
        idx = tokens.index("--pid")
        if idx + 1 < len(tokens) and tokens[idx + 1] == "host":
            issues.append("forbidden_flag:--pid=host")
    if "--ipc" in tokens:
        idx = tokens.index("--ipc")
        if idx + 1 < len(tokens) and tokens[idx + 1] == "host":
            issues.append("forbidden_flag:--ipc=host")
    return issues


def verify_inspected_controls(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return inspected control booleans. Inspect errors must be handled by caller."""
    host = payload.get("HostConfig") if isinstance(payload.get("HostConfig"), dict) else {}
    cfg = payload.get("Config") if isinstance(payload.get("Config"), dict) else {}
    security_opt = [str(item).lower() for item in (host.get("SecurityOpt") or [])]
    cap_drop = [str(item).upper() for item in (host.get("CapDrop") or [])]
    cap_add = [str(item).upper() for item in (host.get("CapAdd") or [])]
    user = str(cfg.get("User") or "")
    pid_mode = str(host.get("PidMode") or "")
    ipc_mode = str(host.get("IpcMode") or "")
    network_mode = str(host.get("NetworkMode") or "").lower()
    controls = {
        "read_only_root": bool(host.get("ReadonlyRootfs")),
        "network_none": network_mode in {"none", "slug:none"} or network_mode.endswith(":none"),
        # Podman 4.9 expands --cap-drop ALL into the concrete capability list.
        "cap_drop_all": (not cap_add) and ("ALL" in cap_drop or len(cap_drop) >= 8),
        "no_new_privileges": any("no-new-privileges" in item for item in security_opt),
        "memory_limit": int(host.get("Memory") or 0) > 0,
        "cpu_limit": int(host.get("NanoCpus") or 0) > 0 or float(host.get("CpuQuota") or 0) > 0,
        "pids_limit": int(host.get("PidsLimit") or 0) > 0,
        "pid_private": pid_mode in {"", "private"},
        "ipc_private": ipc_mode in {"", "private"},
        "non_root_user": bool(user) and user not in {"0", "0:0", "root"},
        "privileged": bool(host.get("Privileged")),
    }
    missing = [
        name
        for name, ok in controls.items()
        if name != "privileged" and not ok
    ]
    if controls["privileged"]:
        missing.append("privileged")
    if pid_mode == "host" or ipc_mode == "host":
        missing.append("host_namespace")
    return {
        "ok": not missing,
        "controls": controls,
        "missing": missing,
        "pid_mode": pid_mode or "private",
        "ipc_mode": ipc_mode or "private",
        "user": user,
    }


def require_verified_controls(result: Mapping[str, Any]) -> None:
    if not result.get("ok"):
        raise _launch_error("mandatory_control_unverified")
