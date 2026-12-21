"""Host-side Podman helpers for bounded synthetic sandbox probes."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
import json
import os
import platform
import subprocess
import tempfile

from engineering_os.infrastructure.runtime.oci.podman_environment import podman_host_env
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch,
    LocalPodmanImage,
    PodmanLaunchError,
    PodmanRunSpec,
    inspect_podman_image,
)
from engineering_os.infrastructure.runtime.oci.sandbox_policy import verify_inspected_controls


OUTPUT_LIMIT = 64 * 1024


def _run(argv: Sequence[str], *, timeout: float, env: Optional[Mapping[str, str]] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=dict(env) if env is not None else podman_host_env(),
    )


def container_presence(name_or_id: str) -> dict[str, Any]:
    try:
        completed = _run(["podman", "container", "exists", name_or_id], timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "inspect_error", "error": type(exc).__name__, "present": None}
    if completed.returncode == 0:
        return {"state": "present", "present": True, "returncode": 0}
    if completed.returncode == 1:
        return {"state": "absent", "present": False, "returncode": 1}
    return {
        "state": "inspect_error",
        "present": None,
        "returncode": completed.returncode,
        "stderr": (completed.stderr or "")[:500],
    }


def inspect_container(name_or_id: str) -> dict[str, Any]:
    try:
        completed = _run(["podman", "inspect", name_or_id, "--format", "json"], timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": type(exc).__name__}
    if completed.returncode != 0:
        return {"ok": False, "error": "inspect_rc_nonzero", "stderr": (completed.stderr or "")[:500]}
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {"ok": False, "error": "inspect_json_invalid"}
    if isinstance(payload, list):
        if len(payload) != 1 or not isinstance(payload[0], dict):
            return {"ok": False, "error": "inspect_payload_invalid"}
        payload = payload[0]
    if not isinstance(payload, dict):
        return {"ok": False, "error": "inspect_payload_invalid"}
    verified = verify_inspected_controls(payload)
    state = payload.get("State") if isinstance(payload.get("State"), dict) else {}
    return {
        "ok": True,
        "payload": payload,
        "verified": verified,
        "id": payload.get("Id"),
        "name": str(payload.get("Name") or "").lstrip("/"),
        "pid": state.get("Pid"),
        "status": state.get("Status"),
        "started_at": state.get("StartedAt"),
        "exit_code": state.get("ExitCode"),
    }


def runtime_identity() -> dict[str, Any]:
    version = _run(["podman", "version", "--format", "{{.Client.Version}}"], timeout=10)
    info = _run(["podman", "info", "--format", "json"], timeout=15)
    parsed: dict[str, Any] = {}
    if info.returncode == 0:
        try:
            raw = json.loads(info.stdout)
            host = raw.get("host") or raw.get("Host") or {}
            parsed = {
                "rootless": bool((host.get("security") or {}).get("rootless")),
                "cgroup_version": host.get("cgroupVersion") or host.get("cgroup_version"),
                "cgroup_manager": host.get("cgroupManager") or host.get("cgroup_manager"),
            }
        except json.JSONDecodeError:
            parsed = {"info_parse_error": True}
    return {
        "podman_version": (version.stdout or "").strip(),
        "kernel": platform.release(),
        "hostname_redacted": True,
        **parsed,
    }


def image_identity(image_id: str) -> dict[str, Any]:
    inspected = inspect_podman_image(image_id)
    image = LocalPodmanImage.verify(image_id, inspected)
    return {"image_id": image.image_id, "manifest_digest": image.manifest_digest}


def remove_container(name_or_id: str, *, force: bool = False) -> dict[str, Any]:
    argv = ["podman", "rm"]
    if force:
        argv.append("-f")
    argv.append(name_or_id)
    try:
        completed = _run(argv, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"removed": False, "error": type(exc).__name__}
    presence = container_presence(name_or_id)
    return {
        "removed": completed.returncode == 0 and presence.get("state") == "absent",
        "returncode": completed.returncode,
        "presence": presence,
        "force": force,
        "stderr": (completed.stderr or "")[:500],
    }


def start_approved_spec(spec: PodmanRunSpec, image_id: str) -> dict[str, Any]:
    image = LocalPodmanImage.verify(image_id, inspect_podman_image(image_id))
    argv = spec.argv(image.image_id)
    ApprovedPodmanLaunch(spec, image).verify(argv)
    before = container_presence(spec.name)
    if before.get("state") != "absent":
        raise PodmanLaunchError("container_name_collision_or_unverified")
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=podman_host_env(),
    )
    return {"proc": proc, "argv": argv, "image": {"image_id": image.image_id, "manifest_digest": image.manifest_digest}}


def finish_started_spec(
    started: Mapping[str, Any],
    spec: PodmanRunSpec,
    *,
    timeout: float,
    output_limit: int = OUTPUT_LIMIT,
    inspect_while_running: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    proc = started["proc"]
    timed_out = False
    try:
        stdout_b, stderr_b = proc.communicate(timeout=timeout)
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        stdout_b, stderr_b = proc.communicate(timeout=5)
        exit_code = proc.returncode
    stdout = (stdout_b or b"")[:output_limit].decode("utf-8", "replace")
    stderr = (stderr_b or b"")[:output_limit].decode("utf-8", "replace")
    truncated = len(stdout_b or b"") > output_limit or len(stderr_b or b"") > output_limit
    inspect_result = inspect_while_running or inspect_container(spec.name)
    cleanup = {"container_absent": False, "inspect_error": False, "force": False}
    presence = container_presence(spec.name)
    if presence.get("state") == "present":
        removed = remove_container(spec.name, force=False)
        if not removed.get("removed"):
            removed = remove_container(spec.name, force=True)
            cleanup["force"] = True
        cleanup.update(removed)
    elif presence.get("state") == "inspect_error":
        cleanup["inspect_error"] = True
    after = container_presence(spec.name)
    cleanup["presence_after"] = after
    cleanup["container_absent"] = after.get("state") == "absent"
    cleanup["inspect_error"] = bool(cleanup.get("inspect_error") or after.get("state") == "inspect_error")
    return {
        "argv": started["argv"],
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": stdout,
        "stderr": stderr,
        "output_truncated": truncated,
        "inspect": inspect_result,
        "cleanup": cleanup,
        "image": started["image"],
    }


def run_approved_spec(
    spec: PodmanRunSpec,
    image_id: str,
    *,
    timeout: float,
    output_limit: int = OUTPUT_LIMIT,
) -> dict[str, Any]:
    image = LocalPodmanImage.verify(image_id, inspect_podman_image(image_id))
    argv = spec.argv(image.image_id)
    ApprovedPodmanLaunch(spec, image).verify(argv)
    started = start_approved_spec(spec, image_id)
    return finish_started_spec(started, spec, timeout=timeout, output_limit=output_limit)


def disposable_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    tmp = tempfile.TemporaryDirectory(prefix=prefix)
    os.chmod(tmp.name, 0o700)
    return tmp


def write_canary(path: Path, content: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(content)
    os.chmod(path, 0o600)
    import hashlib

    return hashlib.sha256(content).hexdigest()
