"""Host-side Podman helpers for bounded synthetic sandbox probes."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
import json
import os
import platform
import re
import subprocess
import tempfile

from engineering_os.infrastructure.runtime.oci.podman_capture import (
    HOST_INFO,
    PodmanCaptureError,
    podman_json,
    podman_rootless,
)
from engineering_os.infrastructure.runtime.oci.podman_environment import podman_host_env
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch,
    LocalPodmanImage,
    PodmanLaunchError,
    PodmanRunSpec,
    inspect_podman_image,
)
from engineering_os.infrastructure.runtime.oci.sandbox_capture import capture_bounded_process
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    expected_from_spec,
    observe_host_proc_capabilities,
    verify_created_controls,
    verify_inspected_controls,
)


OUTPUT_LIMIT = 64 * 1024
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
_CLEANUP_HOLD = False


def further_probes_blocked() -> bool:
    return _CLEANUP_HOLD


def _hold_further_probes() -> None:
    global _CLEANUP_HOLD
    _CLEANUP_HOLD = True


def reset_cleanup_hold_for_tests() -> None:
    global _CLEANUP_HOLD
    _CLEANUP_HOLD = False


def _run(argv: Sequence[str], *, timeout: float, env: Optional[Mapping[str, str]] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=dict(env) if env is not None else podman_host_env(),
    )


def require_rootless() -> dict[str, Any]:
    try:
        info = podman_json(["info", "--format", "json"], HOST_INFO)
    except PodmanCaptureError as exc:
        raise PodmanLaunchError(str(exc)) from None
    try:
        rootless = podman_rootless(info)
    except PodmanCaptureError as exc:
        raise PodmanLaunchError(str(exc)) from None
    if rootless is not True:
        raise PodmanLaunchError("rootless_runtime_required")
    return {"rootless": True}


def container_presence(container_id: str) -> dict[str, Any]:
    if not _CONTAINER_ID.fullmatch(container_id):
        return {"state": "inspect_error", "error": "invalid_container_id", "present": None}
    try:
        completed = _run(["podman", "container", "exists", container_id], timeout=10)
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


def inspect_container(container_id: str, **expected: Any) -> dict[str, Any]:
    if not _CONTAINER_ID.fullmatch(container_id) and not container_id.startswith("eos-"):
        return {"ok": False, "error": "invalid_container_identity"}
    try:
        completed = _run(["podman", "inspect", container_id, "--format", "json"], timeout=15)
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
    state = payload.get("State") if isinstance(payload.get("State"), dict) else {}
    status = state.get("Status")
    if status in {None, "created", "configured"}:
        verified = verify_created_controls(payload, **expected)
    else:
        verified = verify_inspected_controls(payload, **expected)
    pid = state.get("Pid")
    behavioral = None
    observed_id = payload.get("Id")
    if state.get("Status") == "running" and type(pid) is int and pid > 1:
        link_id = observed_id if isinstance(observed_id, str) else container_id
        behavioral = observe_host_proc_capabilities(
            pid, expected_pid=pid, expected_container_id=link_id if _CONTAINER_ID.fullmatch(str(link_id)) else None,
        )
    if isinstance(observed_id, str) and _CONTAINER_ID.fullmatch(container_id) and observed_id != container_id:
        return {"ok": False, "error": "container_identity_mismatch"}
    return {
        "ok": True,
        "payload": payload,
        "verified": verified,
        "behavioral_caps": behavioral,
        "id": observed_id,
        "name": str(payload.get("Name") or "").lstrip("/"),
        "pid": pid,
        "status": state.get("Status"),
        "started_at": state.get("StartedAt"),
        "exit_code": state.get("ExitCode"),
    }


def runtime_identity() -> dict[str, Any]:
    version = _run(["podman", "version", "--format", "{{.Client.Version}}"], timeout=10)
    parsed: dict[str, Any] = {}
    try:
        raw = podman_json(["info", "--format", "json"], HOST_INFO)
        host = raw.get("host") or raw.get("Host") or {}
        parsed = {
            "rootless": podman_rootless(raw),
            "cgroup_version": host.get("cgroupVersion") or host.get("cgroup_version"),
            "cgroup_manager": host.get("cgroupManager") or host.get("cgroup_manager"),
        }
    except (PodmanCaptureError, AttributeError):
        parsed = {"info_parse_error": True, "rootless": None}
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


def remove_container(container_id: str, *, force: bool = False) -> dict[str, Any]:
    if not _CONTAINER_ID.fullmatch(container_id):
        return {"removed": False, "error": "invalid_container_id"}
    argv = ["podman", "rm", "-v"]
    if force:
        argv.append("-f")
    argv.append(container_id)
    try:
        completed = _run(argv, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"removed": False, "error": type(exc).__name__}
    presence = container_presence(container_id)
    return {
        "removed": completed.returncode == 0 and presence.get("state") == "absent",
        "returncode": completed.returncode,
        "presence": presence,
        "force": force,
        "stderr": (completed.stderr or "")[:500],
    }


def _discover_owned(name: str) -> dict[str, Any]:
    inspected = inspect_container(name)
    container_id = inspected.get("id")
    if inspected.get("ok") and isinstance(container_id, str) and _CONTAINER_ID.fullmatch(container_id):
        if inspected.get("name") == name:
            return {"state": "present", "container_id": container_id}
        return {"state": "inspect_error", "error": "name_identity_mismatch"}
    if inspected.get("error") == "inspect_rc_nonzero":
        return {"state": "absent"}
    return {"state": "inspect_error", "error": inspected.get("error")}


def _cleanup_owned(container_id: Optional[str], name: str) -> dict[str, Any]:
    cleanup = {
        "container_id": container_id,
        "container_absent": False,
        "inspect_error": False,
        "force": False,
        "unresolved": False,
    }
    owned = container_id if isinstance(container_id, str) and _CONTAINER_ID.fullmatch(container_id) else None
    if owned is None:
        discovered = _discover_owned(name)
        cleanup["discovered_by_name"] = discovered.get("state") == "present"
        if discovered.get("state") == "absent":
            cleanup["container_absent"] = True
            return cleanup
        if discovered.get("state") != "present":
            cleanup["unresolved"] = True
            cleanup["inspect_error"] = True
            _hold_further_probes()
            return cleanup
        owned = discovered.get("container_id")
        cleanup["container_id"] = owned
    if not isinstance(owned, str) or not _CONTAINER_ID.fullmatch(owned):
        cleanup["unresolved"] = True
        cleanup["inspect_error"] = True
        _hold_further_probes()
        return cleanup
    presence = container_presence(owned)
    if presence.get("state") == "present":
        removed = remove_container(owned, force=False)
        if not removed.get("removed"):
            try:
                _run(["podman", "kill", owned], timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                cleanup["kill_failed"] = True
            removed = remove_container(owned, force=True)
            cleanup["force"] = True
        cleanup.update(removed)
    elif presence.get("state") == "inspect_error":
        cleanup["inspect_error"] = True
    after_id = container_presence(owned)
    cleanup["presence_after"] = after_id
    cleanup["container_absent"] = after_id.get("state") == "absent"
    cleanup["inspect_error"] = bool(cleanup.get("inspect_error") or after_id.get("state") == "inspect_error")
    if not cleanup["container_absent"] or cleanup["inspect_error"]:
        cleanup["unresolved"] = True
        _hold_further_probes()
    return cleanup


def _create_verified(spec: PodmanRunSpec, image_id: str) -> dict[str, Any]:
    if further_probes_blocked():
        raise PodmanLaunchError("further_probes_blocked_cleanup_unverified")
    require_rootless()
    image = LocalPodmanImage.verify(image_id, inspect_podman_image(image_id))
    argv = spec.create_argv(image.image_id)
    ApprovedPodmanLaunch(spec, image).verify_create(argv)
    before = inspect_container(spec.name)
    if before.get("ok"):
        raise PodmanLaunchError("container_name_collision_or_unverified")
    created_id: Optional[str] = None
    try:
        created = _run(argv, timeout=30)
        raw_id = (created.stdout or "").strip()
        if created.returncode != 0 or not _CONTAINER_ID.fullmatch(raw_id):
            discovered = _discover_owned(spec.name)
            created_id = discovered.get("container_id") if discovered.get("state") == "present" else None
            raise PodmanLaunchError("container_create_failed")
        created_id = raw_id
        inspect_result = inspect_container(created_id, **expected_from_spec(spec, image.image_id))
        verified = inspect_result.get("verified") or {}
        if not inspect_result.get("ok") or not verified.get("ok"):
            raise PodmanLaunchError("mandatory_control_unverified")
        return {
            "argv": argv,
            "image": {"image_id": image.image_id, "manifest_digest": image.manifest_digest},
            "container_id": created_id,
            "inspect_created": inspect_result,
            "spec": spec,
        }
    except Exception:
        _cleanup_owned(created_id, spec.name)
        raise


def start_approved_spec(spec: PodmanRunSpec, image_id: str) -> dict[str, Any]:
    created = _create_verified(spec, image_id)
    start_argv = spec.start_argv(created["container_id"])
    try:
        proc = subprocess.Popen(
            start_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=podman_host_env(),
        )
    except OSError as exc:
        _cleanup_owned(created["container_id"], spec.name)
        raise PodmanLaunchError("container_start_failed") from exc
    return {**created, "proc": proc, "start_argv": start_argv}


def finish_started_spec(
    started: Mapping[str, Any],
    spec: PodmanRunSpec,
    *,
    timeout: float,
    output_limit: int = OUTPUT_LIMIT,
    inspect_while_running: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    proc = started["proc"]
    container_id = str(started.get("container_id") or "")
    captured: dict[str, Any] = {}
    inspect_result: Mapping[str, Any] = {}
    cleanup: dict[str, Any] = {"container_absent": False, "unresolved": True}
    try:
        captured = capture_bounded_process(proc, timeout=timeout, output_limit=output_limit)
        post = inspect_container(
            container_id,
            **expected_from_spec(spec, str((started.get("image") or {}).get("image_id") or "")),
        )
        inspect_result = inspect_while_running or post
        if captured.get("output_overflow") or captured.get("timed_out") or captured.get("read_error"):
            if _CONTAINER_ID.fullmatch(container_id):
                try:
                    _run(["podman", "kill", container_id], timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    captured["kill_failed"] = True
            else:
                captured["kill_failed"] = True
    except Exception as exc:
        captured = {
            "stdout": b"",
            "stderr": b"",
            "exit_code": None,
            "timed_out": False,
            "output_overflow": False,
            "output_truncated": False,
            "read_error": type(exc).__name__,
            "retained_bytes": 0,
        }
        inspect_result = {"ok": False, "error": type(exc).__name__}
    finally:
        cleanup = _cleanup_owned(container_id, spec.name)
    stdout_b = captured.get("stdout") or b""
    stderr_b = captured.get("stderr") or b""
    if isinstance(stdout_b, str):
        stdout = stdout_b
        stderr = stderr_b if isinstance(stderr_b, str) else ""
    else:
        stdout = stdout_b.decode("utf-8", "replace")
        stderr = stderr_b.decode("utf-8", "replace")
    return {
        "argv": started.get("start_argv") or started.get("argv"),
        "create_argv": started.get("argv"),
        "container_id": container_id,
        "exit_code": captured.get("exit_code"),
        "timed_out": captured.get("timed_out"),
        "stdout": stdout,
        "stderr": stderr,
        "output_truncated": captured.get("output_truncated"),
        "output_overflow": captured.get("output_overflow"),
        "read_error": captured.get("read_error"),
        "retained_bytes": captured.get("retained_bytes"),
        "inspect": inspect_result,
        "inspect_created": started.get("inspect_created"),
        "cleanup": cleanup,
        "image": started["image"],
        "further_probes_blocked": further_probes_blocked(),
        "containment_ok": bool(
            (inspect_result or {}).get("ok")
            and ((inspect_result or {}).get("verified") or {}).get("ok")
            and cleanup.get("container_absent") is True
            and not cleanup.get("inspect_error")
            and not cleanup.get("unresolved")
        ),
    }


def run_approved_spec(
    spec: PodmanRunSpec,
    image_id: str,
    *,
    timeout: float,
    output_limit: int = OUTPUT_LIMIT,
) -> dict[str, Any]:
    started = start_approved_spec(spec, image_id)
    try:
        return finish_started_spec(started, spec, timeout=timeout, output_limit=output_limit)
    except Exception:
        _cleanup_owned(started.get("container_id"), spec.name)
        raise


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
