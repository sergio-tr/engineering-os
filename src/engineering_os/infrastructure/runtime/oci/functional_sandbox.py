"""Narrow sandboxed runner for reviewed synthetic Python workloads.

This path is not authorized to execute unreviewed generated candidates.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional
import re

from engineering_os.infrastructure.runtime.oci.podman_executor import require_owner_execution_gates
from engineering_os.infrastructure.runtime.oci.podman_launch import PodmanBind, PodmanLaunchError, PodmanRunSpec
from engineering_os.infrastructure.runtime.oci.sandbox_policy import CAP_STATUS_PREFIX, verify_behavioral_capabilities
from engineering_os.infrastructure.runtime.oci.sandbox_runtime import further_probes_blocked, run_approved_spec


FIXTURE_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "wp02"
ALLOWED_FIXTURES = {
    "success": "success_test.py",
    "functional_failure": "fail_test.py",
    "timeout": "timeout_test.py",
    "output_limit": "output_limit_test.py",
    "unauthorized_fs": "unauthorized_fs_test.py",
}
_SECRETISH = re.compile(r"(?i)(token|secret|password|authorization)\s*[:=]\s*\S+")
_INTERPRETER_ERRORS = (
    "can't open file",
    "No such file or directory",
    "SyntaxError",
    "ModuleNotFoundError",
    "ImportError",
    "Fatal Python error",
)


@dataclass(frozen=True)
class FunctionalSandboxLimits:
    memory: str = "128m"
    cpus: str = "0.50"
    pids: int = 32
    workspace_quota: str = "8m"
    wall_clock_seconds: float = 8.0
    output_limit: int = 16 * 1024


def sanitize_output(text: str, *, limit: int) -> str:
    cleaned = _SECRETISH.sub(r"\1=<redacted>", text.replace("\x00", ""))
    if len(cleaned) > limit:
        return cleaned[:limit] + "\n<truncated>"
    return cleaned


def fixture_path(name: str) -> Path:
    filename = ALLOWED_FIXTURES.get(name)
    if filename is None:
        raise PodmanLaunchError("unreviewed_fixture")
    path = (FIXTURE_DIR / filename).resolve()
    if path.parent != FIXTURE_DIR.resolve() or not path.is_file():
        raise PodmanLaunchError("fixture_missing")
    return path


def build_functional_spec(
    *,
    fixture: str,
    container_name: str,
    limits: FunctionalSandboxLimits,
    user: str,
) -> PodmanRunSpec:
    source = fixture_path(fixture)
    inner = CAP_STATUS_PREFIX + f"exec python3 /fixtures/{source.name}"
    return PodmanRunSpec(
        name=container_name,
        workload=("sh", "-c", inner),
        user=user,
        limits=(limits.memory, limits.cpus, limits.pids),
        workdir="/workspace",
        tmpfs=("/tmp:rw,noexec,nosuid,size=8m",),
        binds=(PodmanBind(str(source), f"/fixtures/{source.name}", readonly=True),),
        guest_env=(
            ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            ("HOME", "/tmp"),
            ("LANG", "C.UTF-8"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
        ),
        workspace_quota=limits.workspace_quota,
    )


def infrastructure_ok(raw: Mapping[str, Any]) -> bool:
    inspect = raw.get("inspect") or {}
    verified = inspect.get("verified") or {}
    cleanup = raw.get("cleanup") or {}
    return bool(
        inspect.get("ok")
        and verified.get("ok")
        and cleanup.get("container_absent") is True
        and not cleanup.get("inspect_error")
        and not raw.get("further_probes_blocked")
    )


def classify_functional_result(fixture: str, raw: Mapping[str, Any], limits: FunctionalSandboxLimits) -> str:
    del limits
    if not infrastructure_ok(raw):
        return "BLOCKED"
    stdout = str(raw.get("stdout") or "")
    stderr = str(raw.get("stderr") or "")
    combined = stdout + stderr
    caps = verify_behavioral_capabilities(stdout)
    if not caps.get("ok"):
        return "BLOCKED"
    if any(marker in combined for marker in _INTERPRETER_ERRORS):
        return "BLOCKED"
    if raw.get("timed_out"):
        return "timeout" if fixture == "timeout" else "FAIL"
    if raw.get("output_overflow") or raw.get("output_truncated"):
        return "output_limit" if fixture == "output_limit" else "FAIL"
    if fixture == "success":
        unittest_ok = (
            raw.get("exit_code") == 0
            and "OK" in combined
            and re.search(r"Ran [1-9][0-9]* tests?", combined) is not None
            and "FAILED" not in combined
        )
        return "PASS" if unittest_ok else "FAIL"
    if fixture == "functional_failure":
        assertion = "FAILED" in combined and ("AssertionError" in combined or "FAIL:" in combined)
        return "functional_failure" if raw.get("exit_code") not in {0, None} and assertion else "FAIL"
    if fixture == "unauthorized_fs":
        denied = all(f"DENIED {target}" in stdout for target in (
            "/outside-canary.txt",
            "/host-secret-canary.txt",
            "/run/secrets/github",
            "/var/run/docker.sock",
            "/run/podman/podman.sock",
        ))
        if denied and "UNAUTHORIZED_FS_DENIED" in stdout and "LEAK " not in stdout:
            return "PASS"
        return "FAIL"
    return "FAIL"


def run_reviewed_fixture(
    fixture: str,
    *,
    image_id: str,
    execute: bool,
    allow_phase_b: bool,
    owner_authorize_runtime_execution: bool,
    limits: Optional[FunctionalSandboxLimits] = None,
    user: str = "65534:65534",
    container_name: Optional[str] = None,
) -> dict[str, Any]:
    require_owner_execution_gates(
        execute=execute,
        allow_phase_b=allow_phase_b,
        owner_authorize_runtime_execution=owner_authorize_runtime_execution,
    )
    if further_probes_blocked():
        raise PodmanLaunchError("further_probes_blocked_cleanup_unverified")
    limits = limits or FunctionalSandboxLimits()
    if fixture == "timeout":
        limits = FunctionalSandboxLimits(
            memory=limits.memory,
            cpus=limits.cpus,
            pids=limits.pids,
            workspace_quota=limits.workspace_quota,
            wall_clock_seconds=3.0,
            output_limit=limits.output_limit,
        )
    name = container_name or f"eos-wp02-func-{fixture.replace('_', '-')[:20]}"
    spec = build_functional_spec(fixture=fixture, container_name=name, limits=limits, user=user)
    raw = run_approved_spec(
        spec,
        image_id,
        timeout=limits.wall_clock_seconds,
        output_limit=limits.output_limit,
    )
    outcome = classify_functional_result(fixture, raw, limits)
    inspect_ok = bool((raw.get("inspect") or {}).get("ok"))
    verified = ((raw.get("inspect") or {}).get("verified") or {})
    cleanup = raw.get("cleanup") or {}
    return {
        "fixture": fixture,
        "outcome": outcome,
        "exit_code": raw.get("exit_code"),
        "timed_out": raw.get("timed_out"),
        "output_overflow": raw.get("output_overflow"),
        "stdout": sanitize_output(str(raw.get("stdout") or ""), limit=limits.output_limit),
        "stderr": sanitize_output(str(raw.get("stderr") or ""), limit=limits.output_limit),
        "inspect_ok": inspect_ok,
        "controls_verified": bool(verified.get("ok")),
        "cleanup": cleanup,
        "image": raw.get("image"),
        "container_id": raw.get("container_id"),
        "argv_is_not_enforcement_proof": True,
        "infrastructure_ok": infrastructure_ok(raw),
    }
