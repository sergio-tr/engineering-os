"""Dedicated network-probe OCI image resolution (EOS-12.1).

Independent from ACP fixture Alpine/BusyBox selection. Owner must pass an
immutable local image ID or digest. Never pulls. Host inspect is injectable
so offline tests stay synthetic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence
import platform
import re

from engineering_os.infrastructure.runtime.oci.oci_process import (
    PYTHON_CHECK_OUTPUT_LIMITS, OciOutputError, SubprocessOciHandle,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch, LocalPodmanImage, PodmanLaunchError, PodmanRunSpec, inspect_podman_image,
    is_immutable_image_ref, local_image_id,
)
from engineering_os.domain.models import new_id
from engineering_os.infrastructure.evidence import ERROR, SYNTHETIC, UNAVAILABLE


class ProbeImageError(RuntimeError):
    def __init__(self, message: str, *, code: str = "probe_image_error") -> None:
        super().__init__(message)
        self.code = code


# Immutable local identity only — floating tags (name:tag) are rejected.

InspectFn = Callable[[str], Dict[str, Any]]
PythonCheckFn = Callable[[str], Dict[str, Any]]


def validate_probe_image_ref(image_ref: Optional[str]) -> str:
    """Strict validation for --image-ref. Rejects mutable tags."""
    ref = image_ref or ""
    if not ref:
        raise ProbeImageError(
            "probe_image_ref_required",
            code="probe_image_ref_required",
        )
    if is_immutable_image_ref(ref):
        return ref
    raise ProbeImageError(
        "probe_image_ref_must_be_full_local_id_or_named_digest",
        code="probe_image_ref_mutable_tag",
    )


def _host_arch() -> str:
    machine = platform.machine().lower()
    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "armv7l": "arm",
        "i386": "386",
        "i686": "386",
    }
    return mapping.get(machine, machine)


def default_podman_inspect(image_ref: str) -> Dict[str, Any]:
    """Local inspect only — never pull. Raises ProbeImageError if absent."""
    try:
        return inspect_podman_image(validate_probe_image_ref(image_ref))
    except PodmanLaunchError as exc:
        raise ProbeImageError("probe_image_not_local", code=str(exc)) from None


def default_python3_check(image_ref: str) -> Dict[str, Any]:
    """Owner-path check: run python3 -c in --network=none. Never pulls."""
    verified_id = local_image_id(image_ref)
    if verified_id is None:
        raise ProbeImageError("invalid_local_image_id")
    profile = PodmanRunSpec(
        name=f"eos-probe-check-{new_id('oci')[-12:]}",
        workload=("python3", "-c", "import sys; print(sys.version.split()[0])"),
        user="65534:65534", limits=("128m", "1", 32), workdir="/tmp",
        tmpfs=(),
    )
    argv = profile.argv(verified_id)
    launch = ApprovedPodmanLaunch(profile, LocalPodmanImage(verified_id, None))
    try:
        handle, argv = SubprocessOciHandle.start_podman(
            argv, launch=launch, output_limits=PYTHON_CHECK_OUTPUT_LIMITS,
        )
    except FileNotFoundError as exc:
        raise ProbeImageError("podman_missing", code="podman_missing") from exc
    except OSError as exc:
        raise ProbeImageError("python3_check_failed", code="python3_check_failed") from exc
    version = ""
    failed = False
    try:
        handle.close_stdin()
        version = (handle.read_line(30.0) or "").strip()
        failed = handle.read_line(0.25) is not None
    except OciOutputError:
        failed = True
    finally:
        cleanup = handle.cleanup()
    ok = (
        not failed and not handle.output_failure and cleanup.get("exit_code") == 0
        and cleanup.get("cleanup_verified") is True
        and bool(re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}", version))
    )
    return {
        "ok": ok,
        "exit_code": cleanup.get("exit_code"),
        "version": version if ok else None,
        "stderr_bytes": handle.stderr_bytes,
        "stderr_limit_exceeded": handle.stderr_limit_exceeded,
        "output_failure": handle.output_failure,
        "cleanup_verified": cleanup.get("cleanup_verified") is True,
        "argv": argv,
    }


@dataclass
class ProbeImageIdentity:
    requested_ref: str
    image_id: Optional[str]
    digest: Optional[str]
    architecture: Optional[str]
    os_name: Optional[str]
    size: Optional[int]
    repo_tags: List[str] = field(default_factory=list)
    repo_digests: List[str] = field(default_factory=list)
    python3: Dict[str, Any] = field(default_factory=dict)
    host_architecture: str = field(default_factory=_host_arch)
    local: bool = False
    validated: bool = False
    evidence_class: str = UNAVAILABLE
    blocked_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requested_ref": self.requested_ref,
            "image_id": self.image_id,
            "digest": self.digest,
            "architecture": self.architecture,
            "os": self.os_name,
            "size": self.size,
            "repo_tags": list(self.repo_tags),
            "repo_digests": list(self.repo_digests),
            "python3": dict(self.python3),
            "host_architecture": self.host_architecture,
            "local": self.local,
            "validated": self.validated,
            "evidence_class": self.evidence_class,
            "blocked_reasons": list(self.blocked_reasons),
            "immutable_ref_required": True,
            "fixture_alpine_resolver_forbidden": True,
            "implicit_pull_forbidden": True,
        }


def synthetic_probe_image(image_ref: Optional[str] = None) -> ProbeImageIdentity:
    """Offline identity for injected/dry-run paths without host Podman."""
    ref = image_ref or ("sha256:" + ("a" * 64))
    if image_ref:
        try:
            ref = validate_probe_image_ref(image_ref)
        except ProbeImageError:
            ref = ("sha256:" + ("a" * 64))
    return ProbeImageIdentity(
        requested_ref=ref,
        image_id=local_image_id(ref) or ("a" * 64),
        digest=None,
        architecture=_host_arch(),
        os_name="linux",
        size=0,
        repo_tags=[],
        python3={"ok": True, "version": "synthetic", "checked": False},
        local=False,
        validated=True,
        evidence_class=SYNTHETIC,
        blocked_reasons=[],
    )


def resolve_probe_image(
    image_ref: Optional[str],
    *,
    require_image: bool = False,
    allow_host_inspect: bool = False,
    verify_python: bool = False,
    inspect_fn: Optional[InspectFn] = None,
    python_check_fn: Optional[PythonCheckFn] = None,
) -> ProbeImageIdentity:
    """Resolve and optionally validate a probe image.

    - Offline/default: no host inspect; returns unselected or synthetic.
    - Owner dry-run/execute: allow_host_inspect=True uses local inspect only.
    """
    if not image_ref or not str(image_ref).strip():
        identity = ProbeImageIdentity(
            requested_ref="",
            image_id=None,
            digest=None,
            architecture=None,
            os_name=None,
            size=None,
            python3={"ok": False, "checked": False, "required": True},
            local=False,
            validated=False,
            evidence_class=UNAVAILABLE,
            blocked_reasons=["probe_image_ref_required"],
        )
        if require_image:
            raise ProbeImageError(
                "probe_image_ref_required", code="probe_image_ref_required"
            )
        return identity

    ref = validate_probe_image_ref(image_ref)
    if not allow_host_inspect:
        # Format-valid but not host-verified (offline / dry-run without inspect).
        return ProbeImageIdentity(
            requested_ref=ref,
            image_id=local_image_id(ref),
            digest=None,
            architecture=None,
            os_name=None,
            size=None,
            python3={
                "ok": False,
                "checked": False,
                "required": True,
                "note": "Host inspect disabled in this path",
            },
            local=False,
            validated=False,
            evidence_class=UNAVAILABLE,
            blocked_reasons=["host_inspect_not_performed"],
        )

    inspector = inspect_fn or default_podman_inspect
    raw = inspector(ref)
    image_id = raw.get("Id") or raw.get("ID")
    try:
        approved = LocalPodmanImage.verify(ref, raw)
    except PodmanLaunchError as exc:
        raise ProbeImageError(str(exc), code="probe_image_identity_mismatch") from exc
    repo_digests = raw.get("RepoDigests")
    arch = raw.get("Architecture") or (raw.get("Config") or {}).get("Architecture")
    os_name = raw.get("Os") or raw.get("OS") or (raw.get("Config") or {}).get("Os")
    size = raw.get("Size")
    tags = list(raw.get("RepoTags") or [])
    blocked: List[str] = []
    host_arch = _host_arch()
    if arch:
        image_arch = str(arch).lower()
        compatible = {
            "amd64": {"amd64", "x86_64"},
            "arm64": {"arm64", "aarch64"},
        }
        allowed = compatible.get(host_arch, {host_arch})
        if image_arch not in allowed and image_arch != host_arch:
            blocked.append(f"architecture_mismatch:image={arch}:host={host_arch}")

    python_info: Dict[str, Any] = {
        "ok": False,
        "checked": False,
        "required": True,
    }
    if verify_python:
        checker = python_check_fn or default_python3_check
        python_info = checker(approved.image_id)
        python_info["checked"] = True
        python_info["required"] = True
        if not python_info.get("ok"):
            blocked.append("python3_missing_in_image")

    validated = not blocked and bool(image_id)
    return ProbeImageIdentity(
        requested_ref=ref,
        image_id=image_id,
        digest=approved.manifest_digest,
        architecture=str(arch) if arch else None,
        os_name=str(os_name) if os_name else None,
        size=int(size) if isinstance(size, int) else None,
        repo_tags=[str(t) for t in tags],
        repo_digests=[value for value in repo_digests if isinstance(value, str)]
        if isinstance(repo_digests, list) else [],
        python3=python_info,
        host_architecture=host_arch,
        local=True,
        validated=validated,
        evidence_class=SYNTHETIC if validated else ERROR,
        blocked_reasons=blocked,
    )


def probe_image_selection_note() -> str:
    return (
        "Network probe does not use resolve_local_fixture_image(). "
        "Pass --image-ref with a local immutable image ID or digest "
        "(podman image inspect <tag> --format '{{.Id}}'). "
        "Floating tags and implicit pulls are rejected."
    )
