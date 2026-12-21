"""Typed arguments for the local, Owner-gated Podman launch paths."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional
import re

from engineering_os.infrastructure.runtime.oci.podman_capture import (
    IMAGE_INSPECT, PodmanCaptureError, podman_json,
)
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    BROKER_SOCKET_TARGET,
    DEFAULT_POLICY,
    IMPLICIT_WRITABLE_TMPFS,
    scan_forbidden_argv,
    validate_guest_env,
    validate_guest_user,
    validate_tmpfs_entry,
    workspace_tmpfs_option,
)


class PodmanLaunchError(ValueError):
    pass


_HEX = r"[0-9a-f]{64}"
_IMAGE_ID = re.compile(rf"(?:sha256:)?({_HEX})")
_MANIFEST_REF = re.compile(rf"[a-z0-9][a-z0-9._:/-]*@sha256:{_HEX}")
_DISPLAY_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def validate_image_operand(value: str) -> None:
    if not isinstance(value, str) or not _DISPLAY_REF.fullmatch(value):
        raise PodmanLaunchError("invalid_image_operand")


def local_image_id(value: object) -> Optional[str]:
    match = _IMAGE_ID.fullmatch(value) if isinstance(value, str) else None
    return match[1] if match else None


def is_immutable_image_ref(ref: str) -> bool:
    return local_image_id(ref) is not None or isinstance(ref, str) and bool(_MANIFEST_REF.fullmatch(ref))


@dataclass(frozen=True)
class LocalPodmanImage:
    image_id: str
    manifest_digest: Optional[str]

    def __post_init__(self) -> None:
        normalized = local_image_id(self.image_id)
        if normalized is None or normalized != self.image_id:
            raise PodmanLaunchError("invalid_local_image_id")

    @classmethod
    def verify(cls, ref: str, inspected: Mapping[str, Any]) -> "LocalPodmanImage":
        if not is_immutable_image_ref(ref):
            raise PodmanLaunchError("immutable_image_required")
        image_ids = [local_image_id(inspected[key]) for key in ("Id", "ID") if key in inspected]
        if not image_ids or len(set(image_ids)) != 1 or image_ids[0] is None:
            raise PodmanLaunchError("invalid_local_image_id")
        image_id = image_ids[0]
        requested_id = local_image_id(ref)
        names = inspected.get("RepoDigests")
        if requested_id is not None:
            matched = requested_id == image_id
        else:
            matched = isinstance(names, list) and ref in names
        if not matched:
            raise PodmanLaunchError("local_image_reference_mismatch")
        digest = inspected.get("Digest")
        manifest = digest if isinstance(digest, str) and re.fullmatch(rf"sha256:{_HEX}", digest) else None
        if requested_id is None and ref.partition("@")[2] != manifest:
            raise PodmanLaunchError("local_image_manifest_mismatch")
        return cls(image_id, manifest)

    def require_manifest(self, approved: Optional[str]) -> None:
        if not approved or self.manifest_digest != approved:
            raise PodmanLaunchError("image_manifest_not_approved")


def inspect_podman_image(ref: str) -> dict[str, Any]:
    """Inspect one already-local image by a validated operand, with a timeout."""
    validate_image_operand(ref)
    try:
        raw = podman_json(["image", "inspect", "--format", "json", ref], IMAGE_INSPECT)
    except PodmanCaptureError as exc:
        raise PodmanLaunchError(str(exc)) from None
    if isinstance(raw, list) and len(raw) == 1 and isinstance(raw[0], dict):
        return raw[0]
    if isinstance(raw, dict):
        return raw
    raise PodmanLaunchError("local_image_inspection_invalid")


@dataclass(frozen=True)
class PodmanBind:
    source: str
    target: str
    readonly: bool = True

    def option(self) -> str:
        for path in (self.source, self.target):
            if not Path(path).is_absolute() or any(char in path for char in ",\r\n\x00"):
                raise PodmanLaunchError("invalid_bind_path")
        return f"type=bind,src={self.source},dst={self.target}" + (",ro" if self.readonly else "")


@dataclass(frozen=True)
class PodmanRunSpec:
    """Exact options constructed by the owner of each workload profile."""

    name: str
    workload: tuple[str, ...]
    user: str
    limits: tuple[str, str, int]
    workdir: str
    tmpfs: tuple[str, ...]
    binds: tuple[PodmanBind, ...] = ()
    guest_env: tuple[tuple[str, str], ...] = ()
    remove: bool = False
    allowed_lease: Optional[str] = None
    workspace_quota: Optional[str] = None
    allow_broker_socket: bool = False
    entrypoint: Optional[str] = None

    def argv(self, image: str, *, cidfile: Optional[str] = None,
             lease_name: Optional[str] = None) -> list[str]:
        return self._build(image, command="run", cidfile=cidfile, lease_name=lease_name)

    def create_argv(self, image: str, *, cidfile: Optional[str] = None) -> list[str]:
        return self._build(image, command="create", cidfile=cidfile, lease_name=None)

    def start_argv(self, container_id: str) -> list[str]:
        if not re.fullmatch(r"[0-9a-f]{64}", container_id):
            raise PodmanLaunchError("invalid_container_id")
        return ["podman", "start", "-a", "-i", container_id]

    def _build(self, image: str, *, command: str, cidfile: Optional[str],
               lease_name: Optional[str]) -> list[str]:
        if command not in {"run", "create"}:
            raise PodmanLaunchError("invalid_launch_command")
        validate_image_operand(image)
        memory, cpus, pids = self.limits
        flags = DEFAULT_POLICY.mandatory_run_flags(memory=memory, cpus=cpus, pids=pids)
        first = self.workload[0] if self.workload else ""
        allowed_first = first == "-c" and self.entrypoint == "/bin/sh"
        if not (
            re.fullmatch(r"eos-[a-z0-9][A-Za-z0-9._-]{3,100}", self.name)
            and self.workdir.startswith("/")
            and self.workload
            and (allowed_first or not first.startswith("-"))
        ):
            raise PodmanLaunchError("invalid_launch_profile")
        validate_guest_user(self.user)
        names = {key for key, _ in self.guest_env}
        if len(names) != len(self.guest_env) or any(not _ENV_NAME.fullmatch(key) for key in names):
            raise PodmanLaunchError("conflicting_guest_environment")
        validate_guest_env(self.guest_env)
        tmpfs = list(self.tmpfs or ("/tmp:rw,noexec,nosuid,size=16m",))
        if self.workspace_quota is not None:
            tmpfs = [workspace_tmpfs_option(self.workspace_quota), *tmpfs]
        present = {value.split(":", 1)[0] for value in tmpfs}
        for extra in IMPLICIT_WRITABLE_TMPFS:
            path = extra.split(":", 1)[0]
            if path not in present:
                tmpfs.append(extra)
        for value in tmpfs:
            validate_tmpfs_entry(value)
        for mount in self.binds:
            writable_broker = (
                self.allow_broker_socket
                and not mount.readonly
                and mount.target == BROKER_SOCKET_TARGET
            )
            if not mount.readonly and not writable_broker:
                raise PodmanLaunchError("writable_directory_bind_forbidden")
            if writable_broker and not mount.source.endswith(".sock"):
                raise PodmanLaunchError("broker_socket_source_required")
            if self.workspace_quota is not None and mount.target == "/workspace" and not mount.readonly:
                raise PodmanLaunchError("quota_workspace_bind_conflict")
        targets = [mount.target for mount in self.binds]
        targets.extend(value.split(":", 1)[0] for value in tmpfs)
        if len(set(targets)) != len(targets):
            raise PodmanLaunchError("conflicting_mount_targets")
        if self.entrypoint is not None:
            if (
                not isinstance(self.entrypoint, str)
                or not self.entrypoint.startswith("/")
                or any(char in self.entrypoint for char in " \t\r\n\x00")
            ):
                raise PodmanLaunchError("invalid_entrypoint")
        tokens = ["podman", command]
        if cidfile is not None:
            tokens += ["--cidfile", cidfile]
        if lease_name is not None:
            if cidfile is None or lease_name != self.allowed_lease or lease_name in names:
                raise PodmanLaunchError("conflicting_guest_credential")
            tokens += ["--env", lease_name]
        tokens += list(flags[:9]) + ["--user", self.user] + list(flags[9:])
        for value in tmpfs:
            tokens += ["--tmpfs", value]
        for mount in self.binds:
            tokens += ["--mount", mount.option()]
        tokens += ["--workdir", self.workdir, "--name", self.name]
        if self.entrypoint is not None:
            tokens += ["--entrypoint", self.entrypoint]
        for key, value in self.guest_env:
            tokens += ["-e", f"{key}={value}"]
        if self.remove and command == "run":
            tokens.append("--rm")
        argv = [*tokens, image, *self.workload]
        issues = scan_forbidden_argv([*tokens, image])
        if issues:
            raise PodmanLaunchError("forbidden_launch_argv")
        return argv


@dataclass(frozen=True)
class ApprovedPodmanLaunch:
    profile: PodmanRunSpec
    image: LocalPodmanImage

    def verify(self, argv: list[str], *, cidfile: Optional[str] = None,
               lease_name: Optional[str] = None) -> None:
        if argv != self.profile.argv(self.image.image_id, cidfile=cidfile, lease_name=lease_name):
            raise PodmanLaunchError("podman_argv_differs_from_approved_launch")

    def verify_create(self, argv: list[str], *, cidfile: Optional[str] = None) -> None:
        if argv != self.profile.create_argv(self.image.image_id, cidfile=cidfile):
            raise PodmanLaunchError("podman_argv_differs_from_approved_launch")
