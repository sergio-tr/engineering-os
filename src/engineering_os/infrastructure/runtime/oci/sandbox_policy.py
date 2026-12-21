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


POLICY_ID = "eos.sandbox.policy.v2"
EVIDENCE_SCHEMA = "eos.sandbox.evidence.v3"
BROKER_SOCKET_TARGET = "/runtime/egress/broker.sock"
SHM_SIZE = "16m"
SHM_SIZE_SYSTEMD = "8m"
MAX_SHM_BYTES = 16 * 1024 * 1024
MAX_SHM_SYSTEMD_BYTES = 8 * 1024 * 1024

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
ALLOWED_GUEST_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "PYTHONDONTWRITEBYTECODE",
        "CURSOR_DISABLE_AUTO_UPDATE",
        "EOS_CURSOR_SMOKE_MODE",
        "EOS_DENY_UNTRUSTED_TOOLS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "NODE_USE_ENV_PROXY",
        "EOS_EGRESS_RELAY_PORT",
        "EOS_EGRESS_UDS",
        "NODE_OPTIONS",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
    }
)
_SIZE = re.compile(r"[1-9][0-9]*[kKmMgG]?")
_CAP_NAME = re.compile(r"CAP_[A-Z0-9_]+")
_USER = re.compile(r"([0-9]+):([0-9]+)")
# Podman 4.9.3 expands --cap-drop ALL to this exact unique set. List length is not proof.
PODMAN_49_CAP_DROP_ALL = frozenset(
    {
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_NET_BIND_SERVICE",
        "CAP_SETFCAP",
        "CAP_SETGID",
        "CAP_SETPCAP",
        "CAP_SETUID",
        "CAP_SYS_CHROOT",
    }
)
IMPLICIT_WRITABLE_TMPFS = (
    "/run:rw,noexec,nosuid,size=8m",
    "/var/tmp:rw,noexec,nosuid,size=8m",
)
CAP_STATUS_PREFIX = (
    "awk '/^CapEff:|^CapBnd:|^CapPrm:|^CapInh:|^CapAmb:|^NoNewPrivs:|^Uid:/{print}' "
    "/proc/self/status; "
)
GIT_IMAGE_ID = "4e424dd632d57abba85c8d0a8467b85513e1a3e5daff1aedc045fb11a69b38eb"
GIT_IMAGE_DIGEST = "sha256:722ae3d0512ccb8e44e3385f97e1e5714300cc08948250181e9213711d4dd17e"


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
            "--shm-size",
            SHM_SIZE,
            "--shm-size-systemd",
            SHM_SIZE_SYSTEMD,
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


def parse_memory_bytes(value: str) -> int:
    if not _SIZE.fullmatch(value):
        raise _launch_error("invalid_launch_resource_limits")
    units = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
    if value[-1].lower() in units:
        return int(value[:-1]) * units[value[-1].lower()]
    return int(value)


def parse_tmpfs_size_bytes(options: str) -> Optional[int]:
    if not isinstance(options, str) or "size=" not in options:
        return None
    size = options.split("size=", 1)[1].split(",", 1)[0]
    try:
        return parse_memory_bytes(size)
    except Exception:
        return None


def nano_cpus_for(cpus: str) -> int:
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", cpus) or float(cpus) <= 0:
        raise _launch_error("invalid_launch_resource_limits")
    return int(float(cpus) * 1_000_000_000)


def normalize_inspect_user(user: object) -> Optional[str]:
    if not isinstance(user, str):
        return None
    stripped = user.strip()
    return stripped if stripped else None


def validate_guest_user(user: str) -> None:
    match = _USER.fullmatch(user)
    if match is None:
        raise _launch_error("invalid_launch_profile")
    uid, gid = int(match.group(1)), int(match.group(2))
    if uid == 0 or gid == 0:
        raise _launch_error("root_user_forbidden")


def validate_guest_env(pairs: Sequence[tuple[str, str]]) -> None:
    names = [key for key, _ in pairs]
    if len(names) != len(set(names)):
        raise _launch_error("conflicting_guest_environment")
    for key, value in pairs:
        if key not in ALLOWED_GUEST_ENV:
            raise _launch_error("guest_environment_not_allowlisted")
        if any(marker in f"{key}={value}" for marker in ("GITHUB_TOKEN", "GH_TOKEN", "SSH_AUTH_SOCK")):
            raise _launch_error("forbidden_guest_credential_env")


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


def _require_bool(value: object, expected: bool) -> bool:
    return type(value) is bool and value is expected


def _require_positive_int(value: object) -> Optional[int]:
    return value if type(value) is int and value > 0 else None


def _cap_list(value: object) -> Optional[list[str]]:
    if not isinstance(value, list):
        return None
    names = []
    for item in value:
        if not isinstance(item, str) or not _CAP_NAME.fullmatch(item.upper()):
            if isinstance(item, str) and item.upper() == "ALL":
                names.append("ALL")
                continue
            return None
        names.append(item.upper())
    if len(names) != len(set(names)):
        return None
    return names


def verify_inspected_controls(
    payload: Mapping[str, Any],
    *,
    expected_user: Optional[str] = None,
    expected_image_id: Optional[str] = None,
    expected_memory: Optional[str] = None,
    expected_pids: Optional[int] = None,
    expected_cpus: Optional[str] = None,
    expected_tmpfs: Optional[Mapping[str, str]] = None,
    expected_binds: Optional[Sequence[Mapping[str, Any]]] = None,
    expected_env: Optional[Sequence[tuple[str, str]]] = None,
    expected_shm_bytes: Optional[int] = None,
    require_populated_mounts: bool = True,
) -> dict[str, Any]:
    """Verify typed inspect observations. Does not treat missing fields as defaults."""
    if not isinstance(payload, Mapping):
        return {"ok": False, "controls": {}, "missing": ["inspect_payload"], "pid_mode": None, "ipc_mode": None, "user": None}
    host = payload.get("HostConfig")
    cfg = payload.get("Config")
    if not isinstance(host, dict) or not isinstance(cfg, dict):
        return {"ok": False, "controls": {}, "missing": ["inspect_structure"], "pid_mode": None, "ipc_mode": None, "user": None}

    security_opt = host.get("SecurityOpt")
    cap_drop = _cap_list(host.get("CapDrop"))
    cap_add_raw = host.get("CapAdd")
    cap_add = _cap_list(cap_add_raw) if isinstance(cap_add_raw, list) else None
    user = normalize_inspect_user(cfg.get("User"))
    pid_mode = host.get("PidMode")
    ipc_mode = host.get("IpcMode")
    uts_mode = host.get("UTSMode")
    userns_mode = host.get("UsernsMode")
    network_mode = host.get("NetworkMode")
    memory = _require_positive_int(host.get("Memory"))
    memory_swap = host.get("MemorySwap")
    pids_limit = _require_positive_int(host.get("PidsLimit"))
    nano_cpus = host.get("NanoCpus")
    cpu_quota = host.get("CpuQuota")
    shm_size = host.get("ShmSize")
    tmpfs = host.get("Tmpfs") if isinstance(host.get("Tmpfs"), dict) else None
    image_id = payload.get("Image")
    effective = payload.get("EffectiveCaps")
    bounding = payload.get("BoundingCaps")
    mounts = payload.get("Mounts") if isinstance(payload.get("Mounts"), list) else None

    if expected_cpus is not None:
        cpu_ok = type(nano_cpus) is int and nano_cpus == nano_cpus_for(expected_cpus)
    else:
        cpu_ok = (type(nano_cpus) is int and nano_cpus > 0) or (
            type(cpu_quota) is int and cpu_quota > 0
        )
    security_ok = (
        isinstance(security_opt, list)
        and security_opt == ["no-new-privileges"]
    )
    user_ok = isinstance(user, str) and _USER.fullmatch(user) is not None
    if user_ok:
        uid, gid = (int(part) for part in user.split(":"))
        user_ok = uid != 0 and gid != 0
    if expected_user is not None:
        user_ok = user_ok and user == expected_user
    image_ok = isinstance(image_id, str) and re.fullmatch(r"[0-9a-f]{64}", image_id) is not None
    if expected_image_id is not None:
        image_ok = image_ok and image_id == expected_image_id
    if expected_memory is not None:
        memory_ok = memory == parse_memory_bytes(expected_memory)
    else:
        memory_ok = memory is not None
    pids_ok = pids_limit is not None and (expected_pids is None or pids_limit == expected_pids)
    swap_ok = memory is not None and type(memory_swap) is int and memory_swap == memory
    expected_shm = MAX_SHM_BYTES if expected_shm_bytes is None else expected_shm_bytes
    shm_ok = type(shm_size) is int and shm_size == expected_shm
    tmpfs_ok = _tmpfs_matches(tmpfs, expected_tmpfs)
    mount_ok = _mounts_match(mounts, expected_binds, require_populated=require_populated_mounts)
    env_ok = _env_matches(cfg.get("Env"), expected_env)
    cap_set = set(cap_drop or [])
    cap_config_ok = cap_add == [] and (
        cap_drop == ["ALL"] or cap_set == PODMAN_49_CAP_DROP_ALL
    )
    effective_known = isinstance(effective, list) and isinstance(bounding, list)
    cap_drop_all = bool(
        effective_known
        and effective == []
        and bounding == []
        and cap_add == []
    )

    controls = {
        "read_only_root": _require_bool(host.get("ReadonlyRootfs"), True),
        "network_none": network_mode == "none",
        "cap_drop_configured": cap_config_ok,
        "cap_drop_all": cap_drop_all,
        "no_new_privileges": security_ok,
        "memory_limit": memory_ok and swap_ok,
        "cpu_limit": cpu_ok,
        "pids_limit": pids_ok,
        "pid_private": pid_mode == "private",
        "ipc_private": ipc_mode == "private",
        "uts_private": uts_mode == "private",
        "userns_private": userns_mode == "private",
        "non_root_user": user_ok,
        "privileged": host.get("Privileged") is True,
        "image_identity": image_ok,
        "shm_limited": shm_ok,
        "tmpfs_sized": tmpfs_ok,
        "mount_boundaries": mount_ok,
        "guest_env": env_ok,
    }
    missing = [
        name
        for name, ok in controls.items()
        if name not in {"privileged", "cap_drop_all"} and not ok
    ]
    if controls["privileged"] or host.get("Privileged") is not False:
        missing.append("privileged")
    # Podman 4.9.3 inspect returns EffectiveCaps/BoundingCaps as null. Null is not proof
    # of drop-all; behavioral /proc observations remain required at catalog level.
    if effective_known and not cap_drop_all:
        missing.append("cap_drop_all")
    return {
        "ok": not missing,
        "controls": controls,
        "missing": missing,
        "pid_mode": pid_mode if isinstance(pid_mode, str) else None,
        "ipc_mode": ipc_mode if isinstance(ipc_mode, str) else None,
        "user": user if isinstance(user, str) else None,
        "image_id": image_id if isinstance(image_id, str) else None,
    }


def verify_created_controls(
    payload: Mapping[str, Any],
    **expected: Any,
) -> dict[str, Any]:
    """Pre-start verification. Effective capability sets are not yet observable."""
    expected = dict(expected)
    expected["require_populated_mounts"] = False
    result = verify_inspected_controls(payload, **expected)
    result = dict(result)
    result["prestart"] = True
    return result


def verify_behavioral_capabilities(
    status_text: str,
    *,
    expected_uid: Optional[str] = None,
) -> dict[str, Any]:
    fields = {}
    for line in status_text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip().split()[0] if value.strip() else ""
    required = ("CapEff", "CapBnd", "CapPrm", "CapInh", "CapAmb")
    observed = {key: fields.get(key) for key in required}
    ok = all(observed[key] == "0000000000000000" for key in required)
    nnp = fields.get("NoNewPrivs")
    uid = fields.get("Uid")
    uid_ok = isinstance(uid, str) and uid.isdigit() and uid != "0"
    if expected_uid is not None:
        uid_ok = uid_ok and uid == expected_uid
    return {
        "ok": ok and nnp == "1" and uid_ok,
        "observed": observed,
        "no_new_privs": nnp,
        "uid": uid,
    }


def _proc_starttime(pid: int) -> Optional[str]:
    try:
        stat = open(f"/proc/{pid}/stat", encoding="utf-8").read()
    except OSError:
        return None
    rparen = stat.rfind(")")
    if rparen < 0:
        return None
    fields = stat[rparen + 2 :].split()
    return fields[19] if len(fields) > 19 else None


def _proc_cgroup(pid: int) -> Optional[str]:
    try:
        return open(f"/proc/{pid}/cgroup", encoding="utf-8").read()
    except OSError:
        return None


def observe_host_proc_capabilities(
    pid: object,
    *,
    expected_pid: Optional[int] = None,
    expected_container_id: Optional[str] = None,
) -> dict[str, Any]:
    if type(pid) is not int or pid <= 1:
        return {"ok": False, "error": "invalid_pid"}
    if expected_pid is not None and pid != expected_pid:
        return {"ok": False, "error": "pid_mismatch"}
    start_before = _proc_starttime(pid)
    if not start_before:
        return {"ok": False, "error": "starttime_unavailable"}
    path = f"/proc/{pid}/status"
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as exc:
        return {"ok": False, "error": type(exc).__name__}
    start_after = _proc_starttime(pid)
    result = verify_behavioral_capabilities(text)
    result["source"] = path
    result["starttime"] = start_before
    if start_after != start_before:
        result["ok"] = False
        result["error"] = "process_identity_changed"
    host_uid = result.get("uid")
    if not isinstance(host_uid, str) or not host_uid.isdigit() or host_uid == "0":
        result["ok"] = False
        result["error"] = result.get("error") or "invalid_uid"
    if expected_container_id is not None:
        cgroup = _proc_cgroup(pid)
        result["cgroup_linked"] = bool(
            isinstance(cgroup, str)
            and (
                expected_container_id in cgroup
                or expected_container_id[:12] in cgroup
            )
        )
        if not result["cgroup_linked"]:
            result["ok"] = False
            result["error"] = result.get("error") or "container_identity_unlinked"
    return result


def _tmpfs_matches(tmpfs: object, expected: Optional[Mapping[str, str]]) -> bool:
    if not isinstance(tmpfs, dict) or not tmpfs:
        return False
    if not all(isinstance(opts, str) and parse_tmpfs_size_bytes(opts) for opts in tmpfs.values()):
        return False
    if expected is None:
        return True
    if set(expected) != set(tmpfs):
        return False
    for path, size in expected.items():
        observed = parse_tmpfs_size_bytes(str(tmpfs.get(path) or ""))
        if observed != parse_memory_bytes(size):
            return False
    return True


def _mounts_match(
    mounts: object,
    expected_binds: Optional[Sequence[Mapping[str, Any]]],
    *,
    require_populated: bool = True,
) -> bool:
    if not isinstance(mounts, list):
        return False
    destinations = []
    bind_destinations = []
    for item in mounts:
        if not isinstance(item, dict):
            return False
        source = str(item.get("Source", ""))
        dest = str(item.get("Destination", "") or item.get("destination", ""))
        if any(marker in source + dest for marker in ("docker.sock", "podman.sock")):
            return False
        destinations.append(dest)
        mtype = str(item.get("Type") or item.get("type") or "")
        if mtype == "bind":
            bind_destinations.append(dest)
        elif mtype in {"volume", "image"}:
            return False
    if len(destinations) != len(set(destinations)):
        return False
    expected = tuple(expected_binds or ())
    if not mounts:
        return (not expected) or (not require_populated)
    by_dest = {
        str(item.get("Destination") or item.get("destination")): item
        for item in mounts
        if isinstance(item, dict)
    }
    expected_targets = {str(bind.get("target")) for bind in expected}
    if any(dest not in expected_targets for dest in bind_destinations):
        return False
    for bind in expected:
        observed = by_dest.get(str(bind.get("target")))
        if not isinstance(observed, dict):
            return not require_populated
        if str(observed.get("Source") or "") != str(bind.get("source")):
            return False
        rw = observed.get("RW")
        if bind.get("readonly") is True and rw is not False:
            return False
        if bind.get("readonly") is False and rw is not True:
            return False
        mtype = str(observed.get("Type") or observed.get("type") or "")
        if mtype and mtype != "bind":
            return False
    return True


def _env_matches(observed: object, expected: Optional[Sequence[tuple[str, str]]]) -> bool:
    if observed is None:
        return expected is None or tuple(expected) == ()
    if not isinstance(observed, list) or any(not isinstance(item, str) or "=" not in item for item in observed):
        return False
    parsed = {}
    for item in observed:
        key, _, value = item.partition("=")
        if key in parsed:
            return False
        parsed[key] = value
    if any(marker in parsed for marker in ("GITHUB_TOKEN", "GH_TOKEN", "SSH_AUTH_SOCK", "EOS_GITHUB_TOKEN")):
        return False
    if expected is None:
        return True
    return all(parsed.get(key) == value for key, value in expected)


def expected_from_spec(spec: Any, image_id: str) -> dict[str, Any]:
    tmpfs = list(spec.tmpfs or ("/tmp:rw,noexec,nosuid,size=16m",))
    if spec.workspace_quota is not None:
        tmpfs = [workspace_tmpfs_option(spec.workspace_quota), *tmpfs]
    present = {value.split(":", 1)[0] for value in tmpfs}
    for extra in IMPLICIT_WRITABLE_TMPFS:
        path = extra.split(":", 1)[0]
        if path not in present:
            tmpfs.append(extra)
    expected_tmpfs = {}
    for entry in tmpfs:
        path, _, options = entry.partition(":")
        size = options.split("size=", 1)[1].split(",", 1)[0]
        expected_tmpfs[path] = size
    memory, cpus, pids = spec.limits
    return {
        "expected_user": spec.user,
        "expected_image_id": image_id,
        "expected_memory": memory,
        "expected_pids": pids,
        "expected_cpus": cpus,
        "expected_tmpfs": expected_tmpfs,
        "expected_binds": tuple(
            {"source": mount.source, "target": mount.target, "readonly": mount.readonly}
            for mount in spec.binds
        ),
        "expected_env": spec.guest_env,
        "expected_shm_bytes": parse_memory_bytes(SHM_SIZE),
    }


def require_verified_controls(result: Mapping[str, Any]) -> None:
    if not result.get("ok"):
        raise _launch_error("mandatory_control_unverified")
