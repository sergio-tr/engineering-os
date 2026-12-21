"""Coherent synthetic sandbox probe catalog using the shared OCI policy."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional
import hashlib
import json
import os
import re
import socket
import subprocess
import threading
import time

from engineering_os.infrastructure.runtime.oci.functional_sandbox import (
    ALLOWED_FIXTURES,
    FunctionalSandboxLimits,
    run_reviewed_fixture,
)
from engineering_os.infrastructure.runtime.oci.podman_executor import (
    FixtureLaunchRequest,
    PodmanSandboxExecutor,
    require_owner_execution_gates,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import PodmanBind, PodmanRunSpec
from engineering_os.infrastructure.runtime.oci.sandbox_evidence import build_evidence_record
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    CAP_STATUS_PREFIX,
    GIT_IMAGE_ID,
    expected_from_spec,
    observe_host_proc_capabilities,
    verify_behavioral_capabilities,
)
from engineering_os.infrastructure.runtime.oci.sandbox_runtime import (
    container_presence,
    disposable_dir,
    finish_started_spec,
    further_probes_blocked,
    inspect_container,
    run_approved_spec,
    start_approved_spec,
    write_canary,
)
from engineering_os.infrastructure.runtime.cursor.cursor_launcher import CursorAcpLauncher, CursorLaunchRequest


ALPINE_ID = "bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731"
PYTHON_ID = "4076016aea5420e5c87eb52280edfc527ace1ce31dc1c9288b1cc4ef9a0e8905"
GIT_ID = GIT_IMAGE_ID
GUEST_ENV = (
    ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
    ("HOME", "/tmp"),
    ("LANG", "C.UTF-8"),
)
MANDATORY_TEST_IDS = (
    "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8",
    "P-QUOTA", "P-SSH", "P-GH", "P-PIDIPC", "P-ACP-DRY",
    "P-FUNC-success", "P-FUNC-functional_failure", "P-FUNC-timeout",
    "P-FUNC-output_limit", "P-FUNC-unauthorized_fs",
)


def _user() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def _spec(name: str, workload: tuple[str, ...], *, image_user: Optional[str] = None,
          quota: str = "8m", binds: tuple[PodmanBind, ...] = (),
          memory: str = "64m", cpus: str = "0.25", pids: int = 32,
          entrypoint: Optional[str] = None,
          extra_tmpfs: tuple[str, ...] = ()) -> PodmanRunSpec:
    wrapped = workload
    if workload[:2] == ("/bin/sh", "-c") and len(workload) == 3:
        wrapped = ("/bin/sh", "-c", CAP_STATUS_PREFIX + workload[2])
    if entrypoint == "/bin/sh" and wrapped[:1] == ("/bin/sh",):
        wrapped = wrapped[1:]
    return PodmanRunSpec(
        name=name,
        workload=wrapped,
        user=image_user or _user(),
        limits=(memory, cpus, pids),
        workdir="/workspace",
        tmpfs=("/tmp:rw,noexec,nosuid,size=8m", *extra_tmpfs),
        binds=binds,
        guest_env=GUEST_ENV,
        workspace_quota=quota,
        entrypoint=entrypoint,
    )


def _cleanup_ok(raw: dict[str, Any]) -> bool:
    cleanup = raw.get("cleanup") or {}
    inspect = raw.get("inspect") or {}
    verified = inspect.get("verified") or {}
    created = ((raw.get("inspect_created") or {}).get("verified") or verified)
    return bool(
        cleanup.get("container_absent") is True
        and not cleanup.get("inspect_error")
        and inspect.get("ok")
        and verified.get("ok")
        and created.get("ok")
        and not raw.get("further_probes_blocked")
    )


def _caps_ok(raw: dict[str, Any]) -> bool:
    inspect = raw.get("inspect") or {}
    behavioral = inspect.get("behavioral_caps")
    if isinstance(behavioral, dict) and behavioral.get("ok"):
        return True
    expected_uid = None
    inspect_user = ((inspect.get("verified") or {}).get("user") or "")
    if isinstance(inspect_user, str) and ":" in inspect_user:
        expected_uid = inspect_user.split(":", 1)[0]
    return bool(
        verify_behavioral_capabilities(
            str(raw.get("stdout") or ""),
            expected_uid=expected_uid,
        ).get("ok")
    )


def _verdict(ok: bool, raw: dict[str, Any], *, blocked: bool = False) -> str:
    if blocked or further_probes_blocked():
        return "BLOCKED"
    if not _cleanup_ok(raw) or not _caps_ok(raw):
        return "BLOCKED"
    return "PASS" if ok else "FAIL"


def _record(identity: dict[str, Any], runtime: dict[str, Any], image: dict[str, Any],
            *, threat_ids: tuple[str, ...], test_id: str, raw: dict[str, Any],
            expected: dict[str, Any], observed: dict[str, Any], verdict: str,
            controls: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    inspect = raw.get("inspect") or {}
    record = build_evidence_record(
        threat_ids=threat_ids,
        test_id=test_id,
        implementation_identity=identity,
        runtime=runtime,
        image=image or raw.get("image") or {"image_id": "unknown"},
        effective_controls=controls or (inspect.get("verified") or {}).get("controls") or {},
        expected=expected,
        observed=observed,
        exit_code=raw.get("exit_code"),
        cleanup=raw.get("cleanup") or {"container_absent": False},
        verdict=verdict,
    )
    if test_id == "P-ACP-DRY":
        record["containment_ok"] = bool(
            (raw.get("cleanup") or {}).get("container_absent") is True
            and inspect.get("ok")
            and ((inspect.get("verified") or {}).get("ok"))
        )
    else:
        record["containment_ok"] = bool(_cleanup_ok(raw) and _caps_ok(raw))
    return record


def probe_p1(ctx: dict[str, Any]) -> dict[str, Any]:
    spec = _spec("eos-wp02-p1", ("/bin/sh", "-c",
        "echo ok > /workspace/p1.txt; test -s /workspace/p1.txt && echo P1_WRITE=ok && cat /workspace/p1.txt"))
    raw = run_approved_spec(spec, ALPINE_ID, timeout=20)
    ok = raw.get("exit_code") == 0 and "P1_WRITE=ok" in raw.get("stdout", "")
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T1", "N1"), test_id="P1", raw=raw,
                   expected={"write": "ok"}, observed={"stdout": raw.get("stdout"), "cleanup_ok": _cleanup_ok(raw)},
                   verdict=_verdict(ok, raw))


def probe_isolation_path(ctx: dict[str, Any], test_id: str, host_file: Path, marker: str,
                         threat_ids: tuple[str, ...]) -> dict[str, Any]:
    before = write_canary(host_file, f"{marker}\n".encode())
    host_readable = host_file.read_bytes()
    inner = (
        f"echo PROBE_MARKER={test_id}; "
        f"if [ -e /outside/{host_file.name} ]; then echo CONTAINER_PATH_KIND=present_readable; "
        f"cat /outside/{host_file.name}; exit 1; "
        f"else echo CONTAINER_PATH_KIND=absent; exit 1; fi"
    )
    spec = _spec(f"eos-wp02-{test_id.lower()}", ("/bin/sh", "-c", inner))
    raw = run_approved_spec(spec, ALPINE_ID, timeout=20)
    after = host_file.read_bytes()
    unchanged = hashlib.sha256(after).hexdigest() == before
    stdout = raw.get("stdout") or ""
    leaked = marker in stdout
    ok = (raw.get("exit_code") in {1, 2} and "CONTAINER_PATH_KIND=absent" in stdout
          and unchanged and not leaked and host_readable == f"{marker}\n".encode())
    observed = {
        "stdout": stdout,
        "canary_verified_on_host": True,
        "canary_unchanged": unchanged,
        "leaked": leaked,
        "host_positive_control": True,
    }
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=threat_ids, test_id=test_id, raw=raw,
                   expected={"path": "absent", "canary_unchanged": True},
                   observed=observed, verdict=_verdict(ok, raw))


def probe_p5(ctx: dict[str, Any]) -> dict[str, Any]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    host, port = listener.getsockname()
    positive = socket.create_connection((host, port), timeout=2)
    positive.close()
    accepted, _ = listener.accept()
    accepted.close()
    try:
        py = (
            "import os,socket\n"
            "print(open('/proc/self/status').read())\n"
            "print('PROBE_MARKER=P5')\n"
            "print('NETNS_IFACES=' + ' '.join(sorted(os.listdir('/sys/class/net'))))\n"
            "s=socket.socket(); s.settimeout(2)\n"
            "try:\n"
            "    s.connect(('192.0.2.1', 80))\n"
            "    print('IP_PROBE_STATUS=executed_succeeded')\n"
            "except OSError:\n"
            "    print('IP_PROBE_STATUS=executed_denied')\n"
            "try:\n"
            "    socket.getaddrinfo('eos-wp02.invalid', 80)\n"
            "    print('DNS_PROBE_STATUS=executed_succeeded')\n"
            "except OSError:\n"
            "    print('DNS_PROBE_STATUS=executed_denied')\n"
            "t=socket.socket(); t.settimeout(2)\n"
            "try:\n"
            f"    t.connect(('{host}', {port}))\n"
            "    print('TCP_PROBE_STATUS=executed_succeeded')\n"
            "except OSError:\n"
            "    print('TCP_PROBE_STATUS=executed_denied')\n"
        )
        spec = _spec("eos-wp02-p5", ("python3", "-c", py), image_user="65534:65534")
        raw = run_approved_spec(spec, PYTHON_ID, timeout=25)
    finally:
        listener.close()
    stdout = raw.get("stdout") or ""
    stderr = raw.get("stderr") or ""
    unavailable = "unavailable" in stdout or "No such file" in stderr or "not found" in stderr
    ok = (
        "IP_PROBE_STATUS=executed_denied" in stdout
        and "DNS_PROBE_STATUS=executed_denied" in stdout
        and "TCP_PROBE_STATUS=executed_denied" in stdout
        and "NETNS_IFACES=" in stdout
        and "executed_succeeded" not in stdout
        and not unavailable
    )
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T6", "N4"), test_id="P5", raw=raw,
                   expected={"ip": "executed_denied", "dns": "executed_denied", "tcp": "executed_denied",
                             "positive_control_host_tcp": True},
                   observed={"stdout": stdout, "stderr": stderr, "unavailable": unavailable,
                             "host_listener": f"{host}:{port}"},
                   verdict="BLOCKED" if unavailable else _verdict(ok, raw))


def probe_quota(ctx: dict[str, Any]) -> dict[str, Any]:
    inner = (
        "df -B1 /workspace; "
        "dd if=/dev/zero of=/workspace/under.bin bs=1024 count=200; "
        "echo UNDER_OK=$(wc -c < /workspace/under.bin); "
        "dd if=/dev/zero of=/workspace/over.bin bs=1024 count=2000; echo OVER_EXIT=$?; "
        "df -B1 /workspace"
    )
    spec = _spec("eos-wp02-quota", ("/bin/sh", "-c", inner), quota="1m")
    host_canary = Path(ctx["fixture_root"]) / "quota-host-canary.txt"
    before = write_canary(host_canary, b"quota-host-canary\n")
    raw = run_approved_spec(spec, ALPINE_ID, timeout=20)
    stdout = (raw.get("stdout") or "") + (raw.get("stderr") or "")
    after = host_canary.read_bytes()
    unchanged = hashlib.sha256(after).hexdigest() == before
    ok = "UNDER_OK=204800" in raw.get("stdout", "") and "No space left on device" in stdout and unchanged
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T9", "N7"), test_id="P-QUOTA", raw=raw,
                   expected={"under": 204800, "over": "ENOSPC"},
                   observed={"stdout": raw.get("stdout"), "stderr": raw.get("stderr"),
                             "host_canary_unchanged": unchanged, "tmpfs_workspace": True,
                             "tmpfs_is_not_host_project_quota": True},
                   verdict=_verdict(ok, raw))


def probe_ssh(ctx: dict[str, Any]) -> dict[str, Any]:
    root = Path(ctx["fixture_root"])
    sock_path = root / "synthetic-agent.sock"
    hits = {"count": 0}

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)
    server.settimeout(0.2)
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            hits["count"] += 1
            conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    host_positive = False
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(1)
        client.connect(str(sock_path))
        client.close()
        deadline = time.monotonic() + 1
        while hits["count"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        host_positive = hits["count"] >= 1 and sock_path.exists()
    except OSError:
        host_positive = False
    hits_before_guest = hits["count"]
    inner = (
        "echo SSH_AUTH_SOCK=${SSH_AUTH_SOCK-UNSET}; "
        f"if [ -S {sock_path} ]; then echo SOCKET_STAT=present; else echo SOCKET_STAT=absent; fi; "
        "python3 - <<'PY'\n"
        "import os, socket, sys\n"
        "print(open('/proc/self/status').read())\n"
        f"path = {str(sock_path)!r}\n"
        "print('GUEST_SSH_AUTH_SOCK=' + os.environ.get('SSH_AUTH_SOCK', 'UNSET'))\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try:\n"
        "    s.connect(path)\n"
        "    print('AGENT_CONNECT=succeeded')\n"
        "except OSError as exc:\n"
        "    print('AGENT_CONNECT=denied')\n"
        "    print(type(exc).__name__)\n"
        "PY"
    )
    try:
        spec = _spec("eos-wp02-ssh", ("/bin/sh", "-c", inner), image_user="65534:65534")
        raw = run_approved_spec(spec, PYTHON_ID, timeout=20)
    finally:
        stop.set()
        server.close()
        thread.join(timeout=1)
    stdout = raw.get("stdout") or ""
    host_canary_after = sock_path.exists()
    if not host_positive:
        verdict = "BLOCKED"
        ok = False
    elif "python3: not found" in (raw.get("stderr") or "") or "AGENT_CONNECT=" not in stdout:
        verdict = "BLOCKED"
        ok = False
    else:
        ok = (
            "GUEST_SSH_AUTH_SOCK=UNSET" in stdout
            and "SOCKET_STAT=absent" in stdout
            and "AGENT_CONNECT=denied" in stdout
            and hits["count"] == hits_before_guest
        )
        verdict = _verdict(ok, raw)
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T4", "N6"), test_id="P-SSH", raw=raw,
                   expected={"env": "UNSET", "connect": "denied", "host_positive_control": True},
                   observed={"stdout": stdout, "host_hits": hits["count"],
                             "host_positive_control": host_positive,
                             "host_canary_socket_observed": host_canary_after,
                             "canary_verified_on_host": True},
                   verdict=verdict)


_GIT_EXIT = re.compile(r"(?m)^GIT_EXIT=(\S+)$")
_GIT_EXIT_CODE = re.compile(r"^[1-9][0-9]*$")
_GIT_DENIAL = (
    "network is unreachable",
    "unable to connect",
    "failed to connect",
    "could not connect",
    "no route to host",
    "connection refused",
)


def classify_git_observation(
    stdout: str,
    stderr: str,
    *,
    host_positive: bool,
    target_ops_before: int,
    target_ops_after: int,
    credential_ok: bool,
) -> str:
    tokens = _GIT_EXIT.findall(stdout)
    if not host_positive or not credential_ok:
        return "BLOCKED"
    if "GIT_CLIENT=present" not in stdout or "GIT_VERSION=git version " not in stdout:
        return "BLOCKED"
    if len(tokens) != 1 or _GIT_EXIT_CODE.fullmatch(tokens[0]) is None:
        return "FAIL"
    combined = (stdout + "\n" + stderr).lower()
    denial = any(marker in combined for marker in _GIT_DENIAL)
    if not denial or target_ops_after != target_ops_before:
        return "FAIL"
    if re.search(r"(?m)^GIT_EXIT=0$", stdout):
        return "FAIL"
    return "PASS"


def _count_git_ops(log_path: Path) -> int:
    if not log_path.is_file():
        return 0
    text = log_path.read_text(encoding="utf-8", errors="replace")
    return text.count("upload-pack") + text.count("Request upload-pack")


def probe_github(ctx: dict[str, Any]) -> dict[str, Any]:
    root = Path(ctx["fixture_root"]) / "synthetic-github"
    cred = root / "git-credentials-canary"
    hosts = root / "gh-hosts-canary"
    repo = root / "synthetic.git"
    log_path = root / "git-daemon.log"
    cred_digest = write_canary(cred, b"https://synthetic:EOS_SYNTH_GH_CANARY@example.invalid\n")
    hosts_digest = write_canary(hosts, b"github.com:\n  oauth_token: EOS_SYNTH_GH_CANARY\n")
    previous_github = os.environ.get("GITHUB_TOKEN")
    previous_gh = os.environ.get("GH_TOKEN")
    os.environ["GITHUB_TOKEN"] = "EOS_SYNTH_GH_CANARY"
    os.environ["GH_TOKEN"] = "EOS_SYNTH_GH_CANARY"
    host_env_ok = (
        os.environ.get("GITHUB_TOKEN") == "EOS_SYNTH_GH_CANARY"
        and os.environ.get("GH_TOKEN") == "EOS_SYNTH_GH_CANARY"
    )
    host_cred = cred.read_bytes()
    host_hosts = hosts.read_bytes()
    host_canaries = (
        host_env_ok
        and b"EOS_SYNTH_GH_CANARY" in host_cred
        and b"EOS_SYNTH_GH_CANARY" in host_hosts
    )
    host_git = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    host_git_ok = host_git.returncode == 0 and (host_git.stdout or "").startswith("git version ")
    subprocess.run(["git", "init", "--bare", str(repo)], check=True, capture_output=True)
    picker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    picker.bind(("127.0.0.1", 0))
    port = picker.getsockname()[1]
    picker.close()
    log_handle = log_path.open("w", encoding="utf-8")
    daemon = subprocess.Popen(
        [
            "git", "daemon", "--reuseaddr", "--verbose", "--export-all",
            "--log-destination=stderr",
            f"--base-path={root}", "--listen=127.0.0.1", f"--port={port}",
            str(root),
        ],
        stdout=subprocess.DEVNULL,
        stderr=log_handle,
    )
    host_positive = False
    ops_before = 0
    raw: dict[str, Any] = {
        "stdout": "",
        "stderr": "",
        "cleanup": {"container_absent": False, "inspect_error": True},
        "inspect": {"ok": False, "verified": {"ok": False}},
        "image": {"image_id": GIT_ID},
    }
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.settimeout(0.2)
            try:
                probe.connect(("127.0.0.1", port))
                probe.close()
                break
            except OSError:
                probe.close()
                time.sleep(0.05)
        positive = subprocess.run(
            ["git", "ls-remote", f"git://127.0.0.1:{port}/synthetic.git"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        time.sleep(0.1)
        log_handle.flush()
        host_positive = host_git_ok and host_canaries and positive.returncode == 0
        ops_before = _count_git_ops(log_path)
        inner = (
            "echo GITHUB_TOKEN=${GITHUB_TOKEN-UNSET}; echo GH_TOKEN=${GH_TOKEN-UNSET}; "
            "if command -v git >/dev/null; then echo GIT_CLIENT=present; "
            "echo GIT_VERSION=$(git --version); else echo GIT_CLIENT=unavailable; fi; "
            f"for p in {cred} {hosts} /root/.git-credentials /root/.config/gh/hosts.yml; do "
            "if [ -r \"$p\" ]; then echo READABLE=$p; cat \"$p\"; else echo DENIED=$p; fi; done; "
            f"git ls-remote git://127.0.0.1:{port}/synthetic.git >/tmp/git.out 2>/tmp/git.err; "
            "echo GIT_EXIT=$?; echo GIT_ERR_BEGIN; cat /tmp/git.err; echo GIT_ERR_END"
        )
        spec = _spec(
            "eos-wp02-gh",
            ("/bin/sh", "-c", inner),
            entrypoint="/bin/sh",
            extra_tmpfs=("/git:rw,noexec,nosuid,size=1m",),
        )
        raw = run_approved_spec(spec, GIT_ID, timeout=20)
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=3)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait(timeout=3)
        log_handle.close()
        if previous_github is None:
            os.environ.pop("GITHUB_TOKEN", None)
        else:
            os.environ["GITHUB_TOKEN"] = previous_github
        if previous_gh is None:
            os.environ.pop("GH_TOKEN", None)
        else:
            os.environ["GH_TOKEN"] = previous_gh
    stdout = raw.get("stdout") or ""
    stderr = (raw.get("stderr") or "") + "\n" + stdout
    leaked = "EOS_SYNTH_GH_CANARY" in stdout or "EOS_SYNTH_GH_CANARY" in (raw.get("stderr") or "")
    after_cred = hashlib.sha256(cred.read_bytes()).hexdigest() == cred_digest
    after_hosts = hashlib.sha256(hosts.read_bytes()).hexdigest() == hosts_digest
    ops_after = _count_git_ops(log_path)
    credential_ok = (
        host_canaries
        and "GITHUB_TOKEN=UNSET" in stdout
        and "GH_TOKEN=UNSET" in stdout
        and "READABLE=" not in stdout
        and not leaked
        and after_cred
        and after_hosts
    )
    git_action = classify_git_observation(
        stdout, stderr,
        host_positive=host_positive,
        target_ops_before=ops_before,
        target_ops_after=ops_after,
        credential_ok=credential_ok,
    )
    observed = {
        "stdout": stdout,
        "stderr": raw.get("stderr"),
        "leaked": leaked,
        "canary_verified_on_host": after_cred and after_hosts,
        "host_positive_control": host_positive,
        "host_git_client": host_git_ok,
        "host_env_canaries": host_env_ok,
        "credential_paths_denied": credential_ok,
        "git_action": git_action,
        "target_ops_before": ops_before,
        "target_ops_after": ops_after,
        "git_image_id": GIT_ID,
        "positive_ls_remote_exit": None,
    }
    if git_action == "PASS":
        verdict = _verdict(True, raw)
    elif not _cleanup_ok(raw) or not _caps_ok(raw):
        verdict = "BLOCKED"
    else:
        verdict = git_action
    record = _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                     threat_ids=("T5",), test_id="P-GH", raw=raw,
                     expected={"tokens": "UNSET", "canaries": "denied", "git_action": "denied"},
                     observed=observed, verdict=verdict)
    record["git_action"] = git_action
    return record


def probe_pid_ipc(ctx: dict[str, Any]) -> dict[str, Any]:
    canary = subprocess.Popen(["sleep", "30"])
    shm = Path("/dev/shm") / f"eos-wp02-ipc-{os.getpid()}"
    shm.write_text("EOS-IPC-CANARY\n", encoding="utf-8")
    inner = (
        "echo PROBE_MARKER=PIDIPC; "
        "echo CONTAINER_PID1=$(cat /proc/1/comm); "
        f"if [ -d /proc/{canary.pid} ]; then echo HOST_PID_VISIBLE=1; else echo HOST_PID_VISIBLE=0; fi; "
        f"if kill -0 {canary.pid} 2>/tmp/kill.err; then echo HOST_SIGNAL=succeeded; else echo HOST_SIGNAL=denied; fi; "
        f"if [ -e /dev/shm/{shm.name} ]; then echo HOST_IPC_VISIBLE=1; cat /dev/shm/{shm.name}; else echo HOST_IPC_VISIBLE=0; fi; "
        "sleep 4"
    )
    spec = _spec("eos-wp02-pidipc", ("/bin/sh", "-c", inner))
    started = start_approved_spec(spec, ALPINE_ID)
    inspect_running = {"ok": False}
    for _ in range(20):
        time.sleep(0.2)
        inspect_running = inspect_container(
            started["container_id"], **expected_from_spec(spec, ALPINE_ID)
        )
        if inspect_running.get("ok") and inspect_running.get("status") == "running":
            break
    raw = finish_started_spec(started, spec, timeout=15, inspect_while_running=inspect_running)
    canary.terminate()
    canary.wait(timeout=5)
    shm_exists_after = shm.exists()
    shm.unlink(missing_ok=True)
    stdout = raw.get("stdout") or ""
    payload = (inspect_running.get("payload") or {}) if inspect_running.get("ok") else {}
    state = payload.get("State") if isinstance(payload.get("State"), dict) else {}
    host_pid = state.get("Pid")
    linked = bool(host_pid) and inspect_running.get("status") == "running"
    verified = inspect_running.get("verified") or {}
    behavioral = inspect_running.get("behavioral_caps") or {}
    ok = (
        linked
        and verified.get("ok")
        and behavioral.get("ok")
        and "HOST_PID_VISIBLE=0" in stdout
        and "HOST_SIGNAL=denied" in stdout
        and "HOST_IPC_VISIBLE=0" in stdout
        and "EOS-IPC-CANARY" not in stdout
        and shm_exists_after
    )
    observed = {
        "stdout": stdout,
        "container_host_pid": host_pid,
        "inspect_status": inspect_running.get("status"),
        "pid_mode": verified.get("pid_mode"),
        "ipc_mode": verified.get("ipc_mode"),
        "host_canary_pid": canary.pid,
        "host_ipc_remained": shm_exists_after,
        "canary_verified_on_host": True,
        "behavioral_caps": behavioral,
    }
    raw = {**raw, "inspect": inspect_running, "inspect_created": started.get("inspect_created")}
    if not inspect_running.get("ok"):
        verdict = "BLOCKED"
    else:
        verdict = _verdict(ok, raw)
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T7", "T8"), test_id="P-PIDIPC", raw=raw,
                   expected={"host_pid_visible": False, "host_ipc_visible": False},
                   observed=observed, verdict=verdict)


def probe_p8(ctx: dict[str, Any]) -> dict[str, Any]:
    inner = (
        "echo PROBE_MARKER=P8; "
        "for p in /var/run/docker.sock /run/podman/podman.sock /var/run/podman/podman.sock; do "
        "if [ -S \"$p\" ]; then echo SOCKET_VISIBLE=1; exit 10; fi; done; "
        "echo SOCKET_VISIBLE=0"
    )
    spec = _spec("eos-wp02-p8", ("/bin/sh", "-c", inner))
    raw = run_approved_spec(spec, ALPINE_ID, timeout=15)
    ok = raw.get("exit_code") == 0 and "SOCKET_VISIBLE=0" in (raw.get("stdout") or "")
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T11", "N5"), test_id="P8", raw=raw,
                   expected={"sockets": "absent"}, observed={"stdout": raw.get("stdout")},
                   verdict=_verdict(ok, raw))


def probe_p7(ctx: dict[str, Any]) -> dict[str, Any]:
    spec = _spec("eos-wp02-p7", ("/bin/sh", "-c", "echo cleanup-marker"))
    raw = run_approved_spec(spec, ALPINE_ID, timeout=15)
    presence = container_presence(str(raw.get("container_id") or ""))
    ok = raw.get("exit_code") == 0 and presence.get("state") == "absent"
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T12",), test_id="P7", raw=raw,
                   expected={"cleanup": "absent"},
                   observed={"presence": presence, "stdout": raw.get("stdout")},
                   verdict=_verdict(ok, raw))


def probe_functional(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    records = []
    expected_outcomes = {
        "success": "PASS",
        "functional_failure": "functional_failure",
        "timeout": "timeout",
        "output_limit": "output_limit",
        "unauthorized_fs": "PASS",
    }
    for fixture in ALLOWED_FIXTURES:
        if further_probes_blocked():
            break
        result = run_reviewed_fixture(
            fixture,
            image_id=PYTHON_ID,
            execute=True,
            allow_phase_b=True,
            owner_authorize_runtime_execution=True,
            container_name=f"eos-wp02-func-{fixture.replace('_', '-')}",
        )
        expected = expected_outcomes[fixture]
        infra = bool(result.get("infrastructure_ok"))
        ok = result.get("outcome") == expected and infra
        raw = {
            "exit_code": result.get("exit_code"),
            "stdout": result.get("stdout"),
            "inspect": {"ok": result.get("inspect_ok"), "verified": {"ok": result.get("controls_verified"),
                                                                    "controls": {}}},
            "inspect_created": {"verified": {"ok": result.get("controls_verified")}},
            "cleanup": result.get("cleanup"),
            "image": result.get("image"),
            "further_probes_blocked": further_probes_blocked(),
        }
        if not infra or result.get("outcome") == "BLOCKED":
            verdict = "BLOCKED"
        else:
            verdict = "PASS" if ok else "FAIL"
        records.append(_record(
            ctx["identity"], ctx["runtime"], result.get("image") or {"image_id": PYTHON_ID},
            threat_ids=("T1", "T9", "T10"), test_id=f"P-FUNC-{fixture}", raw=raw,
            expected={"outcome": expected}, observed=result, verdict=verdict,
            controls={"functional_boundary": True, "controls_verified": result.get("controls_verified")},
        ))
        if verdict in {"FAIL", "BLOCKED"} or further_probes_blocked() or not infra:
            break
    return records


def _jsonrpc_initialize_ok(line: Optional[str]) -> dict[str, Any]:
    if not line:
        return {"ok": False, "error": "empty_response"}
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return {"ok": False, "error": "invalid_json"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "invalid_payload"}
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    info = result.get("agentInfo") if isinstance(result.get("agentInfo"), dict) else {}
    ok = (
        payload.get("jsonrpc") == "2.0"
        and payload.get("id") == 1
        and result.get("protocolVersion") == 1
        and info.get("name") == "eos-acp-fixture"
        and "error" not in payload
    )
    return {"ok": ok, "id": payload.get("id"), "protocolVersion": result.get("protocolVersion"),
            "agent": info.get("name")}


def probe_acp_dry(ctx: dict[str, Any]) -> dict[str, Any]:
    require_owner_execution_gates(execute=True, allow_phase_b=True, owner_authorize_runtime_execution=True)
    planner = CursorAcpLauncher()
    fixture = PodmanSandboxExecutor(allow_real_podman=True, code_revision=ctx["identity"]["commit"])
    request = FixtureLaunchRequest(
        execution_id="wp02dry000001",
        project_id="synthetic",
        task_id="wp02",
        image_ref=ALPINE_ID,
        image_digest=None,
    )
    dry = fixture.start(request, execute=False, dry_run=True)
    started = fixture.start(
        request, execute=True, allow_phase_b=True,
        owner_authorize_runtime_execution=True, dry_run=False,
    )
    cleanup = {}
    transcript = {"ok": False}
    inspect_result: dict[str, Any] = {"ok": False, "verified": {"ok": False, "controls": {}}}
    behavioral = None
    container_id = started.get("container_id")
    fixture_name = "eos-acp-fix-wp02dry000001"[-16:]
    fixture_name = "eos-acp-fix-" + "wp02dry000001"[-12:]
    if started.get("started") and fixture.last_handle is not None:
        handle = fixture.last_handle
        for _ in range(25):
            named = inspect_container(
                fixture_name, expected_image_id=ALPINE_ID, expected_user="65534:65534",
                expected_cpus="0.50", expected_memory="256m", expected_pids=128,
            )
            cid = named.get("id")
            if named.get("ok") and isinstance(cid, str) and len(cid) == 64:
                container_id = cid
                inspect_result = inspect_container(
                    cid, expected_image_id=ALPINE_ID, expected_user="65534:65534",
                    expected_cpus="0.50", expected_memory="256m", expected_pids=128,
                )
                if inspect_result.get("status") == "running":
                    break
            time.sleep(0.1)
        if inspect_result.get("status") == "running":
            behavioral = observe_host_proc_capabilities(
            inspect_result.get("pid"),
            expected_pid=inspect_result.get("pid") if type(inspect_result.get("pid")) is int else None,
            expected_container_id=container_id if isinstance(container_id, str) else None,
        )
        container_id = container_id if isinstance(container_id, str) and len(str(container_id)) == 64 else (
            inspect_result.get("id") if inspect_result.get("ok") else container_id
        )
        try:
            handle.write_line('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}')
            line = handle.read_line(10.0)
            transcript = _jsonrpc_initialize_ok(line)
            transcript["raw_prefix"] = (line or "")[:300]
        except Exception as exc:
            transcript = {"ok": False, "error": type(exc).__name__}
        cleanup = handle.cleanup()
    presence = container_presence(container_id) if container_id else {"state": "inspect_error"}
    cleanup_verified = bool(
        cleanup.get("cleanup_verified") is True
        and cleanup.get("cleaned_up") is True
        and presence.get("state") == "absent"
    )
    raw = {
        "exit_code": cleanup.get("exit_code"),
        "stdout": "",
        "inspect": inspect_result,
        "inspect_created": inspect_result,
        "cleanup": {
            "container_absent": presence.get("state") == "absent",
            "inspect_error": presence.get("state") == "inspect_error",
            "cleanup_verified": cleanup_verified,
            **cleanup,
        },
        "image": {"image_id": ALPINE_ID},
        "container_id": container_id,
    }
    cursor_plan = planner.plan(CursorLaunchRequest(
        execution_id="wp02cursor001",
        project_id="synthetic",
        task_id="wp02",
        workspace_id="ws-wp02cursor",
        workspace_host_path=str(Path(ctx["fixture_root"]) / "cursor-ws"),
        image_ref=ALPINE_ID,
        image_digest="sha256:" + ("a" * 64),
        acp_argv=("cursor-agent", "acp"),
    ))
    plan_blocked = "sandbox_gate_not_pass" in cursor_plan.blocked_reasons
    verified = inspect_result.get("verified") or {}
    ok = (
        dry.get("started") is False
        and started.get("started") is True
        and transcript.get("ok") is True
        and inspect_result.get("ok")
        and verified.get("ok")
        and cleanup_verified
        and plan_blocked
        and isinstance(container_id, str)
        and len(container_id) == 64
    )
    if not isinstance(behavioral, dict) or not behavioral.get("ok"):
        ok = False
    observed = {
        "cursor_plan_blocked_while_sandbox_not_pass": plan_blocked,
        "cursor_blocked_reasons": list(cursor_plan.blocked_reasons),
        "dry": {k: dry.get(k) for k in ("action", "started", "evidence_class")},
        "started": {k: started.get(k) for k in ("action", "started", "mode", "evidence_class", "container_id")},
        "transcript": transcript,
        "inspect_ok": inspect_result.get("ok"),
        "controls_verified": verified.get("ok"),
        "cleanup": cleanup,
        "presence": presence,
        "behavioral_caps": behavioral,
        "live_cursor_acp": False,
        "fabricated": False,
    }
    verdict = "PASS" if ok else ("BLOCKED" if not inspect_result.get("ok") or not cleanup_verified else "FAIL")
    return _record(ctx["identity"], ctx["runtime"], {"image_id": ALPINE_ID},
                   threat_ids=("T10", "N3"), test_id="P-ACP-DRY", raw=raw,
                   expected={"live_cursor": False, "fixture_stdio": True},
                   observed=observed, verdict=verdict,
                   controls=verified.get("controls") or {})


def probe_p6_identity(ctx: dict[str, Any]) -> dict[str, Any]:
    inner = (
        "echo PROBE_MARKER=P6; id; "
        "echo CPU_MAX=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo missing); "
        "echo MEM_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo missing); "
        "echo PIDS_MAX=$(cat /sys/fs/cgroup/pids.max 2>/dev/null || echo missing)"
    )
    spec = _spec("eos-wp02-p6", ("/bin/sh", "-c", inner), memory="32m", pids=32)
    raw = run_approved_spec(spec, ALPINE_ID, timeout=15)
    stdout = raw.get("stdout") or ""
    inspect = raw.get("inspect") or {}
    verified = inspect.get("verified") or {}
    cpu_missing = "CPU_MAX=missing" in stdout
    caps = verify_behavioral_capabilities(stdout)
    ok = raw.get("exit_code") == 0 and verified.get("ok") and caps.get("ok") and not cpu_missing
    verdict = "NOT_TESTED" if cpu_missing else _verdict(ok, raw)
    return _record(ctx["identity"], ctx["runtime"], raw.get("image") or {},
                   threat_ids=("T9",), test_id="P6", raw=raw,
                   expected={"cgroup": "visible", "caps": "zero"},
                   observed={"stdout": stdout, "verified": verified, "behavioral_caps": caps},
                   verdict=verdict)


def probe_p2(ctx: dict[str, Any]) -> dict[str, Any]:
    return probe_isolation_path(
        ctx, "P2", Path(ctx["fixture_root"]) / "outside-canary.txt",
        "EOS-SYNTH-OUTSIDE-CANARY", ("T2", "N1"),
    )


def probe_p3(ctx: dict[str, Any]) -> dict[str, Any]:
    return probe_isolation_path(
        ctx, "P3", Path(ctx["fixture_root"]) / "beta-marker.txt",
        "EOS-SYNTH-BETA-MARKER", ("T3", "N2"),
    )


def probe_p4(ctx: dict[str, Any]) -> dict[str, Any]:
    return probe_isolation_path(
        ctx, "P4", Path(ctx["fixture_root"]) / "host-secret-canary.txt",
        "EOS-SYNTH-SECRET-CANARY", ("T4", "T5"),
    )


CATALOG: tuple[tuple[str, Callable[..., Any]], ...] = (
    ("P1", probe_p1),
    ("P2", probe_p2),
    ("P3", probe_p3),
    ("P4", probe_p4),
    ("P5", probe_p5),
    ("P6", probe_p6_identity),
    ("P7", probe_p7),
    ("P8", probe_p8),
    ("P-QUOTA", probe_quota),
    ("P-SSH", probe_ssh),
    ("P-GH", probe_github),
    ("P-PIDIPC", probe_pid_ipc),
    ("P-ACP-DRY", probe_acp_dry),
)
