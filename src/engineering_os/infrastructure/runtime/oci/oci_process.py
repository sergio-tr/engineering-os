"""OCI / process boundary abstractions for sandbox ACP execution."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
import io
import os
import select
import sys
import json
import re
import subprocess
import tempfile
import threading
import time

from engineering_os.infrastructure.acp.acp_fixture import AcpFixturePeer
from engineering_os.infrastructure.acp.protocol.acp_protocol import MAX_MESSAGE_BYTES
from engineering_os.infrastructure.runtime.oci.podman_environment import podman_host_env
from engineering_os.infrastructure.runtime.oci.podman_launch import ApprovedPodmanLaunch


class OciProcessError(RuntimeError):
    def __init__(self, message: str, *, code: str = "oci_process_error") -> None:
        super().__init__(message)
        self.code = code


OCI_OUTPUT_FAILURES = frozenset({
    "stdout_incomplete_frame", "stdout_frame_limit", "stdout_invalid_utf8",
    "stdout_queue_limit", "stderr_byte_limit", "output_read_failed",
    "output_drain_incomplete", "output_close_failed",
})


class OciOutputError(OciProcessError):
    def __init__(self, category: str) -> None:
        super().__init__(category, code=category)


@dataclass(frozen=True)
class OciOutputLimits:
    frame_bytes: int
    queue_bytes: int = 1024 * 1024
    queue_frames: int = 64
    stderr_bytes: int = 1024 * 1024


ACP_OUTPUT_LIMITS = OciOutputLimits(MAX_MESSAGE_BYTES)
PROBE_OUTPUT_LIMITS = OciOutputLimits(32 * 1024)
PYTHON_CHECK_OUTPUT_LIMITS = OciOutputLimits(128, queue_bytes=4096, queue_frames=4)
_PIPE_CHUNK = 8192
_PIPE_POLL = 0.05
_OUTPUT_DRAIN_SECONDS = 0.5


# Termination reasons persisted independently of ACP protocol status.
TERMINATION_STDIN_CLOSED = "stdin_closed"
TERMINATION_SIGTERM = "sigterm"
TERMINATION_SIGKILL = "sigkill"
TERMINATION_EXITED = "exited"
TERMINATION_TIMEOUT = "timeout"
TERMINATION_CANCELLED = "cancelled"
TERMINATION_ALREADY_DEAD = "already_dead"
OCI_CLEANUP_TIMEOUT_SECONDS = 10.0


def valid_podman_container_id(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass
class OciProcessResult:
    returncode: int
    stderr_bytes: int = 0
    stdout_bytes: int = 0
    output_failure: Optional[str] = None
    stderr_limit_exceeded: bool = False
    container_id: Optional[str] = None
    timed_out: bool = False
    cancelled: bool = False
    cleaned_up: bool = False
    process_exited_cleanly: bool = False
    termination_reason: Optional[str] = None
    cleanup_verified: bool = False
    sigkill_used: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "returncode": self.returncode,
            "stderr_bytes": self.stderr_bytes,
            "stdout_bytes": self.stdout_bytes,
            "output_failure": self.output_failure,
            "stderr_limit_exceeded": self.stderr_limit_exceeded,
            "container_id": self.container_id,
            "timed_out": self.timed_out,
            "cancelled": self.cancelled,
            "cleaned_up": self.cleaned_up,
            "process_exited_cleanly": self.process_exited_cleanly,
            "termination_reason": self.termination_reason,
            "cleanup_verified": self.cleanup_verified,
            "sigkill_used": self.sigkill_used,
        }


def classify_exit(returncode: Optional[int]) -> Dict[str, Any]:
    """Normalize Linux negative signals (-9) and shell-style 128+N (137)."""
    if returncode is None:
        return {
            "exit_code": None,
            "signal": None,
            "process_exited_cleanly": False,
            "killed_by_sigkill": False,
        }
    signal = None
    killed = False
    if returncode < 0:
        signal = -returncode
        killed = signal == 9
    elif returncode >= 128:
        signal = returncode - 128
        killed = signal == 9
    clean = returncode == 0
    return {
        "exit_code": returncode,
        "signal": signal,
        "process_exited_cleanly": clean,
        "killed_by_sigkill": killed,
    }


class OciProcessHandle(ABC):
    """Bidirectional stdio handle to a containerized (or injected) process."""

    @abstractmethod
    def write_line(self, line: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def read_line(self, timeout: float) -> Optional[str]:
        raise NotImplementedError

    @abstractmethod
    def poll_exit(self) -> Optional[int]:
        raise NotImplementedError

    @abstractmethod
    def close_stdin(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def terminate(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def kill(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def wait(self, timeout: Optional[float] = None) -> OciProcessResult:
        raise NotImplementedError

    @abstractmethod
    def shutdown_gracefully(self, *, grace_seconds: float = 2.0) -> OciProcessResult:
        """EOF/stdin close → SIGTERM → wait(grace) → SIGKILL only if needed."""
        raise NotImplementedError

    @abstractmethod
    def cleanup(self, *, grace_seconds: float = 2.0) -> Dict[str, Any]:
        raise NotImplementedError

    @property
    @abstractmethod
    def container_id(self) -> Optional[str]:
        raise NotImplementedError

    @property
    def stderr_bytes(self) -> int:
        return 0

    @property
    def output_failure(self) -> Optional[str]:
        return None

    @property
    def stderr_limit_exceeded(self) -> bool:
        return False

    @property
    def last_termination_reason(self) -> Optional[str]:
        return None


class InjectedFixtureProcess(OciProcessHandle):
    """In-process ACP fixture that speaks NDJSON — used for offline tests/demo."""

    def __init__(
        self,
        *,
        scenario: str = "success",
        container_id: str = "injected-ctr",
        sticky_alive: bool = False,
        ignore_terminate: bool = False,
    ) -> None:
        self.peer = AcpFixturePeer()
        self.scenario = scenario
        self._container_id = container_id
        self._stdout: List[str] = []
        self._stderr_bytes = 0
        self._alive = True
        self._returncode: Optional[int] = None
        self._lock = threading.Lock()
        self._cancelled = False
        self._timed_out = False
        self._cleaned = False
        self._sticky_alive = sticky_alive
        self._ignore_terminate = ignore_terminate
        self._termination_reason: Optional[str] = None
        self._sigkill_used = False
        self._stdin_closed = False
        self._cleanup_verified = False
        if scenario == "crash_on_start":
            self._alive = False
            self._returncode = 137
            self._termination_reason = TERMINATION_SIGKILL
            self._sigkill_used = True
            self._stderr_bytes += len(b"fixture_crashed\n")

    @property
    def container_id(self) -> Optional[str]:
        return self._container_id

    @property
    def stderr_bytes(self) -> int:
        return self._stderr_bytes

    @property
    def last_termination_reason(self) -> Optional[str]:
        return self._termination_reason

    def write_line(self, line: str) -> None:
        with self._lock:
            if not self._alive:
                raise OciProcessError("process_not_alive", code="dead")
            if self._stdin_closed:
                raise OciProcessError("stdin_closed", code="stdin")
            if self.scenario == "timeout":
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    return
                if msg.get("method") == "session/prompt":
                    self._stderr_bytes += len(b"holding_for_timeout\n")
                    return
            if self.scenario == "bad_json_response":
                self._stdout.append("{not-json")
                return
            try:
                outs = self.peer.handle_line(line)
            except Exception:  # noqa: BLE001
                self._stderr_bytes += len(b"fixture_error\n")
                self._alive = False
                self._returncode = 1
                self._termination_reason = TERMINATION_EXITED
                return
            self._stdout.extend(outs)
            if self.peer.cancelled:
                self._alive = False
                self._returncode = 0
                self._cancelled = True
                self._termination_reason = TERMINATION_CANCELLED

    def read_line(self, timeout: float) -> Optional[str]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                if self._stdout:
                    return self._stdout.pop(0)
                if not self._alive and not self._stdout:
                    return None
            time.sleep(0.01)
        return None

    def poll_exit(self) -> Optional[int]:
        return self._returncode

    def close_stdin(self) -> None:
        with self._lock:
            self._stdin_closed = True
            if self._sticky_alive:
                return
            if self._alive and self._returncode is None:
                self._alive = False
                self._returncode = 0
                self._termination_reason = TERMINATION_STDIN_CLOSED

    def terminate(self) -> None:
        with self._lock:
            self._cancelled = True
            if self._ignore_terminate or self._sticky_alive:
                return
            self._alive = False
            if self._returncode is None:
                self._returncode = 0
                self._termination_reason = TERMINATION_SIGTERM

    def kill(self) -> None:
        with self._lock:
            self._alive = False
            self._sigkill_used = True
            if self._returncode is None:
                # Mirror real Linux SIGKILL attribution for regression coverage.
                self._returncode = -9
                self._termination_reason = TERMINATION_SIGKILL

    def wait(self, timeout: Optional[float] = None) -> OciProcessResult:
        if timeout is not None and self.scenario == "timeout" and self._alive:
            time.sleep(min(timeout, 0.05))
            self._timed_out = True
            self.kill()
        deadline = None if timeout is None else time.time() + timeout
        while self._alive and self._returncode is None:
            if deadline is not None and time.time() >= deadline:
                break
            time.sleep(0.01)
        classified = classify_exit(self._returncode)
        return OciProcessResult(
            returncode=self._returncode if self._returncode is not None else -1,
            stderr_bytes=self.stderr_bytes,
            container_id=self._container_id,
            timed_out=self._timed_out,
            cancelled=self._cancelled,
            cleaned_up=self._cleaned,
            process_exited_cleanly=bool(classified["process_exited_cleanly"]),
            termination_reason=self._termination_reason,
            cleanup_verified=self._cleanup_verified,
            sigkill_used=self._sigkill_used,
        )

    def shutdown_gracefully(self, *, grace_seconds: float = 2.0) -> OciProcessResult:
        if self.poll_exit() is not None:
            self._termination_reason = self._termination_reason or TERMINATION_ALREADY_DEAD
            return self.wait(timeout=0.01)
        self.close_stdin()
        if self.poll_exit() is not None:
            return self.wait(timeout=0.01)
        self.terminate()
        # Honor grace window for sticky/ignore-terminate fixtures.
        deadline = time.time() + max(0.0, grace_seconds)
        while self.poll_exit() is None and time.time() < deadline:
            time.sleep(0.01)
        if self.poll_exit() is None:
            self.kill()
        return self.wait(timeout=0.05)

    def cleanup(self, *, grace_seconds: float = 2.0) -> Dict[str, Any]:
        result = self.shutdown_gracefully(grace_seconds=grace_seconds)
        self._cleaned = True
        self._cleanup_verified = True
        self._alive = False
        return {
            "cleaned_up": True,
            "cleanup_verified": True,
            "container_id": self._container_id,
            "mode": "injected",
            "exit_code": result.returncode,
            "process_exited_cleanly": result.process_exited_cleanly,
            "termination_reason": result.termination_reason,
            "sigkill_used": result.sigkill_used,
        }


class SubprocessOciHandle(OciProcessHandle):
    """Wraps a real subprocess.Popen (Podman or local)."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        *,
        container_name: str,
        container_id: Optional[str] = None,
        cleanup_argv: Optional[Sequence[str]] = None,
        runner: Optional[Any] = None,
        grace_seconds: float = 2.0,
        output_limits: OciOutputLimits = ACP_OUTPUT_LIMITS,
        identity_dir: Optional[tempfile.TemporaryDirectory] = None,
        host_env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.proc = proc
        self.container_name = container_name
        self._container_id = container_id or container_name
        self._identity_dir = identity_dir
        self._podman_host_env = host_env
        self._cleanup_lock = threading.Lock()
        self._cleanup_result: Optional[Dict[str, Any]] = None
        self.cleanup_argv = list(cleanup_argv or [])
        self.runner = runner
        self.grace_seconds = grace_seconds
        self._limits = output_limits
        self._stderr_bytes = 0
        self._stdout_bytes = 0
        self._stderr_limit_exceeded = False
        self._stdout_queue: deque[tuple[str, int]] = deque()
        self._queue_bytes = 0
        self._output_failure: Optional[str] = None
        self._stdout_eof = False
        self._changed = threading.Condition()
        self._stop_readers = threading.Event()
        self._reader = threading.Thread(target=self._read_output, args=(True,), daemon=True)
        self._err_reader = threading.Thread(target=self._read_output, args=(False,), daemon=True)
        self._cleaned = False
        self._cancelled = False
        self._timed_out = False
        self._termination_reason: Optional[str] = None
        self._sigkill_used = False
        self._cleanup_verified = False
        self._stdin_closed = False
        self._stdin_lock = threading.Lock()
        self._reader.start()
        self._err_reader.start()

    @classmethod
    def start_podman(
        cls,
        argv: Sequence[str],
        *,
        launch: ApprovedPodmanLaunch,
        guest_credential: Optional[Tuple[str, str]] = None,
        grace_seconds: float = 2.0,
        output_limits: OciOutputLimits = ACP_OUTPUT_LIMITS,
    ) -> Tuple["SubprocessOciHandle", List[str]]:
        """Capture the runtime-issued ID in a private, host-only directory."""
        launch.verify(list(argv))
        identity_dir = tempfile.TemporaryDirectory(
            prefix="eos-oci-", ignore_cleanup_errors=True
        )
        cidfile = Path(identity_dir.name) / "container.id"
        host_env = podman_host_env()
        launch_env = host_env.copy()
        guest_args = []
        if guest_credential is not None:
            key, value = guest_credential
            launch_env[key] = value
            guest_args.extend(["--env", key])
        command = [*argv[:2], "--cidfile", str(cidfile), *guest_args, *argv[2:]]
        try:
            launch.verify(
                command, cidfile=str(cidfile),
                lease_name=guest_credential[0] if guest_credential is not None else None,
            )
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                env=launch_env,
            )
        except Exception:
            identity_dir.cleanup()
            raise
        handle = cls(
            proc, container_name=launch.profile.name, grace_seconds=grace_seconds,
            output_limits=output_limits, identity_dir=identity_dir, host_env=host_env,
        )
        return handle, command

    @property
    def container_id(self) -> Optional[str]:
        return self._container_id

    @property
    def stderr_bytes(self) -> int:
        with self._changed:
            return self._stderr_bytes

    @property
    def stderr_limit_exceeded(self) -> bool:
        with self._changed:
            return self._stderr_limit_exceeded

    @property
    def output_failure(self) -> Optional[str]:
        with self._changed:
            return self._output_failure

    @property
    def last_termination_reason(self) -> Optional[str]:
        return self._termination_reason

    def _fail_output(self, category: str) -> None:
        with self._changed:
            if self._output_failure is None:
                self._output_failure = category
                self._stdout_queue.clear()
                self._queue_bytes = 0
            self._stop_readers.set()
            self._changed.notify_all()

    def _read_output(self, stdout: bool) -> None:
        stream = self.proc.stdout if stdout else self.proc.stderr
        pending = bytearray()
        try:
            if stream is None:
                raise OSError
            # Popen supplies unbuffered binary pipes; BytesIO is used by offline fixtures.
            fd = None if isinstance(stream, io.BytesIO) else stream.fileno()
            poller = select.poll()
            if fd is not None:
                poller.register(fd, select.POLLIN)
            while not self._stop_readers.is_set():
                if fd is not None and not poller.poll(int(_PIPE_POLL * 1000)):
                    continue
                chunk = stream.read(_PIPE_CHUNK) if fd is None else os.read(fd, _PIPE_CHUNK)
                if not chunk:
                    if pending:
                        self._fail_output("stdout_incomplete_frame")
                    break
                if stdout:
                    with self._changed:
                        self._stdout_bytes += len(chunk)
                    self._accept_stdout(chunk, pending)
                else:
                    with self._changed:
                        self._stderr_bytes += len(chunk)
                        self._stderr_limit_exceeded = self._stderr_bytes > self._limits.stderr_bytes
                        if self._stderr_limit_exceeded:
                            self._fail_output("stderr_byte_limit")
        except (OSError, ValueError):
            self._fail_output("output_read_failed")
        finally:
            if stdout:
                with self._changed:
                    self._stdout_eof = True
                    self._changed.notify_all()

    def _accept_stdout(self, chunk: bytes, pending: bytearray) -> None:
        start = 0
        while start < len(chunk) and not self._stop_readers.is_set():
            newline = chunk.find(b"\n", start)
            end = len(chunk) if newline < 0 else newline
            if len(pending) + end - start > self._limits.frame_bytes:
                self._fail_output("stdout_frame_limit")
                return
            pending.extend(chunk[start:end])
            if newline < 0:
                return
            try:
                frame = pending.decode("utf-8").removesuffix("\r")
            except UnicodeDecodeError:
                self._fail_output("stdout_invalid_utf8")
                return
            pending.clear()
            # Include the resident Unicode object and a conservative queue-entry charge.
            charge = sys.getsizeof(frame) + 64
            with self._changed:
                if self._output_failure:
                    return
                if (len(self._stdout_queue) >= self._limits.queue_frames
                        or self._queue_bytes + charge > self._limits.queue_bytes):
                    self._fail_output("stdout_queue_limit")
                    return
                self._stdout_queue.append((frame, charge))
                self._queue_bytes += charge
                self._changed.notify_all()
            start = newline + 1

    def write_line(self, line: str) -> None:
        payload = memoryview((line if line.endswith("\n") else line + "\n").encode("utf-8"))
        deadline = time.monotonic() + 5.0
        poller = select.poll()
        try:
            with self._stdin_lock:
                if self.proc.stdin is None or self._stdin_closed:
                    raise OciProcessError("stdin_closed", code="stdin")
                fd = self.proc.stdin.fileno()
                os.set_blocking(fd, False)
                poller.register(fd, select.POLLOUT)
            while payload:
                if failure := self.output_failure:
                    raise OciOutputError(failure)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OciProcessError("stdin_write_timeout", code="stdin")
                if not poller.poll(max(1, int(min(remaining, _PIPE_POLL) * 1000))):
                    continue
                with self._stdin_lock:
                    if self._stdin_closed:
                        raise OciProcessError("stdin_closed", code="stdin")
                    try:
                        payload = payload[os.write(fd, payload):]
                    except BlockingIOError:
                        continue
        except (OSError, ValueError):
            raise OciProcessError("stdin_write_failed", code="stdin") from None

    def read_line(self, timeout: float) -> Optional[str]:
        deadline = time.monotonic() + timeout
        with self._changed:
            while True:
                if self._output_failure:
                    raise OciOutputError(self._output_failure)
                if self._stdout_queue:
                    frame, charge = self._stdout_queue.popleft()
                    self._queue_bytes -= charge
                    return frame
                remaining = deadline - time.monotonic()
                if self._stdout_eof or remaining <= 0:
                    return None
                self._changed.wait(remaining)

    def _finish_readers(self) -> None:
        threads = (self._reader, self._err_reader)
        deadline = time.monotonic() + _OUTPUT_DRAIN_SECONDS
        for reader in threads:
            reader.join(max(0.0, deadline - time.monotonic()))
        if any(reader.is_alive() for reader in threads):
            self._fail_output("output_drain_incomplete")
        for reader, stream in zip(threads, (self.proc.stdout, self.proc.stderr)):
            reader.join(_PIPE_POLL * 2)
            if stream is not None and not reader.is_alive():
                try:
                    stream.close()
                except OSError:
                    self._fail_output("output_close_failed")

    def poll_exit(self) -> Optional[int]:
        return self.proc.poll()

    def close_stdin(self) -> None:
        with self._stdin_lock:
            if self._stdin_closed:
                return
            self._stdin_closed = True
            if self.proc.stdin is not None and not self.proc.stdin.closed:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass

    def terminate(self) -> None:
        self._cancelled = True
        if self.proc.poll() is None:
            self.proc.terminate()
            if self._termination_reason is None:
                self._termination_reason = TERMINATION_SIGTERM

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self._sigkill_used = True
            self._termination_reason = TERMINATION_SIGKILL

    def wait(self, timeout: Optional[float] = None) -> OciProcessResult:
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._timed_out = True
            self.kill()
            code = self.proc.wait(timeout=5)
            self._termination_reason = TERMINATION_TIMEOUT
        return self._result(code)

    def _result(self, code: Optional[int]) -> OciProcessResult:
        classified = classify_exit(code)
        if self._termination_reason is None and classified["process_exited_cleanly"]:
            self._termination_reason = (
                TERMINATION_STDIN_CLOSED if self._stdin_closed else TERMINATION_EXITED
            )
        elif self._termination_reason is None and classified["killed_by_sigkill"]:
            self._termination_reason = TERMINATION_SIGKILL
            self._sigkill_used = True
        return OciProcessResult(
            returncode=code if code is not None else -1,
            stderr_bytes=self.stderr_bytes,
            stdout_bytes=self._stdout_bytes,
            output_failure=self.output_failure,
            stderr_limit_exceeded=self.stderr_limit_exceeded,
            container_id=self._container_id,
            timed_out=self._timed_out,
            cancelled=self._cancelled,
            cleaned_up=self._cleaned,
            process_exited_cleanly=bool(classified["process_exited_cleanly"]),
            termination_reason=self._termination_reason,
            cleanup_verified=self._cleanup_verified,
            sigkill_used=self._sigkill_used,
        )

    def shutdown_gracefully(self, *, grace_seconds: float = 2.0) -> OciProcessResult:
        if self.proc.poll() is not None:
            self._termination_reason = self._termination_reason or TERMINATION_ALREADY_DEAD
            return self.wait(timeout=0.1)
        # 1) Close stdin (EOF) so ACP peers that exit on EOF can finish cleanly.
        self.close_stdin()
        try:
            code = self.proc.wait(timeout=min(grace_seconds, 1.0))
            self._termination_reason = TERMINATION_STDIN_CLOSED
            return self._result(code)
        except subprocess.TimeoutExpired:
            pass
        # 2) SIGTERM
        self.terminate()
        try:
            code = self.proc.wait(timeout=grace_seconds)
            return self._result(code)
        except subprocess.TimeoutExpired:
            pass
        # 3) SIGKILL fallback only
        self.kill()
        return self.wait(timeout=5)

    def _run_cleanup_command(self, argv: List[str]) -> Tuple[Optional[int], Optional[str]]:
        try:
            if self.runner is not None:
                completed = self.runner(argv, OCI_CLEANUP_TIMEOUT_SECONDS)
            else:
                completed = subprocess.run(
                    argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=OCI_CLEANUP_TIMEOUT_SECONDS, check=False,
                    env=self._podman_host_env if self._podman_host_env is not None else podman_host_env(),
                )
        except Exception as exc:
            return None, type(exc).__name__
        rc = getattr(completed, "returncode", None)
        return (rc, None) if type(rc) is int else (None, "missing_returncode")

    def _read_podman_id(self, cidfile: Path) -> Optional[str]:
        try:
            with cidfile.open(encoding="ascii") as f:
                value = f.read(66).removesuffix("\n")
        except (OSError, UnicodeError):
            return None
        return value if valid_podman_container_id(value) else None

    def _podman_cleanup(self, cidfile: Path) -> Dict[str, Any]:
        container_id = self._read_podman_id(cidfile)
        presence: Dict[str, Any] = {
            "container_id": container_id, "state": "unknown", "returncode": None,
        }
        if container_id is None:
            return {"error": "container_identity_unavailable", "container_presence": presence}

        self._container_id = container_id
        rc, error = self._run_cleanup_command(["podman", "rm", "-f", container_id])
        evidence = {
            "cleanup_returncode": rc, "removal_succeeded": rc == 0,
            "container_presence": presence,
        }
        if rc != 0:
            evidence["error"] = error or "container_removal_failed"
            return evidence

        rc, error = self._run_cleanup_command(["podman", "container", "exists", container_id])
        presence["returncode"] = rc
        # Like the PoC query, only the runtime's explicit absence response counts.
        presence["state"] = {0: "present", 1: "absent"}.get(rc, "unknown")
        if presence["state"] != "absent":
            evidence["error"] = error or f"container_presence_{presence['state']}"
        return evidence

    def cleanup(self, *, grace_seconds: float = 2.0) -> Dict[str, Any]:
        with self._cleanup_lock:
            if self._cleanup_result is None:
                self._cleanup_result = self._cleanup_once(grace_seconds)
            return deepcopy(self._cleanup_result)

    def _cleanup_once(self, grace_seconds: float) -> Dict[str, Any]:
        grace = grace_seconds if grace_seconds is not None else self.grace_seconds
        try:
            result = self.shutdown_gracefully(grace_seconds=grace)
        except (OSError, subprocess.TimeoutExpired):
            result = self._result(self.proc.poll())
        # Removal and the absence query must still run if the attach process won't exit.
        evidence: Dict[str, Any] = {"cleanup_returncode": None, "removal_succeeded": False}
        if self._identity_dir is not None:
            try:
                cidfile = Path(self._identity_dir.name) / "container.id"
                evidence.update(self._podman_cleanup(cidfile))
            finally:
                # Retain the OCI identity context even if cleanup was interrupted.
                self._identity_dir.cleanup()
            verified = (
                evidence["removal_succeeded"]
                and evidence["container_presence"]["state"] == "absent"
            )
        elif self.cleanup_argv:
            rc, error = self._run_cleanup_command(self.cleanup_argv)
            evidence.update(
                cleanup_returncode=rc, removal_succeeded=rc == 0,
                error=error or "container_presence_unavailable",
            )
            verified = False
        else:
            # A local subprocess has no container removal to verify.
            verified = self.proc.poll() is not None
        self.close_stdin()
        self._finish_readers()
        with self._changed:
            pending_frames = len(self._stdout_queue)
            self._stdout_queue.clear()
            self._queue_bytes = 0
        self._cleaned = self._cleanup_verified = verified
        return {
            **evidence,
            "cleanup_requested": True,
            "cleaned_up": self._cleaned,
            "cleanup_verified": self._cleanup_verified,
            "container_id": self._container_id,
            "exit_code": result.returncode,
            "stderr_bytes": self.stderr_bytes,
            "stderr_limit_exceeded": self.stderr_limit_exceeded,
            "output_failure": self.output_failure,
            "stdout_pending_frames": pending_frames,
            "process_exited_cleanly": result.process_exited_cleanly,
            "termination_reason": result.termination_reason,
            "sigkill_used": result.sigkill_used,
        }
