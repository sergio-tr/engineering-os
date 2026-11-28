"""Bounded capture for host-side Podman metadata commands."""

from dataclasses import dataclass
import json
import os
import selectors
import subprocess
import time

from engineering_os.infrastructure.runtime.oci.podman_environment import podman_host_env


@dataclass(frozen=True)
class CaptureBudget:
    stdout: int
    timeout: float
    stderr: int = 16 * 1024


# Inspect returns manifests/configuration for one image. Info describes the host
# and store. Image enumeration can contain many rows; version/digest are scalars.
IMAGE_INSPECT = CaptureBudget(1024 * 1024, 20)
HOST_INFO = CaptureBudget(256 * 1024, 15)
IMAGE_LIST = CaptureBudget(512 * 1024, 15)
IMAGE_DIGEST = CaptureBudget(128, 15)
VERSION = CaptureBudget(512, 10)
_CHUNK_BYTES = 8192
_REAP_SECONDS = 0.25


class PodmanCaptureError(RuntimeError):
    pass


def _stop(proc: subprocess.Popen[bytes]) -> None:
    for signal in (proc.terminate, proc.kill):
        try:
            if proc.poll() is None:
                signal()
        except OSError:
            pass
        try:
            proc.wait(timeout=_REAP_SECONDS)
            return
        except (OSError, subprocess.TimeoutExpired):
            continue
    raise PodmanCaptureError("podman_reap_failed") from None


def _drain(proc: subprocess.Popen[bytes], budget: CaptureBudget, deadline: float) -> bytearray:
    assert proc.stdout is not None and proc.stderr is not None
    stdout = bytearray()
    remaining = [budget.stdout, budget.stderr]
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ, 0)
        selector.register(proc.stderr, selectors.EVENT_READ, 1)
        while selector.get_map():
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise PodmanCaptureError("podman_timeout")
            for key, _ in selector.select(wait):
                channel = key.data
                chunk = os.read(key.fd, min(_CHUNK_BYTES, remaining[channel] + 1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if len(chunk) > remaining[channel]:
                    raise PodmanCaptureError(
                        "podman_stderr_limit" if channel else "podman_stdout_limit"
                    )
                remaining[channel] -= len(chunk)
                if channel == 0:
                    stdout.extend(chunk)
    return stdout


def podman_text(args: list[str], budget: CaptureBudget) -> str:
    """Capture bounded stdout. Stderr is counted and discarded."""
    deadline = time.monotonic() + budget.timeout
    try:
        proc = subprocess.Popen(
            ["podman", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, env=podman_host_env(),
        )
    except FileNotFoundError:
        raise PodmanCaptureError("podman_missing") from None
    except OSError:
        raise PodmanCaptureError("podman_start_failed") from None
    try:
        stdout = _drain(proc, budget, deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PodmanCaptureError("podman_timeout")
        if proc.wait(timeout=remaining) != 0:
            raise PodmanCaptureError("podman_unexpected_exit")
        return stdout.decode("utf-8")
    except BaseException as exc:
        _stop(proc)
        if isinstance(exc, UnicodeError):
            raise PodmanCaptureError("podman_invalid_encoding") from None
        if isinstance(exc, subprocess.TimeoutExpired):
            raise PodmanCaptureError("podman_timeout") from None
        if isinstance(exc, (OSError, ValueError)):
            raise PodmanCaptureError("podman_read_failed") from None
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError("duplicate_field")
        fields[name] = value
    return fields


def _reject_constant(_: str) -> None:
    raise ValueError("invalid_constant")


def podman_json(args: list[str], budget: CaptureBudget) -> object:
    try:
        return json.loads(
            podman_text(args, budget), object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise PodmanCaptureError("podman_invalid_json") from None


def podman_rootless(info: object) -> bool:
    if isinstance(info, dict) and isinstance(info.get("host"), dict):
        host = info["host"]
        security = host.get("security")
        nested = security.get("rootless") if isinstance(security, dict) else None
        outer = host.get("rootless")
        value = nested if nested is not None else outer
        if type(value) is bool and (outer is None or outer is value):
            return value
    raise PodmanCaptureError("podman_invalid_rootless_status")
