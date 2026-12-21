"""Bounded streaming capture for sandbox probe processes."""

from __future__ import annotations

from typing import Any, Optional
import errno
import fcntl
import os
import selectors
import subprocess
import time


_CHUNK = 8192
_TERM_GRACE = 1.0


def _set_nonblocking(fd: int) -> None:
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)


def capture_bounded_process(
    proc: subprocess.Popen[bytes],
    *,
    timeout: float,
    output_limit: int,
) -> dict[str, Any]:
    """Read stdout/stderr with a combined retention bound and monotonic deadline.

    Descriptors are nonblocking. Overflow or timeout stops the process. Captured
    bytes never exceed output_limit in total across both streams.
    """
    if timeout <= 0 or output_limit <= 0:
        raise ValueError("invalid_capture_budget")
    if proc.stdout is None or proc.stderr is None:
        raise ValueError("capture_requires_pipes")
    deadline = time.monotonic() + timeout
    stdout = bytearray()
    stderr = bytearray()
    overflow = False
    timed_out = False
    read_error: Optional[str] = None
    remaining = output_limit
    termination_failed = False
    try:
        _set_nonblocking(proc.stdout.fileno())
        _set_nonblocking(proc.stderr.fileno())
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                wait = deadline - time.monotonic()
                if wait <= 0:
                    timed_out = True
                    break
                events = selector.select(min(wait, 0.1))
                if not events:
                    continue
                for key, _ in events:
                    chunk, eof, err = _read_ready(key.fd, remaining)
                    if err:
                        read_error = err
                        selector.unregister(key.fileobj)
                        continue
                    if eof:
                        selector.unregister(key.fileobj)
                        continue
                    if chunk is None:
                        continue
                    if len(chunk) > remaining:
                        overflow = True
                        keep = chunk[:remaining]
                        if key.data == "stdout":
                            stdout.extend(keep)
                        else:
                            stderr.extend(keep)
                        remaining = 0
                        break
                    remaining -= len(chunk)
                    if key.data == "stdout":
                        stdout.extend(chunk)
                    else:
                        stderr.extend(chunk)
                if overflow:
                    break
    except Exception as exc:
        read_error = type(exc).__name__
    if overflow or timed_out or read_error:
        termination_failed = not _terminate(proc, deadline)
    else:
        wait = deadline - time.monotonic()
        try:
            proc.wait(timeout=max(wait, 0.0))
        except subprocess.TimeoutExpired:
            timed_out = True
            termination_failed = not _terminate(proc, deadline)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()
    return {
        "stdout": bytes(stdout),
        "stderr": bytes(stderr),
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "output_overflow": overflow,
        "output_truncated": overflow,
        "read_error": read_error,
        "termination_failed": termination_failed,
        "retained_bytes": len(stdout) + len(stderr),
    }


def _read_ready(fd: int, remaining: int) -> tuple[Optional[bytes], bool, Optional[str]]:
    try:
        chunk = os.read(fd, min(_CHUNK, remaining + 1))
    except BlockingIOError:
        return None, False, None
    except InterruptedError:
        return None, False, None
    except OSError as exc:
        if exc.errno in {errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR}:
            return None, False, None
        return None, False, type(exc).__name__
    if not chunk:
        return None, True, None
    return chunk, False, None


def _terminate(proc: subprocess.Popen[bytes], deadline: float) -> bool:
    if proc.poll() is not None:
        return True
    try:
        proc.terminate()
    except OSError:
        return False
    grace = min(_TERM_GRACE, max(deadline - time.monotonic(), 0.05))
    try:
        proc.wait(timeout=grace)
        return True
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        return False
    try:
        proc.wait(timeout=2.0)
        return proc.poll() is not None
    except subprocess.TimeoutExpired:
        return False
