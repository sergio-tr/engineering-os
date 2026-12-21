"""Bounded streaming capture for sandbox probe processes."""

from __future__ import annotations

from typing import Any, Optional
import os
import selectors
import subprocess
import time


_CHUNK = 8192
_TERM_GRACE = 1.0


def capture_bounded_process(
    proc: subprocess.Popen[bytes],
    *,
    timeout: float,
    output_limit: int,
) -> dict[str, Any]:
    """Read stdout/stderr with a combined retention bound and monotonic deadline.

    Overflow or timeout stops the process. Captured bytes never exceed output_limit
    in total across both streams.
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
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                wait = deadline - time.monotonic()
                if wait <= 0:
                    timed_out = True
                    break
                events = selector.select(min(wait, 0.1))
                if not events and proc.poll() is not None:
                    # Drain any remaining buffered bytes without exceeding the bound.
                    events = [(key, selectors.EVENT_READ) for key in list(selector.get_map().values())]
                for key, _ in events:
                    try:
                        chunk = os.read(key.fd, min(_CHUNK, remaining + 1))
                    except OSError as exc:
                        read_error = type(exc).__name__
                        selector.unregister(key.fileobj)
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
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
        _terminate(proc, deadline)
    else:
        wait = deadline - time.monotonic()
        try:
            proc.wait(timeout=max(wait, 0.0))
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate(proc, deadline)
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
        "retained_bytes": len(stdout) + len(stderr),
    }


def _terminate(proc: subprocess.Popen[bytes], deadline: float) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    grace = min(_TERM_GRACE, max(deadline - time.monotonic(), 0.05))
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass
