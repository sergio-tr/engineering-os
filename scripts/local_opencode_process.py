"""Run an Owner-reviewed local process plan; not an agent sandbox."""

import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import time

MAX_OUTPUT_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 3600


def _absolute(value):
    return (isinstance(value, str) and bool(value) and '\x00' not in value
            and Path(value).anchor == '/' and Path(value) != Path('/')
            and '..' not in Path(value).parts)


def _validate(plan, log_path, timeout_seconds, max_output_bytes):
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError('Invalid timeout')
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= MAX_OUTPUT_BYTES:
        raise ValueError('Invalid output limit')
    if not isinstance(plan, dict) or set(plan) != {'argv', 'cwd', 'env'}:
        raise ValueError('Invalid launch plan')
    argv, cwd, env = plan['argv'], plan['cwd'], plan['env']
    if (not isinstance(argv, list) or not argv or not _absolute(argv[0])
            or any(not isinstance(arg, str) or '\x00' in arg for arg in argv)):
        raise ValueError('Invalid argv')
    if not _absolute(cwd):
        raise ValueError('Invalid workspace')
    workspace = Path(cwd)
    if not workspace.is_dir() or workspace.resolve() != workspace:
        raise ValueError('Workspace must be a canonical directory')
    if (not isinstance(env, dict) or any(
            not isinstance(key, str) or not key or '=' in key or '\x00' in key
            or not isinstance(value, str) or '\x00' in value
            for key, value in env.items())):
        raise ValueError('Invalid environment')
    if not isinstance(log_path, Path) or not _absolute(str(log_path)):
        raise ValueError('Invalid log path')
    parent = log_path.parent
    if (parent.resolve() != parent or not parent.is_dir()
            or log_path.is_relative_to(workspace) or workspace.is_relative_to(parent)):
        raise ValueError('Log directory must be canonical and disjoint from workspace')
    info = parent.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError('Log directory must be private and Owner-owned')
    return list(argv), str(workspace), dict(env)


def _kill_group(proc):
    """Best-effort termination of this process group, not escaped descendants."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return proc.wait(timeout=5)


def _capture(proc, log, deadline, limit, observer=None):
    written = 0
    reason = 'NORMAL_EXIT'
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        os.set_blocking(proc.stdout.fileno(), False)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = 'TIMEOUT'
                break
            for key, _ in selector.select(remaining):
                try:
                    chunk = os.read(key.fd, min(65536, limit - written + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    if observer is not None:
                        reason = observer.finish() or 'NORMAL_EXIT'
                        if reason != 'NORMAL_EXIT':
                            break
                    continue
                keep = chunk[:limit - written]
                log.write(keep)
                written += len(keep)
                if len(chunk) > len(keep):
                    reason = 'OUTPUT_LIMIT'
                    break
                if observer is not None:
                    reason = observer.feed(keep) or 'NORMAL_EXIT'
                    if reason != 'NORMAL_EXIT':
                        break
            if reason != 'NORMAL_EXIT':
                break
    if reason == 'NORMAL_EXIT':
        try:
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            reason = 'TIMEOUT'
    if reason != 'NORMAL_EXIT':
        rc = _kill_group(proc)
    return {'exit_code': rc, 'stop_reason': reason, 'bytes_written': written}


def run_reviewed_plan(plan: dict, log_path: Path, *, authorized: bool,
                      timeout_seconds: int, max_output_bytes: int, observer=None) -> dict:
    """Execute a trusted plan with bounded capture and explicit environment.

    Callers must inspect both exit_code and stop_reason. A process that exits
    zero before overflow termination can still have stop_reason OUTPUT_LIMIT.
    No shell, network restriction, sandbox, or complete descendant-cleanup
    guarantee is provided. Logs are private but not automatically redacted.
    """
    if authorized is not True:
        raise PermissionError('Owner authorization required')
    if observer is not None and not all(callable(getattr(observer, name, None))
                                        for name in ('feed', 'finish')):
        raise ValueError('Invalid trusted output observer')
    argv, cwd, env = _validate(plan, log_path, timeout_seconds, max_output_bytes)
    # Never overwrite existing evidence, including dangling symlinks.
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as log:
        os.fchmod(log.fileno(), 0o600)
        deadline = time.monotonic() + timeout_seconds
        proc = subprocess.Popen(argv, cwd=cwd, env=env, shell=False,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            result = _capture(proc, log, deadline, max_output_bytes, observer)
            log.flush()
            return result
        except BaseException:
            # Preserve the original failure; never report successful execution.
            if proc.returncode is None:
                _kill_group(proc)
            raise
        finally:
            proc.stdout.close()
