"""Bounded static feedback for Owner-supervised synthetic OpenCode tasks.

No generated code is imported or executed. This is not a sandbox, and callers
must establish that the disposable workspace is quiescent between attempts.
"""
import os
from pathlib import Path
import stat

from .local_candidate_verifier import capture_workspace, verify_candidate, summarize_attempt
from .local_opencode_events import run_supervised_opencode, EventSupervisor
from .local_opencode_launch import build_launch_plan
from .local_opencode_process import MAX_OUTPUT_BYTES, MAX_TIMEOUT_SECONDS

MAX_ATTEMPTS = 3
FEEDBACK = {
    'UNCHANGED': 'No requested source file changed. Implement the requested change using the allowed edit or write tool. Read the resulting file before finishing.',
    'INCOMPLETE_CHANGES': 'Not all requested source files changed. Complete the remaining requested changes. Preserve all protected files.',
    'INVALID_SOURCE': 'At least one requested source file failed UTF-8 or Python syntax validation. Read the requested files and correct their syntax. Do not execute code.',
}


def retry_decision(process: dict, candidate: dict) -> str:
    """Deny by default; generic tool errors are not safe retry signals."""
    summary = summarize_attempt(process, candidate)
    if summary['attempt_status'] == 'CANDIDATE_READY_REVIEW_REQUIRED':
        return 'REVIEW_REQUIRED'
    status = candidate.get('status')
    if not isinstance(status, str) or status not in FEEDBACK:
        return 'BLOCKED'
    if summary['process_normal']:
        return 'RETRY_STATIC'
    # The observer may kill a process that reported no completed writes.
    # Retry only a consistent no-write outcome with an unchanged workspace.
    if (status == 'UNCHANGED' and process.get('stop_reason') == 'NO_COMPLETED_WRITE'
            and process.get('protocol_stop') == 'NO_COMPLETED_WRITE'
            and type(process.get('exit_code')) is int
            and type(process.get('completed_writes')) is int
            and process['completed_writes'] == 0):
        return 'RETRY_STATIC'
    return 'BLOCKED'


def _private_run_directory(directory, workspace):
    if (not isinstance(directory, Path) or directory.anchor != '/'
            or directory == Path('/') or directory.resolve() != directory
            or not directory.is_dir() or directory.is_relative_to(workspace)
            or workspace.is_relative_to(directory)):
        raise ValueError('Run directory must be canonical and disjoint from workspace')
    info = directory.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Run directory must be private and Owner-owned')
    if any(directory.iterdir()):
        raise ValueError('Run directory must be empty')
    for path in (workspace, directory):
        for ancestor in (path, *path.parents):
            marker = ancestor / '.git'
            if marker.exists() or marker.is_symlink():
                raise ValueError('Synthetic runs must not be inside a Git worktree')


def run_static_feedback(binary: Path, workspace: Path, run_directory: Path,
                        model: str, editable_paths: list[str], prompt: str, *,
                        path_env: str, authorized: bool, max_attempts: int,
                        timeout_seconds: int, max_output_bytes: int,
                        max_tool_calls: int) -> dict:
    """Run bounded local attempts; return review evidence, never integration approval.

    Use a fresh private HOME and log per attempt. Only the original task and
    fixed feedback text are passed back, not untrusted log/error contents.
    The Owner must review the executable, task, fixture, and runtime conditions.
    """
    if authorized is not True:
        raise PermissionError('Owner authorization required')
    if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_ATTEMPTS:
        raise ValueError('Invalid attempt limit')
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError('Invalid timeout')
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= MAX_OUTPUT_BYTES:
        raise ValueError('Invalid output limit')
    EventSupervisor(max_tool_calls)
    # Validate the complete launch contract before creating any files.
    if not isinstance(run_directory, Path):
        raise ValueError('Invalid run directory')
    build_launch_plan(binary, workspace, run_directory/'attempt-1'/'home',
                      model, editable_paths, prompt, worktree=Path('/'), path_env=path_env)
    if len(prompt) + max(map(len, FEEDBACK.values())) + 64 > 32768:
        raise ValueError('Prompt leaves no room for bounded feedback')
    _private_run_directory(run_directory, workspace)
    baseline = capture_workspace(workspace, editable_paths)
    paths = list(baseline.editable_paths)
    attempts = []
    next_prompt = prompt

    def finish(status):
        return {'status': status, 'attempts': attempts, 'functional_status': 'NOT_TESTED',
                'integration_authorized': False}

    for number in range(1, max_attempts + 1):
        attempt = run_directory / f'attempt-{number}'
        attempt.mkdir(mode=0o700)
        home = attempt / 'home'
        home.mkdir(mode=0o700)
        try:
            process = run_supervised_opencode(
                binary, workspace, home, model, paths, next_prompt,
                worktree=Path('/'), path_env=path_env, log_path=attempt/'output.jsonl',
                authorized=True, timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes, max_tool_calls=max_tool_calls)
        except (OSError, RuntimeError, ValueError):
            # Never include raw exception text or retry infrastructure failures.
            attempts.append({'number': number, 'decision': 'BLOCKED',
                             'process_status': 'EXECUTION_ERROR', 'candidate_status': 'NOT_TESTED'})
            return finish('BLOCKED')
        candidate = verify_candidate(workspace, baseline)
        decision = retry_decision(process, candidate)
        attempts.append({'number': number, 'decision': decision,
                         'process': dict(process), 'candidate': candidate})
        if decision == 'REVIEW_REQUIRED':
            return finish('CANDIDATE_READY_REVIEW_REQUIRED')
        if decision != 'RETRY_STATIC':
            return finish('BLOCKED')
        if number == max_attempts:
            return finish('ATTEMPT_LIMIT_REACHED')
        next_prompt = prompt + '\n\nIndependent static feedback:\n' + FEEDBACK[candidate['status']]
    raise AssertionError('Unreachable attempt state')
