"""Bounded OpenCode 1.18.9 JSONL event supervision; not a sandbox."""
import json
from pathlib import Path

from .local_opencode_launch import build_launch_plan
from .local_opencode_process import run_reviewed_plan

MAX_LINE_BYTES = 131072
MAX_EVENTS = 4096
TOOLS = frozenset({'read', 'glob', 'grep', 'edit', 'write'})
EVENTS = frozenset({'step_start', 'step_finish', 'text', 'reasoning', 'tool_use', 'error'})


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('Duplicate JSON key')
        obj[key] = value
    return obj


def _invalid_constant(value):
    raise ValueError('Non-JSON constant')


class EventSupervisor:
    """Consume raw bytes; retain only bounded counters and enumerated reasons."""

    def __init__(self, max_tool_calls: int):
        if type(max_tool_calls) is not int or not 1 <= max_tool_calls <= 256:
            raise ValueError('Invalid tool call limit')
        self.max_tool_calls = max_tool_calls
        self._pending = bytearray()
        self._session = None
        self._calls = set()
        self._last = None
        self._finish_reason = None
        self.events = 0
        self.tool_calls = 0
        self.completed_writes = 0
        self.reason = None

    def _stop(self, reason):
        if self.reason is None:
            self.reason = reason
        return self.reason

    def _line(self, line):
        if self.events >= MAX_EVENTS:
            return self._stop('EVENT_LIMIT')
        self.events += 1
        try:
            event = json.loads(line.decode('utf-8'), object_pairs_hook=_unique_object,
                               parse_constant=_invalid_constant)
            if not isinstance(event, dict):
                raise ValueError('Invalid event')
            kind, session = event.get('type'), event.get('sessionID')
            if not isinstance(kind, str) or kind not in EVENTS:
                raise ValueError('Unknown event type')
            if not isinstance(session, str) or not 1 <= len(session) <= 256:
                raise ValueError('Invalid session')
            if self._session is None:
                self._session = session
            elif self._session != session:
                return self._stop('SESSION_MISMATCH')
            if kind == 'error':
                return self._stop('AGENT_ERROR')
            part = event.get('part')
            expected = {'step_start': 'step-start', 'step_finish': 'step-finish',
                        'tool_use': 'tool', 'text': 'text', 'reasoning': 'reasoning'}[kind]
            if (not isinstance(part, dict) or part.get('sessionID') != session
                    or part.get('type') != expected):
                raise ValueError('Invalid event part')
            self._last = kind
            if kind == 'step_finish':
                self._finish_reason = part.get('reason')
                if not isinstance(self._finish_reason, str):
                    raise ValueError('Invalid finish reason')
            if kind == 'tool_use':
                tool, call, state = part.get('tool'), part.get('callID'), part.get('state')
                if (not isinstance(call, str) or not 1 <= len(call) <= 256
                        or not isinstance(tool, str) or not isinstance(state, dict)
                        or state.get('status') not in ('completed', 'error')):
                    raise ValueError('Invalid tool event')
                if call in self._calls:
                    return self._stop('DUPLICATE_TOOL_CALL')
                if self.tool_calls >= self.max_tool_calls:
                    return self._stop('TOOL_CALL_LIMIT')
                self._calls.add(call)
                self.tool_calls += 1
                if tool not in TOOLS:
                    return self._stop('UNAVAILABLE_TOOL')
                if state['status'] == 'error':
                    error = state.get('error', '')
                    if not isinstance(error, str):
                        raise ValueError('Invalid tool error')
                    lower = error.lower()
                    if 'permission' in lower or 'rule which prevents' in lower:
                        return self._stop('PERMISSION_DENIED')
                    if 'unavailable tool' in lower:
                        return self._stop('UNAVAILABLE_TOOL')
                    return self._stop('TOOL_ERROR')
                if tool in ('edit', 'write'):
                    self.completed_writes += 1
        except (ValueError, TypeError, RecursionError, UnicodeError):
            return self._stop('PROTOCOL_ERROR')
        return None

    def feed(self, chunk: bytes):
        if self.reason:
            return self.reason
        # Split incrementally; never append an unbounded line to the buffer.
        for index, segment in enumerate(chunk.split(b'\n')):
            if index:
                reason = self._line(bytes(self._pending))
                self._pending.clear()
                if reason:
                    return reason
            if len(self._pending) + len(segment) > MAX_LINE_BYTES:
                return self._stop('EVENT_LINE_LIMIT')
            self._pending.extend(segment)
        return None

    def finish(self):
        if self.reason:
            return self.reason
        if self._pending:
            return self._stop('PROTOCOL_ERROR')
        if not self.events or self._last != 'step_finish' or self._finish_reason != 'stop':
            return self._stop('INCOMPLETE_PROTOCOL')
        if not self.completed_writes:
            return self._stop('NO_COMPLETED_WRITE')
        return None

    def summary(self):
        return {'events': self.events, 'tool_calls': self.tool_calls,
                'completed_writes': self.completed_writes, 'protocol_stop': self.reason}


def run_supervised_opencode(binary: Path, workspace: Path, agent_home: Path,
                            model: str, editable_paths: list[str], prompt: str, *,
                            worktree: Path, path_env: str, log_path: Path,
                            authorized: bool, timeout_seconds: int,
                            max_output_bytes: int, max_tool_calls: int) -> dict:
    """Owner-reviewed plan only. Normal protocol is not candidate acceptance."""
    if authorized is not True:
        raise PermissionError('Owner authorization required')
    monitor = EventSupervisor(max_tool_calls)
    plan = build_launch_plan(binary, workspace, agent_home, model, editable_paths,
                             prompt, worktree=worktree, path_env=path_env)
    result = run_reviewed_plan(plan, log_path, authorized=True,
                               timeout_seconds=timeout_seconds,
                               max_output_bytes=max_output_bytes, observer=monitor)
    return {**result, **monitor.summary(), 'candidate_status': 'NOT_TESTED'}
