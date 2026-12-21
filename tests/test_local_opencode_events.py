"""Offline event and process integration regressions; no model calls."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts.local_opencode_events import (EventSupervisor, MAX_LINE_BYTES,
                                           run_supervised_opencode)
from scripts.local_opencode_process import run_reviewed_plan


def event(kind, session='ses-fixture', **fields):
    part = {'type': {'tool_use': 'tool', 'step_start': 'step-start',
                     'step_finish': 'step-finish'}.get(kind, kind),
            'sessionID': session, **fields}
    return (json.dumps({'type': kind, 'sessionID': session, 'part': part}) + '\n').encode()


def tool(name='edit', call='call1', status='completed', error=''):
    return event('tool_use', tool=name, callID=call, state={'status': status, 'error': error})


FINISH = event('step_finish', reason='stop')
GOOD = event('step_start') + tool() + FINISH


class EventTests(unittest.TestCase):
    def test_fragmented_utf8_and_multiple_events(self):
        monitor = EventSupervisor(3)
        data = event('text', text='é') + GOOD
        for byte in data:
            self.assertIsNone(monitor.feed(bytes([byte])))
        self.assertIsNone(monitor.finish())
        self.assertEqual(monitor.summary(), {'events': 4, 'tool_calls': 1,
                         'completed_writes': 1, 'protocol_stop': None})

    def test_permission_latched_and_no_error_text_retained(self):
        monitor = EventSupervisor(4)
        self.assertEqual(monitor.feed(tool(status='error', error='Permission private-marker')), 'PERMISSION_DENIED')
        self.assertEqual(monitor.feed(GOOD), 'PERMISSION_DENIED')
        self.assertNotIn('private-marker', repr(monitor.summary()))

    def test_tool_error_and_unavailable(self):
        for data, reason in [(tool(status='error', error='Could not find oldString'), 'TOOL_ERROR'),
                             (tool(name='bash'), 'UNAVAILABLE_TOOL'),
                             (tool(status='error', error='unavailable tool'), 'UNAVAILABLE_TOOL')]:
            self.assertEqual(EventSupervisor(3).feed(data), reason)

    def test_tool_limit_and_duplicate(self):
        monitor = EventSupervisor(1)
        self.assertIsNone(monitor.feed(tool()))
        self.assertEqual(monitor.feed(tool(call='call2')), 'TOOL_CALL_LIMIT')
        self.assertEqual(EventSupervisor(3).feed(tool() * 2), 'DUPLICATE_TOOL_CALL')

    def test_session_mismatch(self):
        self.assertEqual(EventSupervisor(3).feed(tool() + event('step_finish', session='other', reason='stop')), 'SESSION_MISMATCH')

    def test_protocol_errors(self):
        for data in (b'not json\n', b'[]\n', b'\xff\n', b'{"type":1,"type":2}\n',
                     b'{"x":NaN}\n', event('unknown'), event('tool_use'),
                     b'{"type":"text","sessionID":"s","part":{}}\n'):
            with self.subTest(data=data):
                self.assertEqual(EventSupervisor(3).feed(data), 'PROTOCOL_ERROR')

    def test_incomplete_or_no_write(self):
        for data, reason in [(GOOD[:-1], 'PROTOCOL_ERROR'), (tool(), 'INCOMPLETE_PROTOCOL'),
                             (FINISH, 'NO_COMPLETED_WRITE'), (b'', 'INCOMPLETE_PROTOCOL'),
                             (tool() + event('step_finish', reason='length'), 'INCOMPLETE_PROTOCOL')]:
            monitor = EventSupervisor(3)
            monitor.feed(data)
            self.assertEqual(monitor.finish(), reason)

    def test_event_and_line_bounds(self):
        self.assertEqual(EventSupervisor(3).feed(b'x'*(MAX_LINE_BYTES+1)), 'EVENT_LINE_LIMIT')
        with patch('scripts.local_opencode_events.MAX_EVENTS', 1):
            self.assertEqual(EventSupervisor(3).feed(GOOD), 'EVENT_LIMIT')

    def test_agent_error(self):
        self.assertEqual(EventSupervisor(3).feed(event('error')), 'AGENT_ERROR')

    def test_invalid_limit(self):
        for limit in (True, 0, 257, None):
            with self.assertRaises(ValueError):
                EventSupervisor(limit)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ws = self.root/'workspace'
        self.ws.mkdir()
        self.logs = self.root/'private'
        self.logs.mkdir(mode=0o700)
        self.log = self.logs/'output'

    def run_fixture(self, data, sleep=0, limit=65536):
        monitor = EventSupervisor(3)
        code = f'import os,time; os.write(1,{data!r}); time.sleep({sleep})'
        result = run_reviewed_plan({'argv':[sys.executable,'-c',code],
                                    'cwd':str(self.ws),'env':{}}, self.log,
                                   authorized=True, timeout_seconds=5,
                                   max_output_bytes=limit, observer=monitor)
        return result, monitor

    def test_live_stop_before_deadline(self):
        start = time.monotonic()
        result, monitor = self.run_fixture(tool(status='error', error='permission denied'), sleep=20)
        self.assertEqual(result['stop_reason'], 'PERMISSION_DENIED')
        self.assertLess(time.monotonic()-start, 4)
        self.assertNotEqual(result['exit_code'], 0)
        self.assertEqual(monitor.tool_calls, 1)

    def test_valid_stream_and_log(self):
        result, monitor = self.run_fixture(GOOD)
        self.assertEqual(result, {'exit_code':0,'stop_reason':'NORMAL_EXIT','bytes_written':len(GOOD)})
        self.assertEqual(self.log.read_bytes(), GOOD)
        self.assertEqual(monitor.completed_writes, 1)

    def test_zero_exit_no_write_not_success(self):
        result, _ = self.run_fixture(FINISH)
        self.assertEqual(result['stop_reason'], 'NO_COMPLETED_WRITE')

    def test_output_limit_retained(self):
        result, _ = self.run_fixture(GOOD, limit=5)
        self.assertEqual(result['stop_reason'], 'OUTPUT_LIMIT')
        self.assertEqual(self.log.stat().st_size, 5)

    def test_wrapper_builds_plan_and_never_accepts_candidate(self):
        with patch('scripts.local_opencode_events.run_reviewed_plan', return_value={
                'exit_code':0,'stop_reason':'NORMAL_EXIT','bytes_written':0}) as run:
            args = dict(binary=Path('/usr/bin/opencode'),workspace=self.ws,
                        agent_home=self.root/'home',model='mimo-v2.6:9b-q4_K_M',
                        editable_paths=['scripts/example.py'],prompt='Synthetic task',
                        worktree=Path('/'),path_env='/usr/bin:/bin',log_path=self.log,
                        authorized=True,timeout_seconds=5,max_output_bytes=4096,max_tool_calls=3)
            result = run_supervised_opencode(**args)
            self.assertEqual(result['candidate_status'],'NOT_TESTED')
            self.assertIsInstance(run.call_args.kwargs['observer'], EventSupervisor)
            args['authorized'] = False
            with self.assertRaises(PermissionError):
                run_supervised_opencode(**args)
            run.assert_called_once()


if __name__ == '__main__':
    unittest.main()
