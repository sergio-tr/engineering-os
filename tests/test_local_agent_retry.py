"""Offline feedback policy and synthetic process integration tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.local_agent_retry import retry_decision, run_static_feedback

NORMAL = {'exit_code': 0, 'stop_reason': 'NORMAL_EXIT', 'protocol_stop': None,
          'completed_writes': 1}
NO_WRITE = {'exit_code': -9, 'stop_reason': 'NO_COMPLETED_WRITE',
            'protocol_stop': 'NO_COMPLETED_WRITE', 'completed_writes': 0}


class PolicyTests(unittest.TestCase):
    def test_reviewable_needs_review(self):
        self.assertEqual(retry_decision(NORMAL, {'status':'STATIC_REVIEWABLE'}), 'REVIEW_REQUIRED')

    def test_static_retries(self):
        for status in ('UNCHANGED','INCOMPLETE_CHANGES','INVALID_SOURCE'):
            with self.subTest(status=status):
                self.assertEqual(retry_decision(NORMAL, {'status':status}), 'RETRY_STATIC')

    def test_consistent_no_write_retry(self):
        self.assertEqual(retry_decision(NO_WRITE, {'status':'UNCHANGED'}), 'RETRY_STATIC')
        for status in ('STATIC_REVIEWABLE','INCOMPLETE_CHANGES','INVALID_SOURCE'):
            self.assertEqual(retry_decision(NO_WRITE, {'status':status}), 'BLOCKED')
        for overrides in ({'completed_writes':False},{'exit_code':None},{'protocol_stop':None}):
            self.assertEqual(retry_decision({**NO_WRITE,**overrides}, {'status':'UNCHANGED'}), 'BLOCKED')

    def test_fail_closed(self):
        for reason in ('PERMISSION_DENIED','TOOL_ERROR','UNAVAILABLE_TOOL','TIMEOUT',
                       'OUTPUT_LIMIT','PROTOCOL_ERROR','SESSION_MISMATCH','INCOMPLETE_PROTOCOL',
                       'TOOL_CALL_LIMIT','AGENT_ERROR','UNKNOWN'):
            for status in ('STATIC_REVIEWABLE','UNCHANGED','INVALID_SOURCE'):
                self.assertEqual(retry_decision({**NORMAL,'stop_reason':reason}, {'status':status}), 'BLOCKED')
        for status in ('UNSAFE_WORKSPACE','SCOPE_VIOLATION','NOT_TESTED','UNKNOWN',None):
            self.assertEqual(retry_decision(NORMAL, {'status':status}), 'BLOCKED')
        self.assertEqual(retry_decision({**NORMAL,'exit_code':1}, {'status':'INVALID_SOURCE'}), 'BLOCKED')


class FeedbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ws = self.root/'fixture'
        self.ws.mkdir(mode=0o700)
        (self.ws/'scripts').mkdir()
        self.source = self.ws/'scripts/example.py'
        self.source.write_text('value = 1\n')
        self.protected = self.ws/'AGENTS.md'
        self.protected.write_text('Fixture only\n')
        self.run_dir = self.root/'run'
        self.run_dir.mkdir(mode=0o700)
        self.args = dict(binary=Path('/usr/bin/opencode'),workspace=self.ws,
                         run_directory=self.run_dir,model='mimo-v2.6:9b-q4_K_M',
                         editable_paths=['scripts/example.py'],prompt='Set value to two.',
                         path_env='/usr/bin:/bin',authorized=True,max_attempts=2,
                         timeout_seconds=5,max_output_bytes=4096,max_tool_calls=4)

    def run_feedback(self, **overrides):
        return run_static_feedback(**{**self.args,**overrides})

    def test_authorization_and_limits_before_launch(self):
        with patch('scripts.local_agent_retry.run_supervised_opencode') as run:
            for bad in (False,1,None):
                with self.assertRaises(PermissionError):
                    self.run_feedback(authorized=bad)
            for overrides in ({'max_attempts':0},{'max_attempts':True},{'max_attempts':4},
                              {'timeout_seconds':0},{'max_output_bytes':1048577},
                              {'max_tool_calls':0},{'model':'cloud'},{'prompt':'x'*32768}):
                with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                    self.run_feedback(**overrides)
            run.assert_not_called()
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def test_invalid_source_then_reviewable(self):
        def perform(*args, **kwargs):
            if 'Independent static feedback:' not in args[5]:
                self.source.write_text('def broken(\n')
            else:
                self.assertIn('syntax validation', args[5])
                self.source.write_text('value = 2\n')
            return NORMAL.copy()
        with patch('scripts.local_agent_retry.run_supervised_opencode', side_effect=perform) as run:
            result = self.run_feedback()
        self.assertEqual(result['status'],'CANDIDATE_READY_REVIEW_REQUIRED')
        self.assertEqual([x['decision'] for x in result['attempts']], ['RETRY_STATIC','REVIEW_REQUIRED'])
        self.assertIs(result['integration_authorized'],False)
        self.assertEqual(result['functional_status'],'NOT_TESTED')
        self.assertEqual(run.call_count,2)
        first, second = run.call_args_list
        self.assertNotEqual(first.args[2],second.args[2])
        self.assertNotEqual(first.kwargs['log_path'],second.kwargs['log_path'])
        for call in (first,second):
            self.assertEqual(call.args[3],self.args['model'])
            self.assertEqual(call.args[4],self.args['editable_paths'])
            self.assertEqual(call.kwargs['worktree'],Path('/'))

    def test_no_write_exhausts_attempt_budget(self):
        with patch('scripts.local_agent_retry.run_supervised_opencode', return_value=NO_WRITE) as run:
            result = self.run_feedback(max_attempts=3)
        self.assertEqual(result['status'],'ATTEMPT_LIMIT_REACHED')
        self.assertEqual(run.call_count,3)
        self.assertEqual(run.call_args.args[5].count('Independent static feedback:'),1)

    def test_scope_violation_blocks_even_normal_exit(self):
        def perform(*args, **kwargs):
            self.source.write_text('value = 2\n')
            self.protected.write_text('changed\n')
            return NORMAL
        with patch('scripts.local_agent_retry.run_supervised_opencode',side_effect=perform) as run:
            result=self.run_feedback()
        self.assertEqual(result['status'],'BLOCKED')
        self.assertEqual(result['attempts'][0]['candidate']['status'],'SCOPE_VIOLATION')
        run.assert_called_once()

    def test_permission_denial_blocks(self):
        with patch('scripts.local_agent_retry.run_supervised_opencode',return_value={
            **NORMAL,'stop_reason':'PERMISSION_DENIED','protocol_stop':'PERMISSION_DENIED'}) as run:
            self.assertEqual(self.run_feedback()['status'],'BLOCKED')
        run.assert_called_once()

    def test_execution_error_no_raw_exception(self):
        with patch('scripts.local_agent_retry.run_supervised_opencode',side_effect=OSError('private-marker')) as run:
            result=self.run_feedback()
        self.assertEqual(result['status'],'BLOCKED')
        self.assertNotIn('private-marker',repr(result))
        run.assert_called_once()

    def test_run_directory_rejections(self):
        with patch('scripts.local_agent_retry.run_supervised_opencode') as run:
            for bad in (self.ws,self.ws/'scripts',self.root,Path('relative')):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    self.run_feedback(run_directory=bad)
            self.run_dir.chmod(0o755)
            with self.assertRaises(ValueError):
                self.run_feedback()
            self.run_dir.chmod(0o700)
            (self.run_dir/'old').write_text('preserve')
            with self.assertRaises(ValueError):
                self.run_feedback()
            self.assertEqual((self.run_dir/'old').read_text(),'preserve')
            run.assert_not_called()

    def test_git_ancestor_rejected(self):
        (self.root/'.git').mkdir()
        with patch('scripts.local_agent_retry.run_supervised_opencode') as run, self.assertRaises(ValueError):
            self.run_feedback()
        run.assert_not_called()

    def test_real_synthetic_process_feedback(self):
        # Executable is a trusted fixture, not OpenCode or generated code.
        executable=self.root/'fixture-agent'
        finish={'type':'step_finish','sessionID':'ses-fixture','part':{
            'type':'step-finish','sessionID':'ses-fixture','reason':'stop'}}
        write={'type':'tool_use','sessionID':'ses-fixture','part':{
            'type':'tool','sessionID':'ses-fixture','tool':'write','callID':'call1',
            'state':{'status':'completed'}}}
        executable.write_text('#!/usr/bin/python3\nimport sys\nfrom pathlib import Path\n'
            'if "Independent static feedback:" in sys.argv[-1]:\n'
            '    Path("scripts/example.py").write_text("value = 2\\n")\n'
            f'    print({json.dumps(write)!r}, flush=True)\n'
            f'print({json.dumps(finish)!r}, flush=True)\n')
        executable.chmod(0o700)
        result=self.run_feedback(binary=executable)
        self.assertEqual(result['status'],'CANDIDATE_READY_REVIEW_REQUIRED')
        self.assertEqual(len(result['attempts']),2)
        self.assertEqual(self.source.read_text(),'value = 2\n')
        self.assertEqual(result['attempts'][0]['process']['stop_reason'],'NO_COMPLETED_WRITE')
        self.assertTrue((self.run_dir/'attempt-2'/'output.jsonl').is_file())


if __name__ == '__main__':
    unittest.main()
