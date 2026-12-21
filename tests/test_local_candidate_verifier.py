"""Final-state verification tests on private synthetic directories only."""
import hashlib
import json
import sys
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.local_candidate_verifier import (WorkspaceBlocked, capture_workspace,
    verify_candidate, summarize_attempt)
from scripts.local_opencode_events import EventSupervisor
from scripts.local_opencode_process import run_reviewed_plan


class CandidateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / 'fixture'
        self.root.mkdir(mode=0o700)
        (self.root/'scripts').mkdir()
        (self.root/'tests').mkdir()
        self.source = self.root/'scripts/example.py'
        self.source.write_text('value = 1\n')
        self.test = self.root/'tests/test_example.py'
        self.test.write_text('assert True\n')
        self.baseline = self.capture()

    def capture(self, paths=None):
        return capture_workspace(self.root, paths if paths is not None else ['scripts/example.py'])

    def verify(self, baseline=None):
        return verify_candidate(self.root, baseline or self.baseline)

    def test_exact_change_is_reviewable_not_executed(self):
        data = b'raise RuntimeError("never executed")\n'
        self.source.write_bytes(data)
        self.assertEqual(self.verify(), {'status':'STATIC_REVIEWABLE',
            'changed_paths':['scripts/example.py'],
            'candidate_digests':{'scripts/example.py':hashlib.sha256(data).hexdigest()},
            'functional_status':'NOT_TESTED'})

    def test_unchanged(self):
        self.assertEqual(self.verify()['status'], 'UNCHANGED')

    def test_protected_tests_modified(self):
        self.source.write_text('value = 2\n')
        self.test.write_text('pass\n')
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')

    def test_untracked_even_ignored_file(self):
        (self.root/'.gitignore').write_text('ignored\n')
        baseline = self.capture()
        (self.root/'ignored').write_text('unexpected\n')
        self.assertEqual(self.verify(baseline)['status'], 'SCOPE_VIOLATION')

    def test_protected_and_editable_deletion(self):
        self.source.unlink()
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')
        self.source.write_text('value = 1\n')
        self.test.unlink()
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')

    def test_new_expected_file_and_complete_set(self):
        baseline = self.capture(['scripts/example.py','scripts/new.py'])
        self.source.write_text('value = 2\n')
        self.assertEqual(self.verify(baseline)['status'], 'INCOMPLETE_CHANGES')
        (self.root/'scripts/new.py').write_text('value = 3\n')
        self.assertEqual(self.verify(baseline)['status'], 'STATIC_REVIEWABLE')

    def test_invalid_syntax_or_encoding(self):
        for data in (b'def broken(\n', b'\xff', b'x\x00=1'):
            with self.subTest(data=data):
                self.source.write_bytes(data)
                self.assertEqual(self.verify()['status'], 'INVALID_SOURCE')

    def test_mode_change(self):
        self.source.chmod(0o600 if self.source.stat().st_mode & 0o044 else 0o644)
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')

    def test_symlink_and_hardlink_rejected(self):
        victim = self.root.parent/'outside'
        victim.write_bytes(b'outside')
        self.source.unlink()
        self.source.symlink_to(victim)
        self.assertEqual(self.verify()['status'], 'UNSAFE_WORKSPACE')
        self.source.unlink()
        os.link(victim, self.source)
        self.assertEqual(self.verify()['status'], 'UNSAFE_WORKSPACE')
        self.assertEqual(victim.read_bytes(), b'outside')

    def test_fifo_rejected_without_opening(self):
        os.mkfifo(self.root/'pipe')
        self.assertEqual(self.verify()['status'], 'UNSAFE_WORKSPACE')

    def test_new_directory_detected(self):
        (self.root/'unexpected').mkdir()
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')

    def test_replaced_directory_detected(self):
        old = self.root/'tests'
        old.rename(self.root.parent/'moved')
        old.mkdir()
        self.test.write_text('assert True\n')
        self.assertEqual(self.verify()['status'], 'SCOPE_VIOLATION')

    def test_limits(self):
        for constant, limit in [('MAX_ENTRIES',2),('MAX_FILE_BYTES',2),
                                ('MAX_TOTAL_BYTES',12),('MAX_DEPTH',1)]:
            with self.subTest(constant=constant), patch('scripts.local_candidate_verifier.'+constant,limit):
                self.assertEqual(self.verify()['status'], 'UNSAFE_WORKSPACE')

    def test_invalid_inputs_and_real_git_root(self):
        for paths in ([], ['../x.py'], ['scripts/*.py'], ['scripts/example.py']*2,
                      ['src/missing.py'], ['scripts/example.py',None]):
            with self.subTest(paths=paths), self.assertRaises(WorkspaceBlocked):
                self.capture(paths)
        (self.root/'.git').mkdir()
        with self.assertRaises(WorkspaceBlocked):
            self.capture()

    def test_nonprivate_and_alias_workspace(self):
        self.root.chmod(0o755)
        with self.assertRaises(WorkspaceBlocked):
            self.capture()
        self.root.chmod(0o700)
        alias = self.root.parent/'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(WorkspaceBlocked):
            capture_workspace(alias,['scripts/example.py'])

    def test_attempt_status_independent_of_candidate(self):
        normal = {'exit_code':0,'stop_reason':'NORMAL_EXIT','protocol_stop':None,'completed_writes':1}
        self.assertEqual(summarize_attempt(normal,self.verify())['attempt_status'],'BLOCKED_OR_FAILED')
        self.source.write_text('value = 2\n')
        good = self.verify()
        summary = summarize_attempt(normal,good)
        self.assertEqual(summary['attempt_status'],'CANDIDATE_READY_REVIEW_REQUIRED')
        self.assertIs(summary['integration_authorized'],False)
        self.assertEqual(summary['functional_status'],'NOT_TESTED')
        for overrides in ({'exit_code':-9},{'exit_code':False},{'stop_reason':'TOOL_ERROR'},
                          {'protocol_stop':'PERMISSION_DENIED'},{'completed_writes':0}):
            self.assertEqual(summarize_attempt({**normal,**overrides},good)['attempt_status'],'BLOCKED_OR_FAILED')


    def supervised_fixture(self, write):
        events = []
        for kind, part in [('step_start', {'type':'step-start'}),
                           ('tool_use', {'type':'tool','tool':'edit','callID':'call-fixture',
                                         'state':{'status':'completed'}}),
                           ('step_finish', {'type':'step-finish','reason':'stop'})]:
            events.append(json.dumps({'type':kind,'sessionID':'ses-fixture',
                                      'part':{'sessionID':'ses-fixture',**part}}))
        stream = ('\n'.join(events)+'\n').encode()
        code = 'import os\n'
        if write:
            code += "from pathlib import Path\nPath('scripts/example.py').write_text('value = 2\\n')\n"
        code += f'os.write(1,{stream!r})'
        logs = self.root.parent/'logs'
        logs.mkdir(mode=0o700)
        monitor = EventSupervisor(3)
        result = run_reviewed_plan({'argv':[sys.executable,'-c',code],
                                    'cwd':str(self.root),'env':{}}, logs/'run.log',
                                   authorized=True,timeout_seconds=5,max_output_bytes=4096,
                                   observer=monitor)
        self.assertEqual(result['stop_reason'],'NORMAL_EXIT')
        self.assertEqual(result['exit_code'],0)
        return summarize_attempt({**result,**monitor.summary()}, self.verify())

    def test_completed_write_event_without_disk_change_is_blocked(self):
        result = self.supervised_fixture(False)
        self.assertEqual(result['candidate_status'],'UNCHANGED')
        self.assertEqual(result['attempt_status'],'BLOCKED_OR_FAILED')

    def test_real_synthetic_change_requires_review(self):
        result = self.supervised_fixture(True)
        self.assertEqual(result['candidate_status'],'STATIC_REVIEWABLE')
        self.assertEqual(result['attempt_status'],'CANDIDATE_READY_REVIEW_REQUIRED')
        self.assertIs(result['integration_authorized'],False)


if __name__ == '__main__':
    unittest.main()
