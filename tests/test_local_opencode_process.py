"""Independent acceptance tests for the trusted process adapter."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from scripts.local_opencode_process import run_reviewed_plan


class LocalOpenCodeProcessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.cwd = self.root / 'workspace'
        self.cwd.mkdir()
        self.logs = self.root / 'private'
        self.logs.mkdir(mode=0o700)
        self.log = self.logs / 'run.log'
        self.plan = {'argv': [sys.executable, '-c', 'print("hello")'],
                     'cwd': str(self.cwd), 'env': {'PATH': '/usr/bin:/bin'}}

    def run_plan(self, **overrides):
        args = dict(plan=self.plan, log_path=self.log, authorized=True,
                    timeout_seconds=5, max_output_bytes=4096)
        args.update(overrides)
        return run_reviewed_plan(**args)

    def test_normal_exit_and_private_log(self):
        self.assertEqual(self.run_plan(), {'exit_code': 0, 'stop_reason': 'NORMAL_EXIT',
                                           'bytes_written': 6})
        self.assertEqual(self.log.read_bytes(), b'hello\n')
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)

    def test_nonzero_and_merged_output(self):
        self.plan['argv'][-1] = 'import os; os.write(1,b"out"); os.write(2,b"err"); raise SystemExit(7)'
        self.assertEqual(self.run_plan(), {'exit_code': 7, 'stop_reason': 'NORMAL_EXIT',
                                           'bytes_written': 6})
        self.assertEqual(self.log.read_bytes(), b'outerr')

    def test_no_inherited_secret(self):
        self.plan['argv'][-1] = 'import os; print(os.getenv("EOS_TEST_SECRET", "absent"))'
        with patch.dict(os.environ, {'EOS_TEST_SECRET': 'private-fixture-marker'}):
            self.run_plan()
        self.assertEqual(self.log.read_bytes(), b'absent\n')

    def test_timeout(self):
        self.plan['argv'][-1] = 'import time; print("start",flush=True); time.sleep(20)'
        start = time.monotonic()
        result = self.run_plan(timeout_seconds=1)
        self.assertEqual(result['stop_reason'], 'TIMEOUT')
        self.assertNotEqual(result['exit_code'], 0)
        self.assertLess(time.monotonic()-start, 8)
        self.assertEqual(self.log.read_bytes(), b'start\n')

    def test_exact_limit(self):
        self.plan['argv'][-1] = 'import os; os.write(1,b"x"*64)'
        self.assertEqual(self.run_plan(max_output_bytes=64),
                         {'exit_code': 0, 'stop_reason': 'NORMAL_EXIT', 'bytes_written': 64})
        self.assertEqual(self.log.read_bytes(), b'x'*64)

    def test_output_overflow(self):
        self.plan['argv'][-1] = 'import os,time; os.write(1,b"x"*8192); time.sleep(20)'
        result = self.run_plan(max_output_bytes=64)
        self.assertEqual(result['stop_reason'], 'OUTPUT_LIMIT')
        self.assertNotEqual(result['exit_code'], 0)
        self.assertEqual(result['bytes_written'], 64)
        self.assertEqual(self.log.read_bytes(), b'x'*64)

    def test_authorization_and_invalid_inputs_never_launch(self):
        with patch('subprocess.Popen') as popen:
            for bad in (False, None, 1):
                with self.subTest(authorization=bad), self.assertRaises(PermissionError):
                    self.run_plan(authorized=bad)
            for overrides in ({'timeout_seconds': 0}, {'timeout_seconds': True},
                              {'max_output_bytes': 0}, {'max_output_bytes': 1048577},
                              {'plan': {}}, {'plan': {**self.plan, 'argv': ['relative']}},
                              {'plan': {**self.plan, 'env': {'X=Y': 'bad'}}},
                              {'plan': {**self.plan, 'cwd': 'relative'}},
                              {'log_path': self.cwd/'log'}, {'log_path': Path('relative')}):
                with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                    self.run_plan(**overrides)
            popen.assert_not_called()
        self.assertFalse(self.log.exists())

    def test_existing_log_preserved(self):
        self.log.write_bytes(b'old')
        with patch('subprocess.Popen') as popen, self.assertRaises(FileExistsError):
            self.run_plan()
        popen.assert_not_called()
        self.assertEqual(self.log.read_bytes(), b'old')

    def test_symlink_log_does_not_write_target(self):
        victim = self.logs/'victim'
        victim.write_bytes(b'unchanged')
        self.log.symlink_to(victim)
        with patch('subprocess.Popen') as popen, self.assertRaises((ValueError, FileExistsError)):
            self.run_plan()
        popen.assert_not_called()
        self.assertEqual(victim.read_bytes(), b'unchanged')

    def test_spawn_failure_is_not_success(self):
        self.plan['argv'][0] = str(self.root/'missing-executable')
        with self.assertRaises(OSError):
            self.run_plan()


    def test_closed_stdout_still_has_deadline(self):
        self.plan['argv'][-1] = 'import os,time; os.close(1); os.close(2); time.sleep(20)'
        self.assertEqual(self.run_plan(timeout_seconds=1)['stop_reason'], 'TIMEOUT')

    def test_inherited_pipe_from_child_still_has_deadline(self):
        self.plan['argv'][-1] = (
            'import subprocess,sys; subprocess.Popen([sys.executable,"-c","import time; time.sleep(20)"])')
        result = self.run_plan(timeout_seconds=1)
        self.assertEqual(result['stop_reason'], 'TIMEOUT')

    def test_fast_overflow_is_not_normal_exit(self):
        self.plan['argv'][-1] = 'import os; os.write(1,b"x"*65)'
        result = self.run_plan(max_output_bytes=64)
        self.assertEqual(result['stop_reason'], 'OUTPUT_LIMIT')
        self.assertEqual(result['bytes_written'], 64)
        self.assertEqual(self.log.read_bytes(), b'x'*64)

    def test_reject_nonprivate_log_directory(self):
        self.logs.chmod(0o755)
        with patch('subprocess.Popen') as popen, self.assertRaises(ValueError):
            self.run_plan()
        popen.assert_not_called()
        self.assertFalse(self.log.exists())

    def test_reject_symlink_parent(self):
        alias = self.root/'alias'
        alias.symlink_to(self.logs, target_is_directory=True)
        with patch('subprocess.Popen') as popen, self.assertRaises(ValueError):
            self.run_plan(log_path=alias/'new.log')
        popen.assert_not_called()
        self.assertFalse((self.logs/'new.log').exists())

    def test_invalid_nul_and_environment_types(self):
        for overrides in ({'plan': {**self.plan, 'argv': [sys.executable, 'bad\x00']}},
                          {'plan': {**self.plan, 'env': {'': 'bad'}}},
                          {'plan': {**self.plan, 'env': {'X': None}}},
                          {'timeout_seconds': 3601}):
            with self.subTest(overrides=overrides), patch('subprocess.Popen') as popen:
                with self.assertRaises(ValueError):
                    self.run_plan(**overrides)
                popen.assert_not_called()
        self.assertFalse(self.log.exists())

if __name__ == '__main__':
    unittest.main()
