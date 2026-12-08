"""Regression tests for the Owner-operated reviewed task runner."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.local_dev_runner import (CheckBlocked, ReviewedTask, execute_reviewed_checks,
                                     inspect_scope, run_command)


class ReviewedRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git("init", "-q")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                 "commit", "--allow-empty", "-qm", "Synthetic baseline")
        self.sha = self.git("rev-parse", "HEAD").decode().strip()
        self.name = "tests/test_fixture.py"
        self.path = self.root / self.name
        self.path.parent.mkdir()
        self.path.write_text("x = 1\n", encoding="utf-8")
        self.data = {"task_id": "LOCAL-DEV-02", "baseline_sha": self.sha,
                     "files": {self.name: hashlib.sha256(self.path.read_bytes()).hexdigest()},
                     "targeted_test": "test_fixture.py"}
        self.task = ReviewedTask.load(self.data)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root)

    def test_exact_reviewed_scope(self):
        self.assertIn("x = 1", inspect_scope(self.root, self.task))
        (self.root / "HANDOFF.md").write_text("old report")
        self.assertIn("NEW FILE", inspect_scope(self.root, self.task))

    def test_unexpected_changes_block(self):
        (self.root / "extra.txt").write_text("unexpected")
        with self.assertRaises(CheckBlocked):
            inspect_scope(self.root, self.task)

    def test_changed_hash_blocks(self):
        self.path.write_text("x = 2\n")
        with self.assertRaisesRegex(CheckBlocked, "digest mismatch"):
            inspect_scope(self.root, self.task)

    def test_index_blocks(self):
        self.git("add", self.name)
        with self.assertRaisesRegex(CheckBlocked, "Index"):
            inspect_scope(self.root, self.task)

    def test_invalid_contract_paths_and_digest(self):
        for bad in ("../escape.py", "tests/../test_fixture.py", "HANDOFF.md"):
            with self.subTest(path=bad), self.assertRaises(CheckBlocked):
                ReviewedTask.load({**self.data, "files": {**self.data["files"], bad: "0" * 64}})
        with self.assertRaises(CheckBlocked):
            ReviewedTask.load({**self.data, "files": {self.name: "bad"}})

    def test_symlink_blocks(self):
        self.path.unlink()
        victim = self.root / "victim.py"
        victim.write_text("x = 1\n")
        self.path.symlink_to(victim)
        with self.assertRaises(CheckBlocked):
            inspect_scope(self.root, self.task)

    def test_authorization_required(self):
        with self.assertRaises(CheckBlocked):
            execute_reviewed_checks(self.root, self.task, authorized=False)
        self.assertFalse((self.root / "HANDOFF.md").exists())

    def test_real_command_exit(self):
        evidence = run_command(self.root, [sys.executable, "-c", "print('hello'); raise SystemExit(7)"], 10)
        self.assertEqual(evidence["exit_code"], 7)
        self.assertIn("hello", evidence["output"])

    def test_timeout(self):
        evidence = run_command(self.root, [sys.executable, "-c", "import time; time.sleep(20)"], 1)
        self.assertEqual(evidence["exit_code"], 124)
        self.assertIn("TIMED OUT", evidence["output"])

    def test_truncation_not_success(self):
        evidence = run_command(self.root, [sys.executable, "-c", "print('x' * 70000)"], 10)
        self.assertEqual(evidence["exit_code"], 125)
        self.assertIn("TRUNCATED", evidence["output"])

    def test_stops_after_first_failed_check(self):
        with tempfile.TemporaryDirectory() as home, \
             patch("scripts.local_dev_runner.Path.home", return_value=Path(home)), \
             patch("scripts.local_dev_runner.run_command", return_value={"argv": ["fixture"], "exit_code": 1, "output": "failed"}) as execute:
            self.assertEqual(execute_reviewed_checks(self.root, self.task, authorized=True), 1)
        self.assertEqual(execute.call_count, 1)
        self.assertIn("STATUS: FAILED\n", (self.root / "HANDOFF.md").read_text())

    def test_zero_tests_does_not_pass(self):
        with tempfile.TemporaryDirectory() as home, \
             patch("scripts.local_dev_runner.Path.home", return_value=Path(home)), \
             patch("scripts.local_dev_runner.run_command", return_value={"argv": ["fixture"], "exit_code": 0, "output": "Ran 0 tests in 0.000s\nOK"}) as execute:
            self.assertEqual(execute_reviewed_checks(self.root, self.task, authorized=True), 1)
        self.assertEqual(execute.call_count, 1)
        self.assertIn("test-count-check", (self.root / "HANDOFF.md").read_text())

    def test_preflight_block_replaces_stale_report(self):
        (self.root / "HANDOFF.md").write_text("old success")
        self.path.write_text("x = 2\n")
        with tempfile.TemporaryDirectory() as home, \
             patch("scripts.local_dev_runner.Path.home", return_value=Path(home)), \
             patch("scripts.local_dev_runner.run_command") as execute:
            self.assertEqual(execute_reviewed_checks(self.root, self.task, authorized=True), 2)
        execute.assert_not_called()
        self.assertIn("STATUS: BLOCKED", (self.root / "HANDOFF.md").read_text())

    def test_scope_drift_after_command_blocks(self):
        def mutate(*args):
            self.path.write_text("x = 2\n")
            return {"argv": ["fixture"], "exit_code": 0, "output": "ok"}
        with tempfile.TemporaryDirectory() as home, \
             patch("scripts.local_dev_runner.Path.home", return_value=Path(home)), \
             patch("scripts.local_dev_runner.run_command", side_effect=mutate) as execute:
            self.assertEqual(execute_reviewed_checks(self.root, self.task, authorized=True), 1)
        self.assertEqual(execute.call_count, 1)
        self.assertIn("scope-recheck", (self.root / "HANDOFF.md").read_text())


if __name__ == "__main__":
    unittest.main()
