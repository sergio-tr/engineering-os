"""Unit coverage of local handoff rendering and atomic publication."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.local_handoff import render_handoff, write_handoff


class LocalHandoffTests(unittest.TestCase):
    def render(self, commands, status=" M src/example.py"):
        return render_handoff("LOCAL-DEV-01", "abc123", commands,
                              "diff --git a/example b/example", status)

    def test_no_commands(self):
        self.assertIn("STATUS: NOT_TESTED\n", self.render([]))

    def test_all_success(self):
        report = self.render([
            {"argv": ["test"], "exit_code": 0, "output": "ok"},
            {"argv": ["test", "space arg"], "exit_code": 0, "output": "ok2"},
        ])
        self.assertIn("STATUS: CHECKS_PASSED\n", report)
        self.assertIn('ARGV: ["test", "space arg"]', report)
        self.assertIn("EXIT_CODE: 0", report)

    def test_failed_even_with_successful_git_status_text(self):
        report = self.render([
            {"argv": ["test"], "exit_code": 0, "output": "ok"},
            {"argv": ["test", "suite"], "exit_code": 1, "output": "error"},
        ], "CHECKS_PASSED")
        self.assertIn("STATUS: FAILED\n", report)
        self.assertNotIn("STATUS: CHECKS_PASSED\n", report)
        self.assertIn("EXIT_CODE: 1", report)

    def test_preserves_evidence(self):
        report = self.render([{"argv": ["test"], "exit_code": 0,
                               "output": "first\nsecond ñ"}])
        for value in ("LOCAL-DEV-01", "abc123", "first\nsecond ñ",
                      "diff --git a/example b/example", " M src/example.py",
                      "Technical acceptance requires Owner review."):
            self.assertIn(value, report)

    def test_invalid_evidence(self):
        for code in (None, True, "0"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                self.render([{"argv": ["test"], "exit_code": code, "output": ""}])

    def test_create_and_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root)
            target = write_handoff(workspace, "first\n")
            self.assertEqual(target, workspace / "HANDOFF.md")
            self.assertEqual(target.read_bytes(), b"first\n")
            write_handoff(workspace, "second ñ\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "second ñ\n")
            self.assertEqual(list(workspace.iterdir()), [target])
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_reject_target_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root)
            victim = workspace / "victim"
            victim.write_text("unchanged")
            target = workspace / "HANDOFF.md"
            target.symlink_to(victim)
            with self.assertRaises(ValueError):
                write_handoff(workspace, "replacement")
            self.assertTrue(target.is_symlink())
            self.assertEqual(victim.read_text(), "unchanged")
            target.unlink()
            target.symlink_to(workspace / "missing")
            with self.assertRaises(ValueError):
                write_handoff(workspace, "replacement")

    def test_reject_invalid_workspace(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root)
            link = workspace / "link"
            link.symlink_to(workspace, target_is_directory=True)
            file = workspace / "file"
            file.touch()
            for path in (link, file, workspace / "missing"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    write_handoff(path, "test")

    def test_failed_replace_preserves_previous_report(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root)
            target = write_handoff(workspace, "previous")
            with patch("scripts.local_handoff.os.replace", side_effect=OSError("failed")):
                with self.assertRaises(OSError):
                    write_handoff(workspace, "new")
            self.assertEqual(target.read_text(), "previous")
            self.assertEqual(list(workspace.iterdir()), [target])


if __name__ == "__main__":
    unittest.main()
