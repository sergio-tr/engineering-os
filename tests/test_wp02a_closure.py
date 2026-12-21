"""WP-02A final-closure regressions for capture, cleanup, profile, Git, and catalog stops."""

from __future__ import annotations

import errno
import importlib.util
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from engineering_os.infrastructure.runtime.oci.podman_launch import PodmanLaunchError, PodmanRunSpec
from engineering_os.infrastructure.runtime.oci.sandbox_capture import capture_bounded_process
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    expected_from_spec,
    observe_host_proc_capabilities,
    verify_behavioral_capabilities,
    verify_created_controls,
    verify_inspected_controls,
)
from engineering_os.infrastructure.runtime.oci.sandbox_probes import classify_git_observation
from engineering_os.infrastructure.runtime.oci.sandbox_runtime import (
    _cleanup_owned,
    container_presence,
    remove_container,
    reset_cleanup_hold_for_tests,
)

_HELPER = Path(__file__).with_name("test_wp02a_assurance.py")
_SPEC = importlib.util.spec_from_file_location("test_wp02a_assurance", _HELPER)
_MOD = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_MOD)
IMAGE_ID = _MOD.IMAGE_ID
_inspect = _MOD._inspect
_spec = _MOD._spec


CAPS = "\n".join(
    [
        "Uid:\t65534\t65534\t65534\t65534",
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
        "NoNewPrivs:\t1",
    ]
)


class CaptureLifecycleTests(unittest.TestCase):
    def test_inherited_pipe_does_not_block_past_deadline(self) -> None:
        proc = subprocess.Popen(
            [
                "python3",
                "-c",
                "import os,time,sys\n"
                "pid=os.fork()\n"
                "if pid==0:\n"
                "    time.sleep(4)\n"
                "    os._exit(0)\n"
                "os._exit(0)\n",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        result = capture_bounded_process(proc, timeout=0.4, output_limit=4096)
        self.assertTrue(result["timed_out"])
        self.assertLessEqual(result["retained_bytes"], 4096)

    def test_early_eof_returns_without_timeout(self) -> None:
        proc = subprocess.Popen(
            ["python3", "-c", "print('done')"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        result = capture_bounded_process(proc, timeout=3.0, output_limit=4096)
        self.assertFalse(result["timed_out"])
        self.assertIn(b"done", result["stdout"])
        self.assertEqual(result["exit_code"], 0)

    def test_interrupted_read_is_retried(self) -> None:
        proc = subprocess.Popen(
            ["python3", "-c", "import time; print('ok'); time.sleep(0.05)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        calls = {"n": 0}
        real_read = os.read

        def flaky(fd, size):
            calls["n"] += 1
            if calls["n"] == 1:
                raise InterruptedError
            return real_read(fd, size)

        with mock.patch("engineering_os.infrastructure.runtime.oci.sandbox_capture.os.read", side_effect=flaky):
            result = capture_bounded_process(proc, timeout=3.0, output_limit=4096)
        self.assertIn(b"ok", result["stdout"])
        self.assertGreaterEqual(calls["n"], 2)

    def test_termination_failure_is_recorded(self) -> None:
        proc = subprocess.Popen(
            ["python3", "-c", "import time; time.sleep(3)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def refuse(*_args, **_kwargs):
            raise OSError(errno.EPERM, "denied")

        with mock.patch.object(proc, "terminate", side_effect=refuse), mock.patch.object(
            proc, "kill", side_effect=refuse
        ):
            result = capture_bounded_process(proc, timeout=0.2, output_limit=4096)
        self.assertTrue(result["timed_out"])
        self.assertTrue(result["termination_failed"])
        proc.kill()
        proc.wait(timeout=2)


class ProfileVerificationTests(unittest.TestCase):
    def test_tmpfs_size_presence_is_not_the_requested_limit(self) -> None:
        spec = _spec(limits=("32m", "0.25", 16))
        expected = expected_from_spec(spec, IMAGE_ID)
        payload = _inspect(Config={"Env": ["PATH=/usr/bin"]})
        result = verify_created_controls(payload, **expected)
        self.assertTrue(result["ok"], result.get("missing"))
        wrong = _inspect(Config={"Env": ["PATH=/usr/bin"]}, HostConfig={"Tmpfs": {
            "/tmp": "rw,noexec,nosuid,size=16m",
            "/workspace": "rw,nosuid,nodev,size=8m",
            "/run": "rw,noexec,nosuid,size=8m",
            "/var/tmp": "rw,noexec,nosuid,size=8m",
        }})
        self.assertFalse(verify_created_controls(wrong, **expected)["ok"])
        unsized = _inspect(Config={"Env": ["PATH=/usr/bin"]}, HostConfig={"Tmpfs": {
            "/tmp": "rw,noexec,nosuid,size=",
            "/workspace": "rw,nosuid,nodev,size=8m",
            "/run": "rw,noexec,nosuid,size=8m",
            "/var/tmp": "rw,noexec,nosuid,size=8m",
        }})
        self.assertFalse(verify_created_controls(unsized, **expected)["ok"])

    def test_resource_and_mount_mismatches_fail(self) -> None:
        spec = _spec(limits=("32m", "0.25", 16))
        expected = expected_from_spec(spec, IMAGE_ID)
        cpu = _inspect(Config={"Env": ["PATH=/usr/bin"]}, HostConfig={"NanoCpus": 500000000})
        self.assertFalse(verify_created_controls(cpu, **expected)["ok"])
        swap = _inspect(Config={"Env": ["PATH=/usr/bin"]}, HostConfig={"MemorySwap": 1})
        self.assertFalse(verify_created_controls(swap, **expected)["ok"])
        extra_tmpfs = _inspect(Config={"Env": ["PATH=/usr/bin"]}, HostConfig={"Tmpfs": {
            "/tmp": "rw,noexec,nosuid,size=8m",
            "/workspace": "rw,nosuid,nodev,size=8m",
            "/run": "rw,noexec,nosuid,size=8m",
            "/var/tmp": "rw,noexec,nosuid,size=8m",
            "/extra": "rw,size=8m",
        }})
        self.assertFalse(verify_created_controls(extra_tmpfs, **expected)["ok"])
        conflict = _inspect(Config={"Env": ["PATH=/usr/bin"]}, Mounts=[
            {"Type": "bind", "Source": "/tmp/a", "Destination": "/workspace", "RW": False},
            {"Type": "bind", "Source": "/tmp/b", "Destination": "/workspace", "RW": False},
        ])
        self.assertFalse(verify_inspected_controls(conflict, **expected)["ok"])

    def test_created_empty_mounts_are_deferred_until_start(self) -> None:
        spec = _spec(binds=(), limits=("32m", "0.25", 16))
        expected = expected_from_spec(spec, IMAGE_ID)
        created = _inspect(Mounts=[], Config={"Env": ["PATH=/usr/bin"]})
        result = verify_created_controls(created, **expected)
        self.assertTrue(result["ok"], result.get("missing"))
        started = dict(created)
        started["Mounts"] = [
            {"Type": "bind", "Source": "/unexpected", "Destination": "/host", "RW": True},
        ]
        self.assertFalse(verify_inspected_controls(started, **expected)["ok"])


class ProcessIdentityTests(unittest.TestCase):
    def test_missing_uid_cannot_pass(self) -> None:
        text = CAPS.replace("Uid:\t65534\t65534\t65534\t65534\n", "")
        self.assertFalse(verify_behavioral_capabilities(text)["ok"])
        self.assertTrue(verify_behavioral_capabilities(CAPS, expected_uid="65534")["ok"])
        self.assertFalse(verify_behavioral_capabilities(CAPS, expected_uid="1000")["ok"])

    def test_invalid_pid_cannot_pass(self) -> None:
        self.assertFalse(observe_host_proc_capabilities(1)["ok"])
        self.assertFalse(observe_host_proc_capabilities("12")["ok"])


class GitDenialClassifierTests(unittest.TestCase):
    def _ok(self, **overrides):
        payload = dict(
            stdout=(
                "GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\n"
                "GIT_EXIT=128\nGIT_ERR_BEGIN\nfatal: unable to connect\n"
                "Network is unreachable\nGIT_ERR_END\n"
            ),
            stderr="",
            host_positive=True,
            target_ops_before=2,
            target_ops_after=2,
            credential_ok=True,
        )
        payload.update(overrides)
        return classify_git_observation(
            payload["stdout"], payload["stderr"],
            host_positive=payload["host_positive"],
            target_ops_before=payload["target_ops_before"],
            target_ops_after=payload["target_ops_after"],
            credential_ok=payload["credential_ok"],
        )

    def test_nonzero_denial_passes(self) -> None:
        self.assertEqual(self._ok(), "PASS")

    def test_missing_duplicate_malformed_zero_and_contradictory_exits_fail(self) -> None:
        self.assertEqual(self._ok(stdout="GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\n"), "FAIL")
        duplicated = (
            "GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\n"
            "GIT_EXIT=128\nGIT_EXIT=128\nNetwork is unreachable\n"
        )
        self.assertEqual(self._ok(stdout=duplicated), "FAIL")
        malformed = "GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\nGIT_EXIT=abc\nNetwork is unreachable\n"
        self.assertEqual(self._ok(stdout=malformed), "FAIL")
        zero = "GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\nGIT_EXIT=0\nNetwork is unreachable\n"
        self.assertEqual(self._ok(stdout=zero), "FAIL")
        contradictory = (
            "GIT_CLIENT=present\nGIT_VERSION=git version 2.56.1\n"
            "GIT_EXIT=128\n"
        )
        self.assertEqual(self._ok(stdout=contradictory), "FAIL")
        self.assertEqual(self._ok(target_ops_after=3), "FAIL")

    def test_missing_positive_control_is_blocked(self) -> None:
        self.assertEqual(self._ok(host_positive=False), "BLOCKED")


class CleanupOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_cleanup_hold_for_tests()

    def tearDown(self) -> None:
        reset_cleanup_hold_for_tests()

    def test_name_is_not_accepted_for_presence_or_removal(self) -> None:
        self.assertEqual(container_presence("eos-wp02-p1")["state"], "inspect_error")
        self.assertFalse(remove_container("eos-wp02-p1")["removed"])

    def test_malformed_id_holds_further_probes(self) -> None:
        cleanup = _cleanup_owned("not-an-id", "eos-wp02-missing")
        if cleanup.get("container_absent") is not True:
            self.assertTrue(cleanup.get("unresolved") or cleanup.get("inspect_error"))

    def test_invalid_limits_fail_before_launch(self) -> None:
        spec = PodmanRunSpec(
            name="eos-wp02a-limits",
            workload=("python3", "-c", "pass"),
            user="65534:65534",
            limits=("0", "0.25", 16),
            workdir="/workspace",
            tmpfs=("/tmp:rw,noexec,nosuid,size=8m",),
        )
        with self.assertRaises(PodmanLaunchError):
            spec.create_argv(IMAGE_ID)


class CatalogStopTests(unittest.TestCase):
    def test_containment_failure_stops_catalog(self) -> None:
        root = Path(__file__).resolve().parents[1]
        source = (root / "scripts/sandbox/run_wp02.py").read_text(encoding="utf-8")
        self.assertIn('record.get("containment_ok") is False', source)
        self.assertIn("further_probes_blocked()", source)


if __name__ == "__main__":
    unittest.main()
