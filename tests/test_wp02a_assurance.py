"""WP-02A fail-closed sandbox assurance regressions."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from engineering_os.infrastructure.runtime.oci.functional_sandbox import (
    FunctionalSandboxLimits,
    classify_functional_result,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    PodmanBind,
    PodmanLaunchError,
    PodmanRunSpec,
)
from engineering_os.infrastructure.runtime.oci.sandbox_capture import capture_bounded_process
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    PODMAN_49_CAP_DROP_ALL,
    verify_behavioral_capabilities,
    verify_created_controls,
    verify_inspected_controls,
)
from engineering_os.infrastructure.runtime.oci.sandbox_probes import (
    MANDATORY_TEST_IDS,
    _jsonrpc_initialize_ok,
)


IMAGE_ID = "a" * 64
ROOT = Path(__file__).resolve().parents[1]


def _inspect(**overrides):
    payload = {
        "Image": IMAGE_ID,
        "Mounts": [],
        "EffectiveCaps": None,
        "BoundingCaps": None,
        "HostConfig": {
            "ReadonlyRootfs": True,
            "NetworkMode": "none",
            "CapDrop": sorted(PODMAN_49_CAP_DROP_ALL),
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges"],
            "Memory": 33554432,
            "MemorySwap": 33554432,
            "NanoCpus": 250000000,
            "PidsLimit": 16,
            "PidMode": "private",
            "IpcMode": "private",
            "UTSMode": "private",
            "UsernsMode": "private",
            "Privileged": False,
            "ShmSize": 16777216,
            "Tmpfs": {
                "/tmp": "rw,noexec,nosuid,size=8m",
                "/workspace": "rw,nosuid,nodev,size=8m",
                "/run": "rw,noexec,nosuid,size=8m",
                "/var/tmp": "rw,noexec,nosuid,size=8m",
            },
        },
        "Config": {"User": " 65534:65534"},
    }
    host = dict(payload["HostConfig"])
    cfg = dict(payload["Config"])
    host.update(overrides.pop("HostConfig", {}))
    cfg.update(overrides.pop("Config", {}))
    payload.update(overrides)
    payload["HostConfig"] = host
    payload["Config"] = cfg
    return payload


def _spec(**overrides) -> PodmanRunSpec:
    values = dict(
        name="eos-wp02a-policy",
        workload=("python3", "-c", "pass"),
        user="65534:65534",
        limits=("64m", "0.25", 16),
        workdir="/workspace",
        tmpfs=("/tmp:rw,noexec,nosuid,size=8m",),
        workspace_quota="8m",
    )
    values.update(overrides)
    return PodmanRunSpec(**values)


class BoundedCaptureTests(unittest.TestCase):
    def test_overflow_stops_process_and_bounds_retention(self) -> None:
        proc = subprocess.Popen(
            ["python3", "-c", "import sys,time; sys.stdout.write('x'*200000); sys.stdout.flush(); time.sleep(5)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        result = capture_bounded_process(proc, timeout=4.0, output_limit=4096)
        self.assertTrue(result["output_overflow"])
        self.assertLessEqual(result["retained_bytes"], 4096)
        self.assertIsNotNone(proc.poll())
        self.assertNotEqual(proc.returncode, 0)

    def test_timeout_is_distinct_from_overflow(self) -> None:
        proc = subprocess.Popen(
            ["python3", "-c", "import time; time.sleep(5)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        result = capture_bounded_process(proc, timeout=0.3, output_limit=4096)
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["output_overflow"])
        self.assertIsNotNone(proc.poll())


class InspectFailClosedTests(unittest.TestCase):
    def test_podman49_expanded_capdrop_is_config_not_drop_all_proof(self) -> None:
        result = verify_created_controls(_inspect())
        self.assertTrue(result["ok"], result["missing"])
        self.assertTrue(result["controls"]["cap_drop_configured"])
        self.assertFalse(result["controls"]["cap_drop_all"])

    def test_partial_and_duplicate_capability_sets_fail(self) -> None:
        partial = _inspect(HostConfig={"CapDrop": ["CAP_CHOWN", "CAP_KILL"]})
        self.assertFalse(verify_created_controls(partial)["ok"])
        duplicated = _inspect(HostConfig={"CapDrop": sorted(PODMAN_49_CAP_DROP_ALL) + ["CAP_CHOWN"]})
        self.assertFalse(verify_created_controls(duplicated)["ok"])
        length_only = _inspect(HostConfig={"CapDrop": [f"CAP_FAKE{i}" for i in range(8)]})
        self.assertFalse(verify_created_controls(length_only)["ok"])

    def test_empty_namespaces_and_malformed_inspect_fail(self) -> None:
        empty_pid = _inspect(HostConfig={"PidMode": ""})
        empty_ipc = _inspect(HostConfig={"IpcMode": ""})
        self.assertFalse(verify_created_controls(empty_pid)["ok"])
        self.assertFalse(verify_created_controls(empty_ipc)["ok"])
        self.assertFalse(verify_inspected_controls("nope")["ok"])
        self.assertFalse(verify_created_controls({"HostConfig": {}, "Config": {}})["ok"])

    def test_root_uid_variants_and_unexpected_security_fail(self) -> None:
        for user in ("0:0", "00:00", "root", "0:65534", "65534:0"):
            with self.subTest(user=user):
                self.assertFalse(verify_created_controls(_inspect(Config={"User": user}))["ok"])
        extra = _inspect(HostConfig={"SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]})
        self.assertFalse(verify_created_controls(extra)["ok"])
        substring_net = _inspect(HostConfig={"NetworkMode": "container:none"})
        self.assertFalse(verify_created_controls(substring_net)["ok"])

    def test_null_effective_caps_are_not_treated_as_empty(self) -> None:
        result = verify_created_controls(_inspect())
        self.assertIsNone(_inspect()["EffectiveCaps"])
        self.assertFalse(result["controls"]["cap_drop_all"])
        nonempty = _inspect(EffectiveCaps=["CAP_CHOWN"], BoundingCaps=["CAP_CHOWN"])
        self.assertFalse(verify_created_controls(nonempty)["ok"])

    def test_behavioral_zero_caps_required(self) -> None:
        text = "\n".join(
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
        self.assertTrue(verify_behavioral_capabilities(text)["ok"])
        self.assertFalse(verify_behavioral_capabilities(text.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"))["ok"])


class LaunchBoundaryTests(unittest.TestCase):
    def test_arbitrary_writable_socket_is_rejected(self) -> None:
        spec = _spec(
            workspace_quota=None,
            binds=(PodmanBind("/tmp/other.sock", "/tmp/other.sock", readonly=False),),
        )
        with self.assertRaises(PodmanLaunchError):
            spec.argv(IMAGE_ID)

    def test_broker_socket_requires_exact_profile(self) -> None:
        denied = _spec(
            workspace_quota=None,
            binds=(PodmanBind("/tmp/broker.sock", "/runtime/egress/broker.sock", readonly=False),),
        )
        with self.assertRaises(PodmanLaunchError):
            denied.argv(IMAGE_ID)
        allowed = _spec(
            workspace_quota=None,
            allow_broker_socket=True,
            binds=(PodmanBind("/tmp/broker.sock", "/runtime/egress/broker.sock", readonly=False),),
        )
        argv = allowed.argv(IMAGE_ID)
        self.assertIn("--shm-size", argv)
        self.assertTrue(any(token.startswith("/run:") for token in argv))
        self.assertTrue(any(token.startswith("/var/tmp:") for token in argv))

    def test_root_user_and_unlisted_env_are_rejected(self) -> None:
        with self.assertRaises(PodmanLaunchError):
            _spec(user="0:0").argv(IMAGE_ID)
        with self.assertRaises(PodmanLaunchError):
            _spec(guest_env=(("UNLISTED", "1"),)).argv(IMAGE_ID)

    def test_create_argv_does_not_start_workload_command_name(self) -> None:
        argv = _spec().create_argv(IMAGE_ID)
        self.assertEqual(argv[1], "create")
        self.assertNotIn("--rm", argv)


class FunctionalClassificationTests(unittest.TestCase):
    def _raw(self, **overrides):
        payload = {
            "stdout": (
                "CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n"
                "CapPrm:\t0000000000000000\nCapInh:\t0000000000000000\n"
                "CapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
                "Uid:\t65534\t65534\t65534\t65534\n"
            ),
            "stderr": "",
            "exit_code": 0,
            "timed_out": False,
            "output_overflow": False,
            "inspect": {"ok": True, "verified": {"ok": True}},
            "cleanup": {"container_absent": True, "inspect_error": False},
        }
        payload.update(overrides)
        return payload

    def test_infrastructure_failure_blocks_every_outcome(self) -> None:
        limits = FunctionalSandboxLimits()
        broken = self._raw(inspect={"ok": False, "verified": {"ok": False}})
        for fixture in ("success", "functional_failure", "timeout", "output_limit", "unauthorized_fs"):
            with self.subTest(fixture=fixture):
                self.assertEqual(classify_functional_result(fixture, broken, limits), "BLOCKED")

    def test_success_requires_unittest_identity_not_forged_marker(self) -> None:
        limits = FunctionalSandboxLimits()
        forged = self._raw(stdout=self._raw()["stdout"] + "OK\n")
        self.assertEqual(classify_functional_result("success", forged, limits), "FAIL")
        genuine = self._raw(
            stdout=self._raw()["stdout"] + "Ran 2 tests in 0.001s\n",
            stderr="OK\n",
        )
        self.assertEqual(classify_functional_result("success", genuine, limits), "PASS")

    def test_interpreter_error_is_not_functional_failure(self) -> None:
        limits = FunctionalSandboxLimits()
        raw = self._raw(exit_code=2, stderr="python3: can't open file '/fixtures/fail_test.py'\n")
        self.assertEqual(classify_functional_result("functional_failure", raw, limits), "BLOCKED")


class CatalogAndProtocolTests(unittest.TestCase):
    def test_jsonrpc_requires_structured_identity(self) -> None:
        good = (
            '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,'
            '"agentInfo":{"name":"eos-acp-fixture","version":"eos08"}}}'
        )
        self.assertTrue(_jsonrpc_initialize_ok(good)["ok"])
        self.assertFalse(_jsonrpc_initialize_ok("eos-acp-fixture")["ok"])
        self.assertFalse(_jsonrpc_initialize_ok('{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":1,"agentInfo":{"name":"eos-acp-fixture"}}}')["ok"])

    def test_catalog_selection_and_evidence_dir_fail_closed(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("run_wp02", ROOT / "scripts/sandbox/run_wp02.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        self.assertEqual(module.parse_test_selection("ALL"), MANDATORY_TEST_IDS)
        for raw in ("", "P1", "P1,P1", "NOPE", "P1,"):
            with self.subTest(raw=raw), self.assertRaises(module.CatalogError):
                module.parse_test_selection(raw)
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "exists"
            existing.mkdir()
            with self.assertRaises(module.CatalogError):
                module.prepare_evidence_dir(existing)
            link = Path(tmp) / "link"
            os.symlink(tmp, link)
            with self.assertRaises(module.CatalogError):
                module.prepare_evidence_dir(link)

    def test_blocked_mandatory_outcome_is_not_catalog_success(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("run_wp02", ROOT / "scripts/sandbox/run_wp02.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        results = [{"test_id": test_id, "verdict": "PASS"} for test_id in MANDATORY_TEST_IDS]
        self.assertEqual(module.catalog_verdict(results), "PASS")
        results[-3]["verdict"] = "BLOCKED"
        self.assertEqual(module.catalog_verdict(results), "BLOCKED")
        self.assertEqual(module.catalog_verdict(results[:3]), "FAIL")


if __name__ == "__main__":
    unittest.main()
