"""WP-02 shared sandbox policy, evidence schema, and functional-runner boundaries."""

from __future__ import annotations

import unittest

from engineering_os.infrastructure.runtime.oci.functional_sandbox import (
    ALLOWED_FIXTURES,
    build_functional_spec,
    classify_functional_result,
    fixture_path,
    FunctionalSandboxLimits,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    PodmanBind,
    PodmanLaunchError,
    PodmanRunSpec,
)
from engineering_os.infrastructure.runtime.oci.sandbox_evidence import (
    build_evidence_record,
    validate_evidence_record,
)
from engineering_os.infrastructure.runtime.oci.sandbox_policy import (
    scan_forbidden_argv,
    verify_inspected_controls,
)
from engineering_os.infrastructure.runtime.sandbox.sandbox_launcher import build_podman_argv
from engineering_os.infrastructure.runtime.sandbox.sandbox_spec import build_default_spec


IMAGE_ID = "a" * 64


def _spec(**overrides) -> PodmanRunSpec:
    values = dict(
        name="eos-wp02-policy",
        workload=("python3", "-c", "pass"),
        user="65534:65534",
        limits=("64m", "0.25", 16),
        workdir="/workspace",
        tmpfs=("/tmp:rw,noexec,nosuid,size=8m",),
        workspace_quota="8m",
    )
    values.update(overrides)
    return PodmanRunSpec(**values)


class SharedPolicyTests(unittest.TestCase):
    def test_mandatory_flags_are_present(self) -> None:
        argv = _spec().argv(IMAGE_ID)
        for token in (
            "--env-host=false",
            "--pull=never",
            "--read-only",
            "--pid=private",
            "--ipc=private",
            "--memory-swap",
            "--cap-drop",
            "no-new-privileges",
        ):
            self.assertIn(token, argv)
        self.assertIn("/workspace:rw,nosuid,nodev,size=8m", argv)
        self.assertEqual(scan_forbidden_argv(argv), [])

    def test_writable_directory_bind_is_rejected(self) -> None:
        spec = _spec(
            workspace_quota=None,
            binds=(PodmanBind("/tmp/eos-ws", "/workspace", readonly=False),),
        )
        with self.assertRaises(PodmanLaunchError):
            spec.argv(IMAGE_ID)

    def test_credential_environment_is_rejected(self) -> None:
        spec = _spec(guest_env=(("GITHUB_TOKEN", "synthetic"),))
        with self.assertRaises(PodmanLaunchError):
            spec.argv(IMAGE_ID)

    def test_eos07_planner_uses_shared_policy(self) -> None:
        spec = build_default_spec(
            execution_id="exec-wp02-plan",
            project_id="p",
            task_id="t",
            correlation_id="c",
            idempotency_key="c",
        )
        argv = build_podman_argv(spec)
        self.assertIn("--pull=never", argv)
        self.assertIn("--env-host=false", argv)
        self.assertIn("--pid=private", argv)
        self.assertIn("--ipc=private", argv)
        self.assertNotIn("--rootless", argv)
        self.assertTrue(any(item.startswith("/workspace:rw,nosuid,nodev,size=") for item in argv))


class EvidenceSchemaTests(unittest.TestCase):
    def _record(self, **overrides):
        payload = dict(
            threat_ids=("T9",),
            test_id="P-QUOTA",
            implementation_identity={"commit": "abc", "tree": "def"},
            runtime={"podman_version": "4.9.3"},
            image={"image_id": IMAGE_ID},
            effective_controls={"network_none": True},
            expected={"over": "ENOSPC"},
            observed={"enospc": True},
            exit_code=0,
            cleanup={"container_absent": True, "inspect_error": False},
            verdict="PASS",
        )
        payload.update(overrides)
        return build_evidence_record(**payload)

    def test_pass_requires_cleanup_and_identity(self) -> None:
        record = self._record()
        self.assertEqual(validate_evidence_record(record), [])
        bad = dict(record)
        bad["cleanup"] = {"container_absent": False, "inspect_error": True}
        self.assertTrue(validate_evidence_record(bad))

    def test_unavailable_cannot_pass(self) -> None:
        with self.assertRaises(ValueError):
            self._record(observed={"unavailable": True})


class InspectAndFunctionalTests(unittest.TestCase):
    def test_expanded_cap_drop_list_counts_as_drop_all(self) -> None:
        result = verify_inspected_controls(
            {
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "NetworkMode": "none",
                    "CapDrop": ["CAP_CHOWN", "CAP_KILL", "CAP_SETUID", "CAP_SETGID",
                                "CAP_FOWNER", "CAP_FSETID", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT"],
                    "CapAdd": [],
                    "SecurityOpt": ["no-new-privileges"],
                    "Memory": 1024,
                    "NanoCpus": 1,
                    "PidsLimit": 16,
                    "PidMode": "private",
                    "IpcMode": "private",
                    "Privileged": False,
                },
                "Config": {"User": "65534:65534"},
            }
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["controls"]["cap_drop_all"])

    def test_host_namespaces_fail_verification(self) -> None:
        result = verify_inspected_controls(
            {
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "NetworkMode": "none",
                    "CapDrop": ["ALL"],
                    "SecurityOpt": ["no-new-privileges"],
                    "Memory": 1024,
                    "NanoCpus": 1,
                    "PidsLimit": 16,
                    "PidMode": "host",
                    "IpcMode": "private",
                    "Privileged": False,
                },
                "Config": {"User": "65534:65534"},
            }
        )
        self.assertFalse(result["ok"])

    def test_functional_fixtures_are_allowlisted(self) -> None:
        self.assertEqual(set(ALLOWED_FIXTURES), {
            "success", "functional_failure", "timeout", "output_limit", "unauthorized_fs",
        })
        path = fixture_path("success")
        self.assertTrue(path.is_file())
        with self.assertRaises(PodmanLaunchError):
            fixture_path("generated_candidate")
        spec = build_functional_spec(
            fixture="success",
            container_name="eos-wp02-func-success",
            limits=FunctionalSandboxLimits(),
            user="65534:65534",
        )
        argv = spec.argv(IMAGE_ID)
        self.assertIn("--pull=never", argv)
        self.assertTrue(any("dst=/fixtures/success_test.py" in token for token in argv))
        p8 = _spec(workload=("/bin/sh", "-c", "test ! -S /var/run/docker.sock"))
        self.assertIn("docker.sock", " ".join(p8.argv(IMAGE_ID)))

    def test_timeout_and_output_classification(self) -> None:
        limits = FunctionalSandboxLimits()
        self.assertEqual(
            classify_functional_result("timeout", {"timed_out": True}, limits),
            "timeout",
        )
        self.assertEqual(
            classify_functional_result("output_limit", {"output_truncated": True}, limits),
            "output_limit",
        )


if __name__ == "__main__":
    unittest.main()
