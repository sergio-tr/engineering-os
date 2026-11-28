"""Offline regressions for immutable Podman launches and metadata-only ACP audits."""

import io
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from engineering_os.infrastructure.acp.protocol.acp_protocol import make_response
from engineering_os.infrastructure.acp.sessions.acp_session import AcpSessionManager
from engineering_os.infrastructure.acp.transports.acp_transport import (
    AcpTransportError, InMemoryAcpTransport,
)
from engineering_os.infrastructure.network.probe.probe_image import (
    ProbeImageError, resolve_probe_image,
)
from engineering_os.infrastructure.persistence.sqlite import Repository
from engineering_os.infrastructure.runtime.cursor.cursor_image import inspect_local_image
from engineering_os.infrastructure.runtime.cursor.cursor_launcher import (
    CursorAcpLauncher, CursorLaunchRequest,
)
from engineering_os.infrastructure.runtime.oci.oci_acp_transport import OciAcpStdioTransport
from engineering_os.infrastructure.runtime.oci.oci_process import (
    OciProcessError, OciProcessResult, SubprocessOciHandle,
)
from engineering_os.infrastructure.runtime.oci.podman_executor import (
    FixtureLaunchRequest, PodmanSandboxExecutor,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch, LocalPodmanImage, PodmanBind, PodmanLaunchError, PodmanRunSpec,
)
from engineering_os.infrastructure.security.authorization.runtime_authorization import (
    AuthorizationError,
)


IMAGE_ID = "a" * 64
MANIFEST = "sha256:" + "b" * 64
NAMED_REF = f"localhost/approved@{MANIFEST}"


class PodmanArgumentTests(unittest.TestCase):
    def setUp(self):
        self.profile = PodmanRunSpec(
            name="eos-argument-fixture", workload=("python3", "-c", "pass"),
            user="65534:65534", limits=("128m", "1", 16), workdir="/work",
            tmpfs=("/tmp:rw,noexec,size=8m",),
            binds=(PodmanBind("/tmp/fixture", "/work"),),
            guest_env=(("HOME", "/tmp"),),
        )
        self.inspected = {
            "Id": "sha256:" + IMAGE_ID, "Digest": MANIFEST, "RepoDigests": [NAMED_REF],
        }
        self.launch = ApprovedPodmanLaunch(
            self.profile, LocalPodmanImage.verify(NAMED_REF, self.inspected),
        )
        self.argv = self.profile.argv(IMAGE_ID)

    def test_launch_requires_approved_identity_and_distinguishes_manifest(self):
        image = LocalPodmanImage.verify("sha256:" + IMAGE_ID, self.inspected)
        image.require_manifest(MANIFEST)
        with self.assertRaises(PodmanLaunchError):
            image.require_manifest("sha256:" + IMAGE_ID)
        for ref in ("--privileged", "localhost/approved:latest", IMAGE_ID[:12], MANIFEST,
                    "localhost/other@" + MANIFEST, "c" * 64):
            with self.subTest(ref=ref), self.assertRaises(PodmanLaunchError):
                LocalPodmanImage.verify(ref, self.inspected)
        with self.assertRaises(PodmanLaunchError):
            LocalPodmanImage.verify(IMAGE_ID, {**self.inspected, "Id": "d" * 64})
        with patch.object(subprocess, "run") as inspect:
            self.assertFalse(inspect_local_image("--privileged")["inspected"])
            inspect.assert_not_called()

    def test_network_probe_checks_local_identity_before_running_python(self):
        with patch.object(subprocess, "run") as run:
            inspector = Mock(return_value={**self.inspected, "Id": "d" * 64})
            for ref in (" " + IMAGE_ID, "--env-host", IMAGE_ID):
                with self.subTest(ref=ref), self.assertRaises(ProbeImageError):
                    resolve_probe_image(ref, allow_host_inspect=True, verify_python=True,
                                        inspect_fn=inspector)
            inspector.assert_called_once_with(IMAGE_ID)
            run.assert_not_called()

        handle = Mock(output_failure=None, stderr_bytes=0, stderr_limit_exceeded=False)
        handle.read_line.side_effect = ["3.12.2", None]
        handle.cleanup.return_value = {"exit_code": 0, "cleanup_verified": True}
        def spawn(argv, **kwargs):
            return handle, argv

        with patch.object(SubprocessOciHandle, "start_podman", side_effect=spawn) as run:
            resolved = resolve_probe_image(
                NAMED_REF, allow_host_inspect=True, verify_python=True,
                inspect_fn=lambda _: self.inspected,
            )
        self.assertTrue(resolved.validated)
        argv = run.call_args.args[0]
        self.assertIn("--pull=never", argv)
        self.assertIn("--env-host=false", argv)
        self.assertEqual(argv[-4:-1], [IMAGE_ID, "python3", "-c"])

    def test_unapproved_runtime_overrides_fail_before_spawn(self):
        changes = (
            ["--network", "host"], ["--network=none"], ["--net=host"],
            ["--privileged"], ["--privileged=true"], ["--pid=host"], ["--ipc", "host"],
            ["-v", "/:/host"], ["--volume=/:/host"], ["--mount", "type=bind,src=/,dst=/host"],
            ["--env", "GH_TOKEN=fiction"], ["--env=GH_TOKEN=fiction"], ["-eGH_TOKEN=fiction"],
            ["--env-host"], ["--security-opt=label=disable"], ["--security-opt", "seccomp=unconfined"],
            ["--cap-add=ALL"], ["--memory=0"], ["--pull=always"], ["--log-driver=journald"],
            ["--cidfile", "/tmp/foreign"],
        )
        index = self.argv.index(IMAGE_ID)
        invalid = [
            self.argv[:index] + option + self.argv[index:] for option in changes
        ] + [
            self.argv[:index] + [ref] + self.argv[index + 1:]
            for ref in ("--privileged", "localhost/approved:latest", "d" * 64)
        ] + [self.argv + ["--network=host"]]
        with patch.object(subprocess, "Popen") as spawn:
            for argv in invalid:
                with self.subTest(argv=argv), self.assertRaises(PodmanLaunchError):
                    SubprocessOciHandle.start_podman(argv, launch=self.launch)
            with self.assertRaises(PodmanLaunchError):
                SubprocessOciHandle.start_podman(
                    self.argv, launch=self.launch, guest_credential=("GH_TOKEN", "fiction"),
                )
            spawn.assert_not_called()

    def test_final_check_rejects_option_added_during_cid_assembly(self):
        render = self.profile.argv
        with (
            patch.object(PodmanRunSpec, "argv", side_effect=render) as profile_render,
            patch.object(subprocess, "Popen") as spawn,
        ):
            # The first read consumes the valid argv, the final assembly sees a changed sequence.
            class ChangedArgv(list):
                def __getitem__(self, item):
                    tokens = super().__getitem__(item)
                    if item == slice(2, None):
                        return ["--network=host", *tokens]
                    return tokens

            with self.assertRaises(PodmanLaunchError):
                SubprocessOciHandle.start_podman(ChangedArgv(self.argv), launch=self.launch)
            self.assertEqual(profile_render.call_count, 2)
            spawn.assert_not_called()

    def test_cid_insertion_retains_image_and_guest_command(self):
        process = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), stdin=None)

        def spawn(command, **kwargs):
            self.assertEqual(command[2], "--cidfile")
            self.assertEqual(command[-4:], [IMAGE_ID, "python3", "-c", "pass"])
            self.assertIn("--log-driver=none", command)
            self.launch.verify(command, cidfile=command[3])
            return process

        with patch.object(subprocess, "Popen", side_effect=spawn) as popen:
            handle, command = SubprocessOciHandle.start_podman(self.argv, launch=self.launch)
        self.addCleanup(handle._identity_dir.cleanup)
        popen.assert_called_once()
        self.assertFalse(Path(command[3]).exists())

    def test_fixture_refuses_floating_and_option_shaped_images_before_podman(self):
        fixture = PodmanSandboxExecutor(allow_real_podman=True)
        with patch.object(subprocess, "Popen") as spawn:
            for ref in ("alpine:latest", "--net=host", IMAGE_ID[:12]):
                with self.subTest(ref=ref):
                    result = fixture.start(
                        FixtureLaunchRequest(execution_id="exec-fixture", project_id="project",
                                             task_id="task", image_ref=ref, image_digest=None),
                        dry_run=False, execute=True, allow_phase_b=True,
                        owner_authorize_runtime_execution=True,
                    )
                    self.assertFalse(result["started"])
                    self.assertEqual(result["failure_reason"], "immutable_image_required")
            spawn.assert_not_called()

    def test_cursor_does_not_authorize_a_different_manifest_or_profile(self):
        launcher = CursorAcpLauncher()
        launcher.runtime.profile["expected_image_digest"] = MANIFEST
        launcher.runtime.image_digest = MANIFEST
        request = CursorLaunchRequest(
            execution_id="exec-fixture", project_id="project", task_id="task",
            workspace_id="ws-fixture", workspace_host_path="/tmp/work",
            image_digest=MANIFEST, image_ref=IMAGE_ID, acp_argv=["agent", "acp"],
        )
        plan = launcher.plan(request)
        with (
            patch("engineering_os.infrastructure.runtime.cursor.cursor_launcher.inspect_podman_image",
                  return_value={**self.inspected, "Digest": "sha256:" + IMAGE_ID}),
            self.assertRaises(AuthorizationError) as denied,
        ):
            launcher._approve_image_and_plan(request, plan)
        self.assertEqual(denied.exception.code, "image_binding")

        plan.argv.insert(2, "--privileged")
        with patch.object(subprocess, "Popen") as spawn, self.assertRaises(AuthorizationError):
            launcher._approve_image_and_plan(request, plan)
        spawn.assert_not_called()


def canary(label):
    return f"SYNTHETIC_OUTPUT_CANARY_{label}"


class CanaryPeer(InMemoryAcpTransport):
    def __init__(self, failure):
        super().__init__()
        self.failure = failure
        self.incoming = []
        self.decisions = []

    def send(self, message):
        method = message.get("method")
        if method == "session/new":
            if self.failure == "exception":
                self.update_session({"params": {"sessionId": canary("REMOTE_ID")}})
            return make_response(message["id"], {"sessionId": canary("REMOTE_ID")})
        if method == "session/prompt":
            if self.failure != "exception":
                self.update_session(message)
            if self.failure == "response":
                return {"jsonrpc": "2.0", "id": message["id"], "error": {
                    "code": -32003, "message": canary("ERROR"), "data": [canary("DATA")],
                }}
            if self.failure == "exception":
                raise AcpTransportError(canary("EXCEPTION"), code=canary("EXCEPTION_CODE"))
            return make_response(message["id"], {
                "stopReason": canary("STOP"), "evidence": [canary("EVIDENCE")],
            })
        if "result" in message:
            self.decisions.append(message)
            return None
        return super().send(message)

    def update_session(self, message):
        remote_id = message["params"]["sessionId"]
        first_update = {"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": remote_id,
            "update": {"sessionUpdate": "agent_message_chunk",
                       "content": {"text": canary("CHUNK"), "nested": [canary("NESTED")]}},
        }}
        second_update = {"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": remote_id,
            "update": {"sessionUpdate": "tool_call", "title": canary("TOOL"),
                       "toolCallId": canary("TOOL_ID"), "rawInput": {"arg": canary("ARG")}},
        }}
        permission = {"jsonrpc": "2.0", "method": "session/request_permission",
                      "id": canary("PERMISSION_ID"), "params": {"reason": canary("PERMISSION")}}
        self.incoming = [
            first_update, first_update, second_update, permission,
            {**permission, "params": {"reason": canary("PERMISSION_REPLAY")}},
            {"jsonrpc": "2.0", "method": canary("METHOD"), "params": [canary("PARAMS")]},
            {"jsonrpc": canary("MALFORMED"), "method": "session/update"},
        ]

    def poll(self):
        messages, self.incoming = self.incoming, []
        return messages


class AcpPersistenceTests(unittest.TestCase):
    def test_oci_diagnostics_drop_guest_text_and_serialize_only_counts(self):
        handle = Mock(container_id=None, output_failure=None, stderr_limit_exceeded=False,
                      stderr_bytes=len(canary("STDERR")))
        handle.read_line.side_effect = [None, canary("INVALID_JSON")]
        handle.cleanup.side_effect = OciProcessError(canary("CLEANUP"))
        handle.wait.side_effect = OciProcessError(canary("WAIT"))
        transport = OciAcpStdioTransport(handle)
        request = {"jsonrpc": "2.0", "id": 5, "method": "session/prompt"}
        with self.assertRaises(AcpTransportError) as failure:
            transport.send(request)
        self.assertEqual(str(failure.exception), "oci_output_failure")
        transport.close()
        result = OciProcessResult(1, stderr_bytes=len(canary("STDERR")))
        diagnostics = json.dumps([transport.summary(), result.to_dict()])
        self.assertNotIn(canary(""), diagnostics)
        self.assertEqual(result.to_dict()["stderr_bytes"], len(canary("STDERR")))

    def test_success_and_failure_store_only_audit_metadata(self):
        for failure in (None, "response", "exception"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "audit.sqlite3"
                repo = Repository(db)
                peer = CanaryPeer(failure)
                manager = AcpSessionManager(repo, peer)
                session = manager.create_session_record(
                    execution_id="exec-fixture", project_id="project", task_id="task",
                    correlation_id="host-correlation",
                )
                output = io.StringIO()
                with redirect_stderr(output), redirect_stdout(output), self.assertNoLogs():
                    result = manager.run_to_completion(session, prompt_text="synthetic request")
                self.assertEqual(result["status"], "FAILED" if failure else "COMPLETED")
                self.assertEqual(result["correlation_id"], "host-correlation")
                self.assertNotIn(canary(""), output.getvalue())
                with closing(sqlite3.connect(db)) as connection:
                    rows = connection.execute(
                        "SELECT sequence, event_type, dedupe_key, payload_json, execution_id "
                        "FROM acp_session_events ORDER BY sequence"
                    ).fetchall()
                    sessions = connection.execute("SELECT * FROM acp_sessions").fetchall()
                self.assertNotIn(canary(""), json.dumps([rows, sessions, result]))
                self.assertEqual(result["last_event_sequence"], len(rows))
                self.assertEqual([row[0] for row in rows], list(range(1, len(rows) + 1)))
                self.assertEqual({row[4] for row in rows}, {"exec-fixture"})
                updates = [json.loads(row[3]) for row in rows if row[1] == "acp.session_update"]
                self.assertEqual(updates, [{"kind": "agent_message_chunk"}, {"kind": "tool_call"}])
                self.assertEqual(sum(row[1] == "acp.permission_request" for row in rows), 1)
                self.assertEqual(sum(row[1] == "acp.unknown_method" for row in rows), 1)
                self.assertEqual(sum(row[1] == "acp.malformed_message" for row in rows), 1)
                self.assertEqual([m["result"]["outcome"]["optionId"] for m in peer.decisions],
                                 ["reject-once", "reject-once"])
                expected_refs = [] if failure else [f"acp-audit:{session['session_id']}"]
                self.assertEqual(result["evidence_refs"], expected_refs)
