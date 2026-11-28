"""Offline synthetic workspace, credential and host authority regressions."""

import io
import os
import socket
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from engineering_os.infrastructure.acp.sessions.acp_session import AcpSessionManager
from engineering_os.infrastructure.integrations.github.github_client import (
    GitHubClientError,
    GitHubReadOnlyClient,
)
from engineering_os.infrastructure.network.broker.broker_runtime import BrokerRuntime
from engineering_os.infrastructure.runtime.cursor.cursor_launcher import (
    CursorAcpLauncher,
    CursorLaunchRequest,
    _cursor_run_spec,
)
from engineering_os.infrastructure.runtime.cursor.workspace_prep import (
    WorkspacePrepError,
    WorkspacePreparer,
    verify_workspace_binding,
)
from engineering_os.infrastructure.runtime.oci.oci_process import SubprocessOciHandle
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch, LocalPodmanImage,
)
from engineering_os.infrastructure.security.authorization.runtime_authorization import (
    AuthorizationError,
    RuntimeAuthorizationVerifier,
)
from engineering_os.infrastructure.security.credentials.credential_provider import (
    FixtureCursorCredentialProvider,
)


class WorkspaceBindingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.preparer = WorkspacePreparer(root=self.root / "workspaces")
        self.spec = self.preparer.prepare(execution_id="exec-123456789012", project_id="project-a")

    def test_requires_the_exact_host_allocation(self):
        verify = lambda spec: verify_workspace_binding(spec, root=self.preparer.root)
        self.assertEqual(verify(self.spec), Path(self.spec.host_path))
        foreign = self.preparer.prepare(execution_id="exec-234567890123", project_id="project-a")
        alias = self.preparer.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        sibling = self.preparer.root.with_name("workspaces-sibling")
        sibling.mkdir()
        for fields in (
            {"host_path": str(self.root)},
            {"host_path": str(sibling / self.spec.workspace_id)},
            {"host_path": foreign.host_path},
            {"host_path": str(alias)},
            {"workspace_id": foreign.workspace_id},
            {"project_id": "project-b"},
            # Same suffix gives the same workspace ID but not the same allocation.
            {"execution_id": "foreign-123456789012"},
        ):
            with self.subTest(fields=fields), self.assertRaises(WorkspacePrepError):
                verify(replace(self.spec, **fields))
        with self.assertRaises(WorkspacePrepError):
            self.preparer.prepare(execution_id=self.spec.execution_id, project_id="project-b")

    def test_exact_path_cannot_be_a_symlink(self):
        target = Path(self.spec.host_path)
        target.rename(self.root / "unauthorized")
        target.symlink_to(self.root / "unauthorized", target_is_directory=True)
        with self.assertRaises(WorkspacePrepError):
            verify_workspace_binding(self.spec, root=self.preparer.root)
        self.assertFalse(self.preparer.cleanup(self.spec)["cleaned"])
        self.assertTrue((self.root / "unauthorized").is_dir())

    def test_launcher_denies_confused_mount_before_leasing_credentials(self):
        credentials = Mock()
        verifier = Mock()
        launcher = CursorAcpLauncher(
            workspace_root=self.preparer.root, credentials=credentials,
            auth_verifier=verifier, sandbox_gate="PASS",
        )
        request = self.request()
        launcher._verify_mount_sources(request)
        invalid = replace(request, workspace_host_path=str(self.root))
        with (
            patch.object(SubprocessOciHandle, "start_podman") as spawn,
            self.assertRaises(AuthorizationError) as failure,
        ):
            launcher.launch(
                invalid, authorization=Mock(), execute=True, dry_run=False,
                allow_phase_b=True, owner_authorize_runtime_execution=True,
            )
        self.assertEqual(failure.exception.code, "workspace_binding")
        verifier.verify.assert_not_called()
        credentials.lease.assert_not_called()
        spawn.assert_not_called()

    def request(self):
        return CursorLaunchRequest(
            execution_id=self.spec.execution_id, project_id=self.spec.project_id,
            task_id="task-a", workspace_id=self.spec.workspace_id,
            workspace_host_path=self.spec.host_path, image_ref="fixture-image",
            image_digest="sha256:" + "a" * 64, acp_argv=["agent", "acp"],
        )

    def test_signed_allocation_reaches_the_mocked_launcher(self):
        request = replace(self.request(), image_ref="b" * 64)
        credentials = FixtureCursorCredentialProvider()
        verifier = RuntimeAuthorizationVerifier(
            secret=b"synthetic-test-secret", issuance_enabled=True, clock=lambda: 1,
        )
        authorization = verifier.issue_test_only(
            authorization_id="fixture-auth", execution_id=request.execution_id,
            project_id=request.project_id, workspace_id=request.workspace_id,
            agent_id="cursor", image_digest=request.image_digest,
            network_mode=request.network_mode, cpu_limit=request.cpu_limit,
            memory_limit=request.memory_limit, pids_limit=request.pids_limit,
            credential_provider_id=credentials.provider_id, expires_at_unix=20, nonce="fixture",
        )
        launcher = CursorAcpLauncher(
            workspace_root=self.preparer.root, credentials=credentials,
            auth_verifier=verifier, sandbox_gate="PASS", allow_real_podman=True,
        )
        launcher.runtime.profile["expected_image_digest"] = request.image_digest
        launcher.runtime.image_digest = request.image_digest
        plan = replace(launcher.plan(request), blocked_reasons=[])
        options = dict(
            authorization=authorization, execute=True, dry_run=False,
            allow_phase_b=True, owner_authorize_runtime_execution=True,
        )
        with (
            patch.object(launcher, "plan", return_value=plan),
            patch(
                "engineering_os.infrastructure.runtime.cursor.cursor_launcher.inspect_podman_image",
                return_value={"Id": request.image_ref, "Digest": request.image_digest},
            ),
            patch.object(SubprocessOciHandle, "start_podman",
                         return_value=(SimpleNamespace(container_id="fixture"), [])) as spawn,
        ):
            with self.assertRaises(AuthorizationError):
                launcher.launch(replace(request, credential_provider_id="foreign"), **options)
            with self.assertRaises(AuthorizationError) as wrong_policy:
                launcher.launch(replace(request, network_policy_id="foreign"), **options)
            self.assertEqual(wrong_policy.exception.code, "network_binding")
            spawn.assert_not_called()
            self.assertTrue(launcher.launch(request, **options)["started"])
            self.assertEqual(spawn.call_args.kwargs["guest_credential"][0], "CURSOR_API_KEY")

    def test_registered_run_is_the_only_broker_mount_authority(self):
        runtime = BrokerRuntime(root=self.root / "brokers")
        instance = runtime.start(execution_id=self.spec.execution_id)
        self.addCleanup(runtime.stop, self.spec.execution_id)
        request = replace(
            self.request(), broker_socket_host_path=instance.socket_path,
            relay_host_path=instance.relay_path,
        )
        launcher = CursorAcpLauncher(workspace_root=self.preparer.root, broker_runtime=runtime)
        launcher._verify_mount_sources(request)
        # A disposable socket with a valid type is still not the registered broker.
        with socket.socket(socket.AF_UNIX) as decoy:
            decoy_path = str(self.root / "agent.sock")
            decoy.bind(decoy_path)
            for fields in (
                {"broker_socket_host_path": decoy_path},
                {"relay_host_path": str(self.root / "credential-helper")},
                {"relay_host_path": ""},
            ):
                with self.subTest(fields=fields), self.assertRaises(AuthorizationError):
                    launcher._verify_mount_sources(replace(request, **fields))
        with self.assertRaises(AuthorizationError):
            CursorAcpLauncher(workspace_root=self.preparer.root)._verify_mount_sources(request)


class CredentialBoundaryTests(unittest.TestCase):
    def test_host_environment_and_guest_mounts_exclude_credential_canaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            home = root / "home"
            home.mkdir()
            canary = home / ".git-credentials"
            canary.write_text("synthetic-credential", encoding="utf-8")
            xdg = home / "config" / "gh"
            xdg.mkdir(parents=True)
            (xdg / "hosts.yml").write_text("synthetic-gh", encoding="utf-8")
            with socket.socket(socket.AF_UNIX) as agent, socket.socket(socket.AF_UNIX) as cache:
                agent.bind(str(root / "agent.sock"))
                cache.bind(str(home / "cache.sock"))
                self.assertTrue(Path(agent.getsockname()).is_socket())
                self.assertTrue(Path(cache.getsockname()).is_socket())
                self.assertEqual(canary.read_text(encoding="utf-8"), "synthetic-credential")
                self.assertEqual((xdg / "hosts.yml").read_text(encoding="utf-8"), "synthetic-gh")
                self.check_launch(workspace, home, agent.getsockname(), cache.getsockname())

    def check_launch(self, workspace, home, agent_path, cache_path):
        clean = {
            "PATH": "/fixture/bin", "HOME": str(home),
            "XDG_RUNTIME_DIR": str(home), "XDG_CONFIG_HOME": str(home / "config"),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/fixture/session-bus",
        }
        unrelated = {
            "SSH_AUTH_SOCK": agent_path, "GIT_CREDENTIAL_CACHE_SOCKET": cache_path,
            "GITHUB_TOKEN": "fixture-a", "GH_TOKEN": "fixture-b", "EOS_GITHUB_TOKEN": "fixture-c",
            "GIT_ASKPASS": "/fixture/askpass", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "credential.helper", "GIT_CONFIG_VALUE_0": "/fixture/helper",
            "GIT_CONFIG_GLOBAL": str(home / ".gitconfig"), "GIT_SSH_COMMAND": "fixture-ssh",
            "https_proxy": "http://fixture-proxy.invalid", "CURSOR_API_KEY": "ambient-fixture",
        }
        profile = _cursor_run_spec(
            container_name="eos-cursor-credential-test",
            workspace_host_path=str(workspace), acp_argv=["agent", "acp"],
            limits=("512m", "1", 64),
        )
        image = LocalPodmanImage("b" * 64, None)
        launch = ApprovedPodmanLaunch(profile, image)
        argv = profile.argv(image.image_id)
        proc = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), stdin=None)
        proc.poll.return_value = proc.wait.return_value = 0

        def spawn(command, **kwargs):
            Path(command[command.index("--cidfile") + 1]).write_text("a" * 64, encoding="ascii")
            return proc

        with (
            patch.dict(os.environ, {**clean, **unrelated}, clear=True),
            patch.object(subprocess, "Popen", side_effect=spawn) as popen,
            patch.object(subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1),
            ]) as run,
        ):
            handle, command = SubprocessOciHandle.start_podman(
                argv, launch=launch,
                guest_credential=("CURSOR_API_KEY", "scoped-fixture"),
            )
            self.assertTrue(handle.cleanup()["cleanup_verified"])
        host_env = popen.call_args.kwargs["env"]
        self.assertEqual(host_env, {**clean, "CURSOR_API_KEY": "scoped-fixture"})
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["env"], clean)
        self.assertIn("--http-proxy=false", command)
        self.assertIn("--env-host=false", command)
        self.assertEqual(command[command.index("--env") + 1], "CURSOR_API_KEY")
        self.assertNotIn("scoped-fixture", command)
        guest_env = [command[i + 1].split("=", 1)[0]
                     for i, value in enumerate(command) if value in {"-e", "--env"}]
        self.assertEqual(set(guest_env) & unrelated.keys(), {"CURSOR_API_KEY"})
        helper = Mock(return_value="synthetic-helper-identity")

        def synthetic_lookup(environment):
            if environment.get("GIT_CONFIG_VALUE_0") == "/fixture/helper":
                return helper()
            return None

        self.assertEqual(synthetic_lookup(unrelated), "synthetic-helper-identity")
        helper.assert_called_once()
        helper.reset_mock()
        self.assertIsNone(synthetic_lookup(host_env))
        self.assertIsNone(synthetic_lookup({key: host_env.get(key) for key in guest_env}))
        helper.assert_not_called()
        self.assertIn("HOME=/runtime/home", command)
        self.assertIn("XDG_CONFIG_HOME=/runtime/config", command)
        self.assertEqual(
            [command[i + 1] for i, value in enumerate(command) if value == "--mount"],
            [f"type=bind,src={workspace},dst=/workspace,ro"],
        )

    def test_agent_provider_cannot_delegate_github_credentials(self):
        launcher = CursorAcpLauncher()
        profile = _cursor_run_spec(
            container_name="eos-cursor-credential-test", workspace_host_path="/tmp/workspace",
            acp_argv=["agent", "acp"], limits=("512m", "1", 64),
        )
        launch = ApprovedPodmanLaunch(profile, LocalPodmanImage("b" * 64, None))
        with patch.object(SubprocessOciHandle, "start_podman", return_value=(Mock(), [])) as spawn:
            launcher._spawn(launch, {"CURSOR_API_KEY": "scoped-fixture"})
            self.assertEqual(spawn.call_args.kwargs["guest_credential"], ("CURSOR_API_KEY", "scoped-fixture"))
            spawn.reset_mock()
            with self.assertRaises(AuthorizationError):
                launcher._spawn(launch, {
                    "CURSOR_API_KEY": "scoped-fixture", "GH_TOKEN": "unrelated-fixture",
                })
            spawn.assert_not_called()

    def test_host_client_rejects_writes_and_executor_tool_cannot_dispatch(self):
        transport = Mock()
        client = GitHubReadOnlyClient(api_base="https://fixture.invalid", token="fixture",
                                        transport=transport)
        self.assertEqual(client._headers()["Authorization"], "Bearer fixture")
        with self.assertRaises(GitHubClientError) as failure:
            client._request("POST", "/repos/synthetic/repo/git/refs")
        self.assertEqual(failure.exception.code, "write_rejected")
        transport.request.assert_not_called()

        peer = Mock()
        manager = AcpSessionManager(Mock(), peer)
        with patch.object(manager, "_emit") as emit:
            manager._consume_message({"session_id": "fixture"}, {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "git.push", "executor_id": "fixture"},
            })
            self.assertEqual(emit.call_args.args[1], "acp.unknown_method")
            peer.send.assert_not_called()
            manager._consume_message({"session_id": "fixture"}, {
                "jsonrpc": "2.0", "id": 2, "method": "session/request_permission",
                "params": {"tool": "git.push"},
            })
        self.assertEqual(peer.send.call_args.args[0]["result"]["outcome"]["optionId"], "reject-once")
        transport.request.assert_not_called()
