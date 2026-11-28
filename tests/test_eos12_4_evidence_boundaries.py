"""Offline checks of probe evidence sinks and bounded Podman metadata capture."""

import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, create_autospec, patch

from engineering_os.application.services import ControlPlane
from engineering_os.infrastructure.adapters import LocalEvidenceAdapter
from engineering_os.infrastructure.network.broker.broker_runtime import BrokerInstance, BrokerRuntime
from engineering_os.infrastructure.network.broker.egress_broker import TrustedEgressBroker, blocked_connect
from engineering_os.infrastructure.network.probe import network_probe_executor as probe
from engineering_os.infrastructure.network.probe.probe_evidence import parse_probe_output
from engineering_os.infrastructure.persistence.sqlite import Repository
from engineering_os.infrastructure.runtime.oci.podman_capture import (
    CaptureBudget, PodmanCaptureError, podman_json, podman_text,
)
from engineering_os.infrastructure.runtime.oci.podman_capabilities import probe_podman_capabilities
from engineering_os.infrastructure.runtime.oci.podman_executor import probe_podman_runtime
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    LocalPodmanImage, PodmanLaunchError, inspect_podman_image,
)
from engineering_os.interfaces.cli.app import cmd_network


CANARY = "SyntheticCanary947"
IMAGE = "b" * 64
DIGEST = "sha256:" + "c" * 64


class PodmanCaptureTests(unittest.TestCase):
    @contextmanager
    def process(self, stdout=(), stderr=(), *, idle=False, open_stdout=False, exit_code=0):
        streams = []
        for _ in range(2):
            rfd, wfd = os.pipe()
            streams.append((os.fdopen(rfd, "rb", buffering=0), os.fdopen(wfd, "wb", buffering=0)))
        proc = Mock(stdout=streams[0][0], stderr=streams[1][0])
        proc.wait.return_value = exit_code
        proc.poll.return_value = exit_code
        writers = []
        if not idle:
            def write(stream, chunks):
                try:
                    for chunk in chunks:
                        stream.write(chunk)
                except BrokenPipeError:
                    pass
                finally:
                    stream.close()

            for index, ((_, output), chunks) in enumerate(zip(streams, (stdout, stderr))):
                if index == 0 and open_stdout:
                    continue
                thread = threading.Thread(target=write, args=(output, chunks))
                writers.append(thread)
                thread.start()
        with patch.object(subprocess, "Popen", return_value=proc) as popen:
            try:
                yield proc, popen
            finally:
                for source, _ in streams:
                    source.close()
                for writer in writers:
                    writer.join(2)
                    self.assertFalse(writer.is_alive())
                for _, output in streams:
                    output.close()

    def test_exact_budget_small_chunks_and_simultaneous_streams(self):
        payload = b'{"rootless":true}'
        with self.process([bytes([byte]) for byte in payload], [CANARY.encode()] * 2) as (_, spawn):
            self.assertEqual(
                podman_json(["info"], CaptureBudget(len(payload), 1, 64)),
                {"rootless": True},
            )
            self.assertEqual(spawn.call_args.args[0], ["podman", "info"])
            self.assertEqual(spawn.call_args.kwargs["bufsize"], 0)
            self.assertNotIn("text", spawn.call_args.kwargs)
            self.assertNotIn("shell", spawn.call_args.kwargs)

    def test_stdout_overflow_stops_at_one_extra_byte_with_child_already_exited(self):
        reader = os.read
        for payload in (b"x" * 33, CANARY.encode() * 256):
            with self.subTest(size=len(payload)), self.process([payload]) as (proc, _):
                with patch.object(os, "read", wraps=reader) as read, self.assertRaisesRegex(
                    PodmanCaptureError, "^podman_stdout_limit$",
                ):
                    podman_text(["images"], CaptureBudget(32, 1))
                self.assertLessEqual(max(call.args[1] for call in read.call_args_list), 33)
                proc.terminate.assert_not_called()
                proc.wait.assert_called()

    def test_stderr_limit_with_idle_stdout(self):
        with self.process(stderr=[CANARY.encode()] * 8, open_stdout=True) as (proc, _):
            with self.assertRaisesRegex(PodmanCaptureError, "^podman_stderr_limit$"):
                podman_text(["info"], CaptureBudget(128, 1, 32))
            proc.terminate.assert_not_called()

    def test_encoding_json_and_exit_failures_do_not_expose_output(self):
        for stdout, status, error in (
            (CANARY.encode() + b"\xff", 0, "podman_invalid_encoding"),
            (b'{"' + CANARY.encode(), 0, "podman_invalid_json"),
            (b'{"rootless":false,"rootless":true}', 0, "podman_invalid_json"),
            (CANARY.encode(), 125, "podman_unexpected_exit"),
        ):
            with self.subTest(error=error), self.process([stdout], [CANARY.encode()], exit_code=status):
                with self.assertRaisesRegex(PodmanCaptureError, f"^{error}$"):
                    podman_json(["image", "inspect"], CaptureBudget(128, 1))

    def test_timeout_terminates_and_reaps(self):
        with self.process(idle=True) as (proc, _):
            proc.poll.return_value = None
            with self.assertRaisesRegex(PodmanCaptureError, "^podman_timeout$"):
                podman_text(["info"], CaptureBudget(128, 0.01))
            proc.terminate.assert_called_once()
            proc.wait.assert_called_once()

    def test_termination_failure_tries_kill_and_reports_failed_reap(self):
        with self.process(idle=True) as (proc, _):
            proc.poll.return_value = None
            proc.terminate.side_effect = OSError(CANARY)
            proc.kill.side_effect = OSError(CANARY)
            proc.wait.side_effect = subprocess.TimeoutExpired(CANARY, 0.1)
            with self.assertRaisesRegex(PodmanCaptureError, "^podman_reap_failed$"):
                podman_text(["info"], CaptureBudget(128, 0.01))
            proc.terminate.assert_called_once()
            proc.kill.assert_called_once()
            self.assertEqual(proc.wait.call_count, 2)

    def test_valid_immutable_identity_and_bounded_readiness(self):
        inspected = {"Id": IMAGE, "Digest": DIGEST, "RepoDigests": [f"repo@{DIGEST}"]}
        with self.process([json.dumps([inspected]).encode()]):
            actual = inspect_podman_image(f"repo@{DIGEST}")
        self.assertEqual(LocalPodmanImage.verify(f"repo@{DIGEST}", actual).image_id, IMAGE)
        with (
            patch("engineering_os.infrastructure.runtime.oci.podman_executor.shutil.which", return_value="podman"),
            patch("engineering_os.infrastructure.runtime.oci.podman_executor.podman_json",
                  return_value={"host": {"security": {"rootless": True}}}),
            patch("engineering_os.infrastructure.runtime.oci.podman_executor.podman_text",
                  side_effect=["localhost/alpine:fixture\n", DIGEST + "\n"]),
        ):
            self.assertEqual(probe_podman_runtime()["image_digest"], DIGEST)

    def test_failed_metadata_is_never_readiness_or_launch_approval(self):
        with self.process([b'{"' + CANARY.encode()]):
            with self.assertRaisesRegex(PodmanLaunchError, "^podman_invalid_json$"):
                inspect_podman_image(IMAGE)
        with (
            patch("engineering_os.infrastructure.runtime.oci.podman_executor.shutil.which", return_value="podman"),
            patch("engineering_os.infrastructure.runtime.oci.podman_executor.podman_json",
                  return_value={"host": {"security": {"rootless": "true"}}}),
        ):
            self.assertFalse(probe_podman_runtime()["image_present"])
        with patch("engineering_os.infrastructure.runtime.oci.podman_capabilities.podman_json",
                   side_effect=PodmanCaptureError("podman_stdout_limit")):
            caps = probe_podman_capabilities(which=lambda _: "podman", version_runner=lambda: "4.4.1")
        self.assertFalse(caps.network_none_supported)
        self.assertIsNone(caps.rootless)
        self.assertEqual(caps.error, "podman_stdout_limit")


class ProbeEvidenceTests(unittest.TestCase):
    def test_malformed_inputs_have_only_fixed_diagnostics(self):
        lines = [
            f"PROBE_RESULT {CANARY}",
            f"PROBE_RESULT {CANARY} denied detail",
            f"PROBE_RESULT direct_external {CANARY} detail",
            f"PROBE_EVENT allowed_public {CANARY} ok detail req-valid",
            f"PROBE_EVENT allowed_public CONNECT_200 ok connection_established {CANARY}",
            f"PROBE_EVENT allowed_public CERT_VALIDATED ok hostname={CANARY} req-valid",
            f"PROBE_ALLOWED_PATH x={CANARY}",
            f"PROBE_HTTP allowed_public {CANARY} req-valid",
            "PROBE_HTTP allowed_public 600 req-valid",
            "PROBE_RESULT direct_external denied no_proxy:network_unreachable",
            "PROBE_RESULT direct_external denied no_proxy:network_unreachable",
            f"PROBE_RESULT\t{CANARY} failed detail",
            f'PROBE_EVENT relay CLEANUP ok {{"nested": "{CANARY}"}} -',
            f"PROBE_RESULT direct_external denied λ{CANARY}",
            f"PROBE_RESULT direct_external denied {CANARY * 2048}",
            "PROBE_DONE",
            f"PROBE_RESULT {CANARY} denied after",
        ]
        result = parse_probe_output(lines)
        self.assertNotIn(CANARY, json.dumps(result))
        self.assertIn("duplicate_probe_result", result.diagnostics)
        self.assertIn("unexpected_record_after_done", result.diagnostics)
        self.assertIn("invalid_probe_record_format", result.diagnostics)

    def test_positive_probe_keeps_status_and_drops_peer_text(self):
        original = probe.InjectedNetworkProbeProcess()._stdout
        lines = [
            line.replace("req-allow-inj", f"req-{CANARY}").replace("ok listening -", f"ok {CANARY} -")
            for line in original
        ]
        evidence = parse_probe_output(lines)
        self.assertFalse(evidence.diagnostics)
        self.assertTrue(probe._allowed_transport_verified(evidence.allowed_path, evidence.events))
        self.assertNotIn(CANARY, json.dumps(evidence.events))
        self.assertEqual(evidence.allowed_path["http_status"], 403)

    def test_cli_adapter_and_execution_event_use_the_safe_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.sqlite3"
            evidence = LocalEvidenceAdapter()
            plane = ControlPlane(Repository(db), evidence=evidence)
            work = Path(tmp)
            runtime = create_autospec(BrokerRuntime, instance=True)
            runtime.get.return_value = TrustedEgressBroker(connect_fn=blocked_connect)
            for name in ("broker.sock", "relay.py"):
                (work / name).touch()
            runtime.start.return_value = BrokerInstance(
                "broker-synthetic", "execution", str(work / "broker.sock"),
                str(work / "relay.py"), str(work), "fixture",
            )
            runtime.interrupt.return_value = {"evaluate_api_cursor": {"allowed": False}}
            runtime.stop.return_value = {
                "cleanup_verified": True, "stopped": True,
                "observations": [{"host": CANARY, "reason": {"nested": CANARY}}],
                "tunnel_stats": [{"host": "api.cursor.com", "pinned_addrs": [CANARY]}],
                "tunnel_events": [
                    {"code": "CONNECT_RECEIVED", "host": CANARY, "port": 443,
                     "request_id": "breq-0123456789ab", "detail": f"client_req_id=req-{CANARY}",
                     "ok": True},
                ],
                "unexpected": {"nested": CANARY},
            }
            lines = [f"PROBE_RESULT {CANARY}", *probe.InjectedNetworkProbeProcess()._stdout]
            handle = probe.InjectedNetworkProbeProcess(lines=lines)
            run = plane.network_probe
            with (
                patch("engineering_os.infrastructure.network.broker.broker_runtime.BrokerRuntime",
                      return_value=runtime),
                patch.object(probe, "default_injected_probe_factory", return_value=lambda _: handle),
                patch.object(probe, "_seed_broker_policy_denials"),
                patch.object(plane, "network_probe",
                             side_effect=lambda **opts: run(**{**opts, "use_injected": True})),
                patch("engineering_os.interfaces.cli.app._plane", return_value=plane),
                patch.object(evidence, "store", wraps=evidence.store) as store,
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
                self.assertNoLogs(),
            ):
                rc = cmd_network(argparse.Namespace(
                    db=str(db), network_cmd="probe", execute=True, dry_run=False,
                    allow_phase_b=True, owner_authorize_runtime_execution=True,
                ))
            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["ENFORCEMENT_VERIFIED"])
            self.assertFalse(payload["TRANSPORT_VERIFIED"])
            self.assertNotIn("raw", payload["allowed_path"])
            self.assertEqual(payload["allowed_path"]["request_id"], "probe-allowed")
            for document in (out.getvalue(), err.getvalue(), repr(store.call_args), repr(evidence.store_map)):
                self.assertNotIn(CANARY, document)
            with sqlite3.connect(db) as conn:
                event_rows = conn.execute(
                    "SELECT payload_json FROM operational_events WHERE event_type = 'execution.network_probe'"
                ).fetchall()
            self.assertEqual(len(event_rows), 1)
            self.assertNotIn(CANARY, repr(event_rows))
