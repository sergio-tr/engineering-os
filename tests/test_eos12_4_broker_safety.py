"""Offline resource, lifecycle, and confidentiality regressions for the broker."""

from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from types import SimpleNamespace
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from engineering_os.infrastructure.evidence import SYNTHETIC_IN_MEMORY
from engineering_os.infrastructure.network.broker import broker_lifecycle
from engineering_os.infrastructure.network.broker.broker_records import BrokerEvidenceBudget
from engineering_os.infrastructure.network.broker.broker_runtime import BrokerRuntime
from engineering_os.infrastructure.network.broker.egress_broker import TrustedEgressBroker
from engineering_os.infrastructure.persistence.sqlite import Repository
from engineering_os.infrastructure.runtime.cursor.cursor_smoke_workflow import CursorSmokeWorkflow
from engineering_os.infrastructure.runtime.cursor.workspace_prep import WorkspacePreparer
from engineering_os.infrastructure.runtime.oci.oci_process import InjectedFixtureProcess
from engineering_os.interfaces.cli.app import cmd_cursor


REQUEST = b"CONNECT api.cursor.com:443 HTTP/1.1\r\n\r\n"
DENIED = b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n"
CANARY = "SyntheticBrokerCanary873"


class BrokerBudgetTests(unittest.TestCase):
    def test_exact_observation_and_byte_budgets_and_monotonic_overflow(self):
        with patch("engineering_os.infrastructure.network.broker.egress_broker.utc_now", return_value="fixture"):
            budget = BrokerEvidenceBudget(observations=2)
            broker = TrustedEgressBroker(evidence_budget=budget)
            for _ in range(2):
                self.assertFalse(broker.evaluate_destination("evil.example").allowed)
            before = broker.evidence_status()
            self.assertEqual(before["observations_count"], 2)
            self.assertFalse(before["evidence_overflow"])
            for _ in range(10):
                self.assertFalse(broker.evaluate_destination("api.cursor.com").allowed)
            state = broker.evidence_status()
            self.assertTrue(state["evidence_overflow"])
            self.assertEqual(state["observations_count"], 2)
            self.assertEqual(state["overflow_reason"], "broker_evidence_count_limit")
            self.assertEqual(state["evidence_bytes"], before["evidence_bytes"])
            self.assertLessEqual(state["evidence_bytes"], budget.bytes)

    def test_exact_byte_boundaries_for_allowed_and_denied_observations(self):
        # Allocation charges depend on the actual observation, including its
        # host and reason. Measure the same row that will cross the boundary.
        with patch("engineering_os.infrastructure.network.broker.egress_broker.utc_now", return_value="fixture"):
            for host, expected_allowed in (("evil.example", False), ("api.cursor.com", True)):
                measured = TrustedEgressBroker()
                self.assertEqual(measured.evaluate_destination(host).allowed, expected_allowed)
                one = measured.evidence_status()["evidence_bytes"]
                self.assertGreater(one, 0)
                for admitted in (0, 1):
                    budget = BrokerEvidenceBudget(bytes=one if admitted else one - 1)
                    with self.subTest(host=host, admitted=admitted):
                        broker = TrustedEgressBroker(evidence_budget=budget)
                        if admitted:
                            self.assertEqual(broker.evaluate_destination(host).allowed, expected_allowed)
                        before = broker.evidence_status()
                        self.assertFalse(before["evidence_overflow"])
                        self.assertEqual(before["observations_count"], admitted)
                        self.assertEqual(before["evidence_bytes"], one * admitted)
                        self.assertFalse(broker.evaluate_destination(host).allowed)
                        terminal = broker.evidence_status()
                        self.assertTrue(terminal["evidence_overflow"])
                        self.assertEqual(terminal["overflow_reason"], "broker_evidence_byte_limit")
                        self.assertEqual(terminal["observations_count"], admitted)
                        self.assertEqual(terminal["evidence_bytes"], before["evidence_bytes"])
                        for _ in range(10):
                            self.assertFalse(broker.evaluate_destination("api.cursor.com").allowed)
                        state = broker.evidence_status()
                        self.assertEqual(state, terminal)
                        self.assertLessEqual(state["evidence_bytes"], budget.bytes)

    def test_concurrent_small_events_have_one_terminal_budget(self):
        broker = TrustedEgressBroker(evidence_budget=BrokerEvidenceBudget(tunnel_events=8))
        with ThreadPoolExecutor(4) as workers:
            list(workers.map(lambda _: broker.emit_event("CONNECT_RECEIVED", request_id="breq-fixture"),
                             range(30)))
        self.assertEqual(broker.evidence_status()["tunnel_events_count"], 8)
        self.assertEqual(broker.evidence_status()["overflow_reason"], "broker_evidence_count_limit")


class BrokerLifecycleTests(unittest.TestCase):
    def runtime(self, **kwargs):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        runtime = BrokerRuntime(root=Path(directory.name), **kwargs)
        instance = runtime.start(execution_id="exec-fixture")
        self.addCleanup(runtime.stop, instance.execution_id)
        return runtime, instance

    def connect(self, instance, request=b""):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(client.close)
        client.settimeout(1)
        client.connect(instance.socket_path)
        if request:
            client.sendall(request)
        return client

    def workers(self, runtime, instance, count):
        broker = runtime.get(instance.execution_id)
        for _ in range(100):
            with broker._lifecycle._lock:
                workers = tuple(broker._lifecycle._workers)
            if sum(worker.is_alive() for worker in workers) == count:
                return workers
            time.sleep(0.005)
        self.fail("handler count did not reach the expected level")

    def test_clean_stop_removes_owned_artifacts_and_repeated_stop_agrees(self):
        runtime, instance = self.runtime()
        result = runtime.stop(instance.execution_id)
        self.assertTrue(result["cleanup_verified"])
        self.assertFalse(Path(instance.work_dir).exists())
        self.assertEqual(runtime.stop(instance.execution_id), result)

    def test_partial_headers_and_concurrent_admission_stop_are_bounded(self):
        runtime, instance = self.runtime(max_connections=2)
        clients = [self.connect(instance, b"CONNECT ") for _ in range(2)]
        workers = self.workers(runtime, instance, 2)
        rejected = self.connect(instance)
        self.assertEqual(rejected.recv(1), b"")
        self.assertEqual(self.workers(runtime, instance, 2), workers)
        with ThreadPoolExecutor(2) as executor:
            results = [executor.submit(runtime.stop, instance.execution_id) for _ in range(2)]
            self.assertTrue(all(job.result(timeout=2)["cleanup_verified"] for job in results))
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        for client in clients:
            self.assertEqual(client.recv(1), b"")
        with self.assertRaises(OSError):
            self.connect(instance)

    def test_header_budget_exact_boundary_and_oversized_header_trip_shutdown(self):
        for extra in (0, 1):
            with self.subTest(extra=extra):
                prefix = b"CONNECT evil.example:443 HTTP/1.1\r\nOther: "
                limit = len(prefix) + 8 + 4
                runtime, instance = self.runtime(max_request_bytes=limit)
                client = self.connect(instance, prefix + b"a" * (8 + extra) + b"\r\n\r\n")
                try:
                    answer = client.recv(512)
                except ConnectionResetError:
                    answer = b""
                result = runtime.stop(instance.execution_id)
                self.assertEqual(result["evidence_overflow"], bool(extra))
                if extra:
                    self.assertEqual(result["overflow_reason"], "broker_request_byte_limit")
                    self.assertNotIn(b"403", answer)
                else:
                    self.assertIn(b"403", answer)

    def test_denied_requests_can_saturate_evidence_and_close_admission(self):
        runtime, instance = self.runtime(evidence_budget=BrokerEvidenceBudget(observations=3))
        for _ in range(3):
            with self.connect(instance, DENIED) as client:
                self.assertIn(b"403", client.recv(512))
        with self.connect(instance, DENIED) as client:
            self.assertEqual(client.recv(512), b"")
        result = runtime.stop(instance.execution_id)
        self.assertTrue(result["cleanup_verified"])
        self.assertTrue(result["evidence_overflow"])
        self.assertEqual(result["observations_count"], 3)

    def test_rejected_or_empty_connections_cannot_bypass_submission_budget(self):
        with patch("engineering_os.infrastructure.network.broker.broker_lifecycle._MAX_SUBMISSIONS", 2):
            runtime, instance = self.runtime(max_connections=1)
            first = self.connect(instance, b"CONNECT ")
            self.workers(runtime, instance, 1)
            with self.connect(instance) as rejected:
                self.assertEqual(rejected.recv(1), b"")
            with self.connect(instance) as overflow:
                self.assertEqual(overflow.recv(1), b"")
            self.assertEqual(first.recv(1), b"")
            result = runtime.stop(instance.execution_id)
        self.assertEqual(result["admission_count"], 2)
        self.assertTrue(result["evidence_overflow"])
        self.assertEqual(result["overflow_reason"], "broker_submission_limit")
        self.assertTrue(result["cleanup_verified"])

    def test_late_stats_overflow_keeps_terminal_failure_after_tunnel_events(self):
        origin, upstream = socket.socketpair()
        self.addCleanup(origin.close)
        self.addCleanup(upstream.close)
        runtime, instance = self.runtime(
            resolve_fn=lambda _: ["8.8.8.8"], open_upstream_fn=lambda *_: (upstream, "connected"),
            evidence_budget=BrokerEvidenceBudget(tunnel_stats=0),
        )
        with self.connect(instance, REQUEST) as client:
            self.assertIn(b"200", client.recv(512))
            client.sendall(b"x")
            self.assertEqual(origin.recv(1), b"x")
            origin.sendall(b"y")
            self.assertEqual(client.recv(1), b"y")
        worker, = self.workers(runtime, instance, 0)
        self.assertFalse(worker.is_alive())
        result = runtime.stop(instance.execution_id, include_probe_evidence=True)
        self.assertTrue(result["evidence_overflow"])
        self.assertEqual(result["tunnel_stats_count"], 0)
        self.assertIn("TUNNEL_BYTES_TRANSFERRED", {row["code"] for row in result["tunnel_events"]})

    def test_overflow_interrupts_an_open_tunnel(self):
        origin, upstream = socket.socketpair()
        self.addCleanup(origin.close)
        self.addCleanup(upstream.close)
        runtime, instance = self.runtime(
            resolve_fn=lambda _: ["8.8.8.8"], open_upstream_fn=lambda *_: (upstream, CANARY),
            evidence_budget=BrokerEvidenceBudget(tunnel_events=6),
        )
        with self.connect(instance, REQUEST) as client:
            self.assertIn(b"200", client.recv(512))
            broker = runtime.get(instance.execution_id)
            broker.emit_event("CONNECT_RECEIVED", request_id="breq-extra")
            self.assertEqual(client.recv(1), b"")
        result = runtime.stop(instance.execution_id, include_probe_evidence=True)
        self.assertTrue(result["evidence_overflow"])
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(upstream.fileno(), -1)
        self.assertNotIn(CANARY, json.dumps(result))

    def test_stop_closes_both_owned_sockets_during_forwarding(self):
        origin, upstream = socket.socketpair()
        self.addCleanup(origin.close)
        self.addCleanup(upstream.close)
        runtime, instance = self.runtime(
            resolve_fn=lambda _: ["8.8.8.8"], open_upstream_fn=lambda *_: (upstream, "connected"),
        )
        client = self.connect(instance, REQUEST)
        self.assertIn(b"200", client.recv(512))
        self.assertTrue(runtime.stop(instance.execution_id)["cleanup_verified"])
        self.assertEqual(upstream.fileno(), -1)
        self.assertEqual(client.recv(1), b"")

    def test_listener_removal_cannot_verify_cleanup_with_a_live_callback(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def resolve(_):
            entered.set()
            release.wait(2)
            raise OSError(CANARY)

        runtime, instance = self.runtime(resolve_fn=resolve, shutdown_seconds=0.15)
        client = self.connect(instance, REQUEST)
        self.assertTrue(entered.wait(1))
        worker, = self.workers(runtime, instance, 1)
        try:
            result = runtime.stop(instance.execution_id)
            self.assertTrue(result["listener_stopped"] and result["socket_removed"])
            self.assertEqual(result["active_handlers"], 1)
            self.assertFalse(result["cleanup_verified"])
            self.assertEqual(client.recv(1), b"")
        finally:
            release.set()
            worker.join(1)
        result = runtime.stop(instance.execution_id)
        self.assertTrue(result["handlers_quiescent"])
        self.assertFalse(result["cleanup_verified"])
        self.assertNotIn(CANARY, json.dumps(result))

    def test_shutdown_records_handler_exit_before_at_and_after_the_deadline(self):
        for offset in (-0.1, 0.0, 0.1):
            with self.subTest(completion_offset=offset):
                entered, release = threading.Event(), threading.Event()

                def resolve(_):
                    entered.set()
                    release.wait(2)
                    return []

                runtime, instance = self.runtime(resolve_fn=resolve, shutdown_seconds=0.5)
                self.addCleanup(release.set)
                self.connect(instance, REQUEST)
                self.assertTrue(entered.wait(1))
                worker, = self.workers(runtime, instance, 1)
                listener = runtime.get(instance.execution_id)._lifecycle
                connection = listener._workers[worker]
                join = worker.join
                now = SimpleNamespace(value=100.0)
                waits = []

                def scheduled_join(timeout):
                    join(0)
                    self.assertTrue(worker.is_alive())
                    waits.append(timeout)
                    # A controlled scheduling gap puts completion before, on, or
                    # beyond the deadline before the final liveness observation.
                    now.value = 100.5 + offset
                    release.set()
                    join(1)

                with (
                    patch.object(broker_lifecycle, "time", SimpleNamespace(monotonic=lambda: now.value)),
                    patch.object(worker, "join", side_effect=scheduled_join),
                ):
                    result = runtime.stop(instance.execution_id)
                    self.assertEqual(runtime.stop(instance.execution_id), result)
                self.assertEqual(waits, [0.5])
                self.assertEqual(connection.completed_at, 100.5 + offset)
                self.assertFalse(worker.is_alive())
                self.assertEqual(result["shutdown_deadline"], 100.5)
                self.assertEqual(result["active_handlers"], 0)
                self.assertTrue(result["handlers_quiescent"] and result["owned_sockets_closed"])
                self.assertEqual(result["handlers_completed_within_deadline"], offset < 0)
                self.assertEqual(result["deadline_exceeded"], offset >= 0)
                self.assertEqual(result["shutdown_timeout_latched"], offset >= 0)
                self.assertEqual(result["cleanup_verified"], offset < 0)
                self.assertEqual(result["shutdown_error"], "broker_shutdown_timeout" if offset >= 0 else None)

    def test_socket_close_must_finish_before_a_handler_can_be_timely(self):
        entered, release = threading.Event(), threading.Event()
        closing, finish_close = threading.Event(), threading.Event()

        def resolve(_):
            entered.set()
            release.wait(2)
            return []

        runtime, instance = self.runtime(resolve_fn=resolve, shutdown_seconds=0.5)
        self.addCleanup(release.set)
        self.addCleanup(finish_close.set)
        self.connect(instance, REQUEST)
        self.assertTrue(entered.wait(1))
        worker, = self.workers(runtime, instance, 1)
        listener = runtime.get(instance.execution_id)._lifecycle
        connection = listener._workers[worker]
        close, join = listener._close, worker.join
        now = SimpleNamespace(value=100.0)

        def controlled_close(sock):
            if sock is connection.client:
                closing.set()
                finish_close.wait(2)
            close(sock)

        def join_during_close(timeout):
            self.assertEqual(timeout, 0.5)
            release.set()
            self.assertTrue(closing.wait(1))
            self.assertIsNone(connection.completed_at)
            self.assertGreaterEqual(connection.client.fileno(), 0)
            now.value = 100.6
            finish_close.set()
            join(1)

        with (
            patch.object(broker_lifecycle, "time", SimpleNamespace(monotonic=lambda: now.value)),
            patch.object(listener, "_close", side_effect=controlled_close),
            patch.object(worker, "join", side_effect=join_during_close),
        ):
            result = runtime.stop(instance.execution_id)
        self.assertEqual(connection.client.fileno(), -1)
        self.assertEqual(connection.completed_at, 100.6)
        self.assertTrue(result["owned_sockets_closed"])
        self.assertTrue(result["shutdown_timeout_latched"])
        self.assertFalse(result["cleanup_verified"])

    def test_listener_and_artifact_removal_share_the_shutdown_deadline(self):
        for delayed in ("listener", "artifacts"):
            with self.subTest(delayed=delayed):
                runtime, instance = self.runtime(shutdown_seconds=0.5)
                listener = runtime.get(instance.execution_id)._lifecycle
                now = SimpleNamespace(value=100.0)
                acceptor = listener._acceptor
                join = acceptor.join
                close = listener._close
                remove = runtime._remove_artifacts
                release = threading.Event()
                self.addCleanup(release.set)

                def close_listener(sock):
                    if delayed == "listener" and sock is listener._listener:
                        release.wait(2)
                    close(sock)

                def scheduled_join(timeout):
                    if delayed == "listener":
                        join(0)
                        self.assertTrue(acceptor.is_alive())
                        now.value = 100.6
                    release.set()
                    join(timeout)

                def remove_artifacts(broker_instance):
                    if delayed == "artifacts":
                        now.value = 100.6
                    return remove(broker_instance)

                with (
                    patch.object(broker_lifecycle, "time", SimpleNamespace(monotonic=lambda: now.value)),
                    patch.object(acceptor, "join", side_effect=scheduled_join),
                    patch.object(listener, "_close", side_effect=close_listener),
                    patch.object(runtime, "_remove_artifacts", side_effect=remove_artifacts),
                ):
                    result = runtime.stop(instance.execution_id)
                self.assertTrue(result["listener_stopped"] and result["artifacts_removed"])
                self.assertEqual(result["listener_stopped_within_deadline"], delayed == "artifacts")
                expected_listener_completion = 100.6 if delayed == "listener" else 100.0
                self.assertEqual(listener._acceptor_completed_at, expected_listener_completion)
                self.assertTrue(result["shutdown_timeout_latched"])
                self.assertFalse(result["cleanup_verified"])

    def test_workers_consume_one_shared_join_budget(self):
        ready = threading.Barrier(3)
        releases = {}

        def resolve(_):
            release = releases[threading.current_thread()] = threading.Event()
            ready.wait(timeout=2)
            release.wait(2)
            return []

        runtime, instance = self.runtime(resolve_fn=resolve, max_connections=2, shutdown_seconds=0.5)
        self.connect(instance, REQUEST)
        self.connect(instance, REQUEST)
        ready.wait(timeout=2)
        first, second = self.workers(runtime, instance, 2)
        for release in releases.values():
            self.addCleanup(release.set)
        now = SimpleNamespace(value=100.0)
        waits = []
        first_wait, second_wait = first.join, second.join

        def first_join(timeout):
            waits.append(timeout)
            now.value = 100.375
            releases[first].set()
            first_wait(1)

        def second_join(timeout):
            waits.append(timeout)
            second_wait(0)
            self.assertTrue(second.is_alive())
            now.value = 100.625
            releases[second].set()
            second_wait(1)

        with (
            patch.object(broker_lifecycle, "time", SimpleNamespace(monotonic=lambda: now.value)),
            patch.object(first, "join", side_effect=first_join),
            patch.object(second, "join", side_effect=second_join),
        ):
            result = runtime.stop(instance.execution_id)
        first.join(1)
        self.assertEqual(waits, [0.5, 0.125])
        self.assertEqual(result["shutdown_deadline"], 100.5)
        self.assertTrue(result["shutdown_timeout_latched"])
        self.assertFalse(result["cleanup_verified"])
        repeated = runtime.stop(instance.execution_id)
        self.assertEqual(repeated["shutdown_deadline"], 100.5)
        self.assertTrue(repeated["handlers_quiescent"])
        self.assertFalse(repeated["cleanup_verified"])

    def test_public_shutdown_has_no_headers_hostnames_or_resolver_text(self):
        def resolver(_):
            raise OSError(CANARY)

        runtime, instance = self.runtime(resolve_fn=resolver)
        for request in (
            f"CONNECT {CANARY}.example:443 HTTP/1.1\r\nX-Info: {CANARY}\r\n\r\n",
            f"CONNECT api.cursor.com:443 HTTP/1.1\r\nX-EOS-Request-Id: req-{CANARY}\r\n\r\n",
        ):
            with self.connect(instance, request.encode("ascii")) as client:
                answer = client.recv(512)
                self.assertIn(b"403", answer)
                self.assertNotIn(CANARY.encode(), answer)
        result = runtime.stop(instance.execution_id)
        self.assertTrue(result["cleanup_verified"])
        self.assertNotIn(CANARY, json.dumps(result))
        self.assertNotIn("observations", result)

    def test_close_failure_and_shutdown_exception_fail_closed(self):
        runtime, instance = self.runtime()
        broker = runtime.get(instance.execution_id)
        failed_socket = Mock()
        failed_socket.close.side_effect = OSError(CANARY)
        broker._lifecycle._close(failed_socket)
        result = runtime.stop(instance.execution_id)
        self.assertFalse(result["owned_sockets_closed"])
        self.assertFalse(result["cleanup_verified"])
        self.assertEqual(result["shutdown_error"], "broker_socket_close_failed")

        runtime, instance = self.runtime()
        broker = runtime.get(instance.execution_id)
        with patch.object(broker, "stop", side_effect=OSError(CANARY)):
            result = runtime.stop(instance.execution_id)
        self.assertFalse(result["cleanup_verified"])
        self.assertEqual(result["shutdown_error"], "broker_shutdown_failed")
        self.assertNotIn(CANARY, json.dumps(result))


class SmokeConfidentialityTests(unittest.TestCase):
    def test_success_and_failed_broker_outcomes_use_only_public_metadata(self):
        for broker_ok in (True, False):
            with self.subTest(broker_ok=broker_ok), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                repo = Repository(root / "audit.sqlite3")
                self.addCleanup(repo.close)
                runtime = BrokerRuntime(root=root / "broker")
                launcher = Mock(last_handle=InjectedFixtureProcess(), last_lease=None)
                launcher.launch.return_value = {"evidence_class": SYNTHETIC_IN_MEMORY}
                flow = CursorSmokeWorkflow(
                    repo, sandbox_gate="PASS", broker_runtime=runtime, launcher=launcher,
                    auth_verifier=Mock(),
                )
                flow.workspace = WorkspacePreparer(root=root / "workspaces")
                ws = flow.workspace.prepare(execution_id="exec-fixture", project_id="project")
                cleanup = runtime.stop

                def with_private_values(execution_id):
                    return {
                        **cleanup(execution_id),
                        "handlers_quiescent": True,
                        "active_handlers": 0,
                        "handlers_completed_within_deadline": broker_ok,
                        "deadline_exceeded": not broker_ok,
                        "shutdown_timeout_latched": not broker_ok,
                        "observations": [{"host": CANARY, "reason": CANARY}],
                        "tunnel_events": [{"detail": f"client_req_id=req-{CANARY}"}],
                        "tunnel_stats": [{"nested": {"reason": CANARY}}],
                        "unexpected": {"headers": CANARY, "dns": CANARY, "connect": CANARY},
                    }

                with patch.object(runtime, "stop", side_effect=with_private_values):
                    result = flow.execute(
                        execution_id=ws.execution_id, project_id=ws.project_id, task_id="task",
                        workspace_id=ws.workspace_id, workspace_host_path=ws.host_path,
                        authorization=Mock(), execute=True, dry_run=False, allow_phase_b=True,
                        owner_authorize_runtime_execution=True,
                    )
                self.assertEqual(result["status"], "COMPLETED" if broker_ok else "FAILED")
                self.assertEqual(result["session"]["status"], "COMPLETED")
                self.assertEqual(result["failure_reason"], None if broker_ok else "broker_shutdown_timeout")
                self.assertEqual(result["broker_cleanup"]["cleanup_verified"], broker_ok)
                self.assertFalse(result["live_cursor_acp"])
                self.assertNotIn(CANARY, json.dumps(result))
                self.assertNotIn(CANARY, repr(repo.list_events()))
                self.assertNotIn(CANARY, repr(repo.list_acp_events(result["session"]["session_id"])))
                plane = Mock()
                plane.cursor_smoke.return_value = result
                output = io.StringIO()
                with patch("engineering_os.interfaces.cli.app._plane", return_value=plane), redirect_stdout(output):
                    rc = cmd_cursor(Namespace(cursor_cmd="smoke", db=None, execute=True))
                self.assertEqual(rc, 0 if broker_ok else 1)
                self.assertNotIn(CANARY, output.getvalue())
