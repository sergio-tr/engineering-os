"""Offline limits and shutdown checks using byte streams and local anonymous pipes."""

import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from engineering_os.infrastructure.acp.sessions.acp_session import AcpSessionManager
from engineering_os.infrastructure.acp.transports.acp_transport import AcpTransportError
from engineering_os.infrastructure.persistence.sqlite import Repository
from engineering_os.infrastructure.runtime.oci.oci_acp_transport import OciAcpStdioTransport
from engineering_os.infrastructure.runtime.oci.oci_process import (
    ACP_OUTPUT_LIMITS, InjectedFixtureProcess, OciOutputError, OciOutputLimits, SubprocessOciHandle,
)
from engineering_os.infrastructure.runtime.oci.podman_launch import (
    ApprovedPodmanLaunch, LocalPodmanImage, PodmanRunSpec,
)


class FragmentedStream(io.BytesIO):
    def __init__(self, content, chunk_size):
        super().__init__(content)
        self.chunk_size = chunk_size
        self.requests = []

    def read(self, size):
        self.requests.append(size)
        return super().read(min(size, self.chunk_size))


def process(stdout=b"", stderr=b"", *, exited=True):
    proc = Mock(
        stdin=None,
        stdout=io.BytesIO(stdout) if isinstance(stdout, bytes) else stdout,
        stderr=io.BytesIO(stderr) if isinstance(stderr, bytes) else stderr,
    )
    proc.poll.return_value = 0 if exited else None
    proc.wait.return_value = 0
    return proc


class BoundedProcessTests(unittest.TestCase):
    def handle(self, stdout=b"", stderr=b"", limits=ACP_OUTPUT_LIMITS):
        handle = SubprocessOciHandle(
            process(stdout, stderr), container_name="eos-output-fixture", output_limits=limits,
        )
        self.addCleanup(handle.cleanup)
        return handle

    def assert_failure(self, handle, category):
        with self.assertRaises(OciOutputError) as failure:
            handle.read_line(1)
        self.assertEqual(failure.exception.code, category)
        self.assertEqual(str(failure.exception), category)
        self.assertEqual(handle.output_failure, category)

    def pipe(self):
        rfd, wfd = os.pipe()
        reader = os.fdopen(rfd, "rb", buffering=0)
        writer = os.fdopen(wfd, "wb", buffering=0)
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        return reader, writer

    def test_regular_frames_crlf_and_exact_acp_byte_limit(self):
        regular = b'{"jsonrpc":"2.0","method":"session/update"}'
        exact = regular.ljust(ACP_OUTPUT_LIMITS.frame_bytes)
        handle = self.handle(regular + b"\r\n" + exact + b"\n")
        self.assertEqual(handle.read_line(1), regular.decode())
        self.assertEqual(len(handle.read_line(1)), ACP_OUTPUT_LIMITS.frame_bytes)
        self.assertIsNone(handle.read_line(1))
        self.assertIsNone(handle.output_failure)

    def test_frame_one_byte_over_fails_before_utf8_decoding(self):
        size = ACP_OUTPUT_LIMITS.frame_bytes
        handle = self.handle(b"x" * size + b"\xff\n")
        self.assert_failure(handle, "stdout_frame_limit")

    def test_large_unterminated_frame_stops_reading_at_the_limit(self):
        stream = FragmentedStream(b"x" * 2048, chunk_size=17)
        handle = self.handle(stream, limits=OciOutputLimits(128))
        self.assert_failure(handle, "stdout_frame_limit")
        self.assertLessEqual(stream.tell(), 128 + 17)
        self.assertTrue(all(0 < size <= 8192 for size in stream.requests))

    def test_split_multibyte_frame_and_incomplete_tail(self):
        frame = '{"text":"á🙂"}'
        handle = self.handle(FragmentedStream(frame.encode() + b"\n", chunk_size=1))
        self.assertEqual(handle.read_line(1), frame)
        self.assertIsNone(handle.read_line(1))
        self.assert_failure(self.handle(b'{"partial":'), "stdout_incomplete_frame")

    def test_invalid_utf8_is_terminal_and_does_not_expose_bytes(self):
        self.assert_failure(self.handle(b"CANARY\xff\nvalid\n"), "stdout_invalid_utf8")

    def test_stopped_consumer_exceeds_frame_or_byte_budget(self):
        for limits in (OciOutputLimits(16, queue_frames=2),
                       OciOutputLimits(16, queue_bytes=200, queue_frames=64)):
            with self.subTest(limits=limits):
                handle = self.handle(b"one\ntwo\nthree\n", limits=limits)
                handle._reader.join(1)
                self.assert_failure(handle, "stdout_queue_limit")
                self.assertEqual(handle._queue_bytes, 0)
                self.assertFalse(handle._stdout_queue)

    def test_concurrent_pipes_allow_temporary_backlog_and_discard_stderr(self):
        stdout, out = self.pipe()
        stderr, err = self.pipe()
        handle = self.handle(stdout, stderr, OciOutputLimits(256, queue_frames=4))
        start = threading.Event()

        def produce():
            start.wait(1)
            err.write(b"SYNTHETIC_CREDENTIAL" * 64)
            out.write(b"first\nsecond\nthird\n")
            out.close()
            err.close()

        writer = threading.Thread(target=produce)
        writer.start()
        start.set()
        try:
            self.assertEqual([handle.read_line(1) for _ in range(3)], ["first", "second", "third"])
        finally:
            writer.join(2)
        self.assertFalse(writer.is_alive())
        cleanup = handle.cleanup()
        self.assertEqual(cleanup["stderr_bytes"], len(b"SYNTHETIC_CREDENTIAL") * 64)
        self.assertFalse(cleanup["stderr_limit_exceeded"])
        self.assertNotIn("SYNTHETIC_CREDENTIAL", json.dumps(cleanup))
        self.assertNotIn("SYNTHETIC_CREDENTIAL", repr(handle.wait()))

    def test_stderr_bursts_and_no_newlines_hit_the_byte_limit(self):
        for chunk_size in (8, 8192):
            with self.subTest(chunk_size=chunk_size):
                stream = FragmentedStream(b"CANARY" * 4096, chunk_size)
                handle = self.handle(stderr=stream, limits=OciOutputLimits(256, stderr_bytes=128))
                self.assert_failure(handle, "stderr_byte_limit")
                evidence = handle.cleanup()
                self.assertTrue(evidence["stderr_limit_exceeded"])
                self.assertGreater(evidence["stderr_bytes"], 128)
                self.assertLessEqual(evidence["stderr_bytes"], 128 + chunk_size)
                self.assertNotIn("CANARY", json.dumps(evidence))

    def test_output_written_at_exit_is_checked_even_if_consumer_already_stopped(self):
        stdout, writer = self.pipe()
        proc = process(stdout, exited=False)
        handle = SubprocessOciHandle(
            proc, container_name="eos-output-fixture", output_limits=OciOutputLimits(32),
        )
        writer.write(b"valid\n")
        self.assertEqual(handle.read_line(1), "valid")
        writer.write(b"x" * 33)
        writer.close()
        proc.poll.return_value = 0
        evidence = handle.cleanup()
        self.assertEqual(evidence["exit_code"], 0)
        self.assertEqual(evidence["output_failure"], "stdout_frame_limit")
        self.assertFalse(handle._reader.is_alive())

    def test_idle_pipe_left_open_during_shutdown_is_bounded_and_fails_closed(self):
        stdout, _ = self.pipe()
        stderr, _ = self.pipe()
        handle = self.handle(stdout, stderr)
        evidence = handle.cleanup()
        self.assertEqual(evidence["output_failure"], "output_drain_incomplete")
        self.assertFalse(handle._reader.is_alive())
        self.assertFalse(handle._err_reader.is_alive())

    def test_cancellation_drains_stderr_as_counts_only(self):
        stdout, out = self.pipe()
        stderr, err = self.pipe()
        proc = process(stdout, stderr, exited=False)
        proc.wait.side_effect = [subprocess.TimeoutExpired("fixture", 0), 0]

        def terminate():
            err.write(b"CANCELLED_CANARY")
            err.close()
            out.close()

        proc.terminate.side_effect = terminate
        handle = SubprocessOciHandle(proc, container_name="eos-output-fixture")
        evidence = handle.cleanup(grace_seconds=0)
        self.assertEqual(evidence["stderr_bytes"], len(b"CANCELLED_CANARY"))
        self.assertNotIn("CANCELLED_CANARY", json.dumps(evidence))
        self.assertIsNone(evidence["output_failure"])

    def test_violation_before_exit_preserves_exact_cid_and_independent_cleanup(self):
        cid = "a" * 64
        spec = PodmanRunSpec(
            name="eos-output-fixture", workload=("fixture",), user="65534:65534",
            limits=("64m", "1", 8), workdir="/tmp", tmpfs=(),
        )
        image = LocalPodmanImage("b" * 64, None)
        launch = ApprovedPodmanLaunch(spec, image)
        for exit_code, absence, verified in ((0, 1, True), (0, 0, False), (125, None, False)):
            with self.subTest(removal=exit_code, absence=absence):
                proc = process(b"valid\n" + b"x" * 65, exited=False)

                def spawn(argv, **kwargs):
                    self.assertEqual(kwargs["bufsize"], 0)
                    self.assertNotIn("text", kwargs)
                    Path(argv[3]).write_text(cid, encoding="ascii")
                    return proc

                outcomes = [subprocess.CompletedProcess([], exit_code)]
                if absence is not None:
                    outcomes.append(subprocess.CompletedProcess([], absence))
                with patch.object(subprocess, "Popen", side_effect=spawn):
                    handle, _ = SubprocessOciHandle.start_podman(
                        spec.argv(image.image_id), launch=launch,
                        output_limits=OciOutputLimits(64),
                    )
                handle.runner = Mock(side_effect=outcomes)
                handle._reader.join(1)
                self.assert_failure(handle, "stdout_frame_limit")
                evidence = handle.cleanup()
                self.assertEqual(evidence["output_failure"], "stdout_frame_limit")
                self.assertEqual(evidence["cleanup_verified"], verified)
                self.assertEqual(evidence["container_id"], cid)
                self.assertEqual(handle.runner.call_args_list[0].args[0], ["podman", "rm", "-f", cid])
                if absence is not None:
                    self.assertEqual(handle.runner.call_args_list[1].args[0],
                                     ["podman", "container", "exists", cid])


class TransportOutputTests(unittest.TestCase):
    def test_poll_enforces_pending_inbox_limit_and_latches_failure(self):
        handle = InjectedFixtureProcess()
        handle._stdout = ['{"jsonrpc":"2.0","method":"session/update"}'] * 3
        transport = OciAcpStdioTransport(handle, max_inbox=2)
        for _ in range(2):
            with self.assertRaises(AcpTransportError) as failure:
                transport.poll()
            self.assertEqual(failure.exception.code, "oci_output_failure")
        self.assertEqual(transport.summary()["output_failure"], "acp_inbox_limit")

    def test_send_and_prompt_inbox_enforce_the_same_byte_budget(self):
        from engineering_os.infrastructure.acp.protocol.acp_protocol import make_request

        frame = '{"jsonrpc":"2.0","method":"session/update"}'.ljust(250_000)
        handle = InjectedFixtureProcess()
        handle._stdout = [frame] * 5
        transport = OciAcpStdioTransport(handle)
        with self.assertRaises(AcpTransportError) as failure:
            transport.send(make_request("session/prompt", {"sessionId": "fixture"}))
        self.assertEqual(failure.exception.code, "oci_output_failure")
        self.assertEqual(transport.summary()["output_failure"], "acp_inbox_limit")
        self.assertEqual(transport._inbox_bytes, 0)
        transport.close()

    def test_poll_rejects_oversized_messages_before_json_decoding(self):
        handle = InjectedFixtureProcess()
        handle._stdout = ["x" * (ACP_OUTPUT_LIMITS.frame_bytes + 1)]
        transport = OciAcpStdioTransport(handle)
        with patch("engineering_os.infrastructure.runtime.oci.oci_acp_transport.json.loads") as decode:
            with self.assertRaises(AcpTransportError):
                transport.poll()
        decode.assert_not_called()
        self.assertEqual(transport.summary()["output_failure"], "stdout_frame_limit")

    def test_late_failure_cannot_persist_protocol_completion_even_if_cleanup_succeeds(self):
        class LateFailure(InjectedFixtureProcess):
            output_failure = None

            def cleanup(self, **kwargs):
                self.output_failure = "stderr_byte_limit"
                return super().cleanup(**kwargs)

        for cleanup_verified in (True, False):
            with self.subTest(cleanup_verified=cleanup_verified), tempfile.TemporaryDirectory() as tmp:
                handle = LateFailure()
                cleanup = handle.cleanup

                def finish(**kwargs):
                    return {**cleanup(**kwargs), "cleanup_verified": cleanup_verified}

                transport = OciAcpStdioTransport(handle)
                repo = Repository(Path(tmp) / "audit.sqlite3")
                manager = AcpSessionManager(repo, transport)
                session = manager.create_session_record(execution_id="exec", project_id="p", task_id="t")
                with patch.object(handle, "cleanup", side_effect=finish):
                    result = manager.run_to_completion(session, prompt_text="fixture")
                transport.mark_protocol_completed(True)
                self.assertEqual(result["status"], "FAILED")
                self.assertEqual(result["failure_reason"], "oci_output_failure")
                events = repo.list_acp_events(result["session_id"])
                self.assertNotIn("acp.completed", {event["event_type"] for event in events})
                outcome = transport.close_outcome()
                self.assertFalse(outcome["protocol_completed"])
                self.assertEqual(outcome["cleanup_verified"], cleanup_verified)
                self.assertEqual(outcome["output_failure"], "stderr_byte_limit")

    def test_finish_cannot_silently_drop_unconsumed_protocol_frames(self):
        handle = InjectedFixtureProcess()
        transport = OciAcpStdioTransport(handle)
        with patch.object(handle, "cleanup", return_value={
            "cleanup_verified": True, "stdout_pending_frames": 1, "exit_code": 0,
        }):
            with self.assertRaises(AcpTransportError) as failure:
                transport.finish_exchange()
        self.assertEqual(failure.exception.code, "oci_output_failure")
        self.assertEqual(transport.close_outcome()["output_failure"], "acp_trailing_frames")

    def test_attempted_cleanup_alone_does_not_verify_cleanup(self):
        handle = InjectedFixtureProcess()
        transport = OciAcpStdioTransport(handle)
        with patch.object(handle, "cleanup", return_value={"cleaned_up": True, "exit_code": 0}):
            transport.close()
        self.assertFalse(transport.close_outcome()["cleanup_verified"])
