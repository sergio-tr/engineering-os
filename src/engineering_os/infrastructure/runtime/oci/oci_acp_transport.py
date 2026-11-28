"""ACP NDJSON stdio transport over an OCI process handle."""

from __future__ import annotations

from typing import Any, Dict, List, NoReturn, Optional
import json
import sys
import threading

from engineering_os.infrastructure.acp.protocol.acp_protocol import (
    MAX_MESSAGE_BYTES,
    parse_message,
)
from engineering_os.infrastructure.acp.transports.acp_transport import (
    AcpRuntimeAvailability,
    AcpTransport,
    AcpTransportError,
)
from engineering_os.infrastructure.evidence import SYNTHETIC_IN_MEMORY, SYNTHETIC_OCI_EXECUTED
from engineering_os.infrastructure.runtime.oci.oci_process import (
    OciOutputError, OciProcessHandle, OciProcessError,
)


_INBOX_BYTES = 1024 * 1024


class OciAcpStdioTransport(AcpTransport):
    """Communicates with a containerized ACP peer via NDJSON stdin/stdout.

    Stderr is never parsed as ACP. Message bodies are never used as shell input.
    Protocol completion is tracked independently from process exit cleanliness.
    """

    name = "oci-acp-stdio"

    def __init__(
        self,
        handle: OciProcessHandle,
        *,
        evidence_class: str = SYNTHETIC_OCI_EXECUTED,
        read_timeout: float = 5.0,
        max_inbox: int = 256,
        grace_seconds: float = 2.0,
        backend_label: str = "oci-acp-fixture",
        agent_id: str = "eos-acp-fixture",
        live_cursor: bool = False,
    ) -> None:
        self.handle = handle
        self.evidence_class = evidence_class
        self.read_timeout = read_timeout
        self.max_inbox = min(max_inbox, 256)
        self.grace_seconds = grace_seconds
        self.backend_label = backend_label
        self.agent_id = agent_id
        self.live_cursor = live_cursor
        self._inbox: List[str] = []
        self._inbox_bytes = 0
        self._receive_failure: Optional[str] = None
        self._closed = False
        self._close_lock = threading.Lock()
        self.exchange_count = 0
        self.protocol_completed = False
        self.process_exited_cleanly: Optional[bool] = None
        self.exit_code: Optional[int] = None
        self.termination_reason: Optional[str] = None
        self.cleanup_verified = False
        self._close_outcome: Dict[str, Any] = {}

    def availability(self) -> AcpRuntimeAvailability:
        return AcpRuntimeAvailability(
            backend=self.backend_label,
            available=not self._closed,
            evidence_class=self.evidence_class,
            agent_id=self.agent_id,
            protocol_version=1,
            details={
                "container_id": self.handle.container_id,
                "framing": "ndjson",
                "live_cursor": self.live_cursor,
                "note": (
                    "Cursor ACP live path"
                    if self.live_cursor
                    else "fixture subset only; not Cursor ACP live"
                ),
            },
        )

    def mark_protocol_completed(self, completed: bool = True) -> None:
        self.protocol_completed = bool(completed and self._output_failure is None)
        if self._close_outcome:
            self._close_outcome["protocol_completed"] = self.protocol_completed

    @property
    def _output_failure(self) -> Optional[str]:
        return self.handle.output_failure or self._receive_failure

    def _fail_receive(self, category: str) -> NoReturn:
        self._receive_failure = self._receive_failure or category
        self._inbox.clear()
        self._inbox_bytes = 0
        raise AcpTransportError("oci_output_failure", code="oci_output_failure") from None

    def _check_output(self) -> None:
        if self._output_failure:
            raise AcpTransportError("oci_output_failure", code="oci_output_failure")

    def finish_exchange(self) -> None:
        self.close()
        if self._close_outcome["pending_frames"]:
            self._receive_failure = self._receive_failure or "acp_trailing_frames"
            self._close_outcome["output_failure"] = self._output_failure
            self.mark_protocol_completed(False)
        self._check_output()

    def send(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self._closed:
            raise AcpTransportError("transport_closed", code="closed")
        self._check_output()
        parse_message(message)
        encoded = json.dumps(message, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise AcpTransportError("message_too_large", code="size_limit")
        try:
            self.handle.write_line(encoded)
        except OciOutputError:
            raise AcpTransportError("oci_output_failure", code="oci_output_failure") from None
        except OciProcessError:
            raise AcpTransportError("oci_write_failed") from None
        self.exchange_count += 1
        response = self._read_response(message, limit=32)
        if response is None and message.get("method") == "session/prompt":
            response = self._read_response(message, limit=8)
        return response

    def _read_response(self, message: Dict[str, Any], *, limit: int) -> Optional[Dict[str, Any]]:
        for _ in range(limit):
            line = self._read_frame(self.read_timeout)
            if line is None:
                break
            raw = self._decode_frame(line)
            if "id" in raw and ("result" in raw or "error" in raw) and raw["id"] == message.get("id"):
                self._check_output()
                return raw
            self._enqueue(line)
        return None

    def _read_frame(self, timeout: float) -> Optional[str]:
        self._check_output()
        try:
            line = self.handle.read_line(timeout)
        except OciOutputError:
            raise AcpTransportError("oci_output_failure", code="oci_output_failure") from None
        self._check_output()
        return line

    def _decode_frame(self, line: str) -> Dict[str, Any]:
        # The byte-oriented handle has already enforced this before decoding.
        # Apply the same limit to injected handles before parsing JSON.
        try:
            if len(line) > MAX_MESSAGE_BYTES or len(line.encode("utf-8")) > MAX_MESSAGE_BYTES:
                self._fail_receive("stdout_frame_limit")
            raw = json.loads(line)
            parse_message(raw)
        except (ValueError, RecursionError):
            self._fail_receive("invalid_peer_message")
        return raw

    def _enqueue(self, line: str) -> None:
        charge = sys.getsizeof(line) + 64
        if len(self._inbox) >= self.max_inbox or self._inbox_bytes + charge > _INBOX_BYTES:
            self._fail_receive("acp_inbox_limit")
        self._inbox.append(line)
        self._inbox_bytes += charge

    def poll(self) -> List[Dict[str, Any]]:
        if self._closed:
            self._check_output()
            return []
        for _ in range(16):
            line = self._read_frame(0.01)
            if line is None:
                break
            self._decode_frame(line)
            self._enqueue(line)
        self._check_output()
        # Raw frames are bounded while pending. Decode only the batch being delivered.
        lines = self._inbox
        self._inbox = []
        self._inbox_bytes = 0
        return [self._decode_frame(line) for line in lines]

    def close(self) -> None:
        with self._close_lock:
            self._close_once()

    def _close_once(self) -> None:
        if self._closed:
            return
        self._closed = True
        cleanup: Dict[str, Any] = {}
        try:
            cleanup = self.handle.cleanup(grace_seconds=self.grace_seconds)
        except Exception:
            self._receive_failure = self._receive_failure or "oci_output_shutdown_unverified"
            cleanup = {"cleaned_up": False, "cleanup_verified": False, "error": "oci_cleanup_failed"}
        self.exit_code = cleanup.get("exit_code")
        if self.exit_code is None:
            try:
                waited = self.handle.wait(timeout=0.1)
                self.exit_code = waited.returncode
                self.process_exited_cleanly = waited.process_exited_cleanly
                self.termination_reason = waited.termination_reason
            except Exception:
                self.process_exited_cleanly = False
        else:
            self.process_exited_cleanly = bool(cleanup.get("process_exited_cleanly"))
            self.termination_reason = cleanup.get("termination_reason")
        self.cleanup_verified = cleanup.get("cleanup_verified") is True
        pending_frames = len(self._inbox) + cleanup.get("stdout_pending_frames", 0)
        self._inbox.clear()
        self._inbox_bytes = 0
        self.mark_protocol_completed(self.protocol_completed)
        self._close_outcome = {
            "protocol_completed": self.protocol_completed,
            "process_exited_cleanly": self.process_exited_cleanly,
            "exit_code": self.exit_code,
            "termination_reason": self.termination_reason,
            "cleanup_verified": self.cleanup_verified,
            "sigkill_used": bool(cleanup.get("sigkill_used")),
            "cleanup": cleanup,
            "output_failure": self._output_failure,
            "pending_frames": pending_frames,
            "stderr_bytes": self.handle.stderr_bytes,
            "stderr_limit_exceeded": self.handle.stderr_limit_exceeded,
        }

    def close_outcome(self) -> Dict[str, Any]:
        return dict(self._close_outcome)

    def summary(self) -> Dict[str, Any]:
        return {
            "exchange_count": self.exchange_count,
            "stderr_bytes": self.handle.stderr_bytes,
            "stderr_limit_exceeded": self.handle.stderr_limit_exceeded,
            "output_failure": self._output_failure,
            "container_id": self.handle.container_id,
            "evidence_class": self.evidence_class,
            "closed": self._closed,
            "protocol_completed": self.protocol_completed,
            "process_exited_cleanly": self.process_exited_cleanly,
            "exit_code": self.exit_code,
            "termination_reason": self.termination_reason,
            "cleanup_verified": self.cleanup_verified,
            "live_cursor": self.live_cursor,
            "close_outcome": dict(self._close_outcome),
        }
