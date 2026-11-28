"""Durable ACP lifecycle and metadata-only audit events."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
import hmac
import json
import secrets

from engineering_os.domain.models import new_id, utc_now
from engineering_os.infrastructure.acp.protocol.acp_protocol import (
    AcpProtocolError,
    initialize_params,
    make_request,
    make_response,
    parse_message,
)
from engineering_os.infrastructure.acp.protocol.acp_states import assert_acp_transition
from engineering_os.infrastructure.acp.transports.acp_transport import (
    AcpPermissionPolicy,
    AcpTransport,
    AcpTransportError,
)
from engineering_os.infrastructure.persistence.sqlite import Repository


_UPDATE_KINDS = {
    "agent_message_chunk", "agent_thought_chunk", "tool_call",
    "tool_call_update", "user_message_chunk", "plan",
}
_STOP_REASONS = {"end_turn", "max_tokens", "max_turn_requests", "refusal", "cancelled"}


def _known_value(value: Any, allowed: set[str]) -> str:
    return value if isinstance(value, str) and value in allowed else "other"


def _response(raw: Any, request_id: int) -> Optional[Dict[str, Any]]:
    if raw is None:
        return None
    msg = parse_message(raw)
    if not msg.is_response or ("result" in raw) == ("error" in raw):
        raise AcpProtocolError("invalid_response")
    if type(raw["id"]) is not int or raw["id"] != request_id:
        raise AcpProtocolError("response_id_mismatch")
    body = raw.get("error") if "error" in raw else raw.get("result")
    if not isinstance(body, dict):
        raise AcpProtocolError("invalid_response_body")
    return raw


class AcpSessionManager:
    """Owns ACP protocol lifecycle for one execution, with durable persistence."""

    def __init__(
        self,
        repo: Repository,
        transport: AcpTransport,
        *,
        permission_policy: Optional[AcpPermissionPolicy] = None,
        sandbox_gate: str = "NOT_TESTED",
    ) -> None:
        self.repo = repo
        self.transport = transport
        self.permission_policy = permission_policy or AcpPermissionPolicy()
        self.sandbox_gate = sandbox_gate
        self.seen_event_keys: set[str] = set()
        self._peer_seen: set[bytes] = set()
        self._dedupe_secret = secrets.token_bytes(32)
        self._remote_sessions: Dict[str, str] = {}

    def create_session_record(
        self,
        *,
        execution_id: str,
        project_id: str,
        task_id: str,
        agent_id: str = "cursor",
        backend: str = "synthetic-acp",
        transport_type: str = "in-memory-synthetic",
        protocol_version: int = 1,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        # Idempotent: one active session per execution.
        existing = self.repo.get_acp_session_by_execution(execution_id)
        if existing and existing["status"] not in {
            "COMPLETED",
            "FAILED",
            "CANCELLED",
            "TIMED_OUT",
        }:
            return existing
        availability = self.transport.availability()
        record = {
            "session_id": new_id("acpsess"),
            "execution_id": execution_id,
            "project_id": project_id,
            "task_id": task_id,
            "agent_id": agent_id,
            "acp_backend": backend,
            "transport_type": transport_type,
            "protocol_version": protocol_version,
            "status": "CREATED",
            "correlation_id": correlation_id or new_id("corr"),
            "last_event_sequence": 0,
            "cancellation_state": None,
            "failure_reason": None,
            "evidence_refs": [],
            "runtime_provenance": {
                "backend": availability.backend,
                "evidence_class": availability.evidence_class,
                "available": availability.available,
            },
            "created_at": utc_now(),
            "started_at": None,
            "completed_at": None,
            "last_activity_at": utc_now(),
        }
        return self.repo.insert_acp_session(record)

    def _transition(self, session: Dict[str, Any], target: str, **fields: Any) -> Dict[str, Any]:
        assert_acp_transition(session["status"], target)
        session = dict(session)
        session["status"] = target
        session["last_activity_at"] = utc_now()
        for k, v in fields.items():
            session[k] = v
        return self.repo.update_acp_session(session)

    def _emit(
        self,
        session: Dict[str, Any],
        event_type: str,
        payload: Dict[str, Any],
        *,
        dedupe_key: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        key = dedupe_key or f"{session['session_id']}:{event_type}"
        if key in self.seen_event_keys:
            return None
        # Also check durable duplicate markers.
        if self.repo.acp_event_exists(session["session_id"], key):
            return None
        seq = int(session.get("last_event_sequence") or 0) + 1
        event = self.repo.append_acp_event(
            {
                "event_id": new_id("acpevt"),
                "session_id": session["session_id"],
                "execution_id": session["execution_id"],
                "sequence": seq,
                "event_type": event_type,
                "dedupe_key": key,
                "payload": payload,
                "timestamp": utc_now(),
            }
        )
        self.seen_event_keys.add(key)
        session["last_event_sequence"] = seq
        session["last_activity_at"] = utc_now()
        self.repo.update_acp_session(session)
        return event

    def _request(self, method: str, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        message = make_request(method, params)
        try:
            return _response(self.transport.send(message), message["id"])
        except (ValueError, TypeError, RecursionError, OSError):
            raise AcpTransportError("invalid_peer_exchange") from None

    def run_to_completion(
        self,
        session: Dict[str, Any],
        *,
        prompt_text: str,
        mode: str = "SYNTHETIC",
    ) -> Dict[str, Any]:
        avail = self.transport.availability()
        if not avail.available and mode != "SYNTHETIC":
            session = self._transition(
                session, "FAILED", failure_reason="transport_unavailable"
            )
            self._emit(session, "acp.failed", {"reason": "transport_unavailable"})
            return session

        session = self._transition(session, "INITIALIZING", started_at=utc_now())
        self._emit(session, "acp.initializing", {"backend": avail.backend})

        phase = "initialize_failed"
        try:
            init = self._request("initialize", initialize_params())
            if not init or "error" in init:
                raise AcpTransportError("initialize_failed")
            negotiated = init["result"].get("protocolVersion")
            if type(negotiated) is not int or negotiated not in {1, session.get("protocol_version")}:
                raise AcpProtocolError("protocol_negotiation_failed")
            session["protocol_version"] = negotiated
            self.repo.update_acp_session(session)
            self._drain(session)

            phase = "authenticate_failed"
            auth = self._request("authenticate", {"methodId": "cursor_login"})
            if auth and "error" in auth:
                raise AcpTransportError("authenticate_failed")
            self._drain(session)

            phase = "session_create_failed"
            created = self._request("session/new", {"cwd": "/tmp/eos-synthetic", "mcpServers": []})
            if not created or "error" in created:
                raise AcpTransportError("session_create_failed")
            remote_session = created["result"].get("sessionId")
            if not isinstance(remote_session, str) or not 0 < len(remote_session) <= 512:
                raise AcpProtocolError("invalid_session_id")
            self._remote_sessions[session["session_id"]] = remote_session
            session["runtime_provenance"] = {
                **(session.get("runtime_provenance") or {}),
                "mode": _known_value(mode, {"SYNTHETIC", "CURSOR"}),
            }
            session = self._transition(session, "READY")
            self._emit(session, "acp.session_ready", {})
            self._drain(session)

            phase = "prompt_failed"
            session = self._transition(session, "RUNNING")
            self._emit(session, "acp.prompt_submitted", {"prompt_chars": len(prompt_text)})
            prompt_resp = self._request("session/prompt", {
                "sessionId": remote_session,
                "prompt": [{"type": "text", "text": prompt_text}],
            })
            self._drain(session)

            # Handle permission requests that arrived before/without prompt response.
            self._handle_permissions(session)

            if prompt_resp is None and mode == "SYNTHETIC":
                # Some scenarios (permission/timeout) defer completion.
                self._drain(session)
                self._handle_permissions(session)
                scenario = getattr(self.transport, "scenario", None)
                peer = getattr(self.transport, "peer", None)
                if scenario is None and peer is not None:
                    scenario = getattr(peer, "scenario", None)
                if session["status"] == "RUNNING":
                    if scenario == "timeout":
                        session = self._transition(
                            session, "TIMED_OUT", failure_reason="acp_timeout"
                        )
                        self._emit(session, "acp.timed_out", {})
                        return session
                    if scenario == "permission_denied":
                        session = self._transition(
                            session,
                            "BLOCKED",
                            failure_reason="permission_denied_by_policy",
                        )
                        self._emit(session, "acp.permission_denied", {})
                        session = self._transition(
                            session, "FAILED", failure_reason="permission_denied_by_policy"
                        )
                        self._emit(session, "acp.failed", {"reason": "permission_denied"})
                        return session

            if prompt_resp is None:
                raise AcpTransportError("missing_prompt_response")
            if "error" in prompt_resp:
                if prompt_resp["error"].get("code") == -32003:
                    session = self._transition(
                        session, "INTERRUPTED", failure_reason="acp_interrupted",
                    )
                    self._emit(session, "acp.interrupted", {"reason": "acp_interrupted"})
                    phase = "acp_interrupted"
                raise AcpTransportError("prompt_failed")

            self.transport.finish_exchange()
            final_refs = [f"acp-audit:{session['session_id']}"]
            session = self._transition(
                session, "COMPLETED", completed_at=utc_now(), evidence_refs=final_refs,
            )
            self._emit(
                session,
                "acp.completed",
                {
                    "stopReason": _known_value(prompt_resp["result"].get("stopReason"), _STOP_REASONS),
                    "evidence": final_refs,
                    "mode": _known_value(mode, {"SYNTHETIC", "CURSOR"}),
                },
                dedupe_key=f"{session['session_id']}:completed",
            )
            return session
        except (AcpTransportError, AcpProtocolError, OSError) as exc:
            if isinstance(exc, AcpTransportError) and exc.code == "oci_output_failure":
                phase = "oci_output_failure"
            if session["status"] in {"INITIALIZING", "READY", "RUNNING", "BLOCKED", "INTERRUPTED"}:
                session = self._transition(session, "FAILED", failure_reason=phase)
            self._emit(session, "acp.failed", {"reason": phase})
            return session
        finally:
            self._remote_sessions.pop(session["session_id"], None)
            try:
                self.transport.close()
            except Exception:
                pass

    def cancel(self, session: Dict[str, Any], *, synthetic: bool = True) -> Dict[str, Any]:
        if session["status"] in {"COMPLETED", "FAILED", "CANCELLED", "TIMED_OUT"}:
            return session
        if session["status"] not in {"CANCEL_REQUESTED"}:
            if session["status"] in {"RUNNING", "INITIALIZING", "READY", "BLOCKED"}:
                session = self._transition(session, "CANCEL_REQUESTED", cancellation_state="requested")
                self._emit(session, "acp.cancel_requested", {"synthetic": synthetic})
        remote = self._remote_sessions.get(session["session_id"])
        try:
            self.transport.send(
                make_request("session/cancel", {"sessionId": remote})
            )
        except AcpTransportError:
            pass
        session = self._transition(
            session, "CANCELLED", cancellation_state="cancelled", completed_at=utc_now()
        )
        self._emit(session, "acp.cancelled", {})
        return session

    def _handle_permissions(self, session: Dict[str, Any]) -> None:
        for raw in list(self.transport.poll()):
            self._consume_message(session, raw)
        # Also process any permission requests still needing answers via send path
        # (InMemory queues them as requests in poll).

    def _drain(self, session: Dict[str, Any]) -> None:
        for raw in self.transport.poll():
            self._consume_message(session, raw)

    def _emit_peer_event(
        self, session: Dict[str, Any], event_type: str, payload: Dict[str, Any],
    ) -> None:
        sequence = int(session.get("last_event_sequence") or 0) + 1
        self._emit(
            session, event_type, payload,
            dedupe_key=f"{session['session_id']}:peer:{sequence}",
        )

    def _consume_message(self, session: Dict[str, Any], raw: Dict[str, Any]) -> None:
        try:
            msg = parse_message(raw)
            method = raw.get("method")
            if (msg.is_request or msg.is_notification) and not isinstance(method, str):
                raise AcpProtocolError("method_not_string")
            candidate = dict(raw)
            if msg.is_request and method == "session/request_permission":
                # A repeated request ID is a replay even if its description changed.
                candidate = {"method": method, "id": raw["id"]}
            # Fingerprints are session-local and never written to durable storage.
            canonical = json.dumps([session["session_id"], candidate], sort_keys=True)
            fingerprint = hmac.digest(self._dedupe_secret, canonical.encode(), "sha256")
        except (ValueError, TypeError, RecursionError, UnicodeError):
            self._emit(session, "acp.malformed_message", {"reason": "invalid_peer_message"})
            return
        duplicate = fingerprint in self._peer_seen
        self._peer_seen.add(fingerprint)
        if msg.is_notification and method == "session/update":
            if not duplicate:
                params = raw.get("params")
                update = params.get("update") if isinstance(params, dict) else None
                kind = update.get("sessionUpdate") if isinstance(update, dict) else None
                self._emit_peer_event(
                    session, "acp.session_update", {"kind": _known_value(kind, _UPDATE_KINDS)},
                )
            return
        if msg.is_request and method == "session/request_permission":
            params = raw.get("params")
            decision = self.permission_policy.decide(params if isinstance(params, dict) else {})
            if not duplicate:
                outcome = decision.get("outcome", {}).get("outcome")
                self._emit_peer_event(
                    session, "acp.permission_request",
                    {"outcome": _known_value(outcome, {"selected", "cancelled"})},
                )
            self.transport.send(make_response(raw.get("id"), decision))
            return
        if (msg.is_request or msg.is_notification) and not duplicate:
            self._emit_peer_event(
                session, "acp.unknown_method",
                {"kind": "request" if msg.is_request else "notification"},
            )
