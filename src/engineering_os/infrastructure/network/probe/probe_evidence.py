"""Validate the probe wire protocol and project safe broker evidence."""

from dataclasses import dataclass, field
import re
from typing import Any, NamedTuple

from engineering_os.infrastructure.network.probe import probe_transport as wire


REQUIRED_CONTAINER_OBSERVATIONS = {
    "allowed_public": {"ok"},
    "unapproved_public": {"denied"},
    "direct_external": {"denied"},
    "private_address": {"denied"},
    "ip_literal": {"denied"},
}
_OUTCOMES = {"ok", "denied", "failed", "attempted", "skipped", "missing", "error", "LEAK"}
_CASES = REQUIRED_CONTAINER_OBSERVATIONS.keys() | {
    "relay_script", "transport_module", "loopback", "relay_runtime", "relay_start", "workload",
}
_PROXY_CASES = REQUIRED_CONTAINER_OBSERVATIONS.keys() - {"direct_external"}
_RELAY_EVENTS = {
    "LOOPBACK_OK", wire.STAGE_UDS_BROKER_REACHABLE, wire.STAGE_RELAY_PROCESS_STARTED,
    wire.STAGE_RELAY_TCP_LISTENING, wire.STAGE_CLEANUP,
}
_PROXY_EVENTS = {
    wire.STAGE_RELAY_TCP_CONNECTED, wire.STAGE_CONNECT_SENT, wire.STAGE_CONNECT_RESPONSE,
    wire.STAGE_DESTINATION_POLICY, wire.STAGE_UPSTREAM_SOCKET, wire.STAGE_CONNECT_200,
    wire.STAGE_TLS_STARTED, wire.STAGE_TLS_COMPLETED, wire.STAGE_CERT_VALIDATED,
    wire.STAGE_HTTP_SENT, wire.STAGE_HTTP_RESPONSE, wire.STAGE_TRANSPORT_CLOSED,
}
_FLAGS = {"relay_ready", "tls_ok", "cert_ok", "transport_verified"}
_STATUSES = {"connect_status", "http_status"}
_FAILURE_CODES = {
    wire.FAILURE_RELAY_NOT_READY, wire.FAILURE_CONNECT_DENIED, wire.FAILURE_CONNECT_BAD_GATEWAY,
    wire.FAILURE_CONNECT_UNEXPECTED, wire.FAILURE_BROKER_REQUEST_ID, wire.FAILURE_TLS,
    wire.FAILURE_CERT, wire.FAILURE_HTTP, wire.FAILURE_TIMEOUT, wire.FAILURE_SOCKET,
    "unexpected_allow",
}
_SUMMARY_KEYS = _FLAGS | _STATUSES | {
    "failure_stage", "failure_code", "request_id", "broker_request_id",
}
_CLIENT_ID = re.compile(r"req-[A-Za-z0-9-]{1,44}")
_FIELDS = re.compile(r"[!-~]+(?: [!-~]+)*")
_REQUIRED_DETAILS = {
    wire.STAGE_CONNECT_200: "connection_established",
    wire.STAGE_TLS_COMPLETED: "handshake_ok",
    wire.STAGE_CERT_VALIDATED: "hostname=api.cursor.com",
    wire.STAGE_HTTP_SENT: "GET_/",
}
_DENIAL_REASONS = {
    "unapproved_public": "destination_not_allowlisted",
    "private_address": "ip_literal_bypass_denied",
    "ip_literal": "ip_literal_bypass_denied",
}
_DIRECT_BLOCKS = {"no_proxy:network_unreachable", "no_proxy:host_unreachable", "no_proxy:permission_denied"}


class InvalidProbeRecord(ValueError):
    """A fixed protocol error category, without the rejected fields."""


class ProbeEvidence(NamedTuple):
    observations: dict[str, str]
    done: bool
    diagnostics: list[str]
    events: list[dict[str, Any]]
    allowed_path: dict[str, Any]


def _status(value: str) -> int:
    if re.fullmatch(r"[1-5][0-9]{2}", value) is None:
        raise InvalidProbeRecord("invalid_http_status")
    return int(value)


def _client_id(value: str) -> str:
    if _CLIENT_ID.fullmatch(value) is None:
        raise InvalidProbeRecord("invalid_probe_request_id")
    return value


def _summary_value(key: str, value: str) -> Any:
    if key in _FLAGS and value in {"true", "false", "True", "False"}:
        return value.lower() == "true"
    if key in _STATUSES:
        return None if value == "None" else _status(value)
    if key == "request_id":
        return _client_id(value)
    if key == "broker_request_id" and (value == "-" or wire.valid_broker_request_id(value)):
        return None if value == "-" else value
    if key == "failure_stage" and (value == "-" or value in _PROXY_EVENTS):
        return None if value == "-" else value
    if key == "failure_code" and (value == "-" or value in _FAILURE_CODES):
        return None if value == "-" else value
    raise InvalidProbeRecord("invalid_allowed_summary_value")


@dataclass
class _ProbeRecords:
    observations: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    allowed: dict[str, Any] = field(default_factory=dict)
    result_link: tuple[str, int] | None = None
    http_link: tuple[str, int] | None = None
    requests: dict[str, str] = field(default_factory=dict)
    seen_events: set[tuple[str, str]] = field(default_factory=set)
    done: bool = False

    def read(self, line: str) -> None:
        if self.done:
            raise InvalidProbeRecord("unexpected_record_after_done")
        if len(line) > 1024 or not _FIELDS.fullmatch(line):
            raise InvalidProbeRecord("invalid_probe_record_format")
        record, *fields = line.split(" ")
        if record == "PROBE_DONE" and not fields:
            self.done = True
        elif record == "PROBE_ALLOWED_PATH":
            self.summary(fields)
        elif record == "PROBE_RESULT":
            self.result(fields)
        elif record == "PROBE_EVENT":
            self.event(fields)
        elif record == "PROBE_HTTP" and len(fields) == 3 and fields[0] == "allowed_public":
            if self.http_link is not None:
                raise InvalidProbeRecord("duplicate_http_record")
            self.http_link = _client_id(fields[2]), _status(fields[1])
        elif record == "EOS_RELAY_MISSING_RUNTIME" and fields == ["python3"]:
            self.observations["relay_runtime"] = "missing"
            raise InvalidProbeRecord("relay_runtime_missing_python3")
        else:
            raise InvalidProbeRecord("unknown_probe_record")

    def summary(self, fields: list[str]) -> None:
        if self.allowed:
            raise InvalidProbeRecord("duplicate_allowed_path")
        values: dict[str, Any] = {}
        for token in fields:
            key, sep, value = token.partition("=")
            if not sep or key not in _SUMMARY_KEYS or key in values:
                raise InvalidProbeRecord("invalid_allowed_path_field")
            values[key] = _summary_value(key, value)
        if not (_SUMMARY_KEYS - {"broker_request_id"}) <= values.keys():
            raise InvalidProbeRecord("incomplete_allowed_path")
        self.allowed = values

    def link(self, case: str, request: str) -> None:
        previous = self.requests.setdefault(case, _client_id(request))
        if previous != request:
            raise InvalidProbeRecord("inconsistent_probe_request_id")

    def result(self, fields: list[str]) -> None:
        if len(fields) not in {3, 4}:
            raise InvalidProbeRecord("malformed_probe_result")
        case, outcome, detail = fields[:3]
        if case not in _CASES or outcome not in _OUTCOMES:
            raise InvalidProbeRecord("invalid_probe_result")
        if case in self.observations:
            raise InvalidProbeRecord("duplicate_probe_result")
        if case in _PROXY_CASES and len(fields) == 4:
            self.link(case, fields[3])
        elif len(fields) == 4 and fields[3] != "-":
            raise InvalidProbeRecord("invalid_probe_request_id")
        if case == "allowed_public" and outcome == "ok":
            if case not in self.requests or not detail.startswith("http_"):
                raise InvalidProbeRecord("invalid_allowed_result")
            self.result_link = self.requests[case], _status(detail.removeprefix("http_"))
        if outcome == "denied" and (
            (case in _DENIAL_REASONS and (case not in self.requests or detail != _DENIAL_REASONS[case]))
            or (case == "direct_external" and detail not in _DIRECT_BLOCKS)
        ):
            raise InvalidProbeRecord("invalid_denial_result")
        self.observations[case] = outcome
        if case not in REQUIRED_CONTAINER_OBSERVATIONS:
            raise InvalidProbeRecord("probe_stage_failed")

    def event(self, fields: list[str]) -> None:
        if len(fields) != 5:
            raise InvalidProbeRecord("malformed_probe_event")
        case, code, outcome, detail, request = fields
        if case in _PROXY_CASES and code in _PROXY_EVENTS:
            self.link(case, request)
        elif not (request == "-" and (
            (case == "relay" and code in _RELAY_EVENTS)
            or (case == "direct_external" and code == "DIRECT_CONNECT_BLOCKED")
        )):
            raise InvalidProbeRecord("invalid_probe_event")
        if outcome not in {"ok", "fail"} or (case, code) in self.seen_events:
            raise InvalidProbeRecord("invalid_or_duplicate_event_outcome")
        self.seen_events.add((case, code))
        event = {"case": case, "code": code, "ok": outcome == "ok"}
        if event["ok"] and code in _REQUIRED_DETAILS and detail != _REQUIRED_DETAILS[code]:
            raise InvalidProbeRecord("invalid_transport_stage_detail")
        if code == wire.STAGE_HTTP_RESPONSE and event["ok"]:
            if not detail.startswith("status="):
                raise InvalidProbeRecord("invalid_transport_stage_detail")
            event["http_status"] = _status(detail.removeprefix("status="))
        # No detail or peer identifier is emitted. Cross-record IDs were checked above.
        self.events.append(event)
        if not event["ok"] and not (case in _DENIAL_REASONS and code == wire.STAGE_DESTINATION_POLICY):
            raise InvalidProbeRecord("probe_stage_failed")

    def evidence(self, diagnostics: list[str]) -> ProbeEvidence:
        if self.allowed and self.observations.get("allowed_public") == "ok":
            expected = self.allowed["request_id"], self.allowed["http_status"]
            if (expected != self.result_link or expected != self.http_link
                    or self.requests.get("allowed_public") != expected[0]):
                diagnostics.append("inconsistent_allowed_http")
        if self.http_link is not None and self.observations.get("allowed_public") != "ok":
            diagnostics.append("unexpected_http_record")
        return ProbeEvidence(self.observations, self.done, diagnostics, self.events, self.allowed)


def parse_probe_output(lines: list[str]) -> ProbeEvidence:
    records = _ProbeRecords()
    diagnostics: list[str] = []
    for line in lines:
        try:
            records.read(line)
        except InvalidProbeRecord as exc:
            diagnostics.append(str(exc))
    return records.evidence(diagnostics)


# Broker event codes and addresses that are meaningful to this specific probe.
_BROKER_CODES = {
    "CONNECT_RECEIVED", "DESTINATION_ALLOWED", "DESTINATION_DENIED", "DNS_RESOLVED",
    "DNS_REJECTED", "UPSTREAM_CONNECT_STARTED", "UPSTREAM_CONNECT_FAILED",
    "UPSTREAM_CONNECTED", "TUNNEL_ESTABLISHED", "TUNNEL_BYTES_TRANSFERRED",
    "TUNNEL_CLOSED", "TUNNEL_TIMEOUT", "TUNNEL_ERROR",
}
_PROBE_HOSTS = {"api.cursor.com", "evil.example", "10.0.0.1", "1.2.3.4", "169.254.169.254", "::1"}
_BROKER_REASONS = set(_DENIAL_REASONS.values()) | {
    "allowlisted_via_broker", "dns_no_usable_addresses", "dns_rebinding_or_private_resolution",
    "broker_crashed", "private_or_link_local_denied", "port_not_allowlisted", "peer_closed",
    "ok", "established", "deadline_exceeded", "byte_limit_exceeded",
}
_TRAFFIC = re.compile(
    r"bytes=([0-9]{1,20}) client_to_upstream=([0-9]{1,20}) upstream_to_client=([0-9]{1,20})"
)


def traffic_counts(detail: object) -> dict[str, int]:
    match = _TRAFFIC.fullmatch(detail) if isinstance(detail, str) else None
    if match is None:
        return {}
    total, sent, received = map(int, match.groups())
    if total > 2**64 - 1 or total != sent + received:
        return {}
    return {"bytes": total, "client_to_upstream": sent, "upstream_to_client": received}


def broker_metadata(row: object, *, linked_request: str | None = None) -> dict[str, Any]:
    """Project broker metadata. CONNECT authority and header values may be client input."""
    if not isinstance(row, dict):
        return {}
    code, host, reason = (row.get(key) for key in ("code", "host", "reason"))
    clean: dict[str, Any] = {}
    port = row.get("port")
    if isinstance(host, str) and host in _PROBE_HOSTS:
        clean["host"] = host
    if type(port) is int and 1 <= port <= 65535:
        clean["port"] = port
    for key in ("ok", "allowed"):
        if type(row.get(key)) is bool:
            clean[key] = row[key]
    if isinstance(code, str) and code in _BROKER_CODES:
        clean["code"] = code
    if isinstance(reason, str) and reason in _BROKER_REASONS:
        clean["reason"] = reason
    request_id = row.get("request_id")
    if wire.valid_broker_request_id(request_id):
        clean["request_id"] = request_id
    if code == "CONNECT_RECEIVED" and request_id == linked_request and linked_request:
        clean["client_request_id"] = "probe-allowed"
    if code == "TUNNEL_BYTES_TRANSFERRED":
        clean.update(traffic_counts(row.get("detail")))
    stats = {key: row.get(key) for key in ("bytes", "client_to_upstream", "upstream_to_client")}
    if all(type(value) is int and 0 <= value < 2**64 for value in stats.values()):
        if stats["bytes"] == stats["client_to_upstream"] + stats["upstream_to_client"]:
            clean.update(stats)
    return clean
