"""Trusted host-side egress broker for rootless Podman + --network=none (EOS-11/12.1).

Design (compatible with Podman 3.4.4):
- Container has no direct outbound route (`--network=none`).
- Host runs an allowlisted HTTP CONNECT proxy on a Unix domain socket.
- A tiny TCP→UDS relay inside the container (loopback only) exposes HTTP_PROXY.
- Destination validation, DNS pin, IP-literal deny and private-range deny
  happen in the trusted broker — never by HTTP_PROXY alone.

CONNECT handling owns an upstream TCP socket and performs bounded bidirectional
forwarding. A 200 Connection Established response is never sent unless the
upstream connection was actually established to a broker-validated address.

This module does not open real network connections during automated tests when
`connect_fn` / `open_upstream_fn` is injected as blocked.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import errno
import os
import re
from itertools import islice
import select
import socket
import tempfile
import threading
import time

from engineering_os.domain.models import new_id, utc_now
from engineering_os.infrastructure.network.policy.egress_enforcer import (
    DEFAULT_CURSOR_DESTINATIONS,
    is_ip_literal,
    is_private_or_link_local,
)
from engineering_os.infrastructure.evidence import ERROR, SYNTHETIC, UNAVAILABLE
from engineering_os.infrastructure.network.broker.broker_lifecycle import BrokerConnection, BrokerListener
from engineering_os.infrastructure.network.broker.broker_records import BrokerEvidenceBudget, BrokerRecords


_MAX_RESOLVED_ADDRESSES = 32
_CLIENT_REQUEST_ID = re.compile(r"req-[A-Za-z0-9-]{1,44}")
_MAX_EVIDENCE_STRING = 512


class _RequestTooLarge(ValueError):
    pass


# Broker lifecycle event codes (EOS-12.2).
EVT_CONNECT_RECEIVED = "CONNECT_RECEIVED"
EVT_DESTINATION_ALLOWED = "DESTINATION_ALLOWED"
EVT_DESTINATION_DENIED = "DESTINATION_DENIED"
EVT_DNS_RESOLVED = "DNS_RESOLVED"
EVT_DNS_REJECTED = "DNS_REJECTED"
EVT_UPSTREAM_CONNECT_STARTED = "UPSTREAM_CONNECT_STARTED"
EVT_UPSTREAM_CONNECT_FAILED = "UPSTREAM_CONNECT_FAILED"
EVT_UPSTREAM_CONNECTED = "UPSTREAM_CONNECTED"
EVT_TUNNEL_ESTABLISHED = "TUNNEL_ESTABLISHED"
EVT_TUNNEL_BYTES_TRANSFERRED = "TUNNEL_BYTES_TRANSFERRED"
EVT_TUNNEL_CLOSED = "TUNNEL_CLOSED"
EVT_TUNNEL_TIMEOUT = "TUNNEL_TIMEOUT"
EVT_TUNNEL_ERROR = "TUNNEL_ERROR"


def classify_connect_error(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "timeout"
    if not isinstance(exc, OSError):
        return f"error:{type(exc).__name__}"
    err = exc.errno
    mapping = {
        errno.ECONNREFUSED: "connection_refused",
        errno.ENETUNREACH: "network_unreachable",
        errno.EHOSTUNREACH: "host_unreachable",
        errno.ETIMEDOUT: "timeout",
        errno.ECONNRESET: "connection_reset",
    }
    if err in mapping:
        return mapping[err]
    return f"os_error:{err}"


class EgressBrokerError(RuntimeError):
    def __init__(self, message: str, *, code: str = "egress_broker_error") -> None:
        super().__init__(message)
        self.code = code


# open_upstream returns (socket|None, reason). Ownership of a non-None socket
# transfers to the broker for CONNECT tunneling.
OpenUpstreamFn = Callable[..., Tuple[Optional[socket.socket], str]]
# Legacy alias: callables returning (bool, str) are adapted at construction.
ConnectFn = OpenUpstreamFn
ResolveFn = Callable[[str], List[str]]


def default_resolve(host: str) -> List[str]:
    """Real DNS — not used in automated tests.

    Raises OSError subclasses with clear context on total failure.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise OSError(f"dns_lookup_failed:{exc}") from exc
    addrs: List[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise OSError("dns_no_usable_addresses")
    return addrs


def blocked_connect(
    host: str,
    port: int,
    timeout: float,
    resolved_addrs: Optional[List[str]] = None,
) -> Tuple[Optional[socket.socket], str]:
    """Offline/default connector — never opens sockets."""
    return None, "connect_disabled_in_offline_mode"


def live_open_upstream(
    host: str,
    port: int,
    timeout: float,
    resolved_addrs: Optional[List[str]] = None,
) -> Tuple[Optional[socket.socket], str]:
    """Open TCP to a broker-pinned address. Owner path only.

    Never performs a second DNS lookup. Requires non-empty resolved_addrs from
    the broker's validated resolve_fn result to prevent DNS rebinding races.
    """
    pinned = [a for a in (resolved_addrs or []) if a]
    if not pinned:
        return None, "no_pinned_addrs"
    last_err = "connect_failed"
    deadline = time.monotonic() + timeout
    for addr in pinned:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        family = "ipv6" if ":" in addr else "ipv4"
        try:
            sock = socket.create_connection((addr, int(port)), timeout=remaining)
            return sock, f"connected:{family}:{addr}"
        except OSError as exc:
            last_err = f"{family}:{classify_connect_error(exc)}:{addr}"
    return None, f"upstream_connect_failed:{last_err}"


def _adapt_connect_fn(fn: Callable[..., Any]) -> OpenUpstreamFn:
    """Accept legacy (bool, str) connectors and new socket-owning connectors."""

    def wrapper(
        host: str,
        port: int,
        timeout: float,
        resolved_addrs: Optional[List[str]] = None,
    ) -> Tuple[Optional[socket.socket], str]:
        try:
            result = fn(host, port, timeout, resolved_addrs)
        except TypeError:
            result = fn(host, port, timeout)
        if (
            isinstance(result, tuple)
            and len(result) == 2
            and isinstance(result[0], bool)
        ):
            ok, reason = result
            return (None, reason) if not ok else (None, "legacy_bool_connect_unsupported")
        return result  # type: ignore[return-value]

    return wrapper


def forward_bidirectional(
    left: socket.socket,
    right: socket.socket,
    *,
    deadline_seconds: float,
    max_bytes: int,
    chunk_size: int = 65536,
    cancelled: Optional[Callable[[], bool]] = None,
    close_sockets: bool = True,
) -> Dict[str, Any]:
    """Bounded bidirectional byte relay until EOF, cancel, deadline or limit."""
    left.setblocking(False)
    right.setblocking(False)
    directions = (
        ("client_to_upstream", left, right),
        ("upstream_to_client", right, left),
    )
    directional_bytes = dict.fromkeys((name for name, _, _ in directions), 0)
    transferred = 0
    started = time.monotonic()
    reason = "ok"
    try:
        while reason == "ok":
            if cancelled is not None and cancelled():
                reason = "broker_stopped"
                break
            remaining = deadline_seconds - (time.monotonic() - started)
            if remaining <= 0:
                reason = "deadline_exceeded"
                break
            if transferred >= max_bytes:
                reason = "byte_limit_exceeded"
                break
            readable, _, exceptional = select.select(
                [left, right], [], [left, right], min(0.05, remaining)
            )
            if exceptional:
                reason = "socket_exception"
                break
            if not readable:
                continue
            for direction, src, dst in directions:
                if src not in readable:
                    continue
                if transferred >= max_bytes:
                    reason = "byte_limit_exceeded"
                    break
                try:
                    data = src.recv(min(chunk_size, max_bytes - transferred))
                except BlockingIOError:
                    continue
                except OSError:
                    reason = "recv_error"
                    break
                if not data:
                    reason = "peer_closed"
                    break
                try:
                    dst.sendall(data)
                except OSError:
                    reason = "send_error"
                    break
                transferred += len(data)
                directional_bytes[direction] += len(data)
    finally:
        for sock in (left, right) if close_sockets else ():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
    return {
        "bytes": transferred,
        **directional_bytes,
        "reason": reason,
        "elapsed_seconds": round(time.monotonic() - started, 4),
    }


@dataclass
class BrokerDecision:
    allowed: bool
    host: str
    port: int
    reason: str
    resolved_addrs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "host": self.host,
            "port": self.port,
            "reason": self.reason,
            "resolved_addrs": list(self.resolved_addrs),
        }


class TrustedEgressBroker:
    """Allowlist HTTP CONNECT proxy policy engine + optional UDS server."""

    policy_id = "uds-broker-network-none"

    def __init__(
        self,
        *,
        allowed_destinations: Optional[Set[str]] = None,
        allowed_ports: Optional[Set[int]] = None,
        resolve_fn: Optional[ResolveFn] = None,
        connect_fn: Optional[Callable[..., Any]] = None,
        open_upstream_fn: Optional[OpenUpstreamFn] = None,
        connect_timeout_seconds: float = 10.0,
        tunnel_deadline_seconds: float = 30.0,
        max_tunnel_bytes: int = 4 * 1024 * 1024,
        max_connections: int = 32,
        socket_path: Optional[str] = None,
        max_request_bytes: int = 64 * 1024,
        header_timeout_seconds: float = 3.0,
        shutdown_seconds: float = 2.0,
        evidence_budget: BrokerEvidenceBudget = BrokerEvidenceBudget(),
    ) -> None:
        self.allowed = {
            d.lower() for d in (allowed_destinations or DEFAULT_CURSOR_DESTINATIONS)
        }
        self.allowed_ports = set(allowed_ports or {443, 80})
        self.resolve_fn = resolve_fn  # None => do not resolve in evaluate-only path
        raw = open_upstream_fn or connect_fn or blocked_connect
        self.connect_fn = _adapt_connect_fn(raw)
        self.open_upstream_fn = self.connect_fn
        self.connect_timeout_seconds = connect_timeout_seconds
        self.tunnel_deadline_seconds = tunnel_deadline_seconds
        self.max_tunnel_bytes = max_tunnel_bytes
        self.max_connections = max_connections
        self.socket_path = socket_path
        self.max_request_bytes = max_request_bytes
        self.header_timeout_seconds = header_timeout_seconds
        self._records = BrokerRecords(evidence_budget)
        self._lock = threading.RLock()
        self._lifecycle = BrokerListener(
            capacity=max_connections,
            handler_seconds=header_timeout_seconds + connect_timeout_seconds + tunnel_deadline_seconds,
            shutdown_seconds=shutdown_seconds,
        )

    @property
    def _crashed(self) -> bool:
        return self._lifecycle.cancelled.is_set()

    def readiness(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "status": "READY" if not self._crashed else "BLOCKED",
            "mode": "network_none_uds_broker",
            "enforcement": "broker_destination_allowlist",
            "evidence_class": SYNTHETIC if not self._crashed else ERROR,
            "host_network": False,
            "container_network": "none",
            "direct_outbound_from_container": False,
            "http_proxy_insufficient_alone": True,
            "pasta_not_required": True,
            "allowed_destinations": sorted(self.allowed),
            "allowed_ports": sorted(self.allowed_ports),
            "socket_path_configured": bool(self.socket_path),
            "socket_listening": self._lifecycle.listening,
            "max_connections": self.max_connections,
            "connect_timeout_seconds": self.connect_timeout_seconds,
            "tunnel_deadline_seconds": self.tunnel_deadline_seconds,
            "max_tunnel_bytes": self.max_tunnel_bytes,
            "ip_literal_bypass_denied": True,
            "private_host_interface_denied": True,
            "dns_controlled_by_broker": True,
            "connect_200_requires_upstream": True,
            "crashed": self._crashed,
            "note": (
                "Container must use --network=none and reach the host only via "
                "the mounted UDS relay; HTTPS_PROXY alone is not isolation."
            ),
        }

    def evaluate_destination(self, host: str, port: int = 443) -> BrokerDecision:
        if len(host) > 253:
            self._overflow("broker_request_field_limit")
            return BrokerDecision(False, "", port, "broker_request_field_limit")
        raw = host.lower().strip()
        if raw.startswith("[") and "]" in raw:
            host_l = raw[1 : raw.index("]")]
        else:
            host_l = raw
            if "://" in host_l:
                host_l = host_l.split("://", 1)[1]
            host_l = host_l.split("@")[-1].split("/")[0]
            # Strip :port only for hostname / IPv4 forms — never mutilate IPv6.
            if not is_ip_literal(host_l) and host_l.count(":") == 1:
                host_l = host_l.rsplit(":", 1)[0]

        if self._crashed:
            decision = BrokerDecision(False, host_l, port, "broker_crashed")
        elif is_ip_literal(host_l):
            decision = BrokerDecision(False, host_l, port, "ip_literal_bypass_denied")
        elif is_private_or_link_local(host_l):
            decision = BrokerDecision(False, host_l, port, "private_or_link_local_denied")
        elif port not in self.allowed_ports:
            decision = BrokerDecision(False, host_l, port, "port_not_allowlisted")
        elif host_l not in self.allowed:
            decision = BrokerDecision(False, host_l, port, "destination_not_allowlisted")
        else:
            resolved: List[str] = []
            if self.resolve_fn is not None:
                try:
                    resolved = list(islice(self.resolve_fn(host_l), _MAX_RESOLVED_ADDRESSES + 1))
                    if (len(resolved) > _MAX_RESOLVED_ADDRESSES
                            or any(not isinstance(addr, str) or len(addr) > 45 or not is_ip_literal(addr)
                                   for addr in resolved)):
                        self._overflow("broker_resolution_limit")
                        return BrokerDecision(False, host_l, port, "broker_resolution_limit")
                except Exception:  # noqa: BLE001
                    decision = BrokerDecision(False, host_l, port, "dns_failed")
                    self._observe(decision)
                    return decision
                if not resolved:
                    decision = BrokerDecision(
                        False, host_l, port, "dns_no_usable_addresses", resolved
                    )
                    self._observe(decision)
                    return decision
                for addr in resolved:
                    if is_private_or_link_local(addr) or addr in {
                        "0.0.0.0",
                        "::",
                        "::1",
                    }:
                        decision = BrokerDecision(
                            False,
                            host_l,
                            port,
                            "dns_rebinding_or_private_resolution",
                            resolved,
                        )
                        self._observe(decision)
                        return decision
            decision = BrokerDecision(
                True, host_l, port, "allowlisted_via_broker", resolved
            )
        self._observe(decision)
        if decision.allowed and self._crashed:
            return BrokerDecision(False, host_l, port, "broker_crashed")
        return decision

    def _overflow(self, reason: str) -> None:
        with self._lock:
            self._records.overflow = self._records.overflow or reason
            self._lifecycle.cancelled.set()

    def _record(self, collection: str, row: Dict[str, Any]) -> None:
        with self._lock:
            if not self._records.append(collection, row):
                self._lifecycle.cancelled.set()

    def _observe(self, decision: BrokerDecision) -> None:
        self._record("observations", {**decision.to_dict(), "observed_at": utc_now()})

    def emit_event(
        self,
        code: str,
        *,
        request_id: str,
        host: str = "",
        port: int = 0,
        ok: bool = True,
        detail: str = "",
    ) -> None:
        if any(len(value) > _MAX_EVIDENCE_STRING for value in (code, request_id, host, detail)):
            self._overflow("broker_request_field_limit")
            return
        self._record("tunnel_events", {
            "code": code, "request_id": request_id, "host": host, "port": port,
            "ok": ok, "detail": detail, "observed_at": utc_now(),
        })

    def _snapshot(self, collection: str) -> List[Dict[str, Any]]:
        with self._lock:
            return deepcopy(self._records.rows[collection])

    def observations(self) -> List[Dict[str, Any]]:
        return self._snapshot("observations")

    def tunnel_stats(self) -> List[Dict[str, Any]]:
        return self._snapshot("tunnel_stats")

    def tunnel_events(self) -> List[Dict[str, Any]]:
        return self._snapshot("tunnel_events")

    def evidence_status(self) -> Dict[str, Any]:
        submissions, submission_overflow = self._lifecycle.admission_status()
        with self._lock:
            reason = self._records.overflow or ("broker_submission_limit" if submission_overflow else None)
            return {
                "evidence_overflow": reason is not None,
                "overflow_reason": reason,
                "admission_count": submissions,
                "evidence_bytes": self._records.bytes,
                **{f"{name}_count": len(rows) for name, rows in self._records.rows.items()},
            }

    def mark_crashed(self) -> None:
        self._lifecycle.cancelled.set()
        self._lifecycle.interrupt_sockets()

    def probe_plan(self) -> Dict[str, Any]:
        """Offline dry-run plan of Owner network verification cases."""
        cases = [
            ("api.cursor.com", 443, True, "allowed_destination"),
            ("evil.example", 443, False, "unapproved_public"),
            ("1.2.3.4", 443, False, "direct_ip"),
            ("10.0.0.1", 443, False, "private_network"),
            ("127.0.0.1", 443, False, "loopback_host"),
            ("169.254.169.254", 80, False, "metadata_link_local"),
            ("::1", 443, False, "ipv6_loopback"),
        ]
        results = []
        for host, port, expect_allow, label in cases:
            d = self.evaluate_destination(host, port)
            results.append(
                {
                    "case": label,
                    "host": host,
                    "port": port,
                    "expected_allowed": expect_allow,
                    "decision": d.to_dict(),
                    "ok": d.allowed == expect_allow,
                    "layer": "policy",
                }
            )
        rebind = TrustedEgressBroker(
            allowed_destinations={"api.cursor.com"},
            resolve_fn=lambda h: ["10.0.0.5"],
            connect_fn=blocked_connect,
        )
        rebind_decision = rebind.evaluate_destination("api.cursor.com", 443)
        results.append(
            {
                "case": "dns_rebinding_private",
                "host": "api.cursor.com",
                "port": 443,
                "expected_allowed": False,
                "decision": rebind_decision.to_dict(),
                "ok": not rebind_decision.allowed,
                "layer": "policy",
            }
        )
        crashed = TrustedEgressBroker(
            allowed_destinations={"api.cursor.com"}, connect_fn=blocked_connect
        )
        crashed.mark_crashed()
        crash_decision = crashed.evaluate_destination("api.cursor.com", 443)
        results.append(
            {
                "case": "broker_interruption_fail_closed",
                "host": "api.cursor.com",
                "port": 443,
                "expected_allowed": False,
                "decision": crash_decision.to_dict(),
                "ok": not crash_decision.allowed,
                "layer": "policy",
            }
        )
        return {
            "action": "dry_run",
            "policy_id": self.policy_id,
            "cases": results,
            "all_ok": all(r["ok"] for r in results),
            "enforcement": "broker_destination_allowlist",
            "container_network": "none",
            "executed": False,
            "live_cursor_acp": False,
            "verification_level": "POLICY_VALIDATED" if all(r["ok"] for r in results) else "FAILED",
            "note": "Owner-gated runtime probe required for real container verification",
        }

    def start_unix_server(self, socket_path: Optional[str] = None) -> str:
        """Start UDS HTTP CONNECT proxy server. Owner-operated; not used in CI tests."""
        path = socket_path or self.socket_path
        if not path:
            base = Path(tempfile.mkdtemp(prefix="eos-egress-"))
            path = str(base / "broker.sock")
        self.socket_path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lifecycle.start(path, self._serve_client)
        return path

    def stop(self, *, remove_artifacts: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
        return self._lifecycle.stop(remove_artifacts=remove_artifacts)

    def _read_headers(self, conn: BrokerConnection) -> Optional[list[bytes]]:
        deadline = min(conn.deadline, time.monotonic() + self.header_timeout_seconds)
        data = bytearray()
        while not self._crashed:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if len(data) >= self.max_request_bytes:
                raise _RequestTooLarge
            conn.client.settimeout(remaining)
            # Leave following tunnel bytes in the socket rather than buffering them.
            byte = conn.client.recv(1)
            if not byte:
                return None
            data.extend(byte)
            if data.endswith(b"\r\n\r\n") or data.endswith(b"\n\n"):
                return bytes(data).splitlines()
        return None

    def _handle_client(self, client_sock: socket.socket) -> None:
        """In-process socket-pair entry used by transport tests."""
        deadline = time.monotonic() + self.header_timeout_seconds + self.connect_timeout_seconds + self.tunnel_deadline_seconds
        conn = BrokerConnection(client_sock, deadline)
        self._lifecycle._work(conn, self._serve_client)

    def _serve_client(self, conn: BrokerConnection) -> None:
        client_sock = conn.client
        request_id = new_id("breq")
        client_req_id = ""

        def reply(payload: bytes) -> None:
            if not self._crashed:
                client_sock.settimeout(max(0.001, min(0.25, conn.deadline - time.monotonic())))
                client_sock.sendall(payload)

        try:
            headers = self._read_headers(conn)
            if not headers:
                return
            parts = headers[0].decode("ascii").split()
            if len(parts) != 3 or parts[2] not in {"HTTP/1.0", "HTTP/1.1"}:
                reply(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            method, target, _ = parts
            for header in headers[1:]:
                name, sep, value = header.partition(b":")
                if sep and name.lower() == b"x-eos-request-id":
                    value = value.strip()
                    if len(value) > 48:
                        raise _RequestTooLarge
                    if client_req_id or not _CLIENT_REQUEST_ID.fullmatch(value.decode("ascii")):
                        reply(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                        return
                    client_req_id = value.decode("ascii")

            if method != "CONNECT":
                reply(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n\r\n")
                return

            authority = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9.-]+)):([0-9]{1,5})", target)
            if not authority:
                reply(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            host = authority[1] or authority[2]
            if len(host) > 253:
                raise _RequestTooLarge
            port = int(authority[3])
            if not 1 <= port <= 65535:
                reply(b"HTTP/1.1 400 Bad Port\r\n\r\n")
                return

            self.emit_event(
                EVT_CONNECT_RECEIVED,
                request_id=request_id,
                host=host,
                port=port,
                detail=f"client_req_id={client_req_id or '-'}",
            )

            if self._crashed:
                return
            decision = self.evaluate_destination(host, port)
            if decision.reason.startswith("dns_"):
                self.emit_event(
                    EVT_DNS_REJECTED,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    ok=False,
                    detail=decision.reason,
                )

            if not decision.allowed:
                self.emit_event(
                    EVT_DESTINATION_DENIED,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    ok=False,
                    detail=decision.reason,
                )
                reply(
                    (
                        f"HTTP/1.1 403 Forbidden\r\n"
                        f"X-EOS-Deny: {decision.reason}\r\n"
                        f"X-EOS-Request-Id: {request_id}\r\n"
                        f"\r\n"
                    ).encode("utf-8")
                )
                return

            self.emit_event(
                EVT_DESTINATION_ALLOWED,
                request_id=request_id,
                host=decision.host,
                port=decision.port,
                detail=decision.reason,
            )
            if decision.resolved_addrs:
                self.emit_event(
                    EVT_DNS_RESOLVED,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    detail=f"addrs={len(decision.resolved_addrs)}",
                )
            self.emit_event(
                EVT_UPSTREAM_CONNECT_STARTED,
                request_id=request_id,
                host=decision.host,
                port=decision.port,
                detail=f"pinned={len(decision.resolved_addrs)}",
            )
            if self._crashed:
                return
            if time.monotonic() >= conn.deadline:
                self._lifecycle.fail("broker_handler_timeout")
                return
            try:
                upstream, _ = self.open_upstream_fn(
                    decision.host, decision.port,
                    min(self.connect_timeout_seconds, conn.deadline - time.monotonic()),
                    decision.resolved_addrs,
                )
            except Exception:
                upstream = None
            if upstream is not None and not self._lifecycle.own_upstream(conn, upstream):
                return
            if upstream is None:
                self.emit_event(
                    EVT_UPSTREAM_CONNECT_FAILED,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    ok=False,
                    detail="upstream_connect_failed",
                )
                reply(
                    (
                        f"HTTP/1.1 502 Bad Gateway\r\n"
                        "X-EOS-Deny: upstream_connect_failed\r\n"
                        f"X-EOS-Request-Id: {request_id}\r\n"
                        f"\r\n"
                    ).encode("utf-8")
                )
                return

            self.emit_event(
                EVT_UPSTREAM_CONNECTED,
                request_id=request_id,
                host=decision.host,
                port=decision.port,
                detail="upstream_connected",
            )
            # Never advertise CONNECT success without a live upstream socket.
            reply(
                (
                    f"HTTP/1.1 200 Connection Established\r\n"
                    f"X-EOS-Request-Id: {request_id}\r\n"
                    f"\r\n"
                ).encode("utf-8")
            )
            self.emit_event(
                EVT_TUNNEL_ESTABLISHED,
                request_id=request_id,
                host=decision.host,
                port=decision.port,
            )
            if self._crashed:
                return

            stats = forward_bidirectional(
                client_sock,
                upstream,
                deadline_seconds=min(self.tunnel_deadline_seconds, conn.deadline - time.monotonic()),
                max_bytes=self.max_tunnel_bytes,
                cancelled=self._lifecycle.cancelled.is_set,
                close_sockets=False,
            )
            close_code = EVT_TUNNEL_CLOSED
            if stats.get("reason") == "deadline_exceeded":
                close_code = EVT_TUNNEL_TIMEOUT
            elif stats.get("reason") not in {"ok", "peer_closed"}:
                close_code = EVT_TUNNEL_ERROR
            with self._lock:
                self.emit_event(
                    EVT_TUNNEL_BYTES_TRANSFERRED,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    detail=(
                        f"bytes={stats['bytes']} "
                        f"client_to_upstream={stats['client_to_upstream']} "
                        f"upstream_to_client={stats['upstream_to_client']}"
                    ),
                )
                self.emit_event(
                    close_code,
                    request_id=request_id,
                    host=decision.host,
                    port=decision.port,
                    ok=close_code == EVT_TUNNEL_CLOSED,
                    detail=str(stats.get("reason")),
                )
                self._record("tunnel_stats", {
                    "request_id": request_id, "host": decision.host, "port": decision.port,
                    **stats, "closed_at": utc_now(),
                })
        except _RequestTooLarge:
            self._overflow("broker_request_byte_limit")
        except UnicodeError:
            reply(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        except TimeoutError:
            if not self._crashed:
                self._lifecycle.fail("broker_handler_timeout")
        except OSError:
            # A peer may disconnect while reading or writing; no completion is recorded.
            return


def write_tcp_uds_relay_script(path: Path) -> Path:
    """Write TCP→UDS relay used inside --network=none containers.

    Requires python3 in the selected image. Emits EOS_RELAY_READY on stdout
    after binding and verifying UDS reachability.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    script = '''#!/usr/bin/env python3
"""EOS TCP→UDS relay: listen on 127.0.0.1:PORT, forward to UDS broker."""
from __future__ import annotations
import os, socket, select, sys, threading

UDS = os.environ.get("EOS_EGRESS_UDS", "/runtime/egress/broker.sock")
PORT = int(os.environ.get("EOS_EGRESS_RELAY_PORT", "18080"))

def pipe(a, b):
    try:
        while True:
            r, _, _ = select.select([a], [], [], 60)
            if not r:
                break
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except Exception:
        pass
    finally:
        try: a.close()
        except Exception: pass
        try: b.close()
        except Exception: pass

def handle(client):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(UDS)
    except OSError as exc:
        try: client.close()
        except Exception: pass
        try: upstream.close()
        except Exception: pass
        print(f"EOS_RELAY_UDS_ERROR {exc}", flush=True)
        return
    t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
    t1.start(); t2.start(); t1.join(); t2.join()

def main():
    # Fail closed if broker UDS is not reachable before advertising readiness.
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(UDS)
        probe.close()
    except OSError as exc:
        print(f"EOS_RELAY_UDS_UNAVAILABLE {exc}", flush=True)
        raise SystemExit(2)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(32)
    print(f"EOS_RELAY_READY {PORT}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
'''
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def cursor_proxy_compatibility() -> Dict[str, Any]:
    """Deterministic diagnostics: do not assume HTTPS_PROXY covers all Cursor traffic."""
    return {
        "status": "NOT_TESTED",
        "evidence_class": UNAVAILABLE,
        "documented_auth": "CURSOR_API_KEY / --api-key",
        "documented_acp": "agent acp over stdio",
        "proxy_env_candidates": ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY"],
        "websocket_proxy_guaranteed": False,
        "assumption_forbidden": True,
        "live_blocked_until_owner_probe": True,
        "note": (
            "Cursor CLI may open HTTPS and WebSocket connections. "
            "Proxy env coverage is NOT assumed complete. Owner must run "
            "`eos network probe` with an uncredentialed disposable workload "
            "before live Cursor. If Cursor bypasses the broker, keep live BLOCKED."
        ),
        "fail_closed_on_bypass": True,
        "unrestricted_network_fallback_forbidden": True,
    }


def broker_podman_args(
    *,
    socket_host_path: str,
    relay_host_path: str,
    relay_port: int = 18080,
    container_uid: Optional[int] = None,
    container_gid: Optional[int] = None,
) -> Dict[str, Any]:
    """Argv fragments for Cursor/network-probe launches using network=none + UDS."""
    uid = os.getuid() if container_uid is None else container_uid
    gid = os.getgid() if container_gid is None else container_gid
    return {
        "network_args": ["--network", "none"],
        "user_args": ["--userns=keep-id", "--user", f"{uid}:{gid}"],
        "mounts": [
            f"type=bind,src={socket_host_path},dst=/runtime/egress/broker.sock",
            f"type=bind,src={relay_host_path},dst=/runtime/egress/relay.py,ro",
        ],
        "env": {
            "EOS_EGRESS_UDS": "/runtime/egress/broker.sock",
            "EOS_EGRESS_RELAY_PORT": str(relay_port),
            "HTTP_PROXY": f"http://127.0.0.1:{relay_port}",
            "HTTPS_PROXY": f"http://127.0.0.1:{relay_port}",
            "ALL_PROXY": f"http://127.0.0.1:{relay_port}",
            "NO_PROXY": "",
        },
        "controls": {
            "network_none": True,
            "host_network": False,
            "direct_outbound": False,
            "broker_enforced": True,
            "http_proxy_alone_insufficient": True,
            "socket_mode": "0600",
            "container_identity": f"{uid}:{gid}",
            "world_writable_socket_forbidden": True,
        },
        "prerequisites": {
            "image_must_provide": ["python3", "wget_or_busybox_wget"],
            "loopback_required_under_network_none": True,
            "relay_runtime": "python3",
        },
    }
