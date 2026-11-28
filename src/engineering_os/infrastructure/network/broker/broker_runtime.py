"""Per-execution TrustedEgressBroker lifecycle for Owner-operated probes (EOS-12/12.1).

Completes EOS-11 with startup/shutdown, UDS permissions, quotas, CONNECT
tunnel ownership and fail-closed cleanup. Real outbound sockets only when
`connect_fn` / `open_upstream_fn` is the live connector and Owner gates are
asserted upstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set
import math
import os
import re
import stat
import tempfile
import threading

from engineering_os.domain.models import new_id, utc_now
from engineering_os.infrastructure.network.broker.egress_broker import (
    ConnectFn,
    OpenUpstreamFn,
    ResolveFn,
    TrustedEgressBroker,
    blocked_connect,
    live_open_upstream,
    write_tcp_uds_relay_script,
)
from engineering_os.infrastructure.network.broker.broker_records import BrokerEvidenceBudget
from engineering_os.infrastructure.network.policy.egress_enforcer import DEFAULT_CURSOR_DESTINATIONS
from engineering_os.infrastructure.evidence import ERROR, SYNTHETIC, UNAVAILABLE


def live_connect(
    host: str,
    port: int,
    timeout: float,
    resolved_addrs: Optional[List[str]] = None,
) -> tuple:
    """Compatibility wrapper — prefer live_open_upstream (connection-owning)."""
    return live_open_upstream(host, port, timeout, resolved_addrs)


@dataclass
class BrokerInstance:
    broker_id: str
    execution_id: str
    socket_path: str
    relay_path: str
    work_dir: str
    started_at: str
    stopped_at: Optional[str] = None
    cleanup_verified: bool = False
    observation_count: int = 0
    stop_lock: Any = field(default_factory=threading.Lock, repr=False)
    stop_result: Optional[Dict[str, Any]] = field(default=None, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "broker_id": self.broker_id,
            "execution_id": self.execution_id,
            "socket_path": self.socket_path,
            "relay_path": self.relay_path,
            "work_dir": self.work_dir,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "cleanup_verified": self.cleanup_verified,
            "observation_count": self.observation_count,
        }


class BrokerRuntime:
    """Manages one broker per execution with restricted UDS permissions."""

    def __init__(
        self,
        *,
        connect_fn: Optional[Callable[..., Any]] = None,
        open_upstream_fn: Optional[OpenUpstreamFn] = None,
        resolve_fn: Optional[ResolveFn] = None,
        allowed_destinations: Optional[Set[str]] = None,
        max_connections: int = 16,
        connect_timeout_seconds: float = 10.0,
        tunnel_deadline_seconds: float = 30.0,
        max_tunnel_bytes: int = 4 * 1024 * 1024,
        max_request_bytes: int = 64 * 1024,
        root: Optional[Path] = None,
        evidence_budget: BrokerEvidenceBudget = BrokerEvidenceBudget(),
        header_timeout_seconds: float = 3.0,
        shutdown_seconds: float = 2.0,
    ) -> None:
        self.connect_fn = open_upstream_fn or connect_fn or blocked_connect
        self.resolve_fn = resolve_fn
        self.allowed = set(allowed_destinations or DEFAULT_CURSOR_DESTINATIONS)
        self.max_connections = max_connections
        self.connect_timeout_seconds = connect_timeout_seconds
        self.tunnel_deadline_seconds = tunnel_deadline_seconds
        self.max_tunnel_bytes = max_tunnel_bytes
        self.max_request_bytes = max_request_bytes
        self.evidence_budget = evidence_budget
        self.header_timeout_seconds = header_timeout_seconds
        self.shutdown_seconds = shutdown_seconds
        self.root = Path(root or (Path(tempfile.gettempdir()) / "eos-egress-brokers")).absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._active: Dict[str, TrustedEgressBroker] = {}
        self._instances: Dict[str, BrokerInstance] = {}
        self._lock = threading.RLock()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "policy_id": "uds-broker-network-none",
                "active_brokers": len(self._active),
                "instances": [i.to_dict() for i in self._instances.values()],
                "max_connections": self.max_connections,
                "max_request_bytes": self.max_request_bytes,
                "connect_timeout_seconds": self.connect_timeout_seconds,
                "tunnel_deadline_seconds": self.tunnel_deadline_seconds,
                "unrestricted_tcp_forwarder": False,
                "host_network_fallback": False,
                "podman_socket_mounted": False,
                "live_connect_enabled": self.connect_fn is not blocked_connect,
                "evidence_class": SYNTHETIC,
            }

    def start(self, *, execution_id: str) -> BrokerInstance:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", execution_id):
            raise RuntimeError("broker_execution_identity_invalid")
        with self._lock:
            if execution_id in self._instances:
                raise RuntimeError("broker_already_active_for_execution")
            broker_id = new_id("broker")
            work = self.root / execution_id
            if not self._owned_directory(self.root):
                raise RuntimeError("broker_root_untrusted")
            work.mkdir(mode=0o700, exist_ok=True)
            if not self._owned_directory(work):
                raise RuntimeError("broker_work_directory_untrusted")
            # A prior supervisor may still own artifacts. Do not unlink or overwrite them.
            with os.scandir(work) as entries:
                if next(entries, None) is not None:
                    raise RuntimeError("broker_work_directory_not_empty")
            os.chmod(work, 0o700)
            sock = work / "broker.sock"
            relay = write_tcp_uds_relay_script(work / "relay.py")
            broker = TrustedEgressBroker(
                allowed_destinations=self.allowed,
                resolve_fn=self.resolve_fn,
                connect_fn=self.connect_fn,
                connect_timeout_seconds=self.connect_timeout_seconds,
                tunnel_deadline_seconds=self.tunnel_deadline_seconds,
                max_tunnel_bytes=self.max_tunnel_bytes,
                max_connections=self.max_connections,
                max_request_bytes=self.max_request_bytes,
                header_timeout_seconds=self.header_timeout_seconds,
                shutdown_seconds=self.shutdown_seconds,
                evidence_budget=self.evidence_budget,
                socket_path=str(sock),
            )
            try:
                path = broker.start_unix_server(str(sock))
            except Exception:
                relay.unlink(missing_ok=True)
                work.rmdir()
                raise
            instance = BrokerInstance(
                broker_id=broker_id,
                execution_id=execution_id,
                socket_path=path,
                relay_path=str(relay),
                work_dir=str(work),
                started_at=utc_now(),
            )
            self._active[execution_id] = broker
            self._instances[execution_id] = instance
            return instance

    def get(self, execution_id: str) -> Optional[TrustedEgressBroker]:
        return self._active.get(execution_id)

    def instance(self, execution_id: str) -> Optional[BrokerInstance]:
        return self._instances.get(execution_id)

    @staticmethod
    def _owned_directory(path: Path) -> bool:
        info = path.lstat()
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022
            and path.resolve(strict=True) == path
        )

    def matches_mount_sources(self, execution_id: str, socket_path: str, relay_path: str) -> bool:
        """Accept only the active broker's exact, host-created mount sources."""
        with self._lock:
            instance = self._instances.get(execution_id)
            if instance is None or execution_id not in self._active or self._active[execution_id]._crashed:
                return False
            if (socket_path, relay_path) != (instance.socket_path, instance.relay_path):
                return False
            if any(char in socket_path or char in relay_path for char in ",\n\r\x00"):
                return False
            socket_file, relay_file = Path(socket_path), Path(relay_path)
            try:
                return (
                    self._owned_directory(self.root)
                    and self._owned_directory(Path(instance.work_dir))
                    and socket_file.resolve(strict=True) == socket_file
                    and relay_file.resolve(strict=True) == relay_file
                    and socket_file.is_socket()
                    and relay_file.is_file()
                )
            except (OSError, RuntimeError):
                return False

    def stop(self, execution_id: str, *, include_probe_evidence: bool = False) -> Dict[str, Any]:
        with self._lock:
            instance = self._instances.get(execution_id)
        if instance is None:
            return broker_cleanup_public({"shutdown_error": "broker_not_active"})
        with instance.stop_lock:
            with self._lock:
                broker = self._active.get(execution_id)
            if broker is None:
                return dict(instance.stop_result or {})
            try:
                lifecycle = broker.stop(remove_artifacts=lambda: self._remove_artifacts(instance))
            except Exception:
                lifecycle = {"shutdown_requested": True, "shutdown_error": "broker_shutdown_failed"}
            lifecycle.update(broker.evidence_status())
            lifecycle["cleanup_verified"] = True
            result = broker_cleanup_public(lifecycle)
            with self._lock:
                instance.observation_count = result["observations_count"] or 0
                instance.cleanup_verified = result["cleanup_verified"]
                if lifecycle.get("artifacts_removed") is True:
                    instance.stopped_at = utc_now()
                    instance.stop_result = dict(result)
                    self._active.pop(execution_id, None)
            if include_probe_evidence:
                result.update(
                    observations=broker.observations(), tunnel_stats=broker.tunnel_stats(),
                    tunnel_events=broker.tunnel_events(),
                )
            return result

    @staticmethod
    def _remove_artifacts(instance: BrokerInstance) -> bool:
        work = Path(instance.work_dir)
        try:
            if not BrokerRuntime._owned_directory(work):
                return False
            for name in ("relay.py", "run.py", "transport.py"):
                (work / name).unlink(missing_ok=True)
            work.rmdir()
            return True
        except OSError:
            return False

    def interrupt(self, execution_id: str) -> Dict[str, Any]:
        """Fail-closed interrupt without full cleanup (probe case)."""
        broker = self._active.get(execution_id)
        if not broker:
            return {"interrupted": False, "reason": "not_active"}
        broker.mark_crashed()
        return {
            "interrupted": True,
            "fail_closed": True,
            "evaluate_api_cursor": {
                "allowed": False, "host": "api.cursor.com", "port": 443, "reason": "broker_crashed",
            },
        }


_CLEANUP_CHECKS = (
    "shutdown_requested", "listener_stopped", "handlers_quiescent", "owned_sockets_closed",
    "socket_removed", "artifacts_removed",
    "listener_stopped_within_deadline", "handlers_completed_within_deadline",
)
_SHUTDOWN_ERRORS = {
    "broker_not_active", "broker_handler_start_failed", "broker_handler_timeout",
    "broker_handler_failed", "broker_listener_failed", "broker_socket_close_failed",
    "broker_socket_remove_failed", "broker_shutdown_timeout", "broker_shutdown_failed",
    "broker_artifact_cleanup_failed",
}
_OVERFLOW_REASONS = {
    "broker_evidence_count_limit", "broker_evidence_byte_limit", "broker_request_field_limit",
    "broker_request_byte_limit", "broker_resolution_limit", "broker_submission_limit",
}


def _valid_shutdown_deadline(value: object) -> bool:
    return type(value) is float and math.isfinite(value) and value >= 0


def broker_cleanup_verified(data: Dict[str, Any]) -> bool:
    active = data.get("active_handlers")
    return (
        data.get("cleanup_verified") is True
        and ("stopped" not in data or data["stopped"] is True)
        and all(data.get(key) is True for key in _CLEANUP_CHECKS)
        and _valid_shutdown_deadline(data.get("shutdown_deadline"))
        and data.get("deadline_exceeded") is False
        and data.get("shutdown_timeout_latched") is False
        and type(active) is int and active == 0
        and data.get("shutdown_error") is None
        and not data.get("error")
    )


def broker_evidence_complete(data: Dict[str, Any]) -> bool:
    return data.get("evidence_overflow") is False and data.get("overflow_reason") is None


def broker_cleanup_public(data: Dict[str, Any]) -> Dict[str, Any]:
    """Use allowlisted lifecycle fields as the only public shutdown boundary."""
    verified = broker_cleanup_verified(data)
    overflow = not broker_evidence_complete(data)
    result = {key: data.get(key) is True for key in _CLEANUP_CHECKS}
    for key in ("active_handlers", "observations_count", "tunnel_stats_count",
                "tunnel_events_count", "evidence_bytes", "admission_count"):
        value = data.get(key)
        result[key] = value if type(value) is int and 0 <= value < 2**31 else None
    deadline = data.get("shutdown_deadline")
    result["shutdown_deadline"] = deadline if _valid_shutdown_deadline(deadline) else None
    for key in ("deadline_exceeded", "shutdown_timeout_latched"):
        value = data.get(key)
        result[key] = value if type(value) is bool else None
    error, reason = data.get("shutdown_error"), data.get("overflow_reason")
    if result["shutdown_timeout_latched"] is True or result["deadline_exceeded"] is True:
        error = "broker_shutdown_timeout"
    result.update(
        stopped=result["listener_stopped"],
        cleanup_verified=verified,
        evidence_overflow=overflow,
        shutdown_error=error if isinstance(error, str) and error in _SHUTDOWN_ERRORS
        else None if verified else "broker_cleanup_unverified",
        overflow_reason=reason if isinstance(reason, str) and reason in _OVERFLOW_REASONS
        else "broker_evidence_unverified" if overflow else None,
        evidence_class=SYNTHETIC if verified and not overflow else ERROR,
    )
    return result


def cursor_proxy_env(*, relay_port: int = 18080) -> Dict[str, str]:
    """Documented Cursor CLI proxy settings through the in-container relay."""
    proxy = f"http://127.0.0.1:{relay_port}"
    return {
        "HTTP_PROXY": proxy,
        "HTTPS_PROXY": proxy,
        "ALL_PROXY": proxy,
        "NO_PROXY": "",
        "NODE_USE_ENV_PROXY": "1",
        "EOS_EGRESS_RELAY_PORT": str(relay_port),
        "EOS_EGRESS_UDS": "/runtime/egress/broker.sock",
        "NODE_OPTIONS": "--no-experimental-fetch",
        "CURSOR_DISABLE_AUTO_UPDATE": "1",
    }


def proxy_compatibility_matrix() -> Dict[str, Any]:
    return {
        "documented_env": ["HTTP_PROXY", "HTTPS_PROXY", "NODE_USE_ENV_PROXY"],
        "configured": cursor_proxy_env(),
        "http_supported": "EXPECTED",
        "https_connect_supported": "EXPECTED",
        "websocket_guaranteed": False,
        "streaming_guaranteed": False,
        "auth_success_not_proxy_proof": True,
        "direct_network_fallback_forbidden": True,
        "live_blocked_until_owner_probe": True,
        "evidence_class": UNAVAILABLE,
        "note": (
            "Cursor Docs document HTTP_PROXY/HTTPS_PROXY and NODE_USE_ENV_PROXY=1. "
            "Successful API-key auth alone does not prove complete proxy coverage."
        ),
    }
