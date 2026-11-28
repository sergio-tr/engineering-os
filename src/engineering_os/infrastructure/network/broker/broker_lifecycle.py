"""Bounded ownership and shutdown for one broker's Unix listener and sockets."""

from dataclasses import dataclass
from pathlib import Path
import socket
import threading
import time
from typing import Callable


_POLL_SECONDS = 0.05
_MAX_SUBMISSIONS = 256


@dataclass
class BrokerConnection:
    client: socket.socket
    deadline: float
    upstream: socket.socket | None = None
    completed_at: float | None = None


class BrokerListener:
    """Admit before starting a handler. Retain thread ownership until exit."""

    def __init__(self, *, capacity: int, handler_seconds: float, shutdown_seconds: float):
        self.capacity = capacity
        self.handler_seconds = handler_seconds
        self.shutdown_seconds = shutdown_seconds
        self.cancelled = threading.Event()
        self._lock = threading.Lock()
        self._stop_lock = threading.Lock()
        self._shutdown_deadline: float | None = None
        self._shutdown_timeout_latched = False
        self._stop_result: dict | None = None
        self._workers: dict[threading.Thread, BrokerConnection] = {}
        self._listener: socket.socket | None = None
        self._acceptor: threading.Thread | None = None
        self._acceptor_completed_at: float | None = None
        self._failure: str | None = None
        self._socket_close_failed = False
        self._path: Path | None = None
        self._submissions = 0
        self._submission_overflow = False

    @property
    def listening(self) -> bool:
        return self._listener is not None and not self.cancelled.is_set()

    def admission_status(self) -> tuple[int, bool]:
        with self._lock:
            return self._submissions, self._submission_overflow

    def fail(self, reason: str) -> None:
        with self._lock:
            self._failure = self._failure or reason
            self.cancelled.set()

    def start(self, path: str, handle: Callable[[BrokerConnection], None]) -> None:
        if self._listener is not None or self.cancelled.is_set():
            raise RuntimeError("broker_listener_not_startable")
        endpoint = Path(path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(path)
            self._path = endpoint
            endpoint.chmod(0o600)
            listener.listen(self.capacity)
            listener.settimeout(_POLL_SECONDS)
            self._listener = listener
            self._acceptor = threading.Thread(target=self._accept, args=(listener, handle), daemon=True)
            self._acceptor.start()
        except Exception:
            self._close(listener)
            if self._path is not None:
                self._path.unlink(missing_ok=True)
            raise RuntimeError("broker_listener_start_failed") from None

    def _admit(self, client: socket.socket, handle: Callable[[BrokerConnection], None]) -> bool:
        with self._lock:
            if self.cancelled.is_set():
                return False
            for worker in tuple(self._workers):
                if not worker.is_alive():
                    del self._workers[worker]
            if self._submissions >= _MAX_SUBMISSIONS:
                self._submission_overflow = True
                self.cancelled.set()
                return False
            self._submissions += 1
            if len(self._workers) >= self.capacity:
                return False
            conn = BrokerConnection(client, time.monotonic() + self.handler_seconds)
            worker = threading.Thread(target=self._work, args=(conn, handle), daemon=True)
            try:
                worker.start()
            except RuntimeError:
                self._failure = self._failure or "broker_handler_start_failed"
                self.cancelled.set()
                return False
            self._workers[worker] = conn
            return True

    def _accept(self, listener: socket.socket, handle: Callable[[BrokerConnection], None]) -> None:
        try:
            while not self.cancelled.is_set():
                with self._lock:
                    expired = any(worker.is_alive() and conn.deadline <= time.monotonic()
                                  for worker, conn in self._workers.items())
                if expired:
                    self.fail("broker_handler_timeout")
                    break
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                if not self._admit(client, handle):
                    self._close(client)
        except OSError:
            self.fail("broker_listener_failed")
        finally:
            self._close(listener)
            self.interrupt_sockets()
            self._acceptor_completed_at = time.monotonic()

    def _work(self, conn: BrokerConnection, handle: Callable[[BrokerConnection], None]) -> None:
        try:
            if not self.cancelled.is_set():
                handle(conn)
        except Exception:
            self.fail("broker_handler_failed")
        finally:
            self._close(conn.client)
            if conn.upstream is not None:
                self._close(conn.upstream)
            conn.completed_at = time.monotonic()

    def _close(self, sock: socket.socket) -> None:
        try:
            sock.close()
            closed = sock.fileno() == -1
        except OSError:
            closed = False
        if not closed:
            with self._lock:
                self._socket_close_failed = True
                self._failure = self._failure or "broker_socket_close_failed"
                self.cancelled.set()

    def own_upstream(self, conn: BrokerConnection, sock: socket.socket) -> bool:
        with self._lock:
            conn.upstream = sock
            if not self.cancelled.is_set() and time.monotonic() >= conn.deadline:
                self._failure = self._failure or "broker_handler_timeout"
                self.cancelled.set()
            return not self.cancelled.is_set()

    def interrupt_sockets(self) -> None:
        with self._lock:
            sockets = [sock for conn in self._workers.values()
                       for sock in (conn.client, conn.upstream) if sock is not None]
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # Closed or not yet connected. Owner close is verified separately.
                pass

    def stop(self, *, remove_artifacts: Callable[[], bool] | None = None) -> dict:
        with self._stop_lock:
            if self._stop_result is not None:
                return dict(self._stop_result)
            if self._shutdown_deadline is None:
                with self._lock:
                    self._shutdown_deadline = time.monotonic() + self.shutdown_seconds
                    self.cancelled.set()
            try:
                result = self._shutdown(self._shutdown_deadline, remove_artifacts)
            except Exception:
                self.fail("broker_shutdown_failed")
                self._shutdown_timeout_latched |= time.monotonic() >= self._shutdown_deadline
                timeout = self._shutdown_timeout_latched
                return {
                    "shutdown_requested": True,
                    "shutdown_deadline": self._shutdown_deadline,
                    "deadline_exceeded": timeout,
                    "shutdown_timeout_latched": timeout,
                    "shutdown_error": "broker_shutdown_timeout" if timeout else "broker_shutdown_failed",
                }
            if result["owned_sockets_closed"] and result["socket_removed"] and result["artifacts_removed"]:
                self._stop_result = dict(result)
            return result

    @staticmethod
    def _join_before(
        thread: threading.Thread, deadline: float, completed_at: Callable[[], float | None],
    ) -> bool:
        thread.join(max(0, deadline - time.monotonic()))
        # A timed join has no success return value. Require both recorded cleanup
        # and observation of thread exit strictly before the shared deadline.
        if thread.is_alive() or time.monotonic() >= deadline:
            return False
        finished = completed_at()
        return finished is not None and finished < deadline

    def _shutdown(self, deadline: float, remove_artifacts: Callable[[], bool] | None) -> dict:
        self.interrupt_sockets()
        acceptor = self._acceptor
        listener_timely = acceptor is not None and self._join_before(
            acceptor, deadline, lambda: self._acceptor_completed_at,
        )
        listener_stopped = (
            acceptor is not None and not acceptor.is_alive()
            and self._listener is not None and self._listener.fileno() == -1
        )
        if not listener_timely:
            self._shutdown_timeout_latched = True
        with self._lock:
            workers = tuple(self._workers.items())
        handlers_timely = True
        for worker, conn in workers:
            if not self._join_before(worker, deadline, lambda: conn.completed_at):
                handlers_timely = False
                self._shutdown_timeout_latched = True
        with self._lock:
            active = sum(worker.is_alive() for worker in self._workers)
            sockets_closed = active == 0 and not self._socket_close_failed and listener_stopped
        socket_removed = listener_stopped and self._remove_socket_path()
        artifacts_removed = sockets_closed and socket_removed and (
            remove_artifacts is None or remove_artifacts() is True
        )
        if sockets_closed and socket_removed and not artifacts_removed:
            self.fail("broker_artifact_cleanup_failed")
        if time.monotonic() >= deadline:
            self._shutdown_timeout_latched = True
        timeout = self._shutdown_timeout_latched
        return {
            "shutdown_requested": True,
            "shutdown_deadline": deadline,
            "listener_stopped": listener_stopped,
            "listener_stopped_within_deadline": listener_stopped and listener_timely,
            "handlers_quiescent": active == 0,
            "handlers_completed_within_deadline": handlers_timely,
            "active_handlers": active,
            "owned_sockets_closed": sockets_closed,
            "socket_removed": socket_removed,
            "artifacts_removed": artifacts_removed,
            "deadline_exceeded": timeout,
            "shutdown_timeout_latched": timeout,
            "shutdown_error": "broker_shutdown_timeout" if timeout else self._failure,
        }

    def _remove_socket_path(self) -> bool:
        if self._path is None:
            return False
        try:
            self._path.unlink(missing_ok=True)
            self._path.lstat()
        except FileNotFoundError:
            return True
        except OSError:
            pass
        self.fail("broker_socket_remove_failed")
        return False
