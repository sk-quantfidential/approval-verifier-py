"""TLS contexts that follow their certificate files (PSAS §7 *Session lifecycle*, P5).

A workload certificate lives 24 hours and is renewed on disk at half that, so a service that read its files only at
start-up would need a restart at every renewal. Here every new connection uses the files as they are now. Open
connections keep the certificate they started with."""

from __future__ import annotations

import logging
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Self

_log = logging.getLogger(__name__)
# uvicorn sets up only its own loggers, so an INFO line from ours would not be written.
_server_log = logging.getLogger("uvicorn.error")

_REPEAT_WARNING_S = 60.0


class ReloadingContext(ssl.SSLContext):
    """Stands in for the context that `load` builds from `files`, and builds a new one when a file has changed.

    A whole new context, not new files in the old one: a CA taken out of the bundle must stop being trusted, and
    session tickets issued before a renewal must stop working.

    While the files cannot be used, the last good ones stay in use and every new connection tries again. That covers the
    moment in a renewal when the certificate is new and the key is still old. If it lasts, the peer refuses
    our certificate once it has expired, but a CA taken out of the bundle stays trusted until the files can be used.

    Only what uvicorn, asyncio and httpx call is passed on. Called any other way this is an empty client context, which
    trusts no one and has no certificate."""

    def __new__(cls, load: Callable[[], ssl.SSLContext], files: Sequence[Path]) -> Self:
        return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

    def __init__(self, load: Callable[[], ssl.SSLContext], files: Sequence[Path]) -> None:
        self._load, self._files = load, tuple(files)
        self._lock = threading.Lock()  # httpx opens connections from several threads
        self._alpn: list[str] | None = None
        self._warned_at: float | None = None
        # Read before loading, here and below: a file that changes meanwhile then counts as changed next time.
        self._version = self._files_version()
        self._current = load()  # at start-up there is nothing to fall back on, so a fault stops the service

    def _files_version(self) -> list[tuple[int, ...]]:
        stats = [path.stat() for path in self._files]
        return [(s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns) for s in stats]

    def _latest(self) -> ssl.SSLContext:
        with self._lock:
            try:
                version = self._files_version()
                if version != self._version:
                    context = self._load()
                    if self._alpn is not None:
                        context.set_alpn_protocols(self._alpn)
                    self._current, self._version = context, version
                    _server_log.info("Reloaded the workload certificate, key and CA")
                self._warned_at = None
            except OSError as exc:  # includes ssl.SSLError
                now = time.monotonic()
                if self._warned_at is None or now - self._warned_at >= _REPEAT_WARNING_S:
                    self._warned_at = now
                    _log.warning("Still using the previous workload certificate: the new files cannot be used: %s", exc)
            return self._current

    def set_alpn_protocols(self, alpn_protocols: Any) -> None:
        with self._lock:
            self._alpn = list(alpn_protocols)
            self._current.set_alpn_protocols(self._alpn)

    def wrap_bio(self, *args: Any, **kwargs: Any) -> ssl.SSLObject:
        return self._latest().wrap_bio(*args, **kwargs)

    def wrap_socket(self, *args: Any, **kwargs: Any) -> ssl.SSLSocket:
        return self._latest().wrap_socket(*args, **kwargs)
