"""Shared by poolicy's HTTP servers in production: HTTPS straight from Python and a health check.

TLS is turned on with --tls-cert/--tls-key or the POOLICY_TLS_CERT and POOLICY_TLS_KEY environment variables.
The certificate can come from the company's own CA, Let's Encrypt or a reverse proxy in front.
Stdlib only.
"""

from __future__ import annotations

import os
import ssl
import sys
import threading
from http.server import HTTPServer, ThreadingHTTPServer


# Seconds a client may stay silent before the connection is closed.
CLIENT_TIMEOUT = 15
# At most this many connections are handled at once; more get 503 right away. Each connection is a thread
# with its own SQLite connection. Can be set with POOLICY_MAX_CONNECTIONS.
MAX_CONNECTIONS = 32


class PoolicyHTTPServer(ThreadingHTTPServer):
    """One thread per connection, so a slow client or a slow call to Shopify or
    e-conomic does not keep others out. Write actions are serialised in the proxy (concurrency.py)."""

    daemon_threads = True

    def __init__(self, addr, handler, max_connections: int | None = None):
        super().__init__(addr, handler)
        n = max_connections or int(os.environ.get("POOLICY_MAX_CONNECTIONS") or MAX_CONNECTIONS)
        self.max_connections = n
        self._slots = threading.BoundedSemaphore(n)
        self.after_request = None          # e.g. proxy.db.release_thread: close the thread's SQLite connection

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self._refuse(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            try:
                if self.after_request is not None:
                    self.after_request()
            finally:
                self._slots.release()

    def _refuse(self, request) -> None:
        """Full house: a short reply without reading the request. Over TLS the connection is just closed."""
        try:
            if not isinstance(request, ssl.SSLSocket):
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                b"Retry-After: 1\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
        print("too many concurrent connections: answered 503", file=sys.stderr)


def make_server(addr, handler, max_connections: int | None = None, db=None) -> PoolicyHTTPServer:
    server = PoolicyHTTPServer(addr, handler, max_connections)
    server.after_request = getattr(db, "release_thread", None)
    return server


def add_tls_args(ap) -> None:
    ap.add_argument("--tls-cert", default=os.environ.get("POOLICY_TLS_CERT"),
                    help="Certificate (PEM) for HTTPS. Default: $POOLICY_TLS_CERT")
    ap.add_argument("--tls-key", default=os.environ.get("POOLICY_TLS_KEY"),
                    help="Private key (PEM) for HTTPS. Default: $POOLICY_TLS_KEY")


def enable_tls(server: HTTPServer, cert: str | None, key: str | None) -> bool:
    """Wrap the server's socket in TLS (at least 1.2). Without a cert nothing happens. Only one of them is an error."""
    if not cert and not key:
        return False
    if not (cert and key):
        raise SystemExit("Both --tls-cert and --tls-key must be given.")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    # The handshake only happens at the first read in the handler, where CLIENT_TIMEOUT applies. Otherwise
    # one client that opens a connection and stays silent could block the server in accept().
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return True


def health(db) -> tuple[int, dict]:
    """Reply for /healthz: only whether the database answers. No details, no login."""
    try:
        db.execute("SELECT 1").fetchone()
        return 200, {"status": "ok"}
    except Exception:
        return 503, {"status": "unavailable"}
