"""Fælles for poolicys HTTP-servere i drift: HTTPS direkte fra Python og et sundhedstjek.

TLS slås til med --tls-cert/--tls-key eller miljøvariablerne POOLICY_TLS_CERT og POOLICY_TLS_KEY.
Certifikatet kan komme fra virksomhedens egen CA, Let's Encrypt eller en reverse proxy foran.
Kun stdlib.
"""

from __future__ import annotations

import os
import ssl
import sys
import threading
from http.server import HTTPServer, ThreadingHTTPServer


# Sekunder en klient må tie, før forbindelsen lukkes.
CLIENT_TIMEOUT = 15
# Højst så mange forbindelser behandles samtidig; flere får straks 503. Hver forbindelse er en tråd
# med sin egen SQLite-forbindelse. Kan sættes med POOLICY_MAX_CONNECTIONS.
MAX_CONNECTIONS = 32


class PoolicyHTTPServer(ThreadingHTTPServer):
    """Én tråd pr. forbindelse, så en langsom klient eller et langsomt kald til Shopify eller
    e-conomic ikke holder andre ude. Skrivende handlinger serialiseres i proxyen (concurrency.py)."""

    daemon_threads = True

    def __init__(self, addr, handler, max_connections: int | None = None):
        super().__init__(addr, handler)
        n = max_connections or int(os.environ.get("POOLICY_MAX_CONNECTIONS") or MAX_CONNECTIONS)
        self.max_connections = n
        self._slots = threading.BoundedSemaphore(n)
        self.after_request = None          # fx proxy.db.release_thread: luk trådens SQLite-forbindelse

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
        """Fuldt hus: kort svar uden at læse forespørgslen. Over TLS lukkes forbindelsen bare."""
        try:
            if not isinstance(request, ssl.SSLSocket):
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                b"Retry-After: 1\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
        print("for mange samtidige forbindelser: svarede 503", file=sys.stderr)


def make_server(addr, handler, max_connections: int | None = None, db=None) -> PoolicyHTTPServer:
    server = PoolicyHTTPServer(addr, handler, max_connections)
    server.after_request = getattr(db, "release_thread", None)
    return server


def add_tls_args(ap) -> None:
    ap.add_argument("--tls-cert", default=os.environ.get("POOLICY_TLS_CERT"),
                    help="Certifikat (PEM) til HTTPS. Standard: $POOLICY_TLS_CERT")
    ap.add_argument("--tls-key", default=os.environ.get("POOLICY_TLS_KEY"),
                    help="Privat nøgle (PEM) til HTTPS. Standard: $POOLICY_TLS_KEY")


def enable_tls(server: HTTPServer, cert: str | None, key: str | None) -> bool:
    """Pak serverens socket ind i TLS (mindst 1.2). Uden cert sker intet. Kun én af dem er en fejl."""
    if not cert and not key:
        return False
    if not (cert and key):
        raise SystemExit("Både --tls-cert og --tls-key skal angives.")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    # Håndtrykket sker først ved første læsning i handleren, hvor CLIENT_TIMEOUT gælder. Ellers kunne
    # én klient, der åbner en forbindelse og tier, blokere serveren i accept().
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return True


def health(db) -> tuple[int, dict]:
    """Svar til /healthz: kun om databasen svarer. Ingen detaljer, intet login."""
    try:
        db.execute("SELECT 1").fetchone()
        return 200, {"status": "ok"}
    except Exception:
        return 503, {"status": "unavailable"}
