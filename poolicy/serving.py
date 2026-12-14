"""Fælles for poolicys HTTP-servere i drift: HTTPS direkte fra Python og et sundhedstjek.

TLS slås til med --tls-cert/--tls-key eller miljøvariablerne POOLICY_TLS_CERT og POOLICY_TLS_KEY.
Certifikatet kan komme fra virksomhedens egen CA, Let's Encrypt eller en reverse proxy foran.
Kun stdlib.
"""

from __future__ import annotations

import os
import ssl
from http.server import HTTPServer


# Sekunder en klient må tie, før forbindelsen lukkes. Serverne håndterer én forespørgsel ad gangen
# (én SQLite-forbindelse), så en klient, der hænger, må ikke kunne holde de andre ude.
CLIENT_TIMEOUT = 15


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
