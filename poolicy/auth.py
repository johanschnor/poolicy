"""Users, case access and tokens for the HTTP server. Stdlib only.

- Passwords are stored as salted PBKDF2-SHA256.
- Tokens are stored only as a SHA-256 hash; the token itself is shown once.
- Every token is bound to one user and one case. The case is chosen by a human at login
  or when the token is issued, never by the agent.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from typing import Callable, Optional

PBKDF2_ROUNDS = 200_000
ACCESS_TTL = 3600                 # 1 hour
REFRESH_TTL = 30 * 24 * 3600      # 30 days
CODE_TTL = 120                    # authorisation code: 2 minutes
LOCKOUT_FAILURES, LOCKOUT_WINDOW = 5, 15 * 60
ROLES = {"approver"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS case_access (username TEXT NOT NULL, case_id TEXT NOT NULL, PRIMARY KEY (username, case_id));
CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, name TEXT, redirect_uris TEXT NOT NULL, created_at REAL);
CREATE TABLE IF NOT EXISTS auth_codes (code_hash TEXT PRIMARY KEY, client_id TEXT, redirect_uri TEXT, challenge TEXT,
    username TEXT, case_id TEXT, expires_at REAL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, username TEXT NOT NULL,
    case_id TEXT NOT NULL, client_id TEXT, label TEXT, expires_at REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_failures (username TEXT, at REAL);
CREATE TABLE IF NOT EXISTS user_roles (username TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY (username, role));
CREATE TABLE IF NOT EXISTS web_sessions (session_hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL,
    expires_at REAL NOT NULL);
"""


@dataclass(frozen=True)
class Principal:
    username: str
    case_id: str
    client_id: str | None


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2${PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt, dk = stored.split("$")
    except ValueError:
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
    return hmac.compare_digest(got.hex(), dk)


_DUMMY_HASH = hash_password("dummy-for-timing")


def pkce_s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class AuthStore:
    def __init__(self, db: sqlite3.Connection, clock: Callable[[], float] = time.time):
        self.db, self.clock = db, clock
        db.executescript(SCHEMA)

    # --- users and access (admin) ---

    def add_user(self, username: str, password: str) -> None:
        if len(password) < 12:
            raise ValueError("The password must be at least 12 characters.")
        self.db.execute("INSERT OR REPLACE INTO users (username, pw_hash) VALUES (?,?)",
                        (username, hash_password(password)))

    def disable_user(self, username: str) -> None:
        self.db.execute("UPDATE users SET disabled=1 WHERE username=?", (username,))
        self.db.execute("DELETE FROM web_sessions WHERE username=?", (username,))
        self.revoke(username=username)

    def grant(self, username: str, case_id: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO case_access VALUES (?,?)", (username, case_id))

    def has_access(self, username: str, case_id: str) -> bool:
        return self.db.execute("SELECT 1 FROM case_access a JOIN users u USING (username) "
                               "WHERE a.username=? AND a.case_id=? AND u.disabled=0",
                               (username, case_id)).fetchone() is not None

    def add_role(self, username: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError(f"Unknown role {role}. Possible: {sorted(ROLES)}.")
        self.db.execute("INSERT OR IGNORE INTO user_roles VALUES (?,?)", (username, role))

    def has_role(self, username: str, role: str) -> bool:
        return self.db.execute("SELECT 1 FROM user_roles r JOIN users u USING (username) "
                               "WHERE r.username=? AND r.role=? AND u.disabled=0", (username, role)).fetchone() is not None

    # --- web sessions (the dashboard) ---

    def start_web_session(self, username: str, ttl: int = 8 * 3600) -> tuple[str, str]:
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO web_sessions VALUES (?,?,?,?)", (_h(sid), username, csrf, self.clock() + ttl))
        return sid, csrf

    def web_session(self, sid: str) -> Optional[tuple[str, str]]:
        r = self.db.execute("SELECT username, csrf, expires_at FROM web_sessions WHERE session_hash=?", (_h(sid),)).fetchone()
        if r is None or r["expires_at"] < self.clock():
            return None
        return r["username"], r["csrf"]

    def end_web_session(self, sid: str) -> None:
        self.db.execute("DELETE FROM web_sessions WHERE session_hash=?", (_h(sid),))

    # --- login ---

    def locked_out(self, username: str) -> bool:
        since = self.clock() - LOCKOUT_WINDOW
        n = self.db.execute("SELECT COUNT(*) FROM login_failures WHERE username=? AND at>?", (username, since)).fetchone()[0]
        return n >= LOCKOUT_FAILURES

    def login(self, username: str, password: str) -> bool:
        # The attempt counts as failed BEFORE the password is checked, and is deleted again on success. Otherwise
        # many concurrent guesses could all get past the lockout before the first one was recorded.
        attempt = self.db.execute("INSERT INTO login_failures VALUES (?,?)", (username, self.clock())).lastrowid
        since = self.clock() - LOCKOUT_WINDOW
        earlier = self.db.execute("SELECT COUNT(*) FROM login_failures WHERE username=? AND at>? AND rowid<?",
                                  (username, since, attempt)).fetchone()[0]
        if earlier >= LOCKOUT_FAILURES:
            self.db.execute("DELETE FROM login_failures WHERE rowid=?", (attempt,))   # locked out: does not count
            return False
        r = self.db.execute("SELECT pw_hash, disabled FROM users WHERE username=?", (username,)).fetchone()
        ok = check_password(password, r["pw_hash"] if r else _DUMMY_HASH) and r is not None and not r["disabled"]
        if ok:
            self.db.execute("DELETE FROM login_failures WHERE rowid=?", (attempt,))
        return ok

    # --- OAuth clients (dynamic registration) ---

    def register_client(self, name: str, redirect_uris: list[str]) -> str:
        client_id = "pc_" + secrets.token_urlsafe(16)
        self.db.execute("INSERT INTO oauth_clients VALUES (?,?,?,?)",
                        (client_id, name[:100], json.dumps(redirect_uris), self.clock()))
        return client_id

    def client_redirects(self, client_id: str) -> Optional[list[str]]:
        r = self.db.execute("SELECT redirect_uris FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone()
        return json.loads(r["redirect_uris"]) if r else None

    # --- authorisation codes ---

    def issue_code(self, *, client_id: str, redirect_uri: str, challenge: str, username: str, case_id: str) -> str:
        code = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO auth_codes VALUES (?,?,?,?,?,?,?,0)",
                        (_h(code), client_id, redirect_uri, challenge, username, case_id, self.clock() + CODE_TTL))
        return code

    def redeem_code(self, *, code: str, client_id: str, redirect_uri: str, verifier: str) -> Optional[Principal]:
        r = self.db.execute("SELECT * FROM auth_codes WHERE code_hash=?", (_h(code),)).fetchone()
        if r is None:
            return None
        # Atomic: only one of two concurrent attempts can use the code.
        first = self.db.execute("UPDATE auth_codes SET used=1 WHERE code_hash=? AND used=0", (_h(code),)).rowcount == 1
        if not first:   # reused code: revoke everything issued with it (OAuth 2.1)
            self.revoke(username=r["username"], client_id=r["client_id"])
            return None
        if (r["expires_at"] < self.clock() or r["client_id"] != client_id or r["redirect_uri"] != redirect_uri
                or not verifier or not hmac.compare_digest(pkce_s256(verifier), r["challenge"])):
            return None
        if not self.has_access(r["username"], r["case_id"]):
            return None
        return Principal(r["username"], r["case_id"], client_id)

    # --- tokens ---

    def issue_tokens(self, p: Principal) -> dict:
        access, refresh = "pa_" + secrets.token_urlsafe(32), "pr_" + secrets.token_urlsafe(32)
        now = self.clock()
        self.db.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?,?,0)",
                        (_h(access), "access", p.username, p.case_id, p.client_id, None, now + ACCESS_TTL))
        self.db.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?,?,0)",
                        (_h(refresh), "refresh", p.username, p.case_id, p.client_id, None, now + REFRESH_TTL))
        return {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL,
                "refresh_token": refresh, "scope": f"case:{p.case_id}"}

    def issue_api_token(self, username: str, case_id: str, label: str, days: int) -> str:
        if not self.has_access(username, case_id):
            raise ValueError(f"{username} has no access to {case_id}. Run grant first.")
        token = "pk_" + secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?,?,0)",
                        (_h(token), "api", username, case_id, None, label, self.clock() + days * 86400))
        return token

    def refresh(self, refresh_token: str, client_id: str) -> Optional[dict]:
        r = self._valid(refresh_token, "refresh")
        if r is None or r["client_id"] != client_id:
            return None
        # Rotation, atomic: two concurrent attempts with the same refresh token give only one new set.
        if self.db.execute("UPDATE tokens SET revoked=1 WHERE token_hash=? AND revoked=0",
                           (_h(refresh_token),)).rowcount != 1:
            return None
        if not self.has_access(r["username"], r["case_id"]):
            return None
        return self.issue_tokens(Principal(r["username"], r["case_id"], client_id))

    def authenticate(self, bearer: str) -> Optional[Principal]:
        r = self._valid(bearer, "access") or self._valid(bearer, "api")
        if r is None or not self.has_access(r["username"], r["case_id"]):
            return None
        return Principal(r["username"], r["case_id"], r["client_id"])

    def _valid(self, token: str, kind: str):
        r = self.db.execute("SELECT * FROM tokens WHERE token_hash=? AND kind=?", (_h(token), kind)).fetchone()
        if r is None or r["revoked"] or r["expires_at"] < self.clock():
            return None
        return r

    def revoke(self, *, username: str, client_id: str | None = None) -> int:
        q, args = "UPDATE tokens SET revoked=1 WHERE username=? AND revoked=0", [username]
        if client_id:
            q += " AND client_id=?"; args.append(client_id)
        return self.db.execute(q, args).rowcount

    def list_tokens(self) -> list[dict]:
        return [dict(r) | {"token_hash": r["token_hash"][:10]} for r in self.db.execute(
            "SELECT token_hash, kind, username, case_id, client_id, label, expires_at FROM tokens "
            "WHERE revoked=0 AND expires_at>? AND kind!='refresh' ORDER BY expires_at", (self.clock(),))]
