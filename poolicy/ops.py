"""Operations: backup and a check of the setup. Used via python3 -m poolicy.admin backup / doctor.

backup  Takes a safe copy of the database while the servers run (SQLite's backup API), and copies
        the audit log along. Only the poolicy user can read the copies. Old copies are cleaned up.
doctor  Goes through what typically goes wrong in production: file permissions, the audit chain, connector
        secrets, HTTPS and whether anyone can approve at all.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import sys
import time
from pathlib import Path
from typing import Any

# Environment variables the connectors read secrets from, unless the config says otherwise.
SECRET_ENVS = {
    "shopify": {"token_env": "SHOPIFY_ADMIN_TOKEN"},
    "mail": {"user_env": "IMAP_USER", "password_env": "IMAP_PASSWORD"},
    "economic": {"app_secret_env": "ECONOMIC_APP_SECRET", "grant_env": "ECONOMIC_GRANT_TOKEN"},
    "sql": {"password_env": None},
}


def backup(db_path: str | Path, audit_path: str | Path, out_dir: str | Path, keep: int = 14) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = out / f"poolicy-{stamp}.db"
    old_umask = os.umask(0o077)
    try:
        src = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
        dst = sqlite3.connect(target)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        if Path(audit_path).exists():
            shutil.copyfile(audit_path, out / f"poolicy-{stamp}.audit.jsonl")
    finally:
        os.umask(old_umask)
    copies = sorted(out.glob("poolicy-*.db"))
    for old in copies[:-keep] if keep > 0 else []:
        old.unlink(missing_ok=True)
        old.with_suffix("").with_suffix(".audit.jsonl").unlink(missing_ok=True)
    return target


def _private(path: Path) -> bool:
    return not (path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))


def doctor(proxy, db_path: str | Path, audit_path: str | Path, public_urls: list[str]) -> list[tuple[bool, str]]:
    """[(ok, message)]. Checks only, no changes."""
    from .auth import AuthStore
    from .connectors.config import load_config

    out: list[tuple[bool, str]] = []
    add = lambda ok, msg: out.append((bool(ok), msg))

    add(sys.version_info >= (3, 11), f"Python {sys.version.split()[0]} (needs 3.11 or newer)")
    db = Path(db_path)
    for p in [db, db.with_name(db.name + "-wal"), Path(audit_path)]:
        if p.exists():
            add(_private(p), f"{p} can only be read by its owner" if _private(p) else
                f"{p} can be read by others than its owner. Run: chmod 600 {p}")
    add(_private(db.parent), f"The folder {db.parent} is closed to others" if _private(db.parent) else
        f"The folder {db.parent} is open to others. Run: chmod 700 {db.parent}")
    add(proxy.audit.verify(), f"The audit log is intact ({len(proxy.audit.entries())} events)"
        if proxy.audit.verify() else "The audit log is BROKEN. Keep a copy and investigate it before doing anything else.")
    add(True, f"Policy {proxy.policy.version}: {len(proxy.policy.tools)} tools enabled")

    from .crypto import status
    cipher = getattr(proxy, "cipher", None)
    if cipher is None or not cipher.enabled:
        add(False, "The database is not encrypted. Set POOLICY_DB_KEY (make one with: admin gen-key), "
                   "then run: admin encrypt-db")
    else:
        st = status(proxy.db, cipher)
        add(True, f"The database is encrypted with key {cipher.kid}. Keep a copy of the key off the machine.")
        if st["plain"]:
            add(False, f"{st['plain']} fields are not encrypted yet. Run: admin encrypt-db")
        if st["old_key"]:
            add(False, f"{st['old_key']} fields use an old key. Run: admin encrypt-db")
    env_file = Path("/etc/poolicy/poolicy.env")
    if env_file.exists() and env_file.stat().st_mode & stat.S_IRWXO:
        add(False, f"{env_file} with secrets can be read by everyone. Run: chmod 640 {env_file}")

    try:
        cfg = load_config(db_path)
    except Exception as e:
        add(False, f"The connector setup cannot be read: {e}")
        cfg = None
    if cfg is not None:
        names = [c.name for c in cfg.connectors] + (["shopify"] if cfg.shopify is not None else [])
        add(True, f"Connectors: {', '.join(names) or 'none'}" + (f" (from {cfg.path})" if cfg.path else ""))
        if cfg.path is not None and Path(cfg.path).stat().st_mode & stat.S_IWOTH:
            add(False, f"{cfg.path} can be changed by everyone. Run: chmod 640 {cfg.path}")
        for name in names:
            section: dict[str, Any] = cfg.raw.get(name, {}) if isinstance(cfg.raw.get(name), dict) else {}
            for key, default in SECRET_ENVS.get(name, {}).items():
                env = section.get(key, default)
                if env:
                    add(bool(os.environ.get(env)), f"{name}: {env} is set" if os.environ.get(env)
                        else f"{name}: the environment variable {env} is missing")

    auth = AuthStore(proxy.db)
    users = [r["username"] for r in proxy.db.execute("SELECT username FROM users WHERE disabled=0")]
    approvers = [u for u in users if auth.has_role(u, "approver")]
    add(bool(users), f"{len(users)} active users" if users else "No users. Create one with: admin add-user NAME")
    add(bool(approvers), f"Can approve in the dashboard: {', '.join(approvers)}" if approvers else
        "Nobody can approve in the dashboard. Run: admin grant-role NAME approver")
    four_eyes = proxy.policy.four_eyes_refund_above_ore is not None or proxy.policy.four_eyes_tools
    if len(approvers) == 1:
        add(False, "Only one person can approve. Nobody can approve tickets that person asked for themselves"
                   + (", and tickets that need two approvers can never be approved." if four_eyes else "."))
    elif four_eyes and len(approvers) == 2:
        add(True, "Two people can approve. Tickets that one of them asked for and that need two approvers "
                  "cannot be approved. Consider a third.")
    for url in public_urls:
        add(url.startswith("https://"), f"{url} uses HTTPS" if url.startswith("https://")
            else f"{url} does not use HTTPS. Sign-ins and tokens can be intercepted on the network.")
    for env in ("POOLICY_TLS_CERT", "POOLICY_TLS_KEY"):
        p = os.environ.get(env)
        if p:
            add(os.access(p, os.R_OK), f"{env} can be read" if os.access(p, os.R_OK) else f"{env} ({p}) cannot be read")
    return out
