"""Drift: backup og et tjek af opsætningen. Bruges via python3 -m poolicy.admin backup / doctor.

backup  Tager en sikker kopi af databasen, mens serverne kører (SQLites backup-API), og kopierer
        audit-loggen med. Kopierne kan kun læses af poolicy-brugeren. Gamle kopier ryddes op.
doctor  Gennemgår det, der typisk går galt i drift: filrettigheder, audit-kæden, forbindelsernes
        hemmeligheder, HTTPS og om nogen overhovedet kan godkende.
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

# Miljøvariabler, forbindelserne læser hemmeligheder fra, hvis config ikke siger andet.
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
    """[(ok, besked)]. Kun tjek, ingen ændringer."""
    from .auth import AuthStore
    from .connectors.config import load_config

    out: list[tuple[bool, str]] = []
    add = lambda ok, msg: out.append((bool(ok), msg))

    add(sys.version_info >= (3, 11), f"Python {sys.version.split()[0]} (kræver 3.11 eller nyere)")
    db = Path(db_path)
    for p in [db, db.with_name(db.name + "-wal"), Path(audit_path)]:
        if p.exists():
            add(_private(p), f"{p} kan kun læses af ejeren" if _private(p) else
                f"{p} kan læses af andre end ejeren. Kør: chmod 600 {p}")
    add(_private(db.parent), f"Mappen {db.parent} er lukket for andre" if _private(db.parent) else
        f"Mappen {db.parent} er åben for andre. Kør: chmod 700 {db.parent}")
    add(proxy.audit.verify(), f"Audit-loggen er intakt ({len(proxy.audit.entries())} hændelser)"
        if proxy.audit.verify() else "Audit-loggen er BRUDT. Gem en kopi og undersøg den, før du gør andet.")
    add(True, f"Politik {proxy.policy.version}: {len(proxy.policy.tools)} værktøjer slået til")

    from .crypto import status
    cipher = getattr(proxy, "cipher", None)
    if cipher is None or not cipher.enabled:
        add(False, "Databasen er ikke krypteret. Sæt POOLICY_DB_KEY (lav en med: admin gen-key), "
                   "og kør derefter: admin encrypt-db")
    else:
        st = status(proxy.db, cipher)
        add(True, f"Databasen krypteres med nøgle {cipher.kid}. Gem en kopi af nøglen uden for maskinen.")
        if st["plain"]:
            add(False, f"{st['plain']} felter er ikke krypteret endnu. Kør: admin encrypt-db")
        if st["old_key"]:
            add(False, f"{st['old_key']} felter bruger en gammel nøgle. Kør: admin encrypt-db")
    env_file = Path("/etc/poolicy/poolicy.env")
    if env_file.exists() and env_file.stat().st_mode & stat.S_IRWXO:
        add(False, f"{env_file} med hemmeligheder kan læses af alle. Kør: chmod 640 {env_file}")

    try:
        cfg = load_config(db_path)
    except Exception as e:
        add(False, f"Opsætningen af forbindelser kan ikke læses: {e}")
        cfg = None
    if cfg is not None:
        names = [c.name for c in cfg.connectors] + (["shopify"] if cfg.shopify is not None else [])
        add(True, f"Forbindelser: {', '.join(names) or 'ingen'}" + (f" (fra {cfg.path})" if cfg.path else ""))
        if cfg.path is not None and Path(cfg.path).stat().st_mode & stat.S_IWOTH:
            add(False, f"{cfg.path} kan ændres af alle. Kør: chmod 640 {cfg.path}")
        for name in names:
            section: dict[str, Any] = cfg.raw.get(name, {}) if isinstance(cfg.raw.get(name), dict) else {}
            for key, default in SECRET_ENVS.get(name, {}).items():
                env = section.get(key, default)
                if env:
                    add(bool(os.environ.get(env)), f"{name}: {env} er sat" if os.environ.get(env)
                        else f"{name}: miljøvariablen {env} mangler")

    auth = AuthStore(proxy.db)
    users = [r["username"] for r in proxy.db.execute("SELECT username FROM users WHERE disabled=0")]
    approvers = [u for u in users if auth.has_role(u, "approver")]
    add(bool(users), f"{len(users)} aktive brugere" if users else "Ingen brugere. Opret med: admin add-user NAVN")
    add(bool(approvers), f"Kan godkende i dashboardet: {', '.join(approvers)}" if approvers else
        "Ingen kan godkende i dashboardet. Kør: admin grant-role NAVN approver")
    four_eyes = proxy.policy.four_eyes_refund_above_ore is not None or proxy.policy.four_eyes_tools
    if len(approvers) == 1:
        add(False, "Kun én kan godkende. Ingen kan godkende sager, som den person selv har bedt om"
                   + (", og sager, der kræver to godkendere, kan aldrig godkendes." if four_eyes else "."))
    elif four_eyes and len(approvers) == 2:
        add(True, "To kan godkende. Sager, som en af dem selv har bedt om og som kræver to godkendere, "
                  "kan ikke godkendes. Overvej en tredje.")
    for url in public_urls:
        add(url.startswith("https://"), f"{url} bruger HTTPS" if url.startswith("https://")
            else f"{url} bruger ikke HTTPS. Logins og tokens kan aflyttes på netværket.")
    for env in ("POOLICY_TLS_CERT", "POOLICY_TLS_KEY"):
        p = os.environ.get(env)
        if p:
            add(os.access(p, os.R_OK), f"{env} kan læses" if os.access(p, os.R_OK) else f"{env} ({p}) kan ikke læses")
    return out
