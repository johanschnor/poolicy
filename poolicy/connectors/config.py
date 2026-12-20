"""Connector setup: one JSON file, shared by all poolicy processes.

The file is found (in this order) via --config, the POOLICY_CONFIG environment variable or
<database>.config.json next to the database. If none exists, poolicy runs without connectors.

The file holds addresses and rules, never secrets: those are read from the named
environment variables. A tool is only visible to the agent if it is both set up here and
allowed in policy.json. See poolicy.config.example.json.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Config:
    path: Path | None = None
    connectors: tuple = ()
    shopify: Any = None
    raw: dict[str, Any] = field(default_factory=dict)


def find_config(db_path, config_path=None) -> Path | None:
    if config_path:
        return Path(config_path).expanduser()
    if os.environ.get("POOLICY_CONFIG"):
        return Path(os.environ["POOLICY_CONFIG"]).expanduser()
    p = Path(db_path).with_suffix(".config.json")
    return p if p.exists() else None


def load_config(db_path, config_path=None) -> Config:
    path = find_config(db_path, config_path)
    if path is None:
        return Config()
    raw = json.loads(path.read_text(encoding="utf-8"))
    connectors = []
    shopify = None
    for name, conf in raw.items():
        if name.startswith("_") or not isinstance(conf, dict) or conf.get("enabled") is False:
            continue
        if name == "shopify":
            from .shopify import ShopifySetup
            shopify = ShopifySetup.from_config(conf)
        elif name == "mail":
            from .mail import MailConnector
            connectors.append(MailConnector.from_config(conf))
        elif name == "sql":
            from .sql import SqlConnector
            connectors.append(SqlConnector.from_config(conf, base=path.parent))
        elif name == "economic":
            from .economic import EconomicConnector
            connectors.append(EconomicConnector.from_config(conf))
        elif name == "billy":
            from .billy import BillyConnector
            connectors.append(BillyConnector.from_config(conf))
        elif name == "reminders":
            continue          # built last: it uses the mail connector and its source connector
        else:
            raise ValueError(f"Unknown connector in {path}: {name}")
    rem = raw.get("reminders")
    if isinstance(rem, dict) and rem.get("enabled") is not False:
        from .reminders import ReminderConnector
        connectors.append(ReminderConnector.from_config(rem, connectors, base=path.parent))
    return Config(path, tuple(connectors), shopify, raw)
