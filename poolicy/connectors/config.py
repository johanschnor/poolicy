"""Opsætning af forbindelser: én JSON-fil, delt af alle poolicy-processer.

Filen findes (i denne rækkefølge) via --config, miljøvariablen POOLICY_CONFIG eller
<database>.config.json ved siden af databasen. Findes ingen, kører poolicy uden forbindelser.

Filen indeholder adresser og regler, aldrig hemmeligheder: de læses fra de navngivne
miljøvariabler. Et værktøj er kun synligt for agenten, hvis det både er sat op her og
tilladt i policy.json. Se poolicy.config.example.json.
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
        else:
            raise ValueError(f"Ukendt forbindelse i {path}: {name}")
    return Config(path, tuple(connectors), shopify, raw)
