"""SQL-databaser: agenten kan slå op i tilladte tabeller og kolonner, aldrig skrive rå SQL.

    "sql": {
      "dsn": "sqlite:///kunder.db",                 // eller postgresql://... (kræver pakken psycopg)
      "max_rows": 100,
      "tables": {
        "customers": {
          "scope": {"column": "id", "key": "sql_customer"},   // kun rækker for sagens kunde(r)
          "columns": {"id": "plain", "name": "NAME", "email": "EMAIL", "phone": "PHONE",
                      "city": "plain", "cpr": "deny"}
        },
        "products": {"open": true, "columns": {"sku": "plain", "title": "plain", "price_ore": "plain"}}
      }
    }

Kolonneklasser:
  plain               vises som den er
  NAME, EMAIL, PHONE, CPR, ACCOUNT, ADDRESS, ...   vises som pladsholder, fx [[NAME_1]]
  deny                findes ikke for agenten: kan hverken vælges, filtreres eller sorteres på
Kolonner, der ikke står på listen, findes heller ikke for agenten.

En tabel er kun læsbar, hvis den enten har "scope" (rækker begrænset til sagens værdier) eller
"open": true (data uden personoplysninger, fx produkter). Forespørgsler bygges af poolicy med
parametre; tabel- og kolonnenavne kommer kun fra opsætningen. Forbindelsen er skrivebeskyttet.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Callable

from .base import Connector, ConnectorError, Tool, scope

DESCRIBE = Tool("describe_tables", "List the database tables and columns you may query. Columns marked as "
                "placeholders are shown as [[TYPE_n]].", {"type": "object", "properties": {}})
QUERY = Tool("query_table", "Look up rows in one allowed table. Filters are exact matches. Rows are limited to the "
             "active case.", {
                 "type": "object", "properties": {
                     "table": {"type": "string"},
                     "columns": {"type": "array", "items": {"type": "string"}, "description": "Columns to return."},
                     "filters": {"type": "object", "description": "Column -> exact value. Placeholders are allowed."},
                     "order_by": {"type": "string"}, "descending": {"type": "boolean"},
                     "limit": {"type": "integer", "description": "1-100"}},
                 "required": ["table", "columns"]})


class SqlConnector(Connector):
    def __init__(self, *, connect: Callable[[], Any], tables: dict[str, Any], max_rows: int = 100,
                 paramstyle: str = "qmark"):
        super().__init__("sql", [DESCRIBE, QUERY])
        self._connect, self.max_rows, self._ph = connect, max_rows, "?" if paramstyle == "qmark" else "%s"
        self.tables: dict[str, dict[str, Any]] = {}
        for name, t in tables.items():
            cols = {c: k for c, k in t.get("columns", {}).items() if k != "deny"}
            for c, k in cols.items():
                if k != "plain" and not k.isalpha():
                    raise ValueError(f"{name}.{c}: klassen skal være plain, deny eller bogstaver som NAME.")
            sc = t.get("scope")
            if not t.get("open") and not sc:
                raise ValueError(f"Tabellen {name} skal have 'scope' eller 'open': true.")
            if sc and sc["column"] not in t.get("columns", {}):
                raise ValueError(f"Tabellen {name}: scope-kolonnen skal stå i columns.")
            self.tables[name] = {"columns": cols, "scope": sc, "open": bool(t.get("open"))}

    @classmethod
    def from_config(cls, conf: dict[str, Any], base: Path | None = None) -> "SqlConnector":
        dsn = conf["dsn"]
        if dsn.startswith("sqlite:///"):
            path = Path(dsn[len("sqlite:///"):]).expanduser()
            if not path.is_absolute() and base is not None:
                path = base / path
            uri = f"file:{path}?mode=ro"
            return cls(connect=lambda: sqlite3.connect(uri, uri=True), tables=conf["tables"],
                       max_rows=int(conf.get("max_rows", 100)))
        if dsn.startswith(("postgresql://", "postgres://")):
            try:
                import psycopg  # type: ignore[import-not-found]
            except ImportError:
                raise RuntimeError("PostgreSQL kræver pakken psycopg (pip install psycopg).")
            from .base import secret
            password = secret(conf["password_env"], "PostgreSQL") if conf.get("password_env") else None

            def pg():
                c = psycopg.connect(dsn, password=password) if password else psycopg.connect(dsn)
                c.read_only = True
                return c
            return cls(connect=pg, tables=conf["tables"], max_rows=int(conf.get("max_rows", 100)), paramstyle="format")
        raise ValueError("dsn skal starte med sqlite:/// eller postgresql://")

    def _table(self, name: Any) -> dict[str, Any]:
        if not isinstance(name, str) or name not in self.tables:
            raise ConnectorError("TABLE_NOT_ALLOWED", f"Tabellen {name!r} findes ikke for dig. Tilladt: {sorted(self.tables)}.")
        return self.tables[name]

    @staticmethod
    def _ident(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "describe_tables":
            out = {}
            for name, t in self.tables.items():
                allowed = (not t["scope"]) or bool(scope(case, t["scope"]["key"]))
                if allowed:
                    out[name] = {c: ("placeholder" if k != "plain" else "value") for c, k in t["columns"].items()}
            return {"tables": out}
        if tool != "query_table":
            raise ConnectorError("UNKNOWN_TOOL", tool)

        tname = args.get("table")
        t = self._table(tname)
        cols = args.get("columns") or []
        if not isinstance(cols, list) or not cols:
            raise ConnectorError("MISSING_FIELD", "Angiv mindst én kolonne.")
        filters = args.get("filters") or {}
        if not isinstance(filters, dict):
            raise ConnectorError("INVALID_FILTER", "filters skal være et objekt.")
        order = args.get("order_by")
        for c in [*cols, *filters, *([order] if order else [])]:
            if c not in t["columns"]:
                raise ConnectorError("COLUMN_NOT_ALLOWED", f"Kolonnen {c!r} findes ikke for dig i {tname}.")
        for v in filters.values():
            if not isinstance(v, (str, int, float, bool)):
                raise ConnectorError("INVALID_FILTER", "Filterværdier skal være tekst eller tal.")

        where, params = [], []
        for c, v in filters.items():
            where.append(f"{self._ident(c)} = {self._ph}")
            params.append(v)
        if t["scope"]:
            values = scope(case, t["scope"]["key"])
            if not values:
                raise ConnectorError("OUT_OF_SCOPE", f"Sagen giver ikke adgang til rækker i {tname}.")
            where.append(f"{self._ident(t['scope']['column'])} IN ({', '.join([self._ph] * len(values))})")
            params.extend(values)
        limit = max(1, min(int(args.get("limit") or 20), self.max_rows))
        sql = f"SELECT {', '.join(self._ident(c) for c in cols)} FROM {self._ident(tname)}"
        if where:
            sql += " WHERE " + " AND ".join(where)
        if order:
            sql += f" ORDER BY {self._ident(order)} {'DESC' if args.get('descending') else 'ASC'}"
        sql += f" LIMIT {limit}"

        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            rows = cur.fetchall()
        finally:
            conn.close()
        out = []
        for row in rows:
            rec = {}
            for c, v in zip(cols, row):
                kind = t["columns"][c]
                if kind != "plain" and v not in (None, ""):
                    rec[c] = case.vault.register(str(v), kind)   # [[KIND_n]]; også erstattet i andre felter
                else:
                    rec[c] = v
            out.append(rec)
        return {"table": tname, "count": len(out), "rows": out, "truncated": len(out) == limit}
