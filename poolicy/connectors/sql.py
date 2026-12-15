"""SQL databases: the agent can look up allowed tables and columns, never write raw SQL.

    "sql": {
      "dsn": "sqlite:///customers.db",              // or postgresql://... (needs the psycopg package)
      "max_rows": 100,
      "tables": {
        "customers": {
          "scope": {"column": "id", "key": "sql_customer"},   // only rows for the case's customer(s)
          "columns": {"id": "plain", "name": "NAME", "email": "EMAIL", "phone": "PHONE",
                      "city": "plain", "cpr": "deny"}
        },
        "products": {"open": true, "columns": {"sku": "plain", "title": "plain", "price_ore": "plain"}}
      }
    }

Column classes:
  plain               shown as it is
  NAME, EMAIL, PHONE, CPR, ACCOUNT, ADDRESS, ...   shown as a placeholder, e.g. [[NAME_1]]
  deny                does not exist for the agent: cannot be selected, filtered or sorted on
Columns that are not on the list do not exist for the agent either.

A table is only readable if it has either "scope" (rows limited to the case's values) or
"open": true (data without personal data, e.g. products). Queries are built by poolicy with
parameters; table and column names only come from the setup. The connection is read-only.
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
                    raise ValueError(f"{name}.{c}: the class must be plain, deny or capitals like NAME.")
            sc = t.get("scope")
            if not t.get("open") and not sc:
                raise ValueError(f"The table {name} must have 'scope' or 'open': true.")
            if sc and sc["column"] not in t.get("columns", {}):
                raise ValueError(f"The table {name}: the scope column must be in columns.")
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
                raise RuntimeError("PostgreSQL needs the psycopg package (pip install psycopg).")
            from .base import secret
            password = secret(conf["password_env"], "PostgreSQL") if conf.get("password_env") else None

            def pg():
                c = psycopg.connect(dsn, password=password) if password else psycopg.connect(dsn)
                c.read_only = True
                return c
            return cls(connect=pg, tables=conf["tables"], max_rows=int(conf.get("max_rows", 100)), paramstyle="format")
        raise ValueError("dsn must start with sqlite:/// or postgresql://")

    def _table(self, name: Any) -> dict[str, Any]:
        if not isinstance(name, str) or name not in self.tables:
            raise ConnectorError("TABLE_NOT_ALLOWED", f"The table {name!r} does not exist for you. Allowed: {sorted(self.tables)}.")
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
            raise ConnectorError("INVALID_FILTER", "filters must be an object.")
        order = args.get("order_by")
        for c in [*cols, *filters, *([order] if order else [])]:
            if c not in t["columns"]:
                raise ConnectorError("COLUMN_NOT_ALLOWED", f"The column {c!r} does not exist for you in {tname}.")
        for v in filters.values():
            if not isinstance(v, (str, int, float, bool)):
                raise ConnectorError("INVALID_FILTER", "Filter values must be text or numbers.")

        where, params = [], []
        for c, v in filters.items():
            where.append(f"{self._ident(c)} = {self._ph}")
            params.append(v)
        if t["scope"]:
            values = scope(case, t["scope"]["key"])
            if not values:
                raise ConnectorError("OUT_OF_SCOPE", f"The case does not give access to rows in {tname}.")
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
                    rec[c] = case.vault.register(str(v), kind)   # [[KIND_n]]; also replaced in other fields
                else:
                    rec[c] = v
            out.append(rec)
        return {"table": tname, "count": len(out), "rows": out, "truncated": len(out) == limit}
