"""CRUD for named ACL policies."""

from __future__ import annotations

import json
from typing import Any

from .errors import InvalidRequest, NotFound
from .policy import DEFAULT_POLICY, ROOT_POLICY, parse_policy, validate_name
from .storage import Database


class PolicyStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def put(self, name: str, body: Any) -> None:
        validate_name(name)
        if name == ROOT_POLICY:
            raise InvalidRequest("the root policy is built in and cannot be modified")
        parse_policy(body)
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO sk_policies (name, body) VALUES (%s, %s::jsonb)"
                " ON CONFLICT (name) DO UPDATE SET body = EXCLUDED.body, updated_at = now()",
                (name, json.dumps(body)),
            )

    def get(self, name: str) -> dict[str, Any]:
        with self.db.tx() as conn:
            row = conn.execute("SELECT body FROM sk_policies WHERE name = %s", (name,)).fetchone()
        if row is None:
            raise NotFound(f"no policy named {name!r}")
        body: dict[str, Any] = row["body"]
        return body

    def list(self) -> list[str]:
        with self.db.tx() as conn:
            rows = conn.execute("SELECT name FROM sk_policies ORDER BY name").fetchall()
        return [ROOT_POLICY, *(r["name"] for r in rows)]

    def delete(self, name: str) -> None:
        if name in (ROOT_POLICY, DEFAULT_POLICY):
            raise InvalidRequest(f"the {name} policy cannot be deleted")
        with self.db.tx() as conn:
            conn.execute("DELETE FROM sk_policies WHERE name = %s", (name,))
