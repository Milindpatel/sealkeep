"""Path-based ACL policies with Vault-compatible precedence.

A policy document::

    {"path": {
        "secret/data/app/*":     {"capabilities": ["read", "list"]},
        "secret/data/app/admin": {"capabilities": ["deny"]},
        "secret/data/+/shared":  {"capabilities": ["read"]}
    }}

* ``*`` is a glob and may only appear as the last character.
* ``+`` matches exactly one path segment.
* All of a token's policies are merged into one ACL (capabilities union per
  pattern, ``deny`` absorbing), then the **single most specific** matching
  pattern decides. A more specific allow therefore overrides a broader deny,
  and a more specific deny overrides a broader allow — exactly like Vault.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .errors import InvalidRequest

CAPABILITIES = frozenset({"create", "read", "update", "delete", "list", "sudo", "deny"})
ROOT_POLICY = "root"
DEFAULT_POLICY = "default"

DEFAULT_POLICY_BODY: dict[str, Any] = {
    "path": {
        "auth/token/lookup-self": {"capabilities": ["read"]},
        "auth/token/renew-self": {"capabilities": ["update"]},
        "auth/token/revoke-self": {"capabilities": ["update"]},
        "sys/capabilities-self": {"capabilities": ["update"]},
        "sys/leases/lookup": {"capabilities": ["update"]},
    }
}

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")


@dataclass(frozen=True)
class Rule:
    pattern: str
    capabilities: frozenset[str]
    regex: re.Pattern[str]

    @property
    def priority(self) -> tuple[int, int, int, int, str]:
        """Higher sorts as more specific (Vault's documented tie-breakers)."""
        indices = [i for i, ch in enumerate(self.pattern) if ch in "*+"]
        first_wildcard = indices[0] if indices else len(self.pattern) + 1
        is_exact_end = 0 if self.pattern.endswith("*") else 1
        plus_segments = self.pattern.split("/").count("+")
        return (first_wildcard, is_exact_end, -plus_segments, len(self.pattern), self.pattern)


def validate_name(name: str) -> str:
    if not _NAME_RE.match(name):
        raise InvalidRequest("policy name must match [a-z0-9][a-z0-9_.-]{0,127}")
    return name


def compile_pattern(pattern: str) -> re.Pattern[str]:
    if not pattern or pattern.startswith("/"):
        raise InvalidRequest(f"invalid policy path {pattern!r}")
    if "*" in pattern[:-1]:
        raise InvalidRequest(f"'*' may only be the last character in {pattern!r}")
    glob = pattern.endswith("*")
    body = pattern[:-1] if glob else pattern
    parts: list[str] = []
    for segment in body.split("/"):
        if segment == "+":
            parts.append("[^/]+")
        elif "+" in segment:
            raise InvalidRequest(f"'+' must be a whole path segment in {pattern!r}")
        else:
            parts.append(re.escape(segment))
    regex = "/".join(parts) + (".*" if glob else "")
    return re.compile(f"^{regex}$", re.DOTALL)


def parse_policy(body: Any) -> dict[str, frozenset[str]]:
    if not isinstance(body, dict) or not isinstance(body.get("path"), dict):
        raise InvalidRequest('policy must be an object with a "path" map')
    rules: dict[str, frozenset[str]] = {}
    for pattern, spec in body["path"].items():
        if not isinstance(spec, dict) or not isinstance(spec.get("capabilities"), list):
            raise InvalidRequest(f"path {pattern!r} needs a capabilities list")
        caps = frozenset(str(c) for c in spec["capabilities"])
        unknown = caps - CAPABILITIES
        if unknown:
            raise InvalidRequest(f"unknown capabilities {sorted(unknown)} on {pattern!r}")
        compile_pattern(pattern)
        rules[pattern] = caps
    return rules


class ACL:
    def __init__(self, policies: list[dict[str, frozenset[str]]], root: bool = False) -> None:
        self.root = root
        merged: dict[str, set[str]] = {}
        for policy in policies:
            for pattern, caps in policy.items():
                merged.setdefault(pattern, set()).update(caps)
        self.rules = sorted(
            (
                Rule(p, frozenset({"deny"}) if "deny" in c else frozenset(c), compile_pattern(p))
                for p, c in merged.items()
            ),
            key=lambda r: r.priority,
            reverse=True,
        )

    def match(self, path: str) -> Rule | None:
        for rule in self.rules:  # sorted most-specific first
            if rule.regex.match(path):
                return rule
        return None

    def capabilities(self, path: str) -> list[str]:
        if self.root:
            return ["root"]
        rule = self.match(path)
        if rule is None:
            return ["deny"]
        return sorted(rule.capabilities)

    def allowed(self, path: str, capability: str, *, sudo: bool = False) -> bool:
        if self.root:
            return True
        rule = self.match(path)
        if rule is None or "deny" in rule.capabilities:
            return False
        if sudo and "sudo" not in rule.capabilities:
            return False
        return capability in rule.capabilities
