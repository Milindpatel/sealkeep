"""``sealkeep`` command-line client.

Talks to a running server at ``$SEALKEEP_ADDR`` (default http://127.0.0.1:8200)
using ``$SEALKEEP_TOKEN``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

import httpx


def _client() -> httpx.Client:
    headers = {}
    token = os.environ.get("SEALKEEP_TOKEN")
    if token:
        headers["X-Sealkeep-Token"] = token
    return httpx.Client(
        base_url=os.environ.get("SEALKEEP_ADDR", "http://127.0.0.1:8200"),
        headers=headers,
        timeout=30,
    )


def _call(method: str, path: str, body: Any = None, params: dict[str, Any] | None = None) -> Any:
    with _client() as client:
        response = client.request(method, "/v1/" + path.lstrip("/"), json=body, params=params)
    if response.status_code == 204:
        return None
    try:
        payload = response.json()
    except ValueError:
        payload = {"raw": response.text}
    if response.status_code >= 400:
        errors = payload.get("errors", [response.text]) if isinstance(payload, dict) else payload
        print(f"error ({response.status_code}): {'; '.join(map(str, errors))}", file=sys.stderr)
        raise SystemExit(2)
    return payload


def _print(value: Any) -> None:
    if value is not None:
        print(json.dumps(value, indent=2))


def _pairs(items: list[str]) -> dict[str, str]:
    data: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep:
            raise SystemExit(f"expected key=value, got {item!r}")
        data[key] = value
    return data


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sealkeep", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    server = sub.add_parser("server", help="run the API server")
    server.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container default
    server.add_argument("--port", type=int, default=8200)

    op = sub.add_parser("operator", help="init / unseal / seal / rotate / status")
    op_sub = op.add_subparsers(dest="op", required=True)
    init = op_sub.add_parser("init")
    init.add_argument("--shares", type=int, default=5)
    init.add_argument("--threshold", type=int, default=3)
    unseal = op_sub.add_parser("unseal")
    unseal.add_argument("key", nargs="?")
    unseal.add_argument("--reset", action="store_true")
    op_sub.add_parser("seal")
    op_sub.add_parser("rotate")
    op_sub.add_parser("status")

    kv = sub.add_parser("kv", help="versioned secrets")
    kv_sub = kv.add_subparsers(dest="kv", required=True)
    put = kv_sub.add_parser("put")
    put.add_argument("path")
    put.add_argument("pairs", nargs="+", help="key=value")
    put.add_argument("--cas", type=int)
    get = kv_sub.add_parser("get")
    get.add_argument("path")
    get.add_argument("--version", type=int)
    ls = kv_sub.add_parser("list")
    ls.add_argument("prefix", nargs="?", default="")
    rm = kv_sub.add_parser("delete")
    rm.add_argument("path")

    audit = sub.add_parser("audit", help="audit log tools")
    audit_sub = audit.add_subparsers(dest="audit", required=True)
    audit_sub.add_parser("verify")
    tail = audit_sub.add_parser("tail")
    tail.add_argument("-n", type=int, default=20)

    raw = sub.add_parser("api", help="raw API call, e.g. `sealkeep api POST transit/keys/app`")
    raw.add_argument("method")
    raw.add_argument("path")
    raw.add_argument("body", nargs="?", help="JSON body")

    args = parser.parse_args(argv)

    if args.cmd == "server":
        import uvicorn

        uvicorn.run("sealkeep.server:build", factory=True, host=args.host, port=args.port)
    elif args.cmd == "operator":
        if args.op == "init":
            _print(
                _call(
                    "POST",
                    "sys/init",
                    {"secret_shares": args.shares, "secret_threshold": args.threshold},
                )
            )
        elif args.op == "unseal":
            unseal_body = {"reset": True} if args.reset else {"key": args.key}
            _print(_call("POST", "sys/unseal", unseal_body))
        elif args.op == "seal":
            _call("POST", "sys/seal")
            print("sealed")
        elif args.op == "rotate":
            _print(_call("POST", "sys/rotate"))
        else:
            _print(_call("GET", "sys/seal-status"))
    elif args.cmd == "kv":
        if args.kv == "put":
            body: dict[str, Any] = {"data": _pairs(args.pairs)}
            if args.cas is not None:
                body["options"] = {"cas": args.cas}
            _print(_call("POST", f"secret/data/{args.path}", body))
        elif args.kv == "get":
            params = {"version": args.version} if args.version else None
            _print(_call("GET", f"secret/data/{args.path}", params=params))
        elif args.kv == "list":
            _print(
                _call("GET", f"secret/metadata/{args.prefix}", params={"list": "true"})
                if args.prefix
                else _call("GET", "secret/metadata")
            )
        else:
            _call("DELETE", f"secret/data/{args.path}")
            print("deleted")
    elif args.cmd == "audit":
        if args.audit == "verify":
            result = _call("GET", "sys/audit/verify")["data"]
            _print(result)
            raise SystemExit(0 if result["ok"] else 1)
        _print(_call("GET", "sys/audit/tail", params={"limit": args.n}))
    elif args.cmd == "api":
        _print(_call(args.method.upper(), args.path, json.loads(args.body) if args.body else None))


if __name__ == "__main__":
    main()
