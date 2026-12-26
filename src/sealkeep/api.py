"""HTTP API (FastAPI). Routes are thin: authorize, delegate to an engine, shape the response."""

from __future__ import annotations

import contextlib
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from importlib import resources
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import __version__
from .core import Core
from .errors import AuditFailure, InvalidRequest, PermissionDenied, SealkeepError
from .kv import normalize_path
from .policy import ACL
from .tokens import TokenEntry

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

TOKEN_HEADER = "x-sealkeep-token"  # noqa: S105 - header name
_UNAUDITED = ("/v1/sys/health", "/v1/sys/seal-status", "/ui", "/docs", "/openapi.json")
_BODY_OMITTED = ("/v1/sys/init", "/v1/sys/unseal")


# --------------------------------------------------------------------------- models
class InitBody(BaseModel):
    secret_shares: int = Field(5, ge=1, le=32)
    secret_threshold: int = Field(3, ge=1, le=32)


class UnsealBody(BaseModel):
    key: str | None = None
    reset: bool = False


class PolicyBody(BaseModel):
    policy: dict[str, Any]


class PathsBody(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=100)


class HashBody(BaseModel):
    input: str


class LeaseBody(BaseModel):
    lease_id: str
    increment: int | None = Field(None, ge=1)


class TokenCreateBody(BaseModel):
    policies: list[str] | None = None
    ttl: int | None = Field(None, ge=0)
    num_uses: int | None = Field(None, ge=1)
    display_name: str = Field("token", max_length=64)
    no_default_policy: bool = False
    no_parent: bool = False


class RenewBody(BaseModel):
    increment: int | None = Field(None, ge=1)


class AccessorBody(BaseModel):
    accessor: str


class KVOptions(BaseModel):
    cas: int | None = Field(None, ge=0)


class KVWriteBody(BaseModel):
    data: dict[str, Any]
    options: KVOptions = Field(default_factory=lambda: KVOptions(cas=None))


class VersionsBody(BaseModel):
    versions: list[int] = Field(min_length=1)


class KVMetaBody(BaseModel):
    max_versions: int | None = None
    cas_required: bool | None = None


class TransitKeyBody(BaseModel):
    type: Literal["aes256-gcm96", "ed25519"] = "aes256-gcm96"


class TransitConfigBody(BaseModel):
    min_decryption_version: int | None = None
    deletion_allowed: bool | None = None


class TransitBatchBody(BaseModel):
    plaintext: str | None = None
    ciphertext: str | None = None
    context: str | None = None
    batch_input: list[dict[str, Any]] | None = None

    def items(self, field: str) -> tuple[list[dict[str, Any]], bool]:
        if self.batch_input is not None:
            return self.batch_input, True
        value = getattr(self, field)
        if value is None:
            raise InvalidRequest(f"{field} is required")
        item: dict[str, Any] = {field: value}
        if self.context is not None:
            item["context"] = self.context
        return [item], False


class DataKeyBody(BaseModel):
    bits: int = 256


class SignBody(BaseModel):
    input: str


class VerifyBody(BaseModel):
    input: str
    signature: str


class DBConfigBody(BaseModel):
    connection_url: str
    verify_connection: bool = True


class DBRoleBody(BaseModel):
    creation_statements: list[str] = Field(min_length=1)
    revocation_statements: list[str] | None = None
    renew_statements: list[str] | None = None
    default_ttl: int = 3600
    max_ttl: int = 24 * 3600


# --------------------------------------------------------------------------- auth
@dataclass
class Ctx:
    entry: TokenEntry
    acl: ACL

    def require(self, path: str, capability: str, *, sudo: bool = False) -> None:
        if not self.acl.allowed(path, capability, sudo=sudo):
            raise PermissionDenied(f"permission denied: {capability} on {path}")

    def require_any(self, path: str, capabilities: tuple[str, ...]) -> None:
        if not any(self.acl.allowed(path, c) for c in capabilities):
            raise PermissionDenied(f"permission denied: {'/'.join(capabilities)} on {path}")


def presented_token(request_headers: Any) -> str | None:
    token = request_headers.get(TOKEN_HEADER)
    if token:
        return str(token)
    auth = request_headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return str(auth[7:].strip())
    return None


# --------------------------------------------------------------------------- audit middleware
class AuditMiddleware:
    """Pure ASGI middleware: request entry before the handler (fail closed), response after."""

    def __init__(self, app: Any, core: Core) -> None:
        self.app = app
        self.core = core

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path: str = scope.get("path", "")
        if scope["type"] != "http" or not path.startswith("/v1/") or path in _UNAUDITED:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        more = True
        while more:
            message = await receive()
            chunks.append(message.get("body", b""))
            more = message.get("more_body", False)
        body = b"".join(chunks)
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        token = presented_token(headers)
        request_id = str(uuid.uuid4())
        audit = self.core.audit
        entry: dict[str, Any] = {
            "type": "request",
            "request_id": request_id,
            "method": scope.get("method"),
            "path": path,
            "query": scope.get("query_string", b"").decode()[:500] or None,
            "remote": (scope.get("client") or ["?"])[0],
            "token": audit.hmac(token) if token else None,
        }
        if path not in _BODY_OMITTED and body:
            try:
                entry["body"] = audit.redact(json.loads(body))
            except ValueError:
                entry["body"] = "<non-json>"
        try:
            await run_in_threadpool(audit.append, entry)
        except AuditFailure as exc:
            response = JSONResponse({"errors": [exc.message]}, status_code=503)
            await response(scope, receive, send)
            return

        status = {"code": 500}

        async def capture(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, replay, capture)
        finally:
            # The request entry already exists; a lost response entry is tolerated.
            with contextlib.suppress(AuditFailure):
                await run_in_threadpool(
                    audit.append,
                    {"type": "response", "request_id": request_id, "status": status["code"]},
                )


# --------------------------------------------------------------------------- app
def create_app(core: Core) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        core.start_worker()
        yield

    app = FastAPI(title="sealkeep", version=__version__, lifespan=lifespan)
    app.add_middleware(AuditMiddleware, core=core)  # type: ignore[arg-type]

    @app.exception_handler(SealkeepError)
    async def domain_error(_: Request, exc: SealkeepError) -> JSONResponse:
        return JSONResponse({"errors": [exc.message]}, status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        messages = [
            f"{'.'.join(str(p) for p in e['loc'] if p != 'body')}: {e['msg']}" for e in exc.errors()
        ]
        return JSONResponse({"errors": messages}, status_code=400)

    def ctx(request: Request) -> Ctx:
        core.barrier.keyring()  # raises Sealed
        token = presented_token(request.headers)
        if not token:
            raise PermissionDenied("permission denied: missing token")
        entry = core.tokens.authenticate(token)
        return Ctx(entry=entry, acl=core.tokens.acl_for(entry))

    Auth = Depends(ctx)

    # ------------------------------------------------------------------ ui
    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/ui")

    @app.get("/ui", include_in_schema=False)
    def ui() -> HTMLResponse:
        return HTMLResponse(resources.files("sealkeep").joinpath("static/index.html").read_text())

    # ------------------------------------------------------------------ sys: seal lifecycle
    @app.get("/v1/sys/health")
    def health() -> JSONResponse:
        status = core.barrier.status()
        code = 501 if not status["initialized"] else 503 if status["sealed"] else 200
        return JSONResponse(
            {
                "initialized": status["initialized"],
                "sealed": status["sealed"],
                "version": __version__,
            },
            status_code=code,
        )

    @app.get("/v1/sys/seal-status")
    def seal_status() -> dict[str, Any]:
        return core.barrier.status()

    @app.post("/v1/sys/init")
    def init(body: InitBody) -> dict[str, Any]:
        if body.secret_threshold > body.secret_shares:
            raise InvalidRequest("secret_threshold cannot exceed secret_shares")
        return core.initialize(body.secret_shares, body.secret_threshold)

    @app.post("/v1/sys/unseal")
    def unseal(body: UnsealBody) -> dict[str, Any]:
        if body.reset:
            core.barrier.reset_progress()
            return core.barrier.status()
        if not body.key:
            raise InvalidRequest("key is required")
        return core.barrier.submit_share(body.key)

    @app.post("/v1/sys/seal", status_code=204)
    def seal(c: Ctx = Auth) -> None:
        c.require("sys/seal", "update", sudo=True)
        core.barrier.seal()

    @app.post("/v1/sys/rotate")
    def rotate(c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/rotate", "update", sudo=True)
        term = core.barrier.rotate()
        return {"term": term.term, "install_time": term.installed_at}

    @app.get("/v1/sys/key-status")
    def key_status(c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/key-status", "read")
        keyring = core.barrier.keyring()
        active = keyring.terms[keyring.active_term]
        return {
            "term": active.term,
            "install_time": active.installed_at,
            "terms": sorted(keyring.terms),
        }

    # ------------------------------------------------------------------ sys: policies
    @app.get("/v1/sys/policies/acl")
    def list_policies(c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/policies/acl", "list")
        return {"data": {"keys": core.policies.list()}}

    @app.get("/v1/sys/policies/acl/{name}")
    def read_policy(name: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"sys/policies/acl/{name}", "read")
        return {"data": {"name": name, "policy": core.policies.get(name)}}

    @app.put("/v1/sys/policies/acl/{name}", status_code=204)
    @app.post("/v1/sys/policies/acl/{name}", status_code=204)
    def write_policy(name: str, body: PolicyBody, c: Ctx = Auth) -> None:
        c.require_any(f"sys/policies/acl/{name}", ("create", "update"))
        core.policies.put(name, body.policy)

    @app.delete("/v1/sys/policies/acl/{name}", status_code=204)
    def delete_policy(name: str, c: Ctx = Auth) -> None:
        c.require(f"sys/policies/acl/{name}", "delete")
        core.policies.delete(name)

    @app.post("/v1/sys/capabilities-self")
    def capabilities_self(body: PathsBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/capabilities-self", "update")
        return {"data": {p: c.acl.capabilities(p.strip("/")) for p in body.paths}}

    # ------------------------------------------------------------------ sys: audit
    @app.post("/v1/sys/audit-hash")
    def audit_hash(body: HashBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/audit-hash", "update")
        return {"data": {"hash": core.audit.hmac(body.input)}}

    @app.get("/v1/sys/audit/verify")
    def audit_verify(c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/audit/verify", "read", sudo=True)
        return {"data": core.audit.verify()}

    @app.get("/v1/sys/audit/tail")
    def audit_tail(c: Ctx = Auth, limit: int = Query(50, ge=1, le=500)) -> dict[str, Any]:
        c.require("sys/audit/tail", "read", sudo=True)
        return {"data": {"entries": core.audit.tail(limit)}}

    # ------------------------------------------------------------------ sys: leases
    @app.get("/v1/sys/leases")
    def list_leases(
        c: Ctx = Auth,
        prefix: str = "",
        state: Literal["active", "irrevocable"] | None = None,
    ) -> dict[str, Any]:
        c.require("sys/leases", "list", sudo=True)
        return {"data": {"leases": core.leases.list(prefix, state)}}

    @app.post("/v1/sys/leases/lookup")
    def lease_lookup(body: LeaseBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/leases/lookup", "update")
        return {"data": core.leases.lookup(body.lease_id)}

    @app.post("/v1/sys/leases/renew")
    def lease_renew(body: LeaseBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("sys/leases/renew", "update")
        lease = core.leases.renew(body.lease_id, body.increment)
        return {"lease_id": lease["id"], "lease_duration": lease["ttl"], "renewable": True}

    @app.post("/v1/sys/leases/revoke", status_code=204)
    def lease_revoke(body: LeaseBody, c: Ctx = Auth) -> None:
        c.require("sys/leases/revoke", "update")
        core.leases.revoke(body.lease_id)

    @app.post("/v1/sys/leases/revoke-prefix/{prefix:path}")
    def lease_revoke_prefix(prefix: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"sys/leases/revoke-prefix/{prefix}", "update", sudo=True)
        return {"data": {"revoked": core.leases.revoke_prefix(prefix)}}

    @app.post("/v1/sys/leases/revoke-force/{prefix:path}")
    def lease_revoke_force(prefix: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"sys/leases/revoke-force/{prefix}", "update", sudo=True)
        return {"data": {"removed": core.leases.force_revoke_prefix(prefix)}}

    # ------------------------------------------------------------------ auth/token
    def auth_block(token: str, entry: TokenEntry) -> dict[str, Any]:
        return {
            "auth": {
                "client_token": token,
                "accessor": entry.accessor,
                "policies": entry.policies,
                "lease_duration": entry.remaining(core.clock()) or 0,
                "renewable": entry.expires_at is not None,
                "num_uses": entry.num_uses,
            }
        }

    @app.post("/v1/auth/token/create")
    def token_create(body: TokenCreateBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require_any("auth/token/create", ("create", "update"))
        if body.no_parent:
            c.require("auth/token/create-orphan", "update", sudo=True)
        token, entry = core.tokens.create(
            c.entry,
            policies=body.policies,
            ttl=body.ttl,
            num_uses=body.num_uses,
            display_name=body.display_name,
            no_default_policy=body.no_default_policy,
            orphan=body.no_parent,
        )
        return auth_block(token, entry)

    @app.get("/v1/auth/token/lookup-self")
    def token_lookup_self(c: Ctx = Auth) -> dict[str, Any]:
        c.require("auth/token/lookup-self", "read")
        return {"data": c.entry.public(core.clock())}

    @app.post("/v1/auth/token/renew-self")
    def token_renew_self(body: RenewBody | None = None, c: Ctx = Auth) -> dict[str, Any]:
        c.require("auth/token/renew-self", "update")
        increment = body.increment if body else None
        return {"data": core.tokens.renew(c.entry, increment).public(core.clock())}

    @app.post("/v1/auth/token/revoke-self", status_code=204)
    def token_revoke_self(c: Ctx = Auth) -> None:
        c.require("auth/token/revoke-self", "update")
        core.tokens.revoke(c.entry.accessor)

    @app.post("/v1/auth/token/lookup-accessor")
    def token_lookup_accessor(body: AccessorBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("auth/token/lookup-accessor", "update")
        entry = core.tokens.lookup_accessor(body.accessor)
        if entry is None:
            raise InvalidRequest("invalid accessor")
        return {"data": entry.public(core.clock())}

    @app.post("/v1/auth/token/revoke-accessor", status_code=204)
    def token_revoke_accessor(body: AccessorBody, c: Ctx = Auth) -> None:
        c.require("auth/token/revoke-accessor", "update")
        if core.tokens.revoke(body.accessor) == 0:
            raise InvalidRequest("invalid accessor")

    # ------------------------------------------------------------------ secret (KV v2)
    def kv_path(path: str) -> str:
        return normalize_path(path)

    @app.get("/v1/secret/data/{path:path}")
    def kv_read(path: str, c: Ctx = Auth, version: int | None = Query(None, ge=1)) -> Any:
        p = kv_path(path)
        c.require(f"secret/data/{p}", "read")
        return {"data": core.kv.get(p, version)}

    @app.put("/v1/secret/data/{path:path}")
    @app.post("/v1/secret/data/{path:path}")
    def kv_write(path: str, body: KVWriteBody, c: Ctx = Auth) -> dict[str, Any]:
        p = kv_path(path)
        c.require(f"secret/data/{p}", "update" if core.kv.exists(p) else "create")
        return {"data": core.kv.put(p, body.data, body.options.cas)}

    @app.delete("/v1/secret/data/{path:path}", status_code=204)
    def kv_delete_latest(path: str, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require(f"secret/data/{p}", "delete")
        core.kv.delete_latest(p)

    @app.post("/v1/secret/delete/{path:path}", status_code=204)
    def kv_delete(path: str, body: VersionsBody, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require(f"secret/delete/{p}", "update")
        core.kv.delete_versions(p, body.versions, True)

    @app.post("/v1/secret/undelete/{path:path}", status_code=204)
    def kv_undelete(path: str, body: VersionsBody, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require(f"secret/undelete/{p}", "update")
        core.kv.delete_versions(p, body.versions, False)

    @app.post("/v1/secret/destroy/{path:path}", status_code=204)
    def kv_destroy(path: str, body: VersionsBody, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require(f"secret/destroy/{p}", "update")
        core.kv.destroy_versions(p, body.versions)

    @app.get("/v1/secret/metadata")
    def kv_list_root(c: Ctx = Auth) -> dict[str, Any]:
        c.require("secret/metadata/", "list")
        return {"data": {"keys": core.kv.list("")}}

    @app.get("/v1/secret/metadata/{path:path}")
    def kv_metadata(path: str, c: Ctx = Auth, list_: bool = Query(False, alias="list")) -> Any:
        p = normalize_path(path, allow_empty=True)
        if list_ or path.endswith("/"):
            c.require(f"secret/metadata/{p}/" if p else "secret/metadata/", "list")
            return {"data": {"keys": core.kv.list(p)}}
        c.require(f"secret/metadata/{p}", "read")
        return {"data": core.kv.read_metadata(p)}

    @app.post("/v1/secret/metadata/{path:path}", status_code=204)
    def kv_write_metadata(path: str, body: KVMetaBody, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require_any(f"secret/metadata/{p}", ("create", "update"))
        core.kv.write_metadata(p, body.max_versions, body.cas_required)

    @app.delete("/v1/secret/metadata/{path:path}", status_code=204)
    def kv_delete_metadata(path: str, c: Ctx = Auth) -> None:
        p = kv_path(path)
        c.require(f"secret/metadata/{p}", "delete")
        core.kv.delete_metadata(p)

    # ------------------------------------------------------------------ transit
    @app.get("/v1/transit/keys")
    def transit_list(c: Ctx = Auth) -> dict[str, Any]:
        c.require("transit/keys", "list")
        return {"data": {"keys": core.transit.names()}}

    @app.post("/v1/transit/keys/{name}")
    def transit_create(
        name: str, body: TransitKeyBody | None = None, c: Ctx = Auth
    ) -> dict[str, Any]:
        c.require_any(f"transit/keys/{name}", ("create", "update"))
        key_type = body.type if body else "aes256-gcm96"
        return {"data": core.transit.create(name, key_type).public()}

    @app.get("/v1/transit/keys/{name}")
    def transit_read(name: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/keys/{name}", "read")
        return {"data": core.transit.get(name).public()}

    @app.delete("/v1/transit/keys/{name}", status_code=204)
    def transit_delete(name: str, c: Ctx = Auth) -> None:
        c.require(f"transit/keys/{name}", "delete")
        core.transit.delete(name)

    @app.post("/v1/transit/keys/{name}/rotate")
    def transit_rotate(name: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/keys/{name}/rotate", "update")
        return {"data": core.transit.rotate(name).public()}

    @app.post("/v1/transit/keys/{name}/config")
    def transit_config(name: str, body: TransitConfigBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/keys/{name}/config", "update")
        key = core.transit.configure(name, body.min_decryption_version, body.deletion_allowed)
        return {"data": key.public()}

    def batch_response(results: list[dict[str, Any]], batched: bool) -> dict[str, Any]:
        return {"data": {"batch_results": results} if batched else results[0]}

    @app.post("/v1/transit/encrypt/{name}")
    def transit_encrypt(name: str, body: TransitBatchBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/encrypt/{name}", "update")
        items, batched = body.items("plaintext")
        return batch_response(core.transit.encrypt(name, items), batched)

    @app.post("/v1/transit/decrypt/{name}")
    def transit_decrypt(name: str, body: TransitBatchBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/decrypt/{name}", "update")
        items, batched = body.items("ciphertext")
        return batch_response(core.transit.decrypt(name, items), batched)

    @app.post("/v1/transit/rewrap/{name}")
    def transit_rewrap(name: str, body: TransitBatchBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/rewrap/{name}", "update")
        items, batched = body.items("ciphertext")
        return batch_response(core.transit.rewrap(name, items), batched)

    @app.post("/v1/transit/datakey/{kind}/{name}")
    def transit_datakey(
        kind: Literal["plaintext", "wrapped"],
        name: str,
        body: DataKeyBody | None = None,
        c: Ctx = Auth,
    ) -> dict[str, Any]:
        c.require(f"transit/datakey/{kind}/{name}", "update")
        bits = body.bits if body else 256
        return {"data": core.transit.datakey(name, kind == "plaintext", bits)}

    @app.post("/v1/transit/sign/{name}")
    def transit_sign(name: str, body: SignBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/sign/{name}", "update")
        return {"data": core.transit.sign(name, body.input)}

    @app.post("/v1/transit/verify/{name}")
    def transit_verify(name: str, body: VerifyBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"transit/verify/{name}", "update")
        return {"data": {"valid": core.transit.verify(name, body.input, body.signature)}}

    # ------------------------------------------------------------------ database
    @app.post("/v1/database/config")
    def db_configure(body: DBConfigBody, c: Ctx = Auth) -> dict[str, Any]:
        c.require("database/config", "update", sudo=True)
        return {"data": core.database.configure(body.connection_url, body.verify_connection)}

    @app.get("/v1/database/config")
    def db_read_config(c: Ctx = Auth) -> dict[str, Any]:
        c.require("database/config", "read")
        return {"data": core.database.read_config()}

    @app.get("/v1/database/roles")
    def db_list_roles(c: Ctx = Auth) -> dict[str, Any]:
        c.require("database/roles", "list")
        return {"data": {"keys": core.database.list_roles()}}

    @app.post("/v1/database/roles/{name}", status_code=204)
    def db_write_role(name: str, body: DBRoleBody, c: Ctx = Auth) -> None:
        c.require_any(f"database/roles/{name}", ("create", "update"))
        core.database.write_role(
            name,
            body.creation_statements,
            body.revocation_statements,
            body.renew_statements,
            body.default_ttl,
            body.max_ttl,
        )

    @app.get("/v1/database/roles/{name}")
    def db_read_role(name: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"database/roles/{name}", "read")
        return {"data": core.database.read_role(name)}

    @app.delete("/v1/database/roles/{name}", status_code=204)
    def db_delete_role(name: str, c: Ctx = Auth) -> None:
        c.require(f"database/roles/{name}", "delete")
        core.database.delete_role(name)

    @app.get("/v1/database/creds/{role}")
    def db_creds(role: str, c: Ctx = Auth) -> dict[str, Any]:
        c.require(f"database/creds/{role}", "read")
        return core.database.generate(role, c.entry.accessor, core.leases)

    @app.get("/v1/sys/init")
    def init_status() -> dict[str, Any]:
        return {"initialized": core.barrier.status()["initialized"]}

    return app
