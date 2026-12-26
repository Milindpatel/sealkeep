# sealkeep

[![CI](https://github.com/Milindpatel/sealkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/Milindpatel/sealkeep/actions/workflows/ci.yml)

**sealkeep** is a Vault-style secrets manager written from scratch in Python on PostgreSQL. Its root key is split across operators with Shamir's Secret Sharing, which I implemented myself over GF(2⁸). Everything it stores passes through an AES-256-GCM *encryption barrier* that ties each ciphertext to its storage location. On top of that barrier it offers versioned key/value secrets with check-and-set, transit encryption-as-a-service, and **dynamic PostgreSQL credentials**: real login roles that are created on demand, leased, renewed and revoked by a reaper that several replicas can run safely at once. Access goes through path-based ACL policies with Vault's precedence rules, and every request is written to a **hash-chained, HMAC-redacted audit log**. If an audit entry can't be written, the request is refused.

It is a compact, readable implementation of the hard parts of a real secrets platform: key hierarchy, seal state, lease lifecycle, failure handling and tamper evidence.

## Features

- **Shamir unseal**: `init` splits a 256-bit unseal key into *N* shares with threshold *K* (GF(2⁸) arithmetic written from scratch and tested against the FIPS-197 worked example). Shares are submitted one by one. A wrong share is caught by AES-GCM authentication of the sealed keyring, and progress resets.
- **Encryption barrier**: a keyring of versioned data keys, itself sealed by the unseal key. Every stored value's AAD is its location (`kv/<path>/<version>`, `transit/<name>`, …), so if a DBA swaps two rows the read **fails authentication** instead of returning the wrong secret. `sys/rotate` adds a key term in O(1), and old terms stay readable.
- **KV v2**: versions, `cas` optimistic concurrency (exactly one writer wins a race), `cas_required`, soft delete / undelete / destroy, `max_versions` pruning, and one-level listing.
- **Transit**: AES-256-GCM encrypt/decrypt with optional context (AAD), key rotation, `rewrap`, `min_decryption_version` retirement (old key material is erased), batch operations with per-item errors, envelope data keys, and Ed25519 sign/verify.
- **Dynamic database credentials**: `GET database/creds/<role>` creates a real PostgreSQL role with a random password and `VALID UNTIL` set to the lease expiry. Renewal is capped by `max_ttl`. Revocation drops the role.
- **Leases and reaper**: due leases are claimed with `FOR UPDATE SKIP LOCKED`, so the reaper can run on many replicas at once. Failed revocations retry with exponential backoff and are parked as **`irrevocable`** after 6 attempts for an operator to force-revoke. Revoking a token revokes its leases.
- **Tokens**: only an HMAC of each token is stored. Tokens form a parent/child tree: a child's TTL is capped by its parent, and expiring or revoking a parent kills every descendant. Also covers use-limited tokens and orphan tokens (orphans need sudo).
- **ACL policies**: `*` globs, `+` single-segment wildcards, deny absorbing within a pattern, and Vault's "most specific pattern wins" tie-breakers. Separate `create`/`update` capabilities, plus `sudo` for privileged endpoints.
- **Audit log**: each entry stores `SHA-256(prev_hash ‖ canonical_json(entry))` with a contiguous seq, so `sys/audit/verify` finds the first edited or deleted row. Request values are HMAC'd (searchable via `sys/audit-hash`), and unseal keys are never logged. Writes **fail closed**.
- **Operator console** at `/ui`: seal status and share progress, unseal form, keyring term, live leases (including irrevocable ones), audit-chain verification and tail.
- **CLI**: `sealkeep operator init|unseal|seal|rotate|status`, `sealkeep kv put|get|list|delete`, `sealkeep audit verify|tail`, plus a raw `sealkeep api` command.

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        CLI[sealkeep CLI]
        UI[Operator console /ui]
        App[Applications]
    end

    subgraph Server["sealkeep server (FastAPI)"]
        AUD[Audit middleware<br/>fail-closed, HMAC-redacted]
        AUTH[Token auth + ACL<br/>most-specific match]
        KV[KV v2 engine]
        TR[Transit engine]
        DBE[Database engine]
        LM[Lease manager]
        BAR[Encryption barrier<br/>keyring terms, AES-256-GCM]
        SEAL[Seal state machine<br/>Shamir GF 2^8]
        W[Reaper thread<br/>SKIP LOCKED]
    end

    PG[(PostgreSQL<br/>ciphertext only)]
    TGT[(Target PostgreSQL<br/>dynamic roles)]

    CLI & UI & App --> AUD --> AUTH
    AUTH --> KV & TR & DBE
    KV & TR & DBE --> BAR
    SEAL -. unseal key .-> BAR
    DBE --> LM
    W --> LM
    LM -- revoke / renew --> DBE
    DBE -- CREATE / DROP ROLE --> TGT
    BAR --> PG
    AUD -- hash chain --> PG
    LM --> PG
```

**Key hierarchy**

```
unseal key (never stored) ──Shamir──▶ N shares held by operators
   │  AES-256-GCM, AAD "sealkeep/keyring/v1"
   ▼
keyring { terms[{term, key}], active_term, hmac_key }   (stored sealed)
   │  AES-256-GCM, AAD = storage location
   ▼
0x01 | term u32 | nonce | ciphertext+tag                (every stored secret)
```

| Module | Responsibility |
| --- | --- |
| `shamir.py` | GF(2⁸) field, split/combine |
| `barrier.py` | Keyring, location-bound encryption, seal/unseal state machine, rotation |
| `tokens.py`, `policy.py`, `policy_store.py` | Token tree, TTL/use limits, ACL compilation and precedence |
| `kv.py`, `transit.py`, `database.py` | Secrets engines |
| `leases.py` | Lease lifecycle, reaper, backoff, irrevocable parking |
| `audit.py` | Hash chain, redaction, verification |
| `api.py` | Routes, auth, ASGI audit middleware |

## Tech stack

Python 3.12+, FastAPI, psycopg 3 with psycopg-pool, PostgreSQL 16/17, `cryptography` (AES-GCM, Ed25519), pytest, ruff, mypy `--strict`, Docker, GitHub Actions.

## Quick start

With Docker:

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up --build -d
```

Or locally against your own PostgreSQL:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export SEALKEEP_DATABASE_URL=postgresql://postgres@localhost:5432/sealkeep
sealkeep server --port 8200 &
```

Then initialize, unseal and use it:

```bash
export SEALKEEP_ADDR=http://127.0.0.1:8200
sealkeep operator init --shares 3 --threshold 2 > init.json   # keep these safe!
export SEALKEEP_TOKEN=$(python -c "import json;print(json.load(open('init.json'))['root_token'])")

sealkeep operator seal
sealkeep operator unseal <share-1>
sealkeep operator unseal <share-2>          # -> "sealed": false

sealkeep kv put app/db username=app password=s3cret
sealkeep kv get app/db

sealkeep api POST transit/keys/orders
sealkeep api POST transit/encrypt/orders '{"plaintext":"aGVsbG8="}'

sealkeep api POST database/config '{"connection_url":"postgresql://postgres@localhost:5432/sealkeep"}'
sealkeep api POST database/roles/readonly '{"creation_statements":["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '"'"'{{password}}'"'"' VALID UNTIL '"'"'{{expiration}}'"'"'"],"default_ttl":60,"max_ttl":600}'
sealkeep api GET database/creds/readonly     # a real role; dropped when the lease expires

sealkeep audit verify                        # {"ok": true, "checked": ...}
open http://127.0.0.1:8200/ui
```

I ran each of these commands against a local server: the dynamic role appeared in `pg_roles` and the reaper dropped it once the lease expired.

### A least-privilege token

```bash
sealkeep api PUT sys/policies/acl/app '{"policy":{"path":{
  "secret/data/app/*":       {"capabilities":["create","read","update"]},
  "secret/data/app/admin":   {"capabilities":["deny"]},
  "database/creds/readonly": {"capabilities":["read"]}}}}'
sealkeep api POST auth/token/create '{"policies":["app"],"ttl":3600}'
```

## Testing

```bash
ruff check . && ruff format --check . && mypy
pytest                                                      # unit tests only
SEALKEEP_TEST_DATABASE_URL=postgresql://postgres@localhost:5432/sealkeep_test pytest   # + integration
```

The integration database is **wiped for every test**, and so are roles named `sk_*`, so point the variable at a throwaway database. The suite has 85 tests and covers:

- Shamir correctness over every threshold subset, plus GF(2⁸) identities
- Policy precedence edge cases
- Barrier location binding, tamper detection and rotation
- Concurrent `init` and concurrent CAS writes: exactly one winner each
- A row-swap attack on the KV table, and a check that no plaintext is stored at rest
- Child-token TTL cascades, use limits and tree revocation
- Real PostgreSQL role creation and revocation through the API, including the reaper, renewal capping and token-driven revocation
- The failing-revocation path: backoff, `irrevocable`, then force-revoke
- Audit tampering, detected by editing or deleting a row
- Fail-closed audit: when the log can't be written the request is rejected and the write never happens

CI runs lint, a format check, `mypy --strict`, a package build and the full suite on Python 3.12 and 3.13 against PostgreSQL 17, and builds the Docker image.

## Design decisions and trade-offs

- **Location-bound AAD instead of per-row MACs.** AES-GCM already authenticates, so putting the storage location in the AAD gives integrity across rows for free. The cost is that "renaming" a secret means re-encrypting it, which KV never needs.
- **Rotation is O(1) by design.** `sys/rotate` adds a key term and doesn't rewrite data. Old ciphertexts keep their term in the header. A background rewrap is on the roadmap.
- **Unseal state is per process.** Each replica holds its keyring in memory, the same model as Vault without auto-unseal. `Barrier.reload()` picks up a rotation done by another replica.
- **Lease first, then the credential.** The lease row is inserted inside an open transaction, the role is created, and only then does the lease commit. If role creation fails, no lease exists. If the process crashes after the role is created, `VALID UNTIL` still ends the role, so no credential outlives its TTL.
- **Irrevocable parking instead of silent drops.** A revocation that keeps failing is a security event, so it shows up in the UI and API until an operator acts.
- **The audit chain serializes writes.** One advisory lock per append keeps the chain linear and easy to verify. It caps throughput at roughly one fsync per request. Batching or Merkle-tree segments would lift that cap (see the roadmap). Deleting the newest entries can only be detected by anchoring the head hash outside the database, which is also on the roadmap.
- **Accessors are logged in clear, tokens only as HMACs.** That matches Vault's default and keeps the log useful during incident response.
- **JSON policies instead of HCL.** They're easier to validate and diff, and the matching semantics are the same.

## Roadmap

- Background rewrap of KV/transit ciphertext to the newest barrier term
- `sys/rekey` for new shares or threshold without changing the data keys
- External anchoring of the audit head hash (S3 object lock or a transparency log)
- An AppRole-style machine auth method with response-wrapped secret IDs
- Auto-unseal through a cloud KMS or an HSM (PKCS#11)
- Prometheus metrics for leases, reaper lag and audit latency

See the repository's issues for detailed feature proposals.

## License

[MIT](LICENSE)
