-- sealkeep schema. Idempotent: safe to run on every start.
-- Secret material only ever lands here as barrier ciphertext (bytea).

CREATE TABLE IF NOT EXISTS sk_seal_config (
    id              smallint PRIMARY KEY CHECK (id = 1),
    shares          smallint NOT NULL,
    threshold       smallint NOT NULL,
    sealed_keyring  bytea    NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sk_policies (
    name        text PRIMARY KEY,
    body        jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sk_tokens (
    accessor         text PRIMARY KEY,
    token_hash       text NOT NULL UNIQUE,
    parent_accessor  text REFERENCES sk_tokens (accessor) ON DELETE CASCADE,
    policies         text[] NOT NULL,
    display_name     text NOT NULL,
    ttl_seconds      integer,
    expires_at       timestamptz,
    num_uses         integer,
    created_at       timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sk_tokens_parent ON sk_tokens (parent_accessor);
CREATE INDEX IF NOT EXISTS sk_tokens_expiry ON sk_tokens (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS sk_kv_meta (
    path             text PRIMARY KEY,
    current_version  integer NOT NULL DEFAULT 0,
    max_versions     integer NOT NULL DEFAULT 10,
    cas_required     boolean NOT NULL DEFAULT false,
    created_at       timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS sk_kv_versions (
    path        text NOT NULL REFERENCES sk_kv_meta (path) ON DELETE CASCADE,
    version     integer NOT NULL,
    ciphertext  bytea,
    created_at  timestamptz NOT NULL,
    deleted_at  timestamptz,
    destroyed   boolean NOT NULL DEFAULT false,
    PRIMARY KEY (path, version)
);

CREATE TABLE IF NOT EXISTS sk_transit_keys (
    name                    text PRIMARY KEY,
    key_type                text NOT NULL,
    latest_version          integer NOT NULL,
    min_decryption_version  integer NOT NULL DEFAULT 1,
    deletion_allowed        boolean NOT NULL DEFAULT false,
    material                bytea NOT NULL,
    created_at              timestamptz NOT NULL,
    updated_at              timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS sk_kv_store (
    key         text PRIMARY KEY,
    ciphertext  bytea NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sk_db_roles (
    name                   text PRIMARY KEY,
    creation_statements    text[] NOT NULL,
    revocation_statements  text[] NOT NULL,
    renew_statements       text[] NOT NULL,
    default_ttl            integer NOT NULL,
    max_ttl                integer NOT NULL,
    updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sk_leases (
    lease_id         text PRIMARY KEY,
    engine           text NOT NULL,
    token_accessor   text,
    revoke_data      jsonb NOT NULL,
    renewable        boolean NOT NULL,
    issued_at        timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    max_expires_at   timestamptz NOT NULL,
    state            text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'irrevocable')),
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL,
    last_error       text
);
CREATE INDEX IF NOT EXISTS sk_leases_due ON sk_leases (next_attempt_at) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS sk_leases_token ON sk_leases (token_accessor);

CREATE TABLE IF NOT EXISTS sk_audit_log (
    seq        bigint PRIMARY KEY,
    entry      jsonb NOT NULL,
    prev_hash  bytea NOT NULL,
    hash       bytea NOT NULL
);
