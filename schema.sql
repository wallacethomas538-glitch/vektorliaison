-- VektùrLiaison v1 Remediated v2 Schema (SQLite-first WAL mode, Postgres-portable concepts)
-- Strict $0.00 free-only quota enforcement, tamper-evident hash-chained ledger,
-- authenticated Wallace approver credentials (salted PBKDF2-HMAC-SHA256),
-- full operation-bound single-use HMAC-SHA256 approval tokens,
-- anti-laundering builder history, separated execution receipts,
-- real RPM/daily quota windows, and lease-owned crash-durable envelope queue.

CREATE TABLE IF NOT EXISTS threads (
    thread_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'OPEN',
            'IN_PROGRESS',
            'PENDING_VERIFICATION',
            'PENDING_HUMAN_APPROVAL',
            'EXECUTION_AUTHORIZED',
            'EXECUTION_INITIATED',
            'FAILED',
            'UNCERTAIN',
            'CONFLICT',
            'DEGRADED_WAIT',
            'ESCALATED_TO_WALLACE',
            'COMPLETE'
        )
    ),
    assigned_by TEXT,
    last_builder_actor TEXT,
    verifier_actor TEXT,
    branch_name TEXT,
    hop_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        status != 'COMPLETE'
        OR (
            verifier_actor IS NOT NULL
            AND last_builder_actor IS NOT NULL
            AND verifier_actor != last_builder_actor
        )
    )
);

CREATE TABLE IF NOT EXISTS thread_builders (
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    actor TEXT NOT NULL,
    first_built_at TEXT NOT NULL,
    PRIMARY KEY (thread_id, actor)
);

CREATE TABLE IF NOT EXISTS approver_credentials (
    credential_id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    salt_hex TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    iterations INTEGER NOT NULL DEFAULT 200000,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_bootstrap (
    bootstrap_id INTEGER PRIMARY KEY CHECK (bootstrap_id = 1),
    admin_credential_id TEXT NOT NULL REFERENCES approver_credentials(credential_id),
    bootstrapped_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id TEXT NOT NULL UNIQUE,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    actor TEXT NOT NULL,
    action_type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_artifact_ref TEXT,
    untrusted_flag INTEGER NOT NULL DEFAULT 0 CHECK (untrusted_flag IN (0, 1)),
    prev_entry_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_ledger_update
BEFORE UPDATE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is immutable: UPDATE not allowed');
END;

CREATE TRIGGER IF NOT EXISTS prevent_ledger_delete
BEFORE DELETE ON ledger_entries
BEGIN
    SELECT RAISE(ABORT, 'ledger_entries is immutable: DELETE not allowed');
END;

CREATE TABLE IF NOT EXISTS approvals (
    token_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    action_scope TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    target TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    params_json TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    branch_name TEXT,
    operation_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('PENDING', 'APPROVED', 'REJECTED', 'CONSUMED', 'EXPIRED')
    ),
    requested_by TEXT NOT NULL,
    decided_by TEXT,
    decided_credential_id TEXT REFERENCES approver_credentials(credential_id),
    token_hmac TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
    operation_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    token_id TEXT NOT NULL UNIQUE REFERENCES approvals(token_id),
    action_scope TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    target TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    params_json TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    branch_name TEXT,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('AUTHORIZED', 'INITIATED', 'COMPLETED', 'FAILED', 'UNCERTAIN')
    ),
    adapter_name TEXT,
    receipt_json TEXT,
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conflicts (
    conflict_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    entry_a_id TEXT NOT NULL REFERENCES ledger_entries(entry_id),
    entry_b_id TEXT NOT NULL REFERENCES ledger_entries(entry_id),
    action_scope TEXT NOT NULL DEFAULT 'GENERAL',
    status TEXT NOT NULL CHECK (
        status IN ('OPEN', 'ARBITRATED', 'ESCALATED_TO_WALLACE', 'RESOLVED')
    ),
    arbiter_actor TEXT,
    hop_number INTEGER NOT NULL DEFAULT 1,
    is_destructive INTEGER NOT NULL DEFAULT 0 CHECK (is_destructive IN (0, 1)),
    is_sensitive INTEGER NOT NULL DEFAULT 0 CHECK (is_sensitive IN (0, 1)),
    resolution_summary TEXT,
    resolved_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_quotas (
    provider_name TEXT PRIMARY KEY,
    cascade_rank INTEGER NOT NULL UNIQUE,
    rpm_limit INTEGER NOT NULL,
    daily_limit INTEGER NOT NULL,
    rpm_used INTEGER NOT NULL DEFAULT 0,
    daily_used INTEGER NOT NULL DEFAULT 0,
    rpm_window_start TEXT NOT NULL,
    daily_window_start TEXT NOT NULL,
    cooldown_until TEXT,
    last_http_status INTEGER,
    is_free_tier INTEGER NOT NULL DEFAULT 1 CHECK (is_free_tier = 1),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cost_ledger (
    cost_id TEXT PRIMARY KEY,
    thread_id TEXT REFERENCES threads(thread_id),
    provider_name TEXT NOT NULL,
    estimated_cost_usd REAL NOT NULL CHECK (estimated_cost_usd = 0.0),
    reported_cost_usd REAL NOT NULL CHECK (reported_cost_usd = 0.0),
    http_status INTEGER,
    decision TEXT NOT NULL CHECK (
        decision IN ('DISPATCHED_FREE', 'BLOCKED_NONZERO_COST', 'BLOCKED_INVALID_RESPONSE')
    ),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS envelopes (
    envelope_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('PENDING', 'LOCKED', 'DONE', 'DEGRADED_WAIT', 'DEAD_LETTER')
    ),
    worker_id TEXT,
    lease_expires_at TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    next_attempt_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
