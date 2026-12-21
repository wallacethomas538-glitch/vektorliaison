# VektùrLiaison v1 Threat Model (Remediated v6 — Local POC)

**Security Status:** `HOLD` — remediation verified for local single-host POC only; NOT cleared for merge, release, deployment, sale, or production credentials.

## Trust Boundaries
1. **Human Authority Boundary (Wallace):** One-time authenticated `'Wallace'` bootstrap (`admin_bootstrap`, `VEKTORLIAISON_BOOTSTRAP_SECRET`), in-transaction credential verification inside `BEGIN IMMEDIATE`, and Wallace-authenticated non-Wallace delegation.
2. **Untrusted Peer Data Boundary:** Peer `summary`, `artifacts`, and `logs` wrapped inside explicit `<<<UNTRUSTED_PEER_DATA>>>` / `<<<END_UNTRUSTED_PEER_DATA>>>` delimiters.
3. **Approval-to-Execution Binding Boundary:** Immutable `params_json`, `params_hash`, `target_hash`, `adapter_id`, `branch_name`, `expires_at`; recursive non-string JSON key rejection; pre-invocation `utc_now() < expires_at` recheck immediately before invoking the adapter.
4. **Trusted Adapter Registry & Pre-Authorization Validation:** `execute_gated_action()` resolves exact instance identity (`adapter is registered.implementation`) and `registered.is_external` / `allow_external` **before** consuming any approval token or creating any `operations` row.
5. **Branch-Only Repository Safety Boundary (v6 defense in depth):** Both `enforce_branch_safety()` and direct `verify_git_branch_exists()` validate strict Git branch syntax via `_validate_git_branch_syntax()` (blocking revspec suffixes `@{`, `^`, `~`, `:`, `?`, `*`, `[`, `\`, `..`, `.`-prefixed, `.lock`-suffixed, control chars, spaces, single `@`, etc.). `verify_git_branch_exists()` uses exact-ref `git show-ref --verify --hash refs/heads/<branch>` (never `rev-parse`), with `shell=False`, 5s timeout, and sanitized minimal env, failing closed on any error/nonzero/empty output.
6. **Local SQLite WAL Durability & Audit Boundary:** Append-only hash-chained `ledger_entries` with SQLite triggers and `verify_chain(conn)`.
7. **Zero-Cost Boundary (`$0.00`):** Hard ceiling rejects any dispatch with estimated or reported cost `> 0.0`.

## Remediated Threats (v6 Addition)
- **LOW — Revspec Suffix Acceptance in Direct `verify_git_branch_exists()`:** Extracted shared `_validate_git_branch_syntax()` called before subprocess execution, AND replaced `git rev-parse --verify --quiet` with exact-ref `git show-ref --verify --hash`.

## Residual Risks & NOT IMPLEMENTED (HOLD)
- `NOT IMPLEMENTED`: Remote-vs-local Git branch freshness verification (offline zero-network POC).
- `NOT IMPLEMENTED`: External production execution adapters, multi-host consensus, HSM/KMS key custody, and WebAuthn human presence verification.
- `ASSUMED`: Trusted single-host OS and Python runtime memory integrity.
