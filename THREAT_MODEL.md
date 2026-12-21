# VektùrLiaison v1 Threat Model (Remediated v4 — Local POC)

**Security Status:** `HOLD` — remediation verified for local single-host POC only; NOT cleared for merge, release, deployment, or production credentials.

## Trust Boundaries
1. **Human Authority Boundary (Wallace):** Only an authenticated `'Wallace'` admin credential created via one-time `bootstrap_admin_credential()` (gated by `VEKTORLIAISON_BOOTSTRAP_SECRET` / `bootstrap_secret`, `hmac.compare_digest`, and single-row `admin_bootstrap(bootstrap_id=1)` inside `BEGIN IMMEDIATE`) may approve/reject gated actions or provision non-Wallace delegated credentials.
2. **Untrusted Peer Data Boundary:** Peer `summary`, `artifacts`, and `logs` are always wrapped inside explicit `<<<UNTRUSTED_PEER_DATA>>>` / `<<<END_UNTRUSTED_PEER_DATA>>>` delimiters and cannot mutate envelope routing, state, or approval flags.
3. **Approval-to-Execution Binding Boundary:** Every `approvals` row and `operations` row stores immutable `params_json`, `params_hash`, `target_hash`, `adapter_id`, `branch_name`, and `expires_at`. `canonical_params_json()` recursively rejects non-string JSON keys and `NaN`/`Infinity`. `execute_authorized_operation()` re-verifies payload canonical hash against both the stored operation and sealed handle, checks `now < expires_at` both inside the DB transaction AND immediately before invoking the adapter against actual current wall-clock UTC time (`utc_now()`), and invokes the trusted registry implementation ONLY with the immutable stored payload.
4. **Trusted Adapter Registry Boundary (P1-05):** Caller-supplied `adapter.name` and `adapter.is_external` are NOT trusted. `TrustedAdapterRegistry` binds `adapter_id -> RegisteredAdapter(adapter_id, implementation, is_external)` with exact object identity verification (`adapter is registered.implementation`). Externality (`is_external`) is derived strictly from the registry entry.
5. **Branch-Only Repository Safety Boundary:** All mutating repository actions require an explicit, non-protected feature branch passing `git check-ref-format --branch` compatible syntax checks (including no `.`-prefixed components, no `.lock`-suffixed components, and no single `@`). Live Git branch *existence* verification is `NOT IMPLEMENTED`.
6. **Local SQLite WAL Durability & Audit Boundary:** Append-only hash-chained `ledger_entries` with SQLite triggers blocking `UPDATE`/`DELETE` and `verify_chain(conn)` for out-of-band tamper detection.
7. **Zero-Cost Boundary (`$0.00`):** Hard ceiling rejects any dispatch whose estimated or reported cost exceeds `0.0`.

## Remediated Threats (v4 Additions)
- **P1-03 (Pre-Invocation Expiry Race):** Rechecks actual `utc_now() < expires_at` immediately after DB `COMMIT` and before `registered.implementation.execute(...)`; records `FAILED` + `EXECUTION_EXPIRED` ledger entry and raises `ApprovalError` with 0 adapter calls if expired mid-flight.
- **P1-05 (Spoofed Adapter & Externality Trust):** Added `TrustedAdapterRegistry` and `RegisteredAdapter`. Rejects unregistered `adapter_id`, rejects spoofed instances declaring matching `.name` (`adapter is not entry.implementation`), and enforces `entry.is_external` regardless of `adapter.is_external`.
- **P1-01 (Incomplete Git Branch Syntax):** Rejects any path component starting with `.`, any path component ending with `.lock`, and single `@`; cross-checked against real `git check-ref-format --branch`.
- **P2 (Non-String JSON Key Coercion):** Added recursive `_validate_json_keys()` rejecting any dict key where `type(k) is not str` inside nested `dict`/`list`/`tuple` payloads.

## Residual Risks & NOT IMPLEMENTED (HOLD)
- `NOT IMPLEMENTED`: Live Git branch *existence* verification against an actual repository.
- `NOT IMPLEMENTED`: External production execution adapters (Git/GitHub/API calls), multi-host consensus, HSM/KMS key custody, and WebAuthn human presence verification.
- `ASSUMED`: Trusted single-host OS and Python runtime memory integrity.
- `ASSUMED`: Direct SQLite DB file write access by a local attacker who also holds the HMAC secret can rewrite history.
