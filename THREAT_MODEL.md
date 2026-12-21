# VektùrLiaison v1 Threat Model (Remediated v5 — Local POC)

**Security Status:** `HOLD` — remediation verified for local single-host POC only; NOT cleared for merge, release, deployment, sale, or production credentials.

## Trust Boundaries
1. **Human Authority Boundary (Wallace):** Only an authenticated `'Wallace'` admin credential created via one-time `bootstrap_admin_credential()` (gated by `VEKTORLIAISON_BOOTSTRAP_SECRET` / `bootstrap_secret`, `hmac.compare_digest`, and single-row `admin_bootstrap(bootstrap_id=1)` inside `BEGIN IMMEDIATE`) may approve/reject gated actions or provision non-Wallace delegated credentials.
2. **Untrusted Peer Data Boundary:** Peer `summary`, `artifacts`, and `logs` are always wrapped inside explicit `<<<UNTRUSTED_PEER_DATA>>>` / `<<<END_UNTRUSTED_PEER_DATA>>>` delimiters and cannot mutate envelope routing, state, or approval flags.
3. **Approval-to-Execution Binding Boundary:** Every `approvals` row and `operations` row stores immutable `params_json`, `params_hash`, `target_hash`, `adapter_id`, `branch_name`, and `expires_at`. `canonical_params_json()` recursively rejects non-string JSON keys and `NaN`/`Infinity`. `execute_authorized_operation()` re-verifies payload canonical hash against both the stored operation and sealed handle, checks `now < expires_at` both inside the DB transaction AND immediately before invoking the adapter against actual current wall-clock UTC time (`utc_now()`), and invokes the trusted registry implementation ONLY with the immutable stored payload.
4. **Trusted Adapter Registry & Pre-Authorization Validation (P1-05 / v5):** Caller-supplied `adapter.name` and `adapter.is_external` are NOT trusted. `execute_gated_action()` resolves and verifies exact object identity (`adapter is registered.implementation`) and `registered.is_external` / `allow_external` **BEFORE** calling `authorize_execution()`, so a spoofed gated call raises `PolicyViolationError`, invokes the adapter 0 times, leaves the approval token `APPROVED` (never burned), and creates 0 orphan `operations` rows.
5. **Branch-Only Repository Safety Boundary (Syntax + Live Local Existence):** `enforce_branch_safety()` always runs `git check-ref-format --branch` compatible syntax validation and protected-branch rejection. When `require_live_branch_check=True` or `repo_path` is provided, it runs fail-closed `verify_git_branch_exists(branch_name, repo_path)` using `subprocess.run(..., shell=False, timeout=..., env=_safe_git_env())`. Missing/non-git `repo_path`, missing branch, `git` errors, or timeouts raise `PolicyViolationError`. **Remaining limitation:** checks local `refs/heads/<branch>` only; remote-vs-local branch freshness is `NOT IMPLEMENTED`.
6. **Local SQLite WAL Durability & Audit Boundary:** Append-only hash-chained `ledger_entries` with SQLite triggers blocking `UPDATE`/`DELETE` and `verify_chain(conn)` for out-of-band tamper detection.
7. **Zero-Cost Boundary (`$0.00`):** Hard ceiling rejects any dispatch whose estimated or reported cost exceeds `0.0`.

## Remediated Threats (v5 Additions)
- **Token Burn on Spoofed Gated Call:** Moved `TrustedAdapterRegistry.resolve_and_verify()` and `registered.is_external` / `allow_external` checks BEFORE `authorize_execution()` in `execute_gated_action()`.
- **Live Local Git Branch Existence Check:** Implemented fail-closed `verify_git_branch_exists()` using sanitized `subprocess.run` (`shell=False`, explicit arg list, timeout, minimal env).

## Residual Risks & NOT IMPLEMENTED (HOLD)
- `NOT IMPLEMENTED`: Remote-vs-local Git branch freshness verification (offline zero-network POC).
- `NOT IMPLEMENTED`: External production execution adapters (Git/GitHub/API calls), multi-host consensus, HSM/KMS key custody, and WebAuthn human presence verification.
- `ASSUMED`: Trusted single-host OS and Python runtime memory integrity.
- `ASSUMED`: Direct SQLite DB file write access by a local attacker who also holds the HMAC secret can rewrite history.
