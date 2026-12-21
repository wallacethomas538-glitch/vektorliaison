# VektùrLiaison v1 POC (Security Remediated v5 — HOLD)

Standalone, local, Python stdlib-only proof of concept for the **VektùrLiaison** multi-agent governance bus (SQLite WAL mode, `$0.00` free-only cascade, hash-chained audit ledger, authenticated single-admin bootstrap, `TrustedAdapterRegistry` validated **before** token consumption, strict payload-bound execution handles with pre-invocation expiry recheck, recursive JSON key validation, and fail-closed Git branch syntax + live local existence checking).

> **Status: `HOLD`** — For local review and adversarial testing only. Not authorized for merge, release, deployment, sale, or production credentials.

## Running Tests
```bash
python3 -m unittest -v
```
All 74 tests pass using Python 3.11+ stdlib only (no pip dependencies, no network calls).

## Live Local Git Branch Check
```python
enforce_branch_safety("PUSH", "feat/my-branch", repo_path="/path/to/repo", require_live_branch_check=True)
```
Checks local `refs/heads/<branch>` via sanitized `subprocess.run(..., shell=False, timeout=5.0)` and fails closed (`PolicyViolationError`) if the branch is missing, `repo_path` is invalid/non-git, or `git` is unavailable/errors/times out. Remote-vs-local branch freshness is `NOT IMPLEMENTED`.
