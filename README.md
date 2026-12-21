# VektùrLiaison v1 POC (Security Remediated v6 — HOLD)

Standalone, local, Python stdlib-only proof of concept for the **VektùrLiaison** multi-agent governance bus (SQLite WAL mode, `$0.00` free-only cascade, hash-chained audit ledger, authenticated single-admin bootstrap, `TrustedAdapterRegistry` validated before token consumption, strict payload-bound execution handles with pre-invocation expiry recheck, recursive JSON key validation, and defense-in-depth exact-ref Git branch validation).

> **Status: `HOLD`** — For local review and adversarial testing only. Not authorized for merge, release, deployment, sale, or production credentials.

## Running Tests
```bash
python3 -m unittest -v
```
All 76 tests pass using Python 3.11+ stdlib only (no pip dependencies, no network calls).

## Live Local Git Branch Check
`verify_git_branch_exists(branch_name, repo_path)` validates strict Git branch syntax via `_validate_git_branch_syntax()` (rejecting all revspec suffixes) and checks exact-ref existence with `git show-ref --verify --hash refs/heads/<branch>`, failing closed with `PolicyViolationError`. Remote-vs-local branch freshness is `NOT IMPLEMENTED`.
