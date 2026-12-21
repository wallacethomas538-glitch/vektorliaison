# VektùrLiaison v1 POC (Security Remediated v4 — HOLD)

Standalone, local, Python stdlib-only proof of concept for the **VektùrLiaison** multi-agent governance bus (SQLite WAL mode, `$0.00` free-only cascade, hash-chained audit ledger, authenticated single-admin bootstrap, trusted adapter registry, strict payload-bound execution handles with pre-invocation expiry recheck, recursive JSON key validation, and Git-compatible branch-only safety).

> **Status: `HOLD`** — For local review and adversarial testing only. Not authorized for merge, release, deployment, or production credentials.

## Files
- `schema.sql` — SQLite WAL-mode schema.
- `vektorliaison.py` — Core state machine, authenticated bootstrap/approval gates, `TrustedAdapterRegistry`, canonical payload hashing with recursive key validation, Git-compatible branch syntax validation, pre-invocation expiry recheck, free-tier router, and tamper-evident hash chain.
- `test_vektorliaison.py` — Core POC functional tests (19 tests).
- `test_adversarial.py` — Adversarial security & concurrency tests across v1–v4 (51 tests).
- `THREAT_MODEL.md` — Threat boundaries, remediated risks, and residual assumptions.
- `REMEDIATION_REPORT.md` — Pre-fix reproduction output, root causes, fixes, and test evidence.
- `LICENSE` — MIT License, Copyright (c) 2026 Wallace J. Thomas III / VektùrFlow AI Systems.

## Running Tests
```bash
python3 -m unittest -v
```
All 70 tests pass using Python 3.11+ stdlib only (no pip dependencies, no network calls).

## Required Environment Variables (for non-test usage)
- `VEKTORLIAISON_HMAC_SECRET` (>= 32 bytes)
- `VEKTORLIAISON_BOOTSTRAP_SECRET` (>= 32 bytes, used once for `bootstrap_admin_credential()`)
