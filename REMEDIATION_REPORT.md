# VektùrLiaison v5 → v6 LOW Fix Report (Revspec Validation + Exact-Ref Check)

- **Branch:** `fix/v6-revspec-validation` (branched locally from v5 commit `fc5ad02819645b4a2049e5c4193d7ab43b93a8f9`)
- **GitHub Push Status:** **BLOCKED** — no `gh` CLI or GitHub push credentials in this sandbox environment. (Remote v5 base `b0f63ed5` is unreachable; patch is diffed cleanly against verified local v5 commit `fc5ad02819645b4a2049e5c4193d7ab43b93a8f9`.)
- **Security Status:** **HOLD** (NO merge, deploy, release, or sale)

## Pre-Fix Reproduction (on v5 `fc5ad02`)

```text
[REPRO v5] 'main@{0}' -> ACCEPTED!
[REPRO v5] 'main^{tree}' -> ACCEPTED!
[REPRO v5] 'main~1' -> ACCEPTED!
[REPRO v5] 'main:./f' -> ACCEPTED!
```

## Fix Implemented (Defense in Depth)

- Extracted `_validate_git_branch_syntax(branch_name)` in `vektorliaison.py` enforcing strict Git ref rules (denies `None`, blank, whitespace-padded, control chars, single `@`, `..`, `@{`, `//`, leading `-`, leading `/`, trailing `/`, trailing `.`, `[\s~^:?*\[\\]`, empty/`.`-prefixed/`.lock`-suffixed components).
- Called `_validate_git_branch_syntax()` at the entry of **both** `verify_git_branch_exists()` and `enforce_branch_safety()`.
- Replaced `git rev-parse --verify --quiet refs/heads/<branch>` with exact-ref `git show-ref --verify --hash refs/heads/<branch>` (`shell=False`, 5s timeout, sanitized minimal env, failing closed with `PolicyViolationError` on any error, nonzero return code, or empty hash output).

## Test Execution Summary

- **Command:** `python3 -m unittest -v`
- **Result:** `Ran 76 tests in 9.026s` — **`OK`** (`0` failures, `0` errors, `0` skips)
- **Prior tests preserved:** All 74 prior tests unchanged and passing.
- **New v6 regression tests (2):**
  1. `test_v6_01_verify_git_branch_exists_rejects_revspec_suffixes` (`ACTUAL`)
  2. `test_v6_02_verify_git_branch_exists_uses_show_ref_and_fails_closed` (`ACTUAL` + `SIMULATED` empty stdout)

## Remaining Limitations

- Checks local `refs/heads/<branch>` only; remote-vs-local branch freshness is `NOT IMPLEMENTED` (zero external network calls).
- GitHub push remains **BLOCKED** pending authenticated credentials outside this sandbox.
