# VektùrLiaison v4 → v5 Fix Report (Token Burn + Fail-Closed Live Branch Check)

- **Branch:** `fix/v5-token-burn-and-branch-existence`
- **Local Base Commit:** `a11ec58` (exact contents of `VektorLiaison-v1-POC-remediated-v4.zip`, SHA-256 `85613a0ceaa7ffc1f977d3f6afb4ada70121f71322d73310486fb9c264b8ae21`, prior v4 commit `07d64d93de7a184e561d89ed1c13ab2093e28087`)
- **GitHub Base `main` `ea41d5ba`:** `UNKNOWN` / unreachable (private repo, no `gh` CLI or GitHub token on sandbox VM)
- **GitHub Push Status:** **BLOCKED** — no `gh` CLI or GitHub push credentials available in this sandbox environment.
- **Security Status:** **HOLD** (NO merge to main, deploy, release, or sale)

## Fixes Implemented

| # | Requirement | Fix | Files / Functions Changed | Evidence |
|---|---|---|---|---|
| 1 | **Token burn on spoofed gated call** | Moved `TrustedAdapterRegistry.resolve_and_verify()` (exact instance identity check) and `registered.is_external` / `allow_external` check **before** `authorize_execution()` in `execute_gated_action()`. Raises `PolicyViolationError`, invokes spoofed adapter 0 times, keeps token `APPROVED`, creates 0 `operations` rows, and allows the legitimate adapter to use that same token afterward. | `vektorliaison.py` (`execute_gated_action`), `test_adversarial.py` (`test_v2_13` fixture registers `fake_ext`; new `test_v5_01`) | `VERIFIED` (`ACTUAL`) |
| 2 | **Fail-closed live branch-existence check** | Added `_safe_git_env()` and `verify_git_branch_exists(branch_name, repo_path, timeout_seconds=5.0)` using `subprocess.run` (`shell=False`, strict arg list, timeout, sanitized env). Integrated into `enforce_branch_safety()` (when `require_live_branch_check=True` or `repo_path is not None`) and optional passthrough on `execute_gated_action()`. Updated line 323 comment. | `vektorliaison.py` (`_safe_git_env`, `verify_git_branch_exists`, `enforce_branch_safety`, `execute_gated_action`), `test_adversarial.py` (`test_v5_02`, `test_v5_03`, `test_v5_04`) | `VERIFIED` (`ACTUAL` + `SIMULATED` error modes) |

## Test Execution Summary

- **Command:** `python3 -m unittest -v`
- **Result:** `Ran 74 tests in 8.424s` — **`OK`** (`0` failures, `0` errors, `0` skips)
- **Baseline preserved:** All 70 prior tests preserved (`test_v2_13` updated only to register `fake_ext` so it continues asserting `ApprovalError` on `token_id=None` with `allow_external=True`; zero assertions weakened).
- **New v5 tests (4):**
  1. `test_v5_01_spoofed_gated_call_does_not_burn_token_or_create_operation` (`ACTUAL`)
  2. `test_v5_02_live_branch_check_existing_branch_passes` (`ACTUAL`)
  3. `test_v5_03_live_branch_check_missing_branch_denied` (`ACTUAL`)
  4. `test_v5_04_live_branch_check_unavailable_denied_fail_closed` (`ACTUAL` / `SIMULATED` subprocess failure modes)

## Remaining Limitations & `NOT IMPLEMENTED`

- **Remote-vs-local branch freshness:** `verify_git_branch_exists()` checks local `refs/heads/<branch>` in `repo_path` only; remote freshness verification (`ls-remote` / fetch) is `NOT IMPLEMENTED` (zero external network calls).
- **GitHub base SHA `ea41d5ba`:** Could not be verified against `https://github.com/wallacethomas538-glitch/vektorliaison` from this offline sandbox (private repo / no GitHub auth). Patch and bundle are cleanly diffed against the v4 baseline (`VektorLiaison-v1-POC-remediated-v4.zip`).
