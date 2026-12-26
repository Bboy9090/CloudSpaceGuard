# REALITY AUDIT — `CloudSpaceGuard`

**Audited:** 2026-12-13
**Governing Standard:** Zero Illusion Engineering Standard (ZIES v1.0 — see `ZERO_ILLUSION_STANDARD.md`)
**Overall Evidence Classification:** `REAL — AUTOMATED TESTED`

## Verified Real Capabilities
- **[REAL]** Live disk usage telemetry (`shutil.disk_usage`, volume breakdown) & target free-space planner (`GET /api/smart-plan`)
- **[REAL]** Hardlink-deduplicated storage tree inspection (`explore_directory`, `scan_storage_tree`) and two-phase size + SHA-256 duplicate finder (`find_duplicate_files`, `scan_exact_duplicates`)
- **[REAL]** Verified local vault copy & archive creation (`verify_and_offload_file`) with HMAC-SHA256 `.cloudstub` v2 receipts, durable `fsync` transaction journal (`journal.jsonl`), and atomic no-replace/no-clobber restore (`restore_from_stub`) — **original sources are retained**
- **[REAL]** Intelligent Trash Commander (`list_trash_items`, `move_to_trash`, `restore_from_trash`, `empty_trash_items`) distinguishing Trash staging (`0 B` reclaimed) from confirmed selective emptying
- **[REAL]** Selective safe cache & granular build sub-target cleaning (`clean_safe_cache`, `clean_granular_target`, `inspect_cache_target`) with `POST /api/clean-all-safe` disabled (HTTP `403`)
- **[REAL]** Unified localhost-only security boundary across both standalone HTTP server and Flask desktop backend (`desktop_suite/app_engine.py`): `Host`/`Origin`/`Referer` checks, session-bound `X-CSG-CSRF-Token`, and strict `application/json` schema validation

## Honest Limitations & Unverified Scope
- **[LIMITATION]** Local sync-folder copies (`Google Drive`, `iCloud Drive`, `OneDrive`, `Dropbox` mounts) do **not** prove remote cloud durability; genuine remote checksum verification requires `rclone` (`rclone copy --checksum` + `rclone check`)
- **[PLATFORM / UNVERIFIED]** Windows MSIX installer build and live Windows GUI launch remain unexecuted on this macOS host (`restore-race-platforms` runs automated tests on `windows-latest` via GitHub Actions CI)
- **[PLATFORM / UNVERIFIED]** ChromeOS Crostini container access does not grant unrestricted access to the ChromeOS host filesystem

---

## Hardening wave — 2026-12-24 (PR #15, branch `fix/cloudspaceguard-lane-20261224-harden`)

**Source base:** `main` d10596a (PR #14). **Head reviewed:** `e0865da9eefefe9a7efb06db00fb188df8b659ed`.
**Linux bundle SHA-256:** `438b62197d735ee69a2a1e29e548f46ff6f6519c771b8fa8baf534c12cd8d676` (`dist_linux/CloudSpaceGuard-Linux-Universal.tar.gz`).

**Policy files reviewed before work:** `CLAUDE.md`, `AGENTS.md`, `INTEGRITY_POLICY.md`, `ZERO_ILLUSION_STANDARD.md`, `BRAND_POLICY.md`, `product-identity.json`.
**Not present in repo:** `scripts/seraph_preflight.py` and a separate canonical handoff file. This section serves as the handoff record.
**Allowed paths for this wave:** `space_guard_agent.py`, `tests/test_lane_20261224_harden.py`, `.github/workflows/ci.yml`, the rebuilt Linux bundle, this file.
**Rollback:** close PR #15 and delete the branch; `main` is unchanged.

### Findings and fixes
- **Credential and config stores could be deleted.** `delete_local_path` and `move_to_trash` only protected exact home roots, so a confirmed request could remove `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config`, `~/.local`, `~/.cloud-space-guard`, `~/.netrc`, `~/.git-credentials`, `~/.pypirc` or any `Keychains` folder. A symlinked alias into those folders was also reachable. **Fixed:** `_protected_path_reason()` judges the resolved location and is applied to delete, trash and restore.
- **Trash folder could be moved into itself.** **Fixed:** refused.
- **Restore could replace a file created after its existence check** (`shutil.move`), and it trusted the destination from the manifest file. **Fixed:** the destination is validated, and the move uses `_move_no_replace()`. A failed publish leaves the item in Trash.

### Classification
| Feature | Classification | Evidence and limits |
|---|---|---|
| Refusal of credential and config paths on delete, trash and restore | `REAL — AUTOMATED TESTED` | `tests/test_lane_20261224_harden.py`: the refusal and race tests fail on `main`; the positive controls pass on both trees. Limit: a component-name denylist, not exhaustive. Windows credential stores (e.g. under `AppData`), browser profiles and `.env` files are **not** covered. |
| No-replace move (`_move_no_replace`) | `REAL — AUTOMATED TESTED` | Linux locally; macOS and Windows in CI job `restore-race-platforms`. The cross-device fallback is `TEST FIXTURE / SIMULATION` only (not run across real filesystems). |
| Trash-into-itself refusal | `REAL — AUTOMATED TESTED` | Linux locally. |
| Tampered-manifest restore refusal | `REAL — AUTOMATED TESTED` | The tampering is simulated by writing the manifest directly. |
| Extracted Linux bundle (HTTP API, throwaway home) | `REAL — AUTOMATED TESTED` | Linux container only: offload keeps the source, restore refuses existing targets, bulk clean returns 403. |
| Live macOS app, Windows GUI, signed or notarized artifacts | `NOT IMPLEMENTED` for this wave | Not run. |
| Provider-side durability of cloud uploads | `PARTIAL / BLOCKED` | Unchanged; sync-folder copies still prove local copies only. |

### Commands and results
- `python -m py_compile space_guard_agent.py` — OK.
- `scripts/zies_gate.py` — `[ZIES GATE PASSED] CloudSpaceGuard`.
- `scripts/verify_product_identity.py` — source metadata match (8 fields); installed UI, binary and store **not verified**.
- `tests/check_dashboard_syntax.cjs` — OK.
- Local unittest run with Flask 3.1.2 (CI pins this): `test_seraph_takeover`, `test_offload_safety_regressions`, `test_data_safety_lifecycle`, `test_directory_restore_race`, `test_file_restore_race`, `test_lane_20261204_safety`, `test_lane_20261224_harden`, `test_product_identity` — 78 tests OK, plus 9 `test_store_audit` tests OK (tests 09 and 11 need macOS bundles and are not run here).
- Extracted Linux bundle smoke test — `SMOKE_OK`.
- GitHub CI run `51667907095` on `e0865da`: all five jobs green (`portable-safety`, `macos-bundle`, `identity`, `restore-race-platforms` on macOS and Windows).

### Not verified in this wave
- Behaviour on real user data (none touched; all tests use temporary fake homes).
- Windows and macOS trash locations, since the tests fake the home directory.
- Any release, signing, store or deployment step (none performed).

---

## R17 strict operation intent and tracked Linux package — 2026-12-26 UTC

**Baseline:** main `0d2c645d6c22db23f937c89b45146722973c13bc` (merged #15). Sole open PR #13 is governance-only; do not repurpose it. Scope is CloudSpaceGuard, not BobClone. Preserved the original R15/R16 donor and prior merged credential-store and no-clobber protections. The exact recovered strict-intent patch was replayed after Git blob matching. Its SHA-256 is `ab86cc8c2d95190046cb20a2867c72500d6712a25c371aa5b1d5648901e05f9c`.

**Preflight:** Read AGENTS.md, INTEGRITY_POLICY.md, ZERO_ILLUSION_STANDARD.md, CLAUDE.md, GEMINI.md, .github/copilot-instructions.md, BRAND_POLICY.md, product-identity.json, current CI and package scripts. No nested policy files or seraph_preflight script present. Exact clone was clean; scoped Windows checkout lookup found no CloudSpaceGuard worktree in expected roots; original Mac unavailable. No original local checkout modified. Allowed paths are the two adapters, tests, CI, regenerated tracked Linux engine and archive, and this audit. Rollback is to retain main and close the review branch without merge.

**Defect:** Python truthiness and default JSON duplicate-member handling could silently turn invalid or ambiguous intent into destructive operations. Actual baseline tests with Flask 3.1.2 on isolated fixtures failed 126 subcases and one error (6 methods); positive controls passed. The shared strict decoder rejects duplicates recursively, nonstandard constants, malformed UTF-8 and non-object JSON; operation flags require explicit JSON booleans, while omitted defaults and legitimate explicit behavior remain. Browser authorization stays first. Existing core operations, identity, no-clobber and source retention rules were not changed.

**Evidence:** Actual Python 3.12 Linux executor, Flask 3.1.2 installed only in an isolated test directory, fake HOME/USERPROFILE/TMPDIR. Final `python -m unittest discover -s tests -p 'test_*.py' -v`: 87 passed, zero skips/errors. Includes all six actual loopback/Flask route contract tests and both new Linux package tests. Portable store tests 01–08 and 10: 9 passed (09 and 11 require unavailable macOS artifacts). ZIES gate passed; product identity source matched eight fields; Node parsed two dashboard scripts; AST checks and git diff --check passed.

**Linux archive:** Rebuilt with existing `store_packaging/linux/build_linux_package.sh`. SHA-256 `ad5d59f474f33c72b4130ff964350cdc411cba71918b1b78ad72acd5e64613ac`. Tests verify exact source/packaged engine and UI bytes, all archive file members and executable AppRun entry. Extracted AppRun launched on disposable loopback; same-origin CSRF token authorized the test, four malformed requests returned HTTP 400 with unchanged fixture and state hashes, missing token returned 403, and a valid affirmative deletion removed only the synthetic control file. This is an independently exercised portable package, not an installed or signed commercial artifact. CI enforces package parity and runtime smoke alongside prior safety tests.

**Disposition:** `REAL — AUTOMATED TESTED` for the HTTP contracts and extracted Linux package. Native Mac/Windows installed GUI, real cross-device/physical filesystem behavior, signing, release, and cloud durability remain `PARTIAL / BLOCKED` or independently unverified. No real data cleanup, remote provider operation, merge, deployment, publication or spending. Next: exact-head hosted platform gates, then separate native/physical validation and scoped user authorization for any real cleanup.

### R17 exact-head CI fixture follow-up

GitHub Actions run 51898444042 on first draft head `5277e52169079492022b7476a3a50bc1cd11cb22` executed four jobs. macOS universal bundle/ad-hoc signing, macOS and Windows restore-race jobs passed; identity run 51898444054 passed. Portable job 160456006744 failed exactly two positive controls: both adapters correctly refused an ordinary test fixture outside the runner's authorized HOME (temporary directory under /tmp). All malformed-intent tests and both package tests actually passed. CLI smoke skipped. Reproduced both failures locally with distinct disposable HOME/TMPDIR. Mapped Path.home solely in the test to its test-owned fixture root, matching existing hardening tests. Production guard and every assertion unchanged. Repeat focused suite 6/6 and full suite 87/87, no skips, with that same split-HOME/TMPDIR environment. Package bytes unchanged. The original failing run is not a pass; qualify the follow-up exact head separately.
