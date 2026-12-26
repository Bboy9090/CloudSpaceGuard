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

## Windows and macOS credential-store wave — 2026-12-26

**Source base:** `main` 0d2c645 (PR #15). **Branch:** `fix/cloudspaceguard-lane-20261226-windows-credstores`.
**Allowed paths:** `space_guard_agent.py`, `tests/test_lane_20261226_windows_credstores.py`, `.github/workflows/ci.yml`, the rebuilt Linux bundle, this file.
**Rollback:** close the draft PR and delete the branch; `main` is unchanged.

**Change:** `_protected_path_reason()` now also refuses (matched case-insensitively):
- Windows credential vaults and DPAPI masterkeys (`AppData\Roaming\Microsoft\Credentials`, `...\Protect`, `...\Vault`, and the Local equivalents);
- browser profile stores for Chrome, Edge and Firefox on Windows and macOS, plus `~/.mozilla`;
- 1Password and Bitwarden data folders;
- `.env`, `.env.*` files (secrets), but not `.env.example`, `.env.sample`, `.env.template` or `.env.dist`;
- any target that is an ancestor of one of these locations (for example deleting `AppData\Roaming` wholesale).

| Feature | Classification | Evidence and limits |
|---|---|---|
| Windows and macOS credential-store, browser-profile, password-manager and `.env` refusal | `REAL — AUTOMATED TESTED` | `tests/test_lane_20261226_windows_credstores.py`: 9 tests, all passing; the refusal subtests (39) fail on `main`. Limit: the path list is a fixed list of known locations, not an exhaustive inventory of every app's secrets. |
| Path matching on Windows and macOS spellings | `REAL — AUTOMATED TESTED` (fake home, Linux host) | Matching is case-insensitive on the fake path. Not exercised on a real Windows or macOS filesystem in this wave. |
| Deleting a folder that **contains** a protected store (e.g. a project folder with a `.ssh` inside) | `PARTIAL / BLOCKED` | Not covered. Refusal applies to the target path and its ancestors of protected prefixes, not a recursive scan of contents. Scanning large trees on every delete was not added in this wave. |

**Commands and results (Linux host):**
- Full local suite (Flask 3.1.2 venv): 88 tests OK.
- `scripts/zies_gate.py`: `[ZIES GATE PASSED]`. `tests/check_dashboard_syntax.cjs`: OK. `scripts/verify_product_identity.py`: source metadata match; installed UI, binary and store **not verified**.
- Extracted Linux bundle smoke test: `SMOKE_OK`.
- Linux bundle SHA-256: `10158c3fa069546a5441633d4dbf261a651bff3fc85cbe6401e16b88ef6d453d`.

**Not verified:** CI on macOS and Windows for this branch (pending at time of writing); any live Windows or macOS machine; signing, notarization, store submission.
