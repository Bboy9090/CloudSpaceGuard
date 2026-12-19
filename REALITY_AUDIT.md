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
