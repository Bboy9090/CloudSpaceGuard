#!/usr/bin/env python3
"""
Cloud Space Guard — Cross-Platform Local Vault Copy & Cache Audit Agent
Supports: macOS, Windows, Linux, and ChromeOS (Chromebooks / Crostini)

Features:
  1. Real-time Disk Telemetry & Target Free-Space Planner (e.g. 74 GB for Bootcamp / VMs)
  2. Multi-Cloud Vault Folder Discovery & Custom Vault Connectors:
     - Google Drive, iCloud Drive, Microsoft OneDrive, Dropbox, or custom local/mounted folders
  3. Verified Local Vault Copy (SHA-256 Checksum Verification + .cloudstub receipts):
     - Copies individual files or complete directory archives (.tar.gz) into the selected vault folder.
     - Retains original source files/directories (a local sync folder does not prove remote cloud durability,
       and keeping the source does not reclaim local disk space).
  4. Developer & System Cache Audit and Selective Cache Cleaning
  5. Built-in Local Web Dashboard Server (http://127.0.0.1:7474) + CLI
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import errno
import hashlib
import hmac
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

APP_VERSION = "1.2.0"
DEFAULT_PORT = 7474
MAX_HTTP_BODY_BYTES = 1024 * 1024
STATE_DIR = Path.home() / ".cloud-space-guard"
CONFIG_FILE = STATE_DIR / "config.json"
LEDGER_FILE = STATE_DIR / "ledger.json"
JOURNAL_FILE = STATE_DIR / "journal.jsonl"
RECEIPT_KEY_FILE = STATE_DIR / "receipt.key"
TRASH_MANIFEST_FILE = STATE_DIR / "trash_manifest.json"
_CSRF_TOKEN = secrets.token_hex(32)
_STATE_LOCK = threading.RLock()
_JOB_LOCK = threading.Lock()
_ACTIVE_JOBS: Dict[str, Dict[str, Any]] = {}


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _get_or_create_receipt_key() -> bytes:
    ensure_state_dir()
    with _STATE_LOCK:
        if RECEIPT_KEY_FILE.exists():
            raw = RECEIPT_KEY_FILE.read_text(encoding="utf-8").strip()
            try:
                return bytes.fromhex(raw)
            except ValueError:
                pass
        key = secrets.token_bytes(32)
        _atomic_write_text(RECEIPT_KEY_FILE, key.hex(), mode=0o600)
        return key


def _compute_receipt_hmac(payload: Dict[str, Any]) -> str:
    canonical = {k: v for k, v in payload.items() if k != "hmac_sha256"}
    msg = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(_get_or_create_receipt_key(), msg, hashlib.sha256).hexdigest()


def _append_journal(tx_id: str, stage: str, detail: Optional[Dict[str, Any]] = None) -> None:
    ensure_state_dir()
    rec = {
        "ts": datetime.datetime.now().isoformat(timespec="seconds"),
        "tx_id": tx_id,
        "stage": stage,
        "detail": detail or {},
    }
    line = json.dumps(rec, sort_keys=True) + "\n"
    with _STATE_LOCK:
        with JOURNAL_FILE.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())


def load_journal(limit: int = 100) -> List[Dict[str, Any]]:
    ensure_state_dir()
    if not JOURNAL_FILE.exists():
        return []
    try:
        lines = JOURNAL_FILE.read_text(encoding="utf-8").splitlines()
        out = []
        for ln in reversed(lines[-limit:]):
            ln = ln.strip()
            if ln:
                try:
                    out.append(json.loads(ln))
                except Exception:
                    pass
        return out
    except Exception:
        return []


def _start_job(kind: str, target: str, phase: str, bytes_total: int = 0) -> str:
    job_id = uuid.uuid4().hex[:12]
    with _JOB_LOCK:
        _ACTIVE_JOBS[job_id] = {
            "id": job_id,
            "kind": kind,
            "target": target,
            "phase": phase,
            "detail": "",
            "bytes_done": 0,
            "bytes_total": bytes_total,
            "items_done": 0,
            "items_total": 0,
            "started_at": time.time(),
            "done": False,
            "ok": None,
        }
    return job_id


def _update_job(job_id: str, **fields: Any) -> None:
    with _JOB_LOCK:
        if job_id in _ACTIVE_JOBS:
            _ACTIVE_JOBS[job_id].update(fields)


def _finish_job(job_id: str, ok: bool, phase: str, detail: str = "") -> None:
    with _JOB_LOCK:
        if job_id in _ACTIVE_JOBS:
            _ACTIVE_JOBS[job_id].update({"done": True, "ok": ok, "phase": phase, "detail": detail, "finished_at": time.time()})


def get_active_jobs() -> List[Dict[str, Any]]:
    with _JOB_LOCK:
        now = time.time()
        stale = [k for k, v in _ACTIVE_JOBS.items() if v.get("done") and now - v.get("finished_at", now) > 120]
        for k in stale:
            _ACTIVE_JOBS.pop(k, None)
        return list(_ACTIVE_JOBS.values())


def ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.exists():
        default_cfg = {
            "target_free_gb": 74.0,
            "leave_cloudstub": True,
            "verify_sha256": True,
            "custom_providers": [],
        }
        _atomic_write_text(CONFIG_FILE, json.dumps(default_cfg, indent=2), mode=0o600)
    if not LEDGER_FILE.exists():
        _atomic_write_text(LEDGER_FILE, json.dumps([], indent=2), mode=0o600)


def load_config() -> Dict[str, Any]:
    ensure_state_dir()
    try:
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"target_free_gb": 74.0, "leave_cloudstub": True, "verify_sha256": True, "custom_providers": []}


def save_config(cfg: Dict[str, Any]) -> None:
    ensure_state_dir()
    with _STATE_LOCK:
        _atomic_write_text(CONFIG_FILE, json.dumps(cfg, indent=2), mode=0o600)


def load_ledger() -> List[Dict[str, Any]]:
    ensure_state_dir()
    try:
        return json.loads(LEDGER_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def append_ledger(entry: Dict[str, Any]) -> None:
    with _STATE_LOCK:
        ledger = load_ledger()
        ledger.insert(0, entry)
        _atomic_write_text(LEDGER_FILE, json.dumps(ledger[:500], indent=2), mode=0o600)


def detect_os_profile() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows":
        return "windows"
    if sys_name == "linux":
        if Path("/mnt/chromeos").exists() or re.search(r"(?:^|[-_.])cros(?:$|[-_.])", platform.release().lower()):
            return "chromeos"
        return "linux"
    return "linux"


def _discover_mounted_volumes() -> List[Dict[str, Any]]:
    vols: List[Dict[str, Any]] = []
    seen_devs = set()
    candidates = [Path.home()]
    if sys.platform == "darwin" and Path("/Volumes").exists():
        candidates.extend(sorted(Path("/Volumes").iterdir()))
    elif sys.platform.startswith("linux"):
        for base in (Path("/mnt"), Path("/media")):
            if base.exists():
                candidates.extend(sorted(base.iterdir()))
    for p in candidates:
        try:
            if not p.exists():
                continue
            st = p.stat()
            if st.st_dev in seen_devs:
                continue
            seen_devs.add(st.st_dev)
            u = shutil.disk_usage(p)
            vols.append({
                "name": "Primary Home Volume" if p == Path.home() else p.name,
                "mount_path": str(p),
                "total_bytes": u.total,
                "free_bytes": u.free,
                "used_bytes": max(0, u.total - u.free),
                "total_gb": round(u.total / (1024 ** 3), 2),
                "free_gb": round(u.free / (1024 ** 3), 2),
            })
        except OSError:
            continue
    return vols


def get_disk_telemetry(target_gb: Optional[float] = None) -> Dict[str, Any]:
    cfg = load_config()
    target = float(target_gb if target_gb is not None else cfg.get("target_free_gb", 74.0))
    check_path = Path.home()
    usage = shutil.disk_usage(check_path)

    total_gb = round(usage.total / (1024 ** 3), 2)
    free_gb = round(usage.free / (1024 ** 3), 2)
    used_gb = round((usage.total - usage.free) / (1024 ** 3), 2)
    needed_gb = round(max(0.0, target - free_gb), 2)

    return {
        "os_profile": detect_os_profile(),
        "hostname": platform.node(),
        "mount_path": str(check_path),
        "total_bytes": usage.total,
        "used_bytes": max(0, usage.total - usage.free),
        "free_bytes": usage.free,
        "total_gb": total_gb,
        "used_gb": used_gb,
        "free_gb": free_gb,
        "used_percent": round((used_gb / total_gb) * 100, 1) if total_gb > 0 else 0.0,
        "target_free_gb": target,
        "deficit_gb": needed_gb,
        "target_met": free_gb >= target,
        "volumes": _discover_mounted_volumes(),
    }


def discover_cloud_providers() -> List[Dict[str, Any]]:
    home = Path.home()
    os_prof = detect_os_profile()
    providers: List[Dict[str, Any]] = []

    # 1. Google Drive discovery across macOS, Windows, Linux, ChromeOS
    gdrive_candidates: List[Path] = []
    cloud_storage_dir = home / "Library" / "CloudStorage"
    if cloud_storage_dir.exists():
        for item in sorted(cloud_storage_dir.iterdir()):
            if item.name.startswith("GoogleDrive-"):
                my_drive = item / "My Drive"
                gdrive_candidates.append(my_drive if my_drive.exists() else item)
    gdrive_candidates.extend([
        home / "Google Drive",
        Path("/Volumes/GoogleDrive/My Drive"),
        Path("/mnt/chromeos/GoogleDrive/MyDrive"),
        Path("G:/My Drive"),
    ])

    gdrive_path = next((p for p in gdrive_candidates if p.exists()), None)
    providers.append({
        "id": "gdrive",
        "name": "Google Drive",
        "tier": "Free 15 GB / Google One Paid",
        "type": "google-drive",
        "connected": gdrive_path is not None,
        "vault_path": str((gdrive_path / "CloudSpaceGuard_Vault") if gdrive_path else (home / "GoogleDrive_Vault")),
        "account_hint": gdrive_path.name.replace("GoogleDrive-", "") if (gdrive_path and "GoogleDrive-" in gdrive_path.name) else (gdrive_path.parent.name.replace("GoogleDrive-", "") if (gdrive_path and "GoogleDrive-" in str(gdrive_path)) else ("Detected Mount" if gdrive_path else "Not mounted locally")),
        "supports_native_evict": True,
        "platforms": ["macos", "windows", "linux", "chromeos"],
    })

    # 2. iCloud Drive discovery (macOS & Windows)
    icloud_candidates = [
        home / "Library" / "Mobile Documents" / "com~apple~CloudDocs",
        home / "iCloudDrive",
        home / "iCloud Drive",
    ]
    icloud_path = next((p for p in icloud_candidates if p.exists()), None)
    providers.append({
        "id": "icloud",
        "name": "Apple iCloud Drive",
        "tier": "Free 5 GB / iCloud+ Paid (50GB–12TB)",
        "type": "icloud-drive",
        "connected": icloud_path is not None,
        "vault_path": str((icloud_path / "CloudSpaceGuard_Vault") if icloud_path else (home / "iCloud_Vault")),
        "account_hint": "macOS CloudDocs (mounted; upload not verified)" if (icloud_path and os_prof == "macos") else ("Mounted" if icloud_path else "Web / Not mounted"),
        "supports_native_evict": os_prof == "macos",
        "platforms": ["macos", "windows"],
    })

    # 3. OneDrive discovery
    onedrive_candidates: List[Path] = []
    if cloud_storage_dir.exists():
        for item in sorted(cloud_storage_dir.iterdir()):
            if "OneDrive" in item.name:
                onedrive_candidates.append(item)
    onedrive_candidates.extend([home / "OneDrive", Path("C:/Users") / home.name / "OneDrive"])
    onedrive_path = next((p for p in onedrive_candidates if p.exists()), None)
    providers.append({
        "id": "onedrive",
        "name": "Microsoft OneDrive",
        "tier": "Free 5 GB / Microsoft 365 (1TB)",
        "type": "onedrive",
        "connected": onedrive_path is not None,
        "vault_path": str((onedrive_path / "CloudSpaceGuard_Vault") if onedrive_path else (home / "OneDrive_Vault")),
        "account_hint": onedrive_path.name if onedrive_path else "Optional 3rd-Party Mount",
        "supports_native_evict": True,
        "platforms": ["macos", "windows", "linux", "chromeos"],
    })

    # 4. Dropbox discovery
    dropbox_candidates: List[Path] = []
    if cloud_storage_dir.exists():
        for item in sorted(cloud_storage_dir.iterdir()):
            if "Dropbox" in item.name:
                dropbox_candidates.append(item)
    dropbox_candidates.append(home / "Dropbox")
    dropbox_path = next((p for p in dropbox_candidates if p.exists()), None)
    providers.append({
        "id": "dropbox",
        "name": "Dropbox Cloud",
        "tier": "Free 2 GB / Plus & Pro (2TB+)",
        "type": "dropbox",
        "connected": dropbox_path is not None,
        "vault_path": str((dropbox_path / "CloudSpaceGuard_Vault") if dropbox_path else (home / "Dropbox_Vault")),
        "account_hint": dropbox_path.name if dropbox_path else "Optional 3rd-Party Mount",
        "supports_native_evict": True,
        "platforms": ["macos", "windows", "linux", "chromeos"],
    })

    # 5. rclone / S3 / Backblaze B2 / Cloudflare R2 / Wasabi
    rclone_bin = shutil.which("rclone")
    rclone_remotes: List[str] = []
    if rclone_bin:
        try:
            proc = subprocess.run([rclone_bin, "listremotes"], capture_output=True, text=True, timeout=4)
            rclone_remotes = [r.strip() for r in proc.stdout.splitlines() if r.strip()]
        except Exception:
            pass

    providers.append({
        "id": "s3_rclone",
        "name": "3rd-Party Cloud Container (S3 / R2 / B2 / Wasabi / rclone)",
        "tier": "Pay-As-You-Go / Free Tier (Cloudflare R2 10GB, Backblaze B2 10GB)",
        "type": "rclone-s3",
        "connected": bool(rclone_remotes),
        "vault_path": rclone_remotes[0] + "cloud-space-guard" if rclone_remotes else str(home / "CloudVault_S3_Staging"),
        "account_hint": f"rclone remotes: {', '.join(rclone_remotes)}" if rclone_remotes else ("rclone installed (no remotes yet)" if rclone_bin else "Configure any S3/R2/B2/WebDAV or local staging vault"),
        "supports_native_evict": False,
        "platforms": ["macos", "windows", "linux", "chromeos"],
    })

    # 6. User-added custom 3rd-party containers from config.json
    cfg = load_config()
    for custom in cfg.get("custom_providers", []):
        vault_p = Path(custom.get("vault_path", ""))
        providers.append({
            "id": custom.get("id", f"custom_{len(providers)}"),
            "name": custom.get("name", "Custom Cloud Container"),
            "tier": custom.get("tier", "Custom Free / Paid Tier"),
            "type": custom.get("type", "custom-s3-or-mount"),
            "connected": vault_p.exists() or str(custom.get("vault_path", "")).startswith(("rclone:", "s3://", "b2://", "https://")),
            "vault_path": custom.get("vault_path", ""),
            "account_hint": custom.get("account_hint", "User Configured Container"),
            "supports_native_evict": False,
            "platforms": ["macos", "windows", "linux", "chromeos"],
        })

    return providers


def _is_icloud_placeholder(st: os.stat_result, name: str) -> bool:
    """Return True for macOS iCloud dataless placeholders (.icloud or SF_DATALESS) or 0-block evicted files."""
    if name.endswith(".icloud"):
        return True
    if sys.platform == "darwin":
        sf_dataless = 0x40000000
        if (getattr(st, "st_flags", 0) & sf_dataless) != 0:
            return True
        if getattr(st, "st_blocks", 1) == 0 and st.st_size > 0:
            return True
    return False


_SKIP_WALK_EXTS = (".dSYM", ".xcodeproj", ".xcworkspace", ".app", ".framework", ".simruntime")
_SKIP_WALK_DIRS = {
    "node_modules", "target", "build", "DerivedData", "__pycache__",
    "CloudSpaceGuard_Vault", "Pods", "Library", "venv", ".venv", "dist",
}


def _should_skip_dirname(dname: str) -> bool:
    return dname.startswith(".") or dname in _SKIP_WALK_DIRS or dname.endswith(_SKIP_WALK_EXTS)


def dir_size_bytes(path: Path, max_entries: Optional[int] = 25000, du_timeout: float = 1.5) -> int:
    """Estimate on-disk size. Scans pass a cap for speed; space accounting
    passes ``max_entries=None`` so the fallback walk is never truncated."""
    if not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    if os.name == "posix":
        effective_timeout = 5.0 if max_entries is None else du_timeout
        try:
            res = subprocess.run(["du", "-sk", str(path)], capture_output=True, text=True, timeout=effective_timeout)
            if res.returncode == 0 and res.stdout:
                kb = int(res.stdout.split()[0])
                return kb * 1024
        except Exception:
            pass
    total = 0
    count = 0
    t0 = time.monotonic()
    for root, _dirs, files in os.walk(path):
        if max_entries is not None and (time.monotonic() - t0) > du_timeout:
            return total
        for f in files:
            count += 1
            if max_entries is not None and count > max_entries:
                return total
            fp = Path(root) / f
            try:
                if not fp.is_symlink():
                    total += fp.stat().st_size
            except OSError:
                pass
    return total


def discover_project_build_caches() -> List[Path]:
    """Finds regenerable Rust `target/` and Node `node_modules/` directories inside ~/Projects."""
    projects_dir = Path.home() / "Projects"
    found: List[Path] = []
    if not projects_dir.exists():
        return found
    try:
        for proj in projects_dir.iterdir():
            if not proj.is_dir() or proj.is_symlink():
                continue
            for sub in [
                proj / "target",
                proj / "src-tauri" / "target",
                proj / "node_modules",
                proj / "frontend" / "node_modules",
            ]:
                if sub.exists() and sub.is_dir():
                    found.append(sub)
    except OSError:
        pass
    return found


_CACHE_TIMESTAMP = 0.0
_CANDIDATES_TIMESTAMP = 0.0
_GRANULAR_TIMESTAMP = 0.0
_CACHED_CACHES: List[Dict[str, Any]] = []
_CACHED_CANDIDATES: List[Dict[str, Any]] = []
_CACHED_GRANULAR_TARGETS: List[Dict[str, Any]] = []
_SCAN_LOCK = threading.Lock()

def _is_process_running(proc_name: str) -> bool:
    if not proc_name or sys.platform == "win32":
        return False
    try:
        res = subprocess.run(["pgrep", "-ix", proc_name], capture_output=True, text=True, timeout=2)
        return res.returncode == 0
    except Exception:
        return False


def scan_system_caches(force_refresh: bool = False, time_budget_s: float = 4.5) -> List[Dict[str, Any]]:
    global _CACHE_TIMESTAMP, _CACHED_CACHES
    now = time.time()
    if not force_refresh and _CACHED_CACHES and (now - _CACHE_TIMESTAMP < 60.0):
        return _CACHED_CACHES
    t0 = time.monotonic()
    home = Path.home()
    candidates = [
        {
            "id": "docker_data",
            "name": "Docker Desktop VM & Container Layers",
            "path": home / "Library" / "Containers" / "com.docker.docker",
            "category": "Container Virtual Disk (31 GB)",
            "safe_level": "review",
            "clean_cmd": "docker system prune -a --volumes -f",
            "description": "Docker virtual disk (Docker.raw) & cached container layers. Prune unused images/volumes or reduce VM disk limit in Docker Settings.",
        },
        {
            "id": "npm_cache",
            "name": "Node.js npm Package Cache",
            "path": home / ".npm",
            "category": "Developer Cache",
            "safe_level": "safe",
            "clean_cmd": "npm cache clean --force",
            "description": "Cached tarballs downloaded by npm. Regenerable downloads may require network access; review before cleaning.",
        },
        {
            "id": "google_cache",
            "name": "Google Chrome & Drive App Caches",
            "path": home / "Library" / "Caches" / "Google",
            "category": "Browser & App Cache",
            "safe_level": "safe",
            "clean_cmd": "rm -rf ~/Library/Caches/Google/*",
            "description": "Temporary Google updater and browser media caches.",
        },
        {
            "id": "cargo_cache",
            "name": "Rust Cargo Registry & Git Cache",
            "path": home / ".cargo" / "registry",
            "category": "Developer Cache",
            "safe_level": "safe",
            "clean_cmd": "rm -rf ~/.cargo/registry/cache ~/.cargo/git/db",
            "description": "Downloaded Rust crate archives in ~/.cargo/registry.",
        },
        {
            "id": "xcode_derived",
            "name": "Xcode DerivedData Build Artifacts",
            "path": home / "Library" / "Developer" / "Xcode" / "DerivedData",
            "category": "IDE Build Cache",
            "safe_level": "safe",
            "clean_cmd": "rm -rf ~/Library/Developer/Xcode/DerivedData/*",
            "description": "Intermediate Xcode build indexes and compiled binaries. Safely regenerated on next build.",
        },
        {
            "id": "playwright_browsers",
            "name": "Playwright Headless Browser Binaries",
            "path": home / "Library" / "Caches" / "ms-playwright",
            "category": "Test Automation Cache",
            "safe_level": "safe",
            "clean_cmd": "rm -rf ~/Library/Caches/ms-playwright/*",
            "description": "Downloaded Chromium/Firefox/WebKit test browsers.",
        },
        {
            "id": "pnpm_store",
            "name": "pnpm Content-Addressable Store Cache",
            "path": home / "Library" / "Caches" / "pnpm",
            "category": "Developer Cache",
            "safe_level": "safe",
            "clean_cmd": "pnpm store prune",
            "description": "Unreferenced Node packages in pnpm cache.",
        },
        {
            "id": "homebrew_cache",
            "name": "Homebrew Downloaded Bottles & Tarballs",
            "path": home / "Library" / "Caches" / "Homebrew",
            "category": "Package Manager Cache",
            "safe_level": "safe",
            "clean_cmd": "brew cleanup -s",
            "description": "Old installer archives cached by Homebrew.",
        },
        {
            "id": "pip_cache",
            "name": "Python pip Wheel Cache",
            "path": home / "Library" / "Caches" / "pip",
            "category": "Developer Cache",
            "safe_level": "safe",
            "clean_cmd": "python3 -m pip cache purge",
            "description": "Cached Python wheel packages built during pip install.",
        },
        {
            "id": "gradle_cache",
            "name": "Android / Gradle Dependency Cache",
            "path": home / ".gradle" / "caches",
            "category": "Developer Cache",
            "safe_level": "safe",
            "clean_cmd": "rm -rf ~/.gradle/caches/*",
            "description": "Downloaded Gradle/Android build dependencies. Safely re-downloaded on next build.",
        },
        {
            "id": "linux_xdg_cache",
            "name": "Linux / Chromebook ~/.cache",
            "path": home / ".cache",
            "category": "System Cache",
            "safe_level": "review",
            "clean_cmd": "rm -rf ~/.cache/*",
            "description": "Standard XDG user cache directory on Linux and ChromeOS. Review before cleaning so active desktop/browser state is not disrupted.",
        },
    ]

    results: List[Dict[str, Any]] = []
    tier_map = {
        "docker_data": ("requires_detailed_review", "Docker"),
        "google_cache": ("requires_app_shutdown", "Google Chrome"),
        "xcode_derived": ("requires_app_shutdown", "Xcode"),
        "playwright_browsers": ("expensive_to_regenerate", ""),
        "linux_xdg_cache": ("requires_detailed_review", ""),
    }
    for item in candidates:
        if (time.monotonic() - t0) > time_budget_s:
            break
        p: Path = item["path"]
        if p.exists():
            sz = dir_size_bytes(p, max_entries=5000, du_timeout=1.0)
            if sz > 1024 * 1024:
                rec_tier, proc_name = tier_map.get(item["id"], ("low_risk_regenerable" if item["safe_level"] == "safe" else "requires_detailed_review", ""))
                proc_active = _is_process_running(proc_name) if proc_name else False
                results.append({
                    "id": item["id"],
                    "name": item["name"],
                    "path": str(p),
                    "category": item["category"],
                    "safe_level": item["safe_level"],
                    "recommendation_tier": rec_tier,
                    "active_process_warning": proc_name if proc_active else None,
                    "clean_cmd": item["clean_cmd"],
                    "description": item["description"],
                    "size_bytes": sz,
                    "size_gb": round(sz / (1024 ** 3), 2),
                    "size_mb": round(sz / (1024 ** 2), 1),
                })

    # Also aggregate regenerable Rust target/ and node_modules/ in ~/Projects
    proj_caches = discover_project_build_caches()
    rust_targets = [p for p in proj_caches if p.name == "target"]
    node_mods = [p for p in proj_caches if p.name == "node_modules"]

    if rust_targets and (time.monotonic() - t0) < time_budget_s:
        total_rust = sum(dir_size_bytes(p, max_entries=5000, du_timeout=0.8) for p in rust_targets)
        if total_rust > 10 * 1024 * 1024:
            results.append({
                "id": "projects_rust_targets",
                "name": f"Rust/Tauri Build Targets ({len(rust_targets)} projects in ~/Projects)",
                "path": str(home / "Projects" / "*/src-tauri/target"),
                "category": "Regenerable Build Artifacts",
                "safe_level": "review",
                "clean_cmd": "find ~/Projects -maxdepth 3 -name target -type d -exec rm -rf {} +",
                "description": "Compiled intermediate Rust/Tauri binaries across your BobFWTools worktrees. Source code is NOT touched.",
                "size_bytes": total_rust,
                "size_gb": round(total_rust / (1024 ** 3), 2),
                "size_mb": round(total_rust / (1024 ** 2), 1),
            })

    if node_mods and (time.monotonic() - t0) < time_budget_s:
        total_nm = sum(dir_size_bytes(p, max_entries=5000, du_timeout=0.8) for p in node_mods)
        if total_nm > 10 * 1024 * 1024:
            results.append({
                "id": "projects_node_modules",
                "name": f"Project node_modules Folders ({len(node_mods)} projects in ~/Projects)",
                "path": str(home / "Projects" / "*/node_modules"),
                "category": "Regenerable Dependencies",
                "safe_level": "review",
                "clean_cmd": "find ~/Projects -maxdepth 3 -name node_modules -type d -prune -exec rm -rf {} +",
                "description": "Installed npm/pnpm packages across old project worktrees. Reinstall anytime with `npm install` or `pnpm i`.",
                "size_bytes": total_nm,
                "size_gb": round(total_nm / (1024 ** 3), 2),
                "size_mb": round(total_nm / (1024 ** 2), 1),
            })

    results.sort(key=lambda x: x["size_bytes"], reverse=True)
    _CACHED_CACHES = results
    _CACHE_TIMESTAMP = time.time()
    return results


def scan_offload_candidates(min_size_mb: float = 25.0, force_refresh: bool = False, time_budget_s: float = 4.5) -> List[Dict[str, Any]]:
    global _CACHED_CANDIDATES, _CANDIDATES_TIMESTAMP
    now = time.time()
    if not force_refresh and _CACHED_CANDIDATES and (now - _CANDIDATES_TIMESTAMP < 30.0):
        return _CACHED_CANDIDATES
    t0 = time.monotonic()
    home = Path.home()
    min_bytes = int(min_size_mb * 1024 * 1024)
    search_roots = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        home / "Movies",
    ]

    candidates: List[Dict[str, Any]] = []
    seen_paths = set()

    # 1. Include large project worktree snapshots in ~/Projects so user can archive+offload them to Google Drive / iCloud Drive
    projects_dir = home / "Projects"
    if projects_dir.exists() and (time.monotonic() - t0) < 1.5:
        try:
            for proj in sorted(projects_dir.iterdir()):
                if (time.monotonic() - t0) > 1.5:
                    break
                if not proj.is_dir() or proj.is_symlink() or proj.name.startswith("."):
                    continue
                try:
                    res = subprocess.run(["du", "-sk", str(proj)], capture_output=True, text=True, timeout=0.6)
                    if res.returncode == 0 and res.stdout:
                        sz = int(res.stdout.split()[0]) * 1024
                    else:
                        continue
                except Exception:
                    continue
                if sz >= min_bytes:
                    st = proj.stat()
                    age_days = max(0, int((time.time() - st.st_mtime) // 86400))
                    candidates.append({
                        "name": f"{proj.name} (Project Snapshot Folder)",
                        "path": str(proj),
                        "is_directory": True,
                        "category": "Folder",
                        "size_bytes": sz,
                        "size_gb": round(sz / (1024 ** 3), 2),
                        "size_mb": round(sz / (1024 ** 2), 1),
                        "size_formatted": f"{round(sz / (1024 ** 3), 2)} GB",
                        "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        "age_days": age_days,
                        "already_in_cloud": None,
                        "recommended_action": "Archive (.tar.gz) + SHA-256 Local Vault Copy (Source Retained)",
                    })
                    if len(candidates) >= 20:
                        break
        except OSError:
            pass

    # 2. Scan individual large files in user folders with per-root time budgets
    per_root_budget = max(0.8, (time_budget_s - (time.monotonic() - t0)) / max(1, len(search_roots)))
    for root in search_roots:
        if not root.exists():
            continue
        root_deadline = time.monotonic() + per_root_budget
        try:
            for dirpath, dirnames, filenames in os.walk(root):
                if time.monotonic() > root_deadline:
                    dirnames.clear()
                    break
                dirnames[:] = [d for d in dirnames if not _should_skip_dirname(d)]
                rel_depth = len(Path(dirpath).relative_to(root).parts)
                if rel_depth >= 4:
                    dirnames.clear()
                for fname in filenames:
                    if time.monotonic() > root_deadline:
                        break
                    if fname.endswith((".cloudstub", ".icloud")) or fname.startswith(".DS_Store"):
                        continue
                    fpath = Path(dirpath) / fname
                    if str(fpath) in seen_paths or fpath.is_symlink():
                        continue
                    try:
                        st = fpath.stat()
                    except OSError:
                        continue
                    if _is_icloud_placeholder(st, fname):
                        continue
                    if st.st_size >= min_bytes:
                        seen_paths.add(str(fpath))
                        in_icloud = "com~apple~CloudDocs" in str(fpath)
                        in_gdrive = "GoogleDrive-" in str(fpath)
                        age_days = max(0, int((time.time() - st.st_mtime) // 86400))
                        candidates.append({
                            "name": fname,
                            "path": str(fpath),
                            "is_directory": False,
                            "category": _classify_extension(fname, False),
                            "size_bytes": st.st_size,
                            "size_gb": round(st.st_size / (1024 ** 3), 2),
                            "size_mb": round(st.st_size / (1024 ** 2), 1),
                            "size_formatted": f"{round(st.st_size / (1024 ** 2), 1)} MB",
                            "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                            "age_days": age_days,
                            "already_in_cloud": "icloud" if in_icloud else ("gdrive" if in_gdrive else None),
                            "recommended_action": (
                                "In iCloud Folder (Verify Local Vault Copy; Source Retained)"
                                if in_icloud
                                else ("In Google Drive Folder (Verify Local Vault Copy; Source Retained)" if in_gdrive else "SHA-256 Local Vault Copy (Source Retained)")
                            ),
                        })
                        if len(candidates) >= 75:
                            break
                if len(candidates) >= 75:
                    break
        except PermissionError:
            continue

    candidates.sort(key=lambda x: x["size_bytes"], reverse=True)
    _CACHED_CANDIDATES = candidates[:50]
    _CANDIDATES_TIMESTAMP = time.time()
    return _CACHED_CANDIDATES


def compute_sha256(file_path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _directory_snapshot(root: Path) -> Dict[str, Optional[str]]:
    """Record every regular file and directory; reject links and special files."""
    snapshot: Dict[str, Optional[str]] = {root.name: None}
    for base, dirs, files in os.walk(root, followlinks=False, onerror=lambda exc: (_ for _ in ()).throw(exc)):
        for name in dirs + files:
            item = Path(base) / name
            relative = (Path(root.name) / item.relative_to(root)).as_posix()
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise ValueError(f"Unsupported link or special file: {item}")
            snapshot[relative] = compute_sha256(item) if item.is_file() else None
    return snapshot


def _is_normalized_archive_member_path(name: str, expected_root: Optional[str] = None) -> bool:
    cleaned = name.rstrip("/")
    if not cleaned or cleaned.startswith("/") or "\\" in cleaned:
        return False
    raw_parts = cleaned.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        return False
    if expected_root is not None and raw_parts[0] != expected_root:
        return False
    return True


def _verify_directory_archive(archive: Path, expected: Dict[str, Optional[str]]) -> None:
    seen: Dict[str, Optional[str]] = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            if not _is_normalized_archive_member_path(member.name):
                raise ValueError(f"Non-normalized or unsafe archive entry: {member.name}")
            name = member.name.rstrip("/")
            if name in seen or name not in expected:
                raise ValueError(f"Unexpected or duplicate archive entry: {name}")
            if member.isdir():
                seen[name] = None
            elif member.isfile():
                stream = tar.extractfile(member)
                if stream is None:
                    raise ValueError(f"Unreadable archive entry: {name}")
                digest = hashlib.sha256()
                with stream:
                    for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
                        digest.update(chunk)
                seen[name] = digest.hexdigest()
            else:
                raise ValueError(f"Unsupported archive entry: {name}")
    if seen != expected:
        raise ValueError("Archive does not match the complete source snapshot.")


def _exclusive_copy(source_path: Path, destination: Path, metadata_from: Optional[Path] = None) -> None:
    """Copy bytes into a brand-new file, then apply the source's mode and times.

    The destination is created with O_EXCL at 0600 so it never replaces an
    existing path and is never more readable than the owner while being written;
    permissions and timestamps are copied only after the bytes are in place.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(destination, flags, 0o600)
    with source_path.open("rb") as source, os.fdopen(fd, "wb") as target:
        shutil.copyfileobj(source, target)
    shutil.copystat(metadata_from or source_path, destination)


def verify_and_offload_file(
    file_path_str: str,
    provider_id: str = "gdrive",
    leave_stub: bool = True,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Create a verified local vault copy; never delete the original.

    A mounted sync directory cannot prove remote upload or durability. This
    operation therefore does not reclaim local space and must not claim to.
    """
    if not file_path_str:
        return {"ok": False, "error": "A source path is required."}
    source_input = Path(file_path_str).expanduser()
    if source_input.is_symlink():
        return {"ok": False, "error": "Symlink sources are not supported."}
    src = source_input.resolve()
    if not src.exists() or not (src.is_file() or src.is_dir()):
        return {"ok": False, "error": f"Source not found or unsupported: {src}"}
    providers = {p["id"]: p for p in discover_cloud_providers()}
    provider = providers.get(provider_id)
    if not provider:
        return {"ok": False, "error": f"Unknown cloud provider: {provider_id}"}
    vault = Path(provider["vault_path"]).expanduser().resolve()
    if src == vault or (src.is_dir() and vault.is_relative_to(src)):
        return {"ok": False, "error": "Vault cannot be inside the source directory."}
    receipt = Path(f"{src}.cloudstub")
    if leave_stub and os.path.lexists(receipt):
        return {"ok": False, "error": f"Receipt already exists: {receipt}"}
    if dry_run:
        return {"ok": True, "mode": "dry_run", "file_name": src.name,
                "local_sha256": compute_sha256(src) if src.is_file() else None,
                "cloud_destination": str(vault), "stub_path": str(receipt),
                "source_retained": True, "remote_durability_verified": False}
    dest = None
    receipt_created = False
    tx_id = uuid.uuid4().hex[:16]
    try:
        vault.mkdir(parents=True, exist_ok=True)
        src_size_est = src.stat().st_size if src.is_file() else dir_size_bytes(src)
        vault_free = shutil.disk_usage(vault).free
        if src_size_est > 0 and vault_free < src_size_est:
            return {"ok": False, "error": f"Insufficient space on vault volume ({vault_free} B free, need {src_size_est} B).", "source_retained": True}
        _append_journal(tx_id, "STAGED", {"source": str(src), "vault": str(vault)})
        dest_dir = vault / "cloud-space-guard" / uuid.uuid4().hex
        dest_dir.mkdir(parents=True, exist_ok=False)
        dest = dest_dir / (src.name + ".csg-archive.tar.gz" if src.is_dir() else src.name)
        if src.is_dir():
            snapshot = _directory_snapshot(src)
            with tarfile.open(dest, "x:gz") as tar:
                tar.add(src, arcname=src.name, recursive=True)
            _verify_directory_archive(dest, snapshot)
            if _directory_snapshot(src) != snapshot:
                raise ValueError("Source directory changed during archive creation.")
            digest = compute_sha256(dest)
        else:
            digest = compute_sha256(src)
            _exclusive_copy(src, dest)
            if compute_sha256(dest) != digest or compute_sha256(src) != digest:
                raise ValueError("Source or copied file changed during verification.")
        _append_journal(tx_id, "LOCALLY_VERIFIED", {"dest": str(dest), "sha256": digest})
        copied_size = src.stat().st_size if src.is_file() else dest.stat().st_size
        payload = {"schema": "cloud-space-guard.stub/v2", "receipt_id": uuid.uuid4().hex,
                   "is_directory_archive": src.is_dir(),
                   "original_name": src.name, "original_path": str(src),
                   "cloud_provider_id": provider["id"], "cloud_provider_name": provider["name"],
                   "cloud_vault_path": str(dest), "size_bytes": copied_size,
                   "sha256": digest, "offloaded_at": datetime.datetime.now().isoformat(timespec="seconds"),
                   "remote_durability_verified": False, "source_retained": True}
        payload["hmac_sha256"] = _compute_receipt_hmac(payload)
        if leave_stub:
            with receipt.open("x", encoding="utf-8") as stream:
                receipt_created = True
                json.dump(payload, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
        entry = {"timestamp": payload["offloaded_at"], "action": "verified_local_vault_copy",
                 "file_name": src.name, "original_path": str(src), "cloud_destination": str(dest),
                 "stub_path": str(receipt) if leave_stub else None, "provider_id": provider["id"],
                 "provider_name": provider["name"], "size_bytes": copied_size, "sha256": digest, "verified": True,
                 "remote_durability_verified": False, "source_retained": True}
        append_ledger(entry)
        _append_journal(tx_id, "RECEIPT_COMMITTED", {"stub": str(receipt) if leave_stub else None, "sha256": digest})
        return {"ok": True, "mode": "verified_local_vault_copy", "entry": entry,
                "size_bytes": copied_size,
                "source_retained": True, "remote_durability_verified": False,
                "message": "Local vault copy verified; source retained. Cloud upload is not verified and no space was reclaimed."}
    except Exception as exc:
        _append_journal(tx_id, "ABORTED", {"error": str(exc)})
        # Preserve any copy on failure for manual recovery. Never remove source or receipt.
        return {"ok": False, "error": str(exc), "source_retained": True,
                "partial_copy": str(dest) if dest else None, "receipt_created": receipt_created}


def _safe_extract_tar(tar: tarfile.TarFile, target_dir: Path) -> None:
    """Prevents CVE-2007-4559 path traversal (Tar-Slip) and rejects links/special files during restore."""
    resolved_root = target_dir.resolve()
    for member in tar.getmembers():
        if not _is_normalized_archive_member_path(member.name):
            raise ValueError(f"Blocked unsafe tar path traversal: {member.name}")
        member_path = (resolved_root / member.name).resolve()
        if not str(member_path).startswith(str(resolved_root) + os.sep) and member_path != resolved_root:
            raise ValueError(f"Blocked unsafe tar path traversal: {member.name}")
        if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
            raise ValueError(f"Blocked unsupported or link entry in archive: {member.name}")
    tar.extractall(path=resolved_root)


def _rename_directory_no_replace(source: Path, destination: Path) -> None:
    """Atomically install a directory only when the destination is absent.

    Unsupported platforms/filesystems fail closed; ordinary rename/replace on
    POSIX is unsafe because it can replace an empty directory.
    """
    if sys.platform == "win32":
        os.rename(source, destination)  # Windows refuses an existing destination.
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        rename = getattr(libc, "renamex_np", None)
        if rename is None:
            raise OSError(errno.ENOTSUP, "Atomic no-replace rename unavailable")
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(os.fsencode(source), os.fsencode(destination), 0x4)  # RENAME_EXCL
    elif sys.platform.startswith("linux"):
        rename = getattr(libc, "renameat2", None)
        if rename is None:
            raise OSError(errno.ENOTSUP, "Atomic no-replace rename unavailable")
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1)  # RENAME_NOREPLACE
    else:
        raise OSError(errno.ENOTSUP, "Atomic no-replace rename unavailable")
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(destination))


def _validate_restore_paths(meta: Dict[str, Any]) -> Optional[str]:
    raw_cloud = str(meta.get("cloud_vault_path") or "")
    raw_orig = str(meta.get("original_path") or "")
    if not raw_cloud or not raw_orig:
        return "Receipt is missing required path fields."
    for raw in (raw_cloud, raw_orig):
        p = Path(raw)
        if ".." in p.parts:
            return f"Refused: receipt path contains traversal segment: {raw}"
        if p.is_symlink():
            return f"Refused: receipt path is a symlink: {raw}"
    orig_resolved = Path(raw_orig).expanduser().resolve()
    allowed_roots = [Path.home().resolve(), STATE_DIR.resolve().parent, Path(tempfile.gettempdir()).resolve()]
    if not any(orig_resolved == r or orig_resolved.is_relative_to(r) for r in allowed_roots):
        return f"Refused: restore destination '{orig_resolved}' is outside authorized user/workspace roots."
    return None


def restore_from_stub(stub_path_str: str) -> Dict[str, Any]:
    stub_path = Path(stub_path_str).expanduser().resolve()
    if not stub_path.exists():
        return {"ok": False, "error": f"Stub file not found: {stub_path}"}

    tx_id = uuid.uuid4().hex[:16]
    try:
        meta = json.loads(stub_path.read_text(encoding="utf-8"))
        if "hmac_sha256" in meta:
            expected_hmac = _compute_receipt_hmac(meta)
            if not hmac.compare_digest(expected_hmac, str(meta.get("hmac_sha256", ""))):
                return {"ok": False, "error": "Receipt HMAC verification failed! Receipt may have been tampered with."}
        path_err = _validate_restore_paths(meta)
        if path_err:
            return {"ok": False, "error": path_err}

        cloud_file = Path(meta["cloud_vault_path"])
        orig_file = Path(meta["original_path"])
        _append_journal(tx_id, "RECOVERY_QUALIFIED", {"stub": str(stub_path), "orig": str(orig_file)})

        if not cloud_file.exists():
            return {"ok": False, "error": f"Cloud vault file not found at {cloud_file}. Ensure your cloud drive is mounted."}

        remote_sha = compute_sha256(cloud_file)
        if remote_sha != meta.get("sha256"):
            return {
                "ok": False,
                "error": f"Cloud archive SHA-256 mismatch! Expected {meta.get('sha256')}, got {remote_sha}",
            }

        if meta.get("is_directory_archive"):
            if os.path.lexists(orig_file):
                return {"ok": False, "error": f"Restore destination already exists: {orig_file}"}
            expected_root = orig_file.name
            orig_file.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="csg-restore-", dir=orig_file.parent) as staging:
                stage = Path(staging)
                # Copy the archive once into private staging and verify that
                # exact copy; extracting from the shared vault path after
                # hashing it would let a concurrent writer swap the content.
                staged_archive = stage / ".csg-archive.tar.gz"
                with cloud_file.open("rb") as source, staged_archive.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
                if compute_sha256(staged_archive) != meta.get("sha256"):
                    return {"ok": False, "error": "Staged archive failed SHA-256 verification; vault copy changed during restore."}
                with tarfile.open(staged_archive, "r:gz") as tar:
                    seen = set()
                    for member in tar.getmembers():
                        if not _is_normalized_archive_member_path(member.name, expected_root=expected_root):
                            raise ValueError(f"Unsafe archive member: {member.name}")
                        norm_name = member.name.rstrip("/")
                        if norm_name in seen or not (member.isfile() or member.isdir()):
                            raise ValueError(f"Unsafe archive member: {member.name}")
                        seen.add(norm_name)
                    _safe_extract_tar(tar, stage)
                staged_root = stage / expected_root
                if not staged_root.is_dir() or staged_root.is_symlink():
                    raise ValueError("Archive lacks the expected directory root.")
                if os.path.lexists(orig_file):
                    return {"ok": False, "error": f"Restore destination already exists: {orig_file}"}
                _rename_directory_no_replace(staged_root, orig_file)
            restored_sha = remote_sha
        else:
            orig_file.parent.mkdir(parents=True, exist_ok=True)
            # Stage in a private directory on the target filesystem. Publish
            # with an atomic exclusive hard link; never unlink the target path
            # on failure, as another process may have created or replaced it.
            with tempfile.TemporaryDirectory(prefix="csg-file-restore-", dir=orig_file.parent) as staging:
                staged = Path(staging) / "content"
                _exclusive_copy(cloud_file, staged)
                restored_sha = compute_sha256(staged)
                if restored_sha != meta.get("sha256"):
                    return {"ok": False, "error": "Staged restore failed SHA-256 verification."}
                try:
                    os.link(staged, orig_file)
                except FileExistsError:
                    return {"ok": False, "error": f"Restore destination already exists: {orig_file}"}

        entry = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "action": "restored_from_vault",
            "file_name": orig_file.name,
            "original_path": str(orig_file),
            "cloud_destination": str(cloud_file),
            "size_bytes": meta.get("size_bytes", 0),
            "sha256": restored_sha,
            "verified": True,
        }
        append_ledger(entry)
        _append_journal(tx_id, "RECEIPT_COMMITTED", {"action": "restored_from_vault", "orig": str(orig_file)})
        stub_path.unlink()
        return {"ok": True, "entry": entry}
    except Exception as exc:
        _append_journal(tx_id, "ABORTED", {"error": str(exc)})
        return {"ok": False, "error": str(exc)}


def clean_safe_cache(cache_id: str) -> Dict[str, Any]:
    caches = {c["id"]: c for c in scan_system_caches(force_refresh=True)}
    target = caches.get(cache_id)
    if not target:
        return {"ok": False, "error": f"Cache target '{cache_id}' not found or already empty."}

    if target["safe_level"] != "safe":
        return {
            "ok": False,
            "error": f"'{target['name']}' requires manual review ({target['clean_cmd']}) so active containers/VMs or project trees are not disrupted.",
        }

    path = Path(target["path"])
    if path.is_symlink():
        return {"ok": False, "error": f"Refusing to clean symlinked cache root: {path}"}

    def _measure(p: Path) -> int:
        # Uncapped so reported savings are never computed from a truncated walk.
        return dir_size_bytes(p, max_entries=None, du_timeout=120) if p.exists() else 0

    before_bytes = _measure(path)
    telemetry_before = get_disk_telemetry()
    volume_probe = path if path.exists() else path.parent
    free_before = shutil.disk_usage(volume_probe).free
    errors: List[str] = []
    try:
        if not path.is_dir():
            return {"ok": False, "error": "Cache root is not an available directory."}
        initial_children = list(path.iterdir())
        if path.is_dir():
            def _on_rm_error(func: Any, failed_path: str, exc_info: Any) -> None:
                errors.append(f"{failed_path}: {exc_info[1]}")

            for child in initial_children:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, onerror=_on_rm_error)
                else:
                    try:
                        child.unlink()
                    except OSError as exc:
                        errors.append(f"{child}: {exc}")
        remaining_children = list(path.iterdir())
        removed_entries = sum(not os.path.lexists(child) for child in initial_children)
        after_bytes = _measure(path)
        disk_free_delta_bytes = shutil.disk_usage(volume_probe).free - free_before
        # Invalidate in-memory cache so subsequent reads see freshly freed disk
        global _CACHE_TIMESTAMP, _CACHED_CACHES
        _CACHE_TIMESTAMP = 0.0
        _CACHED_CACHES = []
        freed_bytes = max(0, before_bytes - after_bytes)
        if (errors or remaining_children) and freed_bytes == 0 and removed_entries == 0:
            return {
                "ok": False,
                "error": f"Failed to clean cache: {errors[0]}" if errors else "Cache entries remain; no removal verified.",
                "errors": errors,
                "after_bytes": after_bytes,
            }
        status = "partial" if errors or remaining_children else ("completed" if removed_entries else "no_change")
        entry = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "action": "cache_cleaned",
            "cleanup_status": status,
            "removed_top_level_entries": removed_entries,
            "remaining_top_level_entries": len(remaining_children),
            "disk_free_delta_bytes": disk_free_delta_bytes,
            "measurement": "Observed cache tree size reduction; not proof of physical disk space reclaimed.",
            "file_name": target["name"],
            "original_path": str(path),
            "cloud_destination": "Local Safe Cache Purge",
            "size_bytes": freed_bytes,
            "sha256": "CACHE-PURGE",
            "verified": status == "completed",
        }
        append_ledger(entry)
        telemetry_after = get_disk_telemetry()
        return {
            "ok": True,
            "cache_name": target["name"],
            "cache_path": str(path),
            "deleted_count": removed_entries,
            "cleanup_status": status,
            "removed_top_level_entries": removed_entries,
            "remaining_top_level_entries": len(remaining_children),
            "cache_tree_delta_bytes": before_bytes - after_bytes,
            "freed_bytes": freed_bytes,
            "freed_mb": round(freed_bytes / (1024 ** 2), 1),
            "before_bytes": before_bytes,
            "after_bytes": after_bytes,
            "disk_free_delta_bytes": disk_free_delta_bytes,
            "telemetry_before": telemetry_before,
            "telemetry_after": telemetry_after,
            "measurement": "Observed cache tree size reduction (legacy freed_bytes); volume-wide disk delta includes unrelated activity and is not attributed to this cleanup.",
            "partial_errors": errors,
            "entry": entry,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def inspect_cache_target(cache_id: str, limit: int = 30) -> Dict[str, Any]:
    caches = {c["id"]: c for c in scan_system_caches()}
    target = caches.get(cache_id)
    if not target:
        return {"ok": False, "error": f"Cache target '{cache_id}' not found or already empty."}
    path = Path(target["path"])
    if not path.exists() or not path.is_dir():
        return {"ok": True, "id": cache_id, "name": target["name"], "path": str(path), "total_items": 0, "items": []}
    entries: List[Dict[str, Any]] = []
    try:
        children = list(path.iterdir())
    except OSError as exc:
        return {"ok": False, "error": f"Unable to inspect {path}: {exc}"}
    for child in children:
        if child.is_symlink():
            continue
        is_dir = child.is_dir()
        sz = dir_size_bytes(child, max_entries=5000) if is_dir else (child.stat().st_size if child.exists() else 0)
        entries.append({"name": child.name, "path": str(child), "is_dir": is_dir, "size_bytes": sz})
    entries.sort(key=lambda x: x["size_bytes"], reverse=True)
    return {
        "ok": True,
        "id": cache_id,
        "name": target["name"],
        "path": str(path),
        "safe_level": target["safe_level"],
        "total_items": len(entries),
        "items": entries[:limit],
    }


def reveal_local_path(target_path_str: str) -> Dict[str, Any]:
    if not target_path_str:
        return {"ok": False, "error": "Path is required."}
    target = Path(target_path_str).expanduser().resolve()
    if not target.exists():
        return {"ok": False, "error": f"Path not found: {target}"}
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(target)])
        elif sys.platform == "win32":
            subprocess.Popen(["explorer", "/select,", str(target)])
        else:
            subprocess.Popen(["xdg-open", str(target.parent if target.is_file() else target)])
        return {"ok": True, "path": str(target)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _classify_extension(name: str, is_dir: bool) -> str:
    if is_dir:
        return "Folder"
    ext = Path(name).suffix.lower()
    if ext in {".mp4", ".mov", ".mkv", ".avi", ".mp3", ".wav", ".flac", ".png", ".jpg", ".jpeg", ".heic", ".raw"}:
        return "Media"
    if ext in {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".bz2", ".dmg", ".iso", ".pkg", ".ipsw"}:
        return "Archive / Image"
    if ext in {".py", ".js", ".ts", ".rs", ".go", ".swift", ".c", ".cpp", ".json", ".yaml", ".yml", ".toml"}:
        return "Developer"
    if ext in {".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".md", ".csv"}:
        return "Document"
    return "Other"


def _walk_allocated_size_dedup(root: Path, max_entries: int = 15000) -> Dict[str, int]:
    """Measure allocated & logical size while deduplicating hard links on (st_dev, st_ino)."""
    seen_inodes = set()
    allocated = 0
    logical = 0
    count = 0
    skipped = 0
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            count += 1
            if count > max_entries:
                return {"allocated": allocated, "logical": logical, "skipped": skipped, "truncated": 1}
            fp = Path(dirpath) / fname
            try:
                if fp.is_symlink():
                    continue
                st = fp.stat()
                key = (st.st_dev, st.st_ino)
                if key in seen_inodes:
                    continue
                seen_inodes.add(key)
                blocks = getattr(st, "st_blocks", 0)
                allocated += blocks * 512 if blocks > 0 else st.st_size
                logical += st.st_size
            except OSError:
                skipped += 1
    return {"allocated": allocated, "logical": logical, "skipped": skipped, "truncated": 0}


def explore_directory(path_str: Optional[str] = None, limit: int = 40) -> Dict[str, Any]:
    """Directory drill-down with hardlink-deduplicated sizes, logical vs allocated bytes, and permission tracking."""
    home = Path.home().resolve()
    target = Path(path_str).expanduser().resolve() if path_str else home
    if not target.exists() or not target.is_dir():
        return {"ok": False, "error": f"Directory not found: {target}"}
    job_id = _start_job("explore", str(target), "Scanning directory sizes")
    entries: List[Dict[str, Any]] = []
    type_totals: Dict[str, int] = {}
    total_bytes = 0
    total_logical = 0
    skipped_count = 0
    try:
        children = list(target.iterdir())
        _update_job(job_id, items_total=len(children), phase="Measuring subdirectories & files")
        for idx, child in enumerate(children, 1):
            if idx % 10 == 0 or idx == len(children):
                _update_job(job_id, items_done=idx, detail=child.name)
            if child.is_symlink():
                continue
            is_dir = child.is_dir()
            if is_dir:
                m = _walk_allocated_size_dedup(child, max_entries=10000)
                sz = m["allocated"]
                log_sz = m["logical"]
                skipped_count += m["skipped"]
            else:
                try:
                    st = child.stat()
                    blocks = getattr(st, "st_blocks", 0)
                    sz = blocks * 512 if blocks > 0 else st.st_size
                    log_sz = st.st_size
                except OSError:
                    sz = 0
                    log_sz = 0
                    skipped_count += 1
            total_bytes += sz
            total_logical += log_sz
            cat = _classify_extension(child.name, is_dir)
            type_totals[cat] = type_totals.get(cat, 0) + sz
            try:
                mtime = datetime.datetime.fromtimestamp(child.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            except OSError:
                mtime = ""
            entries.append({
                "name": child.name,
                "path": str(child),
                "is_dir": is_dir,
                "category": cat,
                "size_bytes": sz,
                "logical_bytes": log_sz,
                "modified": mtime,
            })
        entries.sort(key=lambda x: x["size_bytes"], reverse=True)
        for item in entries:
            item["percent"] = round((item["size_bytes"] / total_bytes) * 100, 1) if total_bytes > 0 else 0.0
        breakdown = [
            {
                "category": k,
                "size_bytes": v,
                "percent": round((v / total_bytes) * 100, 1) if total_bytes > 0 else 0.0,
            }
            for k, v in sorted(type_totals.items(), key=lambda kv: kv[1], reverse=True)
            if v > 0
        ]
        _finish_job(job_id, True, "Directory scan complete", f"{len(entries)} entries")
        return {
            "ok": True,
            "path": str(target),
            "parent_path": str(target.parent) if target != target.parent else None,
            "total_bytes": total_bytes,
            "total_logical_bytes": total_logical,
            "skipped_entries": skipped_count,
            "total_entries": len(entries),
            "items": entries[:limit],
            "breakdown": breakdown,
        }
    except PermissionError as exc:
        _finish_job(job_id, False, "Permission denied", str(exc))
        return {"ok": False, "error": f"Permission denied: {target}"}
    except Exception as exc:
        _finish_job(job_id, False, "Explore failed", str(exc))
        return {"ok": False, "error": str(exc)}


def scan_storage_tree(path_str: Optional[str] = None, limit: int = 40) -> Dict[str, Any]:
    """Alias for desktop_suite compatibility."""
    return explore_directory(path_str=path_str, limit=limit)


def list_granular_clean_targets(force_refresh: bool = False, time_budget_s: float = 4.0) -> List[Dict[str, Any]]:
    global _CACHED_GRANULAR_TARGETS, _GRANULAR_TIMESTAMP
    now = time.time()
    if not force_refresh and _CACHED_GRANULAR_TARGETS and (now - _GRANULAR_TIMESTAMP < 30.0):
        return _CACHED_GRANULAR_TARGETS
    t0 = time.monotonic()
    home = Path.home()
    targets: List[Dict[str, Any]] = []
    for sub in discover_project_build_caches():
        if (time.monotonic() - t0) > time_budget_s:
            break
        if sub.is_symlink() or not sub.is_dir():
            continue
        sz = dir_size_bytes(sub, max_entries=5000, du_timeout=1.0)
        if sz <= 0:
            continue
        kind = "Rust target/" if sub.name == "target" else "Node node_modules/"
        targets.append({
            "path": str(sub.resolve()),
            "project": sub.parent.name,
            "kind": kind,
            "name": sub.name,
            "size_bytes": sz,
            "modified": datetime.datetime.fromtimestamp(sub.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
        })
    xcode_dirs = [
        (home / "Library" / "Developer" / "Xcode" / "DerivedData", "Xcode DerivedData"),
        (home / "Library" / "Developer" / "Xcode" / "iOS DeviceSupport", "Xcode iOS DeviceSupport"),
    ]
    for base, kind_label in xcode_dirs:
        if (time.monotonic() - t0) > time_budget_s:
            break
        if not base.exists() or not base.is_dir():
            continue
        for child in base.iterdir():
            if (time.monotonic() - t0) > time_budget_s:
                break
            if child.is_symlink() or not child.is_dir():
                continue
            sz = dir_size_bytes(child, max_entries=5000, du_timeout=1.0)
            if sz <= 0:
                continue
            targets.append({
                "path": str(child.resolve()),
                "project": kind_label,
                "kind": kind_label,
                "name": child.name,
                "size_bytes": sz,
                "modified": datetime.datetime.fromtimestamp(child.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
            })
    targets.sort(key=lambda x: x["size_bytes"], reverse=True)
    _CACHED_GRANULAR_TARGETS = targets
    _GRANULAR_TIMESTAMP = time.time()
    return targets


def clean_granular_target(target_path_str: str) -> Dict[str, Any]:
    if not target_path_str:
        return {"ok": False, "error": "Target path is required."}
    req_path = Path(target_path_str).expanduser().resolve()
    allowed = {str(Path(t["path"]).expanduser().resolve()): t for t in list_granular_clean_targets()}
    meta = allowed.get(str(req_path))
    if not meta:
        return {"ok": False, "error": f"Refused: '{req_path}' is not an allowlisted build/Xcode sub-target."}

    telemetry_before = get_disk_telemetry()
    before_bytes = dir_size_bytes(req_path) if req_path.exists() else 0
    job_id = _start_job("clean_project_target", meta["name"], "Deleting build sub-target", bytes_total=before_bytes)
    errors: List[str] = []
    try:
        def _on_rm_error(func: Any, failed_path: str, exc_info: Any) -> None:
            errors.append(f"{failed_path}: {exc_info[1]}")

        shutil.rmtree(req_path, onerror=_on_rm_error)
        after_bytes = dir_size_bytes(req_path) if req_path.exists() else 0
        freed_bytes = max(0, before_bytes - after_bytes)
        global _CACHE_TIMESTAMP, _CACHED_CACHES, _CACHED_CANDIDATES
        _CACHE_TIMESTAMP = 0.0
        _CACHED_CACHES = []
        _CACHED_CANDIDATES = []
        telemetry_after = get_disk_telemetry()
        if errors and freed_bytes == 0 and req_path.exists():
            _finish_job(job_id, False, "Clean failed", errors[0])
            return {"ok": False, "error": f"Failed to remove {meta['name']}: {errors[0]}", "errors": errors, "telemetry_before": telemetry_before, "telemetry_after": telemetry_after}
        entry = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "action": "project_target_cleaned",
            "file_name": meta["name"],
            "original_path": str(req_path),
            "cloud_destination": f"Granular {meta['kind']} Purge",
            "size_bytes": freed_bytes,
            "sha256": "BUILD-SUBTARGET-PURGE",
            "verified": len(errors) == 0,
        }
        append_ledger(entry)
        _finish_job(job_id, True, "Build sub-target removed", f"Freed {round(freed_bytes / (1024 ** 2), 1)} MB")
        return {
            "ok": True,
            "cache_name": meta["name"],
            "cache_path": str(req_path),
            "before_bytes": before_bytes,
            "after_bytes": after_bytes,
            "freed_bytes": freed_bytes,
            "freed_mb": round(freed_bytes / (1024 ** 2), 1),
            "deleted_count": 1 if not req_path.exists() else 0,
            "deleted_items": [{"name": meta["name"], "path": str(req_path), "is_dir": True, "size_bytes": freed_bytes}],
            "partial_errors": errors,
            "telemetry_before": telemetry_before,
            "telemetry_after": telemetry_after,
            "disk_free_delta_bytes": telemetry_after["free_bytes"] - telemetry_before["free_bytes"],
            "entry": entry,
        }
    except Exception as exc:
        _finish_job(job_id, False, "Clean failed", str(exc))
        return {"ok": False, "error": str(exc)}


def _quick_head_tail_sig(path: Path, size: int) -> bytes:
    """Fast 128 KB head+tail fingerprint to avoid full multi-GB hashing when size collisions don't match."""
    chunk = 65536
    with open(path, "rb") as fh:
        head = fh.read(chunk)
        if size <= chunk:
            return head
        fh.seek(max(0, size - chunk))
        tail = fh.read(chunk)
        return head + b"|" + tail


def find_duplicate_files(root_str: Optional[str] = None, min_mb: float = 1.0, max_files: int = 3000, time_budget_s: float = 4.5) -> Dict[str, Any]:
    """Read-only 2-phase exact SHA-256 duplicate finder (hardlink-aware & time-budgeted)."""
    t0 = time.monotonic()
    overall_deadline = t0 + time_budget_s
    home = Path.home().resolve()
    roots = [Path(root_str).expanduser().resolve()] if root_str else [
        home / "Downloads", home / "Desktop", home / "Documents", home / "Movies", home / "Pictures"
    ]
    min_bytes = max(1, int(min_mb * 1024 * 1024))
    job_id = _start_job("duplicates", str(roots[0]), "Grouping files by exact size")
    by_size: Dict[int, List[Path]] = {}
    seen_inodes = set()
    scanned = 0
    hardlinks_skipped = 0
    skipped_roots: List[str] = []
    truncated = False
    per_root_budget = max(0.5, (time_budget_s * 0.55) / max(1, len(roots)))
    for root in roots:
        if not root.exists() or not root.is_dir():
            continue
        root_deadline = time.monotonic() + per_root_budget
        for dirpath, dirnames, filenames in os.walk(root):
            if time.monotonic() > root_deadline or scanned >= max_files:
                truncated = True
                if time.monotonic() > root_deadline:
                    skipped_roots.append(str(root))
                dirnames.clear()
                break
            dirnames[:] = [d for d in dirnames if not _should_skip_dirname(d)]
            rel_depth = len(Path(dirpath).relative_to(root).parts)
            if rel_depth >= 5:
                dirnames.clear()
            for fname in filenames:
                if time.monotonic() > root_deadline:
                    truncated = True
                    skipped_roots.append(str(root))
                    break
                if fname.endswith((".cloudstub", ".icloud")):
                    continue
                fp = Path(dirpath) / fname
                if fp.is_symlink():
                    continue
                try:
                    st = fp.stat()
                except OSError:
                    continue
                if _is_icloud_placeholder(st, fname):
                    continue
                if st.st_size >= min_bytes:
                    inode_key = (st.st_dev, st.st_ino)
                    if inode_key in seen_inodes:
                        hardlinks_skipped += 1
                        continue
                    seen_inodes.add(inode_key)
                    by_size.setdefault(st.st_size, []).append(fp)
                    scanned += 1
                    if scanned >= max_files:
                        truncated = True
                        break
            if scanned >= max_files or time.monotonic() > root_deadline:
                break

    potential = [(sz, paths) for sz, paths in by_size.items() if len(paths) >= 2]
    _update_job(job_id, items_total=len(potential), phase="Hashing candidate size collisions")
    groups: List[Dict[str, Any]] = []
    total_wasted = 0
    for idx, (sz, paths) in enumerate(potential, 1):
        if time.monotonic() > overall_deadline:
            truncated = True
            break
        _update_job(job_id, items_done=idx, detail=paths[0].name)
        if sz > 10 * 1024 * 1024:
            sig_groups: Dict[bytes, List[Path]] = {}
            for p in paths:
                try:
                    sig_groups.setdefault(_quick_head_tail_sig(p, sz), []).append(p)
                except OSError:
                    continue
            candidate_paths = [p for grp in sig_groups.values() if len(grp) >= 2 for p in grp]
        else:
            candidate_paths = paths
        by_hash: Dict[str, List[Path]] = {}
        for p in candidate_paths:
            if time.monotonic() > overall_deadline:
                truncated = True
                break
            try:
                digest = compute_sha256(p)
                by_hash.setdefault(digest, []).append(p)
            except OSError:
                continue
        for digest, dup_paths in by_hash.items():
            if len(dup_paths) >= 2:
                wasted = sz * (len(dup_paths) - 1)
                total_wasted += wasted
                groups.append({
                    "sha256": digest,
                    "file_size_bytes": sz,
                    "count": len(dup_paths),
                    "wasted_bytes": wasted,
                    "files": [
                        {
                            "name": p.name,
                            "path": str(p),
                            "modified": datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                        }
                        for p in dup_paths
                    ],
                })
    groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
    _finish_job(job_id, True, "Duplicate scan complete", f"{len(groups)} group(s)")
    return {
        "ok": True,
        "root": str(roots[0]) if root_str else "User Folders",
        "scanned_files": scanned,
        "hardlinks_excluded": hardlinks_skipped,
        "duplicate_groups": groups[:50],
        "total_wasted_bytes": total_wasted,
        "scan_truncated": truncated,
        "skipped_roots": sorted(set(skipped_roots)),
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def scan_exact_duplicates(root_str: Optional[str] = None, min_kb: int = 512) -> Dict[str, Any]:
    """Alias for desktop_suite compatibility."""
    return find_duplicate_files(root_str=root_str, min_mb=max(0.001, float(min_kb) / 1024.0))


# ── Intelligent Trash Commander ──
_PROTECTED_PATH_COMPONENTS = frozenset({".ssh", ".gnupg", ".aws", ".kube", ".docker", ".password-store", "Keychains"})
_PROTECTED_HOME_TOP_LEVEL = frozenset({".config", ".local", ".cloud-space-guard"})
_PROTECTED_HOME_FILES = frozenset({".netrc", ".git-credentials", ".pypirc"})


def _protected_path_reason(path: Path) -> Optional[str]:
    """Explain why a user-initiated delete, trash or restore must refuse ``path``.

    Credential stores and application configuration are refused wherever they
    appear under the home directory, so a confirmed action can never remove keys
    or secrets. Pass a path that will be resolved here, so a symlinked alias is
    judged by its real location. Returns None when the path is allowed.
    """
    home = Path.home().resolve()
    try:
        rel = path.resolve().relative_to(home)
    except ValueError:
        return f"outside the authorized user roots: {path}"
    parts = rel.parts
    if not parts:
        return "the home directory itself is protected"
    if parts[0] in _PROTECTED_HOME_TOP_LEVEL:
        return f"'{parts[0]}' holds application configuration and credentials"
    if len(parts) == 1 and parts[0] in _PROTECTED_HOME_FILES:
        return f"'{parts[0]}' holds credentials"
    if any(part in _PROTECTED_PATH_COMPONENTS for part in parts):
        return "it is inside a credential store"
    return None


def _move_no_replace(source: Path, destination: Path) -> None:
    """Move ``source`` to ``destination`` without ever replacing an existing path.

    Same-filesystem moves use the no-replace rename; a cross-device move is
    refused if the destination appears before the copy starts. Failure leaves
    the source in place.
    """
    try:
        _rename_directory_no_replace(source, destination)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
    if os.path.lexists(destination):
        raise FileExistsError(errno.EEXIST, "destination exists", str(destination))
    shutil.move(str(source), str(destination))


def _get_trash_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / ".Trash"
    return Path.home() / ".local" / "share" / "Trash" / "files"


def _load_trash_manifest() -> Dict[str, Dict[str, Any]]:
    ensure_state_dir()
    if not TRASH_MANIFEST_FILE.exists():
        return {}
    try:
        return json.loads(TRASH_MANIFEST_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_trash_manifest(data: Dict[str, Dict[str, Any]]) -> None:
    ensure_state_dir()
    with _STATE_LOCK:
        _atomic_write_text(TRASH_MANIFEST_FILE, json.dumps(data, indent=2), mode=0o600)


def _allocated_file_bytes(st: os.stat_result) -> Optional[int]:
    """Allocation is unknown when the platform exposes no POSIX block count."""
    blocks = getattr(st, "st_blocks", None)
    return blocks * 512 if blocks is not None else None


def list_trash_items() -> Dict[str, Any]:
    trash_dir = _get_trash_dir()
    if not trash_dir.exists():
        return {"ok": True, "trash_dir": str(trash_dir), "total_bytes": 0, "items": [], "note": "Trash is empty."}
    manifest = _load_trash_manifest()
    items: List[Dict[str, Any]] = []
    total_bytes = 0
    try:
        for child in trash_dir.iterdir():
            if child.name == ".DS_Store":
                continue
            is_dir = child.is_dir() and not child.is_symlink()
            try:
                st = child.lstat()
                if is_dir:
                    sz = dir_size_bytes(child, max_entries=5000)
                elif child.is_symlink():
                    sz = 0
                else:
                    allocated = _allocated_file_bytes(st)
                    sz = st.st_size if allocated is None else allocated
                mtime = datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            except OSError:
                sz = 0
                mtime = ""
            total_bytes += sz
            rec = manifest.get(child.name, {})
            items.append({
                "name": child.name,
                "path": str(child),
                "is_dir": is_dir,
                "size_bytes": sz,
                "modified": mtime,
                "original_path": rec.get("original_path"),
            })
        items.sort(key=lambda x: x["size_bytes"], reverse=True)
        return {
            "ok": True,
            "trash_dir": str(trash_dir),
            "total_bytes": total_bytes,
            "items": items,
            "note": "Sizes may be logical estimates where allocation is unavailable.",
        }
    except PermissionError:
        return {"ok": False, "error": f"Permission denied reading Trash ({trash_dir}). Grant Full Disk Access if on macOS."}


def move_to_trash(target_path_str: str, confirm_trash: bool = False) -> Dict[str, Any]:
    if not confirm_trash:
        return {"ok": False, "error": "Explicit confirmation (confirm_trash=True) is required."}
    if not target_path_str:
        return {"ok": False, "error": "Target path is required."}
    raw = Path(target_path_str).expanduser()
    if raw.is_symlink():
        return {"ok": False, "error": f"Refused symlink: {raw}"}
    src = raw.resolve()
    if not src.exists():
        return {"ok": False, "error": f"Path not found: {src}"}
    home = Path.home().resolve()
    protected = {home, home / "Desktop", home / "Documents", home / "Downloads", home / "Pictures", home / "Movies", home / "Music", home / "Library", STATE_DIR.resolve()}
    if src in protected or src == Path("/"):
        return {"ok": False, "error": f"Refused protected directory: {src}"}
    if not (src.is_relative_to(home) or src.is_relative_to(STATE_DIR.resolve().parent)):
        return {"ok": False, "error": f"Refused path outside authorized user/workspace roots: {src}"}
    reason = _protected_path_reason(src)
    if reason:
        return {"ok": False, "error": f"Refused to trash {src}: {reason}."}

    trash_dir = _get_trash_dir()
    trash_root = trash_dir.resolve()
    if src == trash_root or src.is_relative_to(trash_root):
        return {"ok": False, "error": "Refused: the Trash folder cannot be trashed again."}
    trash_dir.mkdir(parents=True, exist_ok=True)
    dest_name = src.name
    dest = trash_dir / dest_name
    if os.path.lexists(dest):
        dest_name = f"{src.stem}_{uuid.uuid4().hex[:8]}{src.suffix}"
        dest = trash_dir / dest_name
    tel_before = get_disk_telemetry()
    sz = dir_size_bytes(src) if src.is_dir() else src.stat().st_size
    _move_no_replace(src, dest)
    manifest = _load_trash_manifest()
    manifest[dest_name] = {
        "original_path": str(src),
        "trashed_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "size_bytes": sz,
    }
    _save_trash_manifest(manifest)
    append_ledger({
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "action": "moved_to_trash",
        "file_name": src.name,
        "original_path": str(src),
        "cloud_destination": str(dest),
        "size_bytes": sz,
        "verified": not src.exists() and dest.exists(),
    })
    return {
        "ok": True,
        "trash_name": dest_name,
        "trash_path": str(dest),
        "original_path": str(src),
        "size_bytes": sz,
        "reclaimed_bytes": 0,
        "note": "Moved to Trash (0 B reclaimed until permanently emptied).",
        "telemetry_before": tel_before,
        "telemetry_after": get_disk_telemetry(),
    }


def restore_from_trash(trash_name: str) -> Dict[str, Any]:
    if not trash_name or "/" in trash_name or "\\" in trash_name or trash_name in {".", ".."}:
        return {"ok": False, "error": "Invalid trash item name."}
    trash_dir = _get_trash_dir()
    src = trash_dir / trash_name
    if not src.exists():
        return {"ok": False, "error": f"Trash item not found: {trash_name}"}
    manifest = _load_trash_manifest()
    rec = manifest.get(trash_name)
    if not rec or not rec.get("original_path"):
        return {"ok": False, "error": "Original destination unknown for this Trash item; restore manually."}
    dest = Path(rec["original_path"]).expanduser()
    reason = _protected_path_reason(dest)
    if reason:
        return {"ok": False, "error": f"Refused to restore to {dest}: {reason}."}
    if os.path.lexists(dest):
        return {"ok": False, "error": f"Restore destination already exists: {dest}"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        _move_no_replace(src, dest)
    except FileExistsError:
        return {"ok": False, "error": f"Restore destination already exists: {dest}"}
    manifest.pop(trash_name, None)
    _save_trash_manifest(manifest)
    return {"ok": True, "restored_path": str(dest), "trash_name": trash_name}


def empty_trash_items(item_names: List[str], confirm_permanent: bool = False) -> Dict[str, Any]:
    if not confirm_permanent:
        return {"ok": False, "error": "Explicit permanent deletion confirmation (confirm_permanent=True) is required."}
    if not item_names:
        return {"ok": False, "error": "At least one Trash item name is required."}
    trash_dir = _get_trash_dir()
    tel_before = get_disk_telemetry()
    freed = 0
    deleted: List[str] = []
    errors: List[str] = []
    manifest = _load_trash_manifest()
    for name in item_names:
        if not name or "/" in name or "\\" in name or name in {".", ".."}:
            errors.append(f"Invalid name: {name}")
            continue
        target = trash_dir / name
        if not target.exists() or target.is_symlink():
            errors.append(f"Not found or symlink: {name}")
            continue
        try:
            # Never report logical bytes as reclaimed allocation on platforms without st_blocks.
            sz = dir_size_bytes(target) if target.is_dir() else (_allocated_file_bytes(target.stat()) or 0)
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
            freed += sz
            deleted.append(name)
            manifest.pop(name, None)
        except OSError as exc:
            errors.append(f"{name}: {exc}")
    _save_trash_manifest(manifest)
    tel_after = get_disk_telemetry()
    if deleted:
        append_ledger({
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "action": "trash_items_emptied",
            "file_name": f"{len(deleted)} Trash item(s)",
            "original_path": str(trash_dir),
            "cloud_destination": "Permanent Trash Empty",
            "size_bytes": freed,
            "verified": len(errors) == 0,
        })
    return {
        "ok": len(deleted) > 0,
        "deleted_count": len(deleted),
        "deleted_items": deleted,
        "freed_bytes": freed,
        "errors": errors,
        "telemetry_before": tel_before,
        "telemetry_after": tel_after,
    }


def get_rclone_status() -> Dict[str, Any]:
    rclone_bin = shutil.which("rclone")
    if not rclone_bin:
        return {"ok": True, "installed": False, "remotes": [], "binary": None}
    try:
        res = subprocess.run([rclone_bin, "listremotes"], capture_output=True, text=True, timeout=5)
        remotes = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        return {"ok": True, "installed": True, "remotes": remotes, "binary": rclone_bin}
    except Exception as exc:
        return {"ok": False, "installed": True, "remotes": [], "error": str(exc)}


def run_rclone_verify(
    source_path_str: str,
    remote_target: str,
    dry_run: bool = True,
    delete_source_after_remote_verify: bool = False,
) -> Dict[str, Any]:
    status = get_rclone_status()
    if not status["installed"]:
        return {"ok": False, "error": "rclone is not installed on this system. Install rclone and configure a remote first.", "source_retained": True, "remote_durability_verified": False}
    if not status["remotes"]:
        return {"ok": False, "error": "No rclone remotes configured. Run 'rclone config' in terminal first.", "source_retained": True, "remote_durability_verified": False}
    if not source_path_str or not remote_target:
        return {"ok": False, "error": "Source path and rclone remote target are required.", "source_retained": True, "remote_durability_verified": False}
    src = Path(source_path_str).expanduser().resolve()
    if not src.exists():
        return {"ok": False, "error": f"Source not found: {src}", "source_retained": True, "remote_durability_verified": False}
    remote_prefix = remote_target.split(":", 1)[0] + ":"
    if remote_prefix not in status["remotes"]:
        return {"ok": False, "error": f"Unknown rclone remote '{remote_prefix}'. Configured: {', '.join(status['remotes'])}", "source_retained": True, "remote_durability_verified": False}

    tx_id = uuid.uuid4().hex[:16]
    _append_journal(tx_id, "INSPECTED", {"source": str(src), "remote": remote_target, "dry_run": dry_run})
    rclone_bin = status["binary"]
    job_id = _start_job("rclone_verify", str(src), "Running rclone remote checksum copy" if not dry_run else "Running rclone dry-run")
    try:
        copy_cmd = [rclone_bin, "copy", "--checksum", str(src), remote_target]
        if dry_run:
            copy_cmd.append("--dry-run")
        copy_res = subprocess.run(copy_cmd, capture_output=True, text=True, timeout=120)
        if copy_res.returncode != 0:
            _append_journal(tx_id, "ABORTED", {"stage": "rclone_copy", "err": copy_res.stderr.strip()[:200]})
            _finish_job(job_id, False, "rclone copy failed", copy_res.stderr.strip()[:200])
            return {"ok": False, "error": copy_res.stderr.strip() or "rclone copy failed", "source_retained": True, "remote_durability_verified": False}

        remote_verified = False
        check_output = ""
        if not dry_run:
            _update_job(job_id, phase="Verifying remote checksums via rclone check", detail=remote_target)
            check_target = f"{remote_target.rstrip('/')}/{src.name}" if src.is_file() else remote_target
            check_cmd = [rclone_bin, "check", str(src), check_target]
            check_res = subprocess.run(check_cmd, capture_output=True, text=True, timeout=120)
            remote_verified = check_res.returncode == 0
            check_output = (check_res.stdout + "\n" + check_res.stderr).strip()
            if not remote_verified:
                _append_journal(tx_id, "ABORTED", {"stage": "rclone_check", "err": check_output[:200]})
                _finish_job(job_id, False, "rclone check reported mismatch", check_output[:200])
                return {"ok": False, "error": f"Remote checksum check failed: {check_output or 'mismatch'}", "source_retained": True, "remote_durability_verified": False}
            _append_journal(tx_id, "REMOTE_VERIFIED", {"remote": check_target})

        source_retained = True
        freed_bytes = 0
        telemetry_before = get_disk_telemetry()
        telemetry_after = telemetry_before
        if not dry_run and remote_verified and delete_source_after_remote_verify:
            _append_journal(tx_id, "RECLAIM_AUTHORIZED", {"source": str(src)})
            del_res = delete_local_path(str(src), confirm_delete=True)
            if del_res.get("ok"):
                source_retained = False
                freed_bytes = del_res.get("freed_bytes", 0)
                telemetry_after = del_res.get("telemetry_after", telemetry_before)
                _append_journal(tx_id, "RECLAIMED", {"freed_bytes": freed_bytes})

        _append_journal(tx_id, "RECEIPT_COMMITTED", {"remote_verified": remote_verified, "source_retained": source_retained})
        _finish_job(job_id, True, "rclone operation complete", remote_target)
        return {
            "ok": True,
            "dry_run": dry_run,
            "source_path": str(src),
            "remote_target": remote_target,
            "source_retained": source_retained,
            "freed_bytes": freed_bytes,
            "telemetry_before": telemetry_before,
            "telemetry_after": telemetry_after,
            "remote_durability_verified": remote_verified,
            "output": (copy_res.stdout + "\n" + copy_res.stderr + "\n" + check_output).strip()[:1200],
        }
    except Exception as exc:
        _append_journal(tx_id, "ABORTED", {"error": str(exc)})
        _finish_job(job_id, False, "rclone error", str(exc))
        return {"ok": False, "error": str(exc), "source_retained": True, "remote_durability_verified": False}


def evict_cloud_download(target_path_str: str) -> Dict[str, Any]:
    if sys.platform != "darwin":
        return {"ok": False, "error": "Cloud download eviction (`brctl evict`) is only supported on macOS."}
    if not target_path_str:
        return {"ok": False, "error": "Target path is required."}
    req_path = Path(target_path_str).expanduser().resolve()
    if not req_path.exists():
        return {"ok": False, "error": f"Path not found: {req_path}"}
    home = Path.home().resolve()
    allowed_roots = [(home / "Library" / "Mobile Documents").resolve(), (home / "Library" / "CloudStorage").resolve()]
    if not any(req_path.is_relative_to(r) for r in allowed_roots):
        return {"ok": False, "error": f"Refused: '{req_path}' is not inside macOS Mobile Documents or CloudStorage."}
    brctl_bin = shutil.which("brctl")
    if not brctl_bin:
        return {"ok": False, "error": "`brctl` utility not found on macOS."}
    telemetry_before = get_disk_telemetry()
    before_bytes = dir_size_bytes(req_path) if req_path.is_dir() else (req_path.stat().st_blocks * 512)
    proc = subprocess.run([brctl_bin, "evict", str(req_path)], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"brctl exited {proc.returncode}"
        return {"ok": False, "error": err, "telemetry_before": telemetry_before, "telemetry_after": get_disk_telemetry()}
    telemetry_after = get_disk_telemetry()
    delta = max(0, telemetry_after["free_bytes"] - telemetry_before["free_bytes"])
    entry = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "action": "cloud_evicted",
        "file_name": req_path.name,
        "original_path": str(req_path),
        "cloud_destination": "Cloud-Only Placeholder (brctl evict)",
        "size_bytes": delta or before_bytes,
        "sha256": "BRCTL-EVICT",
        "verified": True,
    }
    append_ledger(entry)
    return {"ok": True, "path": str(req_path), "name": req_path.name, "before_bytes": before_bytes, "disk_free_delta_bytes": delta, "telemetry_before": telemetry_before, "telemetry_after": telemetry_after, "entry": entry}


def build_smart_cleanup_plan(target_free_gb: Optional[float] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    telemetry = get_disk_telemetry(target_free_gb)
    deficit_bytes = max(0, int((telemetry.get("deficit_gb") or 0) * (1024 ** 3)))
    safe_caches = [c for c in scan_system_caches() if c.get("safe_level") == "safe" and c.get("size_bytes", 0) > 0]
    sub_targets = [t for t in list_granular_clean_targets(time_budget_s=2.5) if t.get("size_bytes", 0) > 0]
    dup_scan = find_duplicate_files(min_mb=5.0, time_budget_s=3.0)
    dup_extras: List[Dict[str, Any]] = []
    for grp in dup_scan.get("duplicate_groups", []):
        for f in (grp.get("files") or [])[1:]:
            dup_extras.append({"path": f["path"], "size_bytes": grp["file_size_bytes"], "sha256": grp["sha256"]})
    safe_bytes = sum(c["size_bytes"] for c in safe_caches)
    sub_bytes = sum(t["size_bytes"] for t in sub_targets)
    dup_bytes = sum(d["size_bytes"] for d in dup_extras)
    total_reclaimable = safe_bytes + sub_bytes + dup_bytes
    return {
        "ok": True,
        "telemetry": telemetry,
        "deficit_bytes": deficit_bytes,
        "estimated_reclaim_bytes": total_reclaimable,
        "covers_deficit": total_reclaimable >= deficit_bytes if deficit_bytes > 0 else True,
        "safe_caches": safe_caches,
        "safe_caches_bytes": safe_bytes,
        "sub_targets": sub_targets,
        "sub_targets_bytes": sub_bytes,
        "duplicate_extras": dup_extras,
        "duplicate_extras_bytes": dup_bytes,
        "scan_truncated": bool(dup_scan.get("scan_truncated")),
        "skipped_roots": dup_scan.get("skipped_roots", []),
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def delete_local_path(target_path_str: str, confirm_delete: bool = False) -> Dict[str, Any]:
    if not confirm_delete:
        return {"ok": False, "error": "Explicit user confirmation (confirm_delete=True) is required."}
    if not target_path_str:
        return {"ok": False, "error": "Target path is required."}
    raw_path = Path(target_path_str).expanduser()
    if raw_path.is_symlink():
        return {"ok": False, "error": f"Refused: '{raw_path}' is a symlink."}
    req_path = raw_path.resolve()
    if not req_path.exists():
        return {"ok": False, "error": f"Path not found: {req_path}"}
    home = Path.home().resolve()
    protected_exact = {home, home / "Desktop", home / "Documents", home / "Downloads", home / "Pictures", home / "Movies", home / "Music", home / "Library", STATE_DIR.resolve()}
    if req_path in protected_exact or req_path == Path("/"):
        return {"ok": False, "error": f"Refused: '{req_path}' is a protected root/user directory."}
    if not (req_path.is_relative_to(home) or req_path.is_relative_to(STATE_DIR.resolve().parent)):
        return {"ok": False, "error": f"Refused: '{req_path}' is outside authorized user/workspace roots."}
    if req_path.is_relative_to(STATE_DIR.resolve()):
        return {"ok": False, "error": f"Refused: cannot delete CloudSpaceGuard ledger/state files ({req_path})."}
    reason = _protected_path_reason(req_path)
    if reason:
        return {"ok": False, "error": f"Refused to delete {req_path}: {reason}."}

    telemetry_before = get_disk_telemetry()
    is_dir = req_path.is_dir()
    if is_dir:
        before_bytes = dir_size_bytes(req_path)
    else:
        st = req_path.stat()
        blocks = getattr(st, "st_blocks", 0)
        before_bytes = blocks * 512 if blocks > 0 else st.st_size
    try:
        if is_dir:
            shutil.rmtree(req_path)
        else:
            req_path.unlink()
        global _CACHE_TIMESTAMP, _CACHED_CACHES, _CACHED_CANDIDATES
        _CACHE_TIMESTAMP = 0.0
        _CACHED_CACHES = []
        _CACHED_CANDIDATES = []
        telemetry_after = get_disk_telemetry()
        freed_bytes = before_bytes if not req_path.exists() else 0
        entry = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "action": "local_deleted",
            "file_name": req_path.name,
            "original_path": str(req_path),
            "cloud_destination": "Local Disk Delete (Space Reclaimed)",
            "size_bytes": freed_bytes,
            "sha256": "LOCAL-DELETE-CONFIRMED",
            "verified": not req_path.exists(),
        }
        append_ledger(entry)
        return {
            "ok": True,
            "path": str(req_path),
            "name": req_path.name,
            "is_dir": is_dir,
            "before_bytes": before_bytes,
            "freed_bytes": freed_bytes,
            "freed_mb": round(freed_bytes / (1024 ** 2), 1),
            "telemetry_before": telemetry_before,
            "telemetry_after": telemetry_after,
            "disk_free_delta_bytes": telemetry_after["free_bytes"] - telemetry_before["free_bytes"],
            "entry": entry,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "telemetry_before": telemetry_before, "telemetry_after": get_disk_telemetry()}


# JSON booleans are a wire-level contract, not Python truthiness. In
# particular, "false" must never authorize deletion, nor null disable dry-run.
_OPERATION_BOOLEAN_FIELDS = {
    "/api/config": ("leave_cloudstub", "verify_sha256"),
    "/api/offload": ("leave_stub", "dry_run"),
    "/api/rclone-verify": ("dry_run", "delete_source_after_remote_verify"),
    "/api/delete-local-path": ("confirm_delete",),
    "/api/trash-move": ("confirm_trash",),
    "/api/trash-empty": ("confirm_permanent",),
}


def validate_operation_booleans(path: str, data: Dict[str, Any]) -> None:
    """Reject non-boolean values before either HTTP adapter starts an operation."""
    for field in _OPERATION_BOOLEAN_FIELDS.get(path, ()):
        if field in data and type(data[field]) is not bool:
            raise ValueError(f"{field} must be a JSON boolean (true or false).")


class _DuplicateJSONKey(ValueError):
    """An object contains an ambiguous repeated member name."""


def _unique_json_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise _DuplicateJSONKey()
        data[key] = value
    return data


def _reject_json_constant(value):
    # Python's decoder otherwise accepts NaN and +/-Infinity, which are
    # not JSON values and may be interpreted differently by other clients.
    raise ValueError("Invalid JSON constant")


def decode_operation_request(path: str, body: bytes) -> Dict[str, Any]:
    """Interpret a mutation request once, identically in both HTTP adapters."""
    try:
        data = json.loads(
            body.decode("utf-8") if body else "{}",
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except _DuplicateJSONKey as exc:
        # Avoid echoing untrusted JSON keys or bodies in the response.
        raise ValueError("Duplicate JSON object key in request body") from exc
    except (ValueError, RecursionError) as exc:
        raise ValueError("Malformed JSON request body") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    validate_operation_booleans(path, data)
    return data


class SpaceGuardRequestHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _server_port(self) -> int:
        return int(self.server.server_address[1])

    def _request_host_allowed(self) -> bool:
        raw_host = self.headers.get("Host", "").strip().lower()
        if not raw_host:
            return False
        host = raw_host.rsplit(":", 1)[0] if ":" in raw_host else raw_host
        return host in {"127.0.0.1", "localhost"}

    def _request_origin_allowed(self) -> bool:
        port = self._server_port()
        allowed = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        origin = self.headers.get("Origin")
        if origin and origin.rstrip("/") not in allowed:
            return False
        referer = self.headers.get("Referer")
        if referer:
            parsed_ref = urllib.parse.urlparse(referer)
            ref_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}"
            if ref_origin.rstrip("/") not in allowed:
                return False
        return True

    def _guard_browser_boundary(self, require_csrf_if_browser: bool = False) -> bool:
        if not self._request_host_allowed():
            self._send_json({"ok": False, "error": "Invalid localhost Host header"}, status=403)
            return False
        if not self._request_origin_allowed():
            self._send_json({"ok": False, "error": "Cross-origin localhost API access denied"}, status=403)
            return False
        if require_csrf_if_browser and (self.headers.get("Origin") or self.headers.get("Referer")):
            tok = self.headers.get("X-CSG-CSRF-Token")
            if tok is None or not tok.isascii() or not hmac.compare_digest(tok, _CSRF_TOKEN):
                self._send_json({"ok": False, "error": "Invalid session CSRF token"}, status=403)
                return False
        return True

    def _send_json(self, payload: Any, status: int = 200) -> None:
        try:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            origin = self.headers.get("Origin")
            if origin and self._request_origin_allowed():
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CSG-CSRF-Token")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_OPTIONS(self) -> None:
        if not self._guard_browser_boundary():
            return
        self.send_response(204)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_GET(self) -> None:
        if not self._guard_browser_boundary():
            return
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/api/session":
            self._send_json({"ok": True, "csrf_token": _CSRF_TOKEN, "version": APP_VERSION})
            return

        if parsed.path == "/api/status":
            target_param = qs.get("target_gb", [None])[0]
            target_val = float(target_param) if target_param else None
            self._send_json({
                "ok": True,
                "version": APP_VERSION,
                "telemetry": get_disk_telemetry(target_val),
                "providers": discover_cloud_providers(),
                "config": load_config(),
            })
            return

        if parsed.path == "/api/scan":
            min_mb = float(qs.get("min_mb", ["25"])[0])
            force = qs.get("refresh", ["0"])[0] in ("1", "true", "yes")
            self._send_json({
                "ok": True,
                "telemetry": get_disk_telemetry(),
                "caches": scan_system_caches(force_refresh=force),
                "candidates": scan_offload_candidates(min_size_mb=min_mb, force_refresh=force),
                "ledger": load_ledger()[:50],
            })
            return

        if parsed.path == "/api/caches":
            force = qs.get("refresh", ["0"])[0] in ("1", "true", "yes")
            self._send_json({"ok": True, "caches": scan_system_caches(force_refresh=force)})
            return

        if parsed.path == "/api/cache-inspect":
            cid = qs.get("id", [""])[0]
            res = inspect_cache_target(cid)
            self._send_json(res, status=200 if res.get("ok") else 404)
            return

        if parsed.path == "/api/candidates":
            min_mb = float(qs.get("min_mb", ["25"])[0])
            force = qs.get("refresh", ["0"])[0] in ("1", "true", "yes")
            self._send_json({"ok": True, "candidates": scan_offload_candidates(min_size_mb=min_mb, force_refresh=force)})
            return

        if parsed.path == "/api/ledger":
            self._send_json({"ok": True, "ledger": load_ledger()})
            return

        if parsed.path == "/api/journal":
            self._send_json({"ok": True, "journal": load_journal()})
            return

        if parsed.path == "/api/jobs":
            self._send_json({"ok": True, "jobs": get_active_jobs()})
            return

        if parsed.path == "/api/explore":
            req_path = qs.get("path", [None])[0]
            res = explore_directory(req_path)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/project-targets":
            self._send_json({"ok": True, "targets": list_granular_clean_targets()})
            return

        if parsed.path == "/api/duplicates":
            root_path = qs.get("root", [None])[0]
            min_mb = float(qs.get("min_mb", ["1"])[0])
            res = find_duplicate_files(root_path, min_mb=min_mb)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/trash":
            res = list_trash_items()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/rclone-status":
            self._send_json(get_rclone_status())
            return

        if parsed.path == "/api/smart-plan":
            tgt = qs.get("target_gb", [None])[0]
            self._send_json(build_smart_cleanup_plan(float(tgt) if tgt is not None else None))
            return

                # Static file fallback
        web_dir = Path(__file__).resolve().parent / "web"
        rel = parsed.path.lstrip("/") or "index.html"
        target_file = (web_dir / rel).resolve()
        if str(target_file).startswith(str(web_dir)) and target_file.is_file():
            content_type = "text/html"
            if rel.endswith(".css"): content_type = "text/css"
            elif rel.endswith(".js"): content_type = "application/javascript"
            elif rel.endswith(".svg"): content_type = "image/svg+xml"
            elif rel.endswith(".png"): content_type = "image/png"
            data = target_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_json({"ok": False, "error": "Not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/clean-all-safe":
            if not self._guard_browser_boundary(require_csrf_if_browser=False):
                return
            self._send_json(
                {
                    "ok": False,
                    "error": "Bulk cache cleaning is disabled pending per-target safety qualification. Clean individual verified caches instead.",
                },
                status=403,
            )
            return
        if not self._guard_browser_boundary(require_csrf_if_browser=True):
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json({"ok": False, "error": "Invalid Content-Length"}, status=400)
            return

        if length < 0:
            self._send_json({"ok": False, "error": "Invalid Content-Length"}, status=400)
            return
        if length > MAX_HTTP_BODY_BYTES:
            self._send_json({"ok": False, "error": "Request body too large"}, status=413)
            return
        if length > 0:
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._send_json({"ok": False, "error": "POST requests require application/json"}, status=415)
                return

        raw_body = self.rfile.read(length) if length > 0 else b""
        try:
            data = decode_operation_request(parsed.path, raw_body)
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=400)
            return

        if parsed.path == "/api/target":
            cfg = load_config()
            cfg["target_free_gb"] = float(data.get("target_free_gb", 74.0))
            save_config(cfg)
            self._send_json({"ok": True, "telemetry": get_disk_telemetry(cfg["target_free_gb"])})
            return

        if parsed.path == "/api/add-provider":
            cfg = load_config()
            custom_list = cfg.get("custom_providers", [])
            new_prov = {
                "id": f"custom_{len(custom_list) + 1}_{int(datetime.datetime.now().timestamp())}",
                "name": data.get("name", "3rd-Party Cloud Vault"),
                "tier": data.get("tier", "Custom Free/Paid Tier"),
                "type": data.get("type", "s3-compatible"),
                "vault_path": data.get("vault_path", str(Path.home() / "CloudVault_Custom")),
                "account_hint": data.get("account_hint", "Connected Container"),
            }
            custom_list.append(new_prov)
            cfg["custom_providers"] = custom_list
            save_config(cfg)
            self._send_json({"ok": True, "providers": discover_cloud_providers()})
            return

        if parsed.path == "/api/offload":
            res = verify_and_offload_file(
                file_path_str=data.get("file_path", ""),
                provider_id=data.get("provider_id", "gdrive"),
                leave_stub=data.get("leave_stub", True),
                dry_run=data.get("dry_run", False),
            )
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/restore":
            res = restore_from_stub(data.get("stub_path", ""))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/clean-cache":
            res = clean_safe_cache(data.get("cache_id", ""))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/reveal-path":
            res = reveal_local_path(data.get("path", ""))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/clean-project-target":
            res = clean_granular_target(data.get("path", ""))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/rclone-verify":
            res = run_rclone_verify(
                source_path_str=data.get("source_path", ""),
                remote_target=data.get("remote_target", ""),
                dry_run=data.get("dry_run", True),
                delete_source_after_remote_verify=data.get("delete_source_after_remote_verify", False),
            )
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/delete-local-path":
            res = delete_local_path(
                target_path_str=data.get("path", ""),
                confirm_delete=data.get("confirm_delete", False),
            )
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/evict-cloud-download":
            res = evict_cloud_download(data.get("path", ""))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/trash-move":
            res = move_to_trash(data.get("path", ""), confirm_trash=data.get("confirm_trash", False))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/trash-restore":
            res = restore_from_trash(data.get("trash_name", ""))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/trash-empty":
            names = data.get("item_names")
            if not isinstance(names, list):
                self._send_json({"ok": False, "error": "item_names must be a list"}, status=400)
                return
            res = empty_trash_items([str(n) for n in names], confirm_permanent=data.get("confirm_permanent", False))
            res["telemetry"] = get_disk_telemetry()
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/clean-all-safe":
            self._send_json(
                {
                    "ok": False,
                    "error": "Bulk cache cleaning is disabled pending per-target safety qualification. Clean individual verified caches instead.",
                },
                status=403,
            )
            return

        self._send_json({"ok": False, "error": "Unknown endpoint"}, status=404)


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

def run_server(port: int = DEFAULT_PORT) -> None:
    ensure_state_dir()
    with ThreadedTCPServer(("127.0.0.1", port), SpaceGuardRequestHandler) as httpd:
        print(f"==================================================================")
        print(f"  Cloud Space Guard v{APP_VERSION} — Verified Local Vault Copy & Cache Audit")
        print(f"  OS Profile : {detect_os_profile().upper()} ({platform.node()})")
        print(f"  Dashboard  : http://127.0.0.1:{port}")
        print(f"==================================================================")
        httpd.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Cloud Space Guard — Verified Local Vault Copy & Safe Cache Audit Suite"
    )
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="Show disk space telemetry and detected cloud providers")
    p_status.add_argument("--target-gb", type=float, default=None, help="Target free GB (e.g. 74.0)")

    p_scan = sub.add_parser("scan", help="Scan system caches and large offloadable files/projects")
    p_scan.add_argument("--min-mb", type=float, default=25.0, help="Minimum size in MB")

    p_offload = sub.add_parser("offload", help="Create a verified local vault copy of a file or project folder (source retained; cloud upload not verified)")
    p_offload.add_argument("--file", required=True, help="Path to local file or project folder")
    p_offload.add_argument("--provider", default="gdrive", help="Cloud provider ID (gdrive, icloud, onedrive, dropbox, etc.)")
    p_offload.add_argument("--no-stub", action="store_true", help="Do not leave a .cloudstub receipt file")
    p_offload.add_argument("--dry-run", action="store_true", help="Compute SHA-256 and preview without deleting")

    p_restore = sub.add_parser("restore", help="Restore a file or project folder from its .cloudstub receipt into an absent destination (existing targets rejected)")
    p_restore.add_argument("--stub", required=True, help="Path to .cloudstub file")

    p_clean = sub.add_parser("clean-cache", help="Safely purge a developer/system cache by ID")
    p_clean.add_argument("--id", required=True, help="Cache ID from scan output (e.g., projects_rust_targets, npm_cache)")

    p_serve = sub.add_parser("serve", help="Start the local Cloud Space Guard Web Dashboard")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port number (default 7474)")

    args = parser.parse_args()

    if args.command == "status":
        print(json.dumps({
            "telemetry": get_disk_telemetry(args.target_gb),
            "providers": discover_cloud_providers(),
        }, indent=2))
    elif args.command == "scan":
        print(json.dumps({
            "telemetry": get_disk_telemetry(),
            "caches": scan_system_caches(),
            "candidates": scan_offload_candidates(min_size_mb=args.min_mb),
        }, indent=2))
    elif args.command == "offload":
        res = verify_and_offload_file(
            file_path_str=args.file,
            provider_id=args.provider,
            leave_stub=not args.no_stub,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        sys.exit(0 if res.get("ok") else 1)
    elif args.command == "restore":
        res = restore_from_stub(args.stub)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res.get("ok") else 1)
    elif args.command == "clean-cache":
        res = clean_safe_cache(args.id)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res.get("ok") else 1)
    else:
        port = getattr(args, "port", DEFAULT_PORT)
        run_server(port=port)


if __name__ == "__main__":
    main()

