"""CloudSpaceGuard — Launches Bobby's ACTUAL space_guard_agent.py + web/index.html natively."""
from __future__ import annotations
import datetime
import sys
from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory
import platform_exclusive


def _load_agent(bundle_root: Path):
    for cand in [bundle_root, bundle_root.parent]:
        if (cand / "space_guard_agent.py").exists():
            if str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
            import space_guard_agent
            return space_guard_agent
    return None


def start_server(port: int, bundle_root: Path, meta: dict):
    agent = _load_agent(bundle_root)
    web_dir = bundle_root / "web"
    if not (web_dir / "index.html").exists():
        web_dir = bundle_root.parent / "web"
    app = Flask(__name__)

    @app.route("/")
    def index():
        return send_from_directory(web_dir, "index.html")

    @app.route("/assets/<path:f>")
    def assets(f):
        return send_from_directory(bundle_root / "assets", f)

    @app.route("/api/health")
    def health():
        return jsonify({"ok": True, "app": meta["title"], "real_agent": agent is not None})

    @app.route("/api/platform")
    def plat():
        return jsonify(platform_exclusive.get_system_overview())

    @app.route("/api/status")
    def api_status():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        target_param = request.args.get("target_gb")
        target_val = float(target_param) if target_param else None
        return jsonify({
            "ok": True,
            "version": agent.APP_VERSION,
            "telemetry": agent.get_disk_telemetry(target_val),
            "config": agent.load_config(),
            "providers": agent.discover_cloud_providers(),
            "ledger": agent.load_ledger()[:50],
            "exclusive": platform_exclusive.scan_storage_exclusive(),
        })

    @app.route("/api/caches")
    def api_caches():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        force = request.args.get("force", "").lower() in ("1", "true", "yes")
        return jsonify({"ok": True, "caches": agent.scan_system_caches(force_refresh=force)})

    @app.route("/api/candidates")
    def api_candidates():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        min_mb = float(request.args.get("min_mb", "25"))
        force = request.args.get("force", "").lower() in ("1", "true", "yes")
        return jsonify({"ok": True, "candidates": agent.scan_offload_candidates(min_size_mb=min_mb, force_refresh=force)})

    @app.route("/api/ledger")
    def api_ledger():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "ledger": agent.load_ledger()[:100]})

    @app.route("/api/scan")
    def api_scan():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        min_mb = float(request.args.get("min_mb", "25"))
        return jsonify({
            "ok": True,
            "telemetry": agent.get_disk_telemetry(),
            "caches": agent.scan_system_caches(force_refresh=True),
            "candidates": agent.scan_offload_candidates(min_size_mb=min_mb, force_refresh=True),
            "ledger": agent.load_ledger()[:50],
        })

    @app.route("/api/target", methods=["POST"])
    def api_target():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        cfg = agent.load_config()
        cfg["target_free_gb"] = max(1.0, float(data.get("target_free_gb", 74.0)))
        agent.save_config(cfg)
        return jsonify({"ok": True, "config": cfg, "telemetry": agent.get_disk_telemetry(cfg["target_free_gb"])})

    @app.route("/api/config", methods=["POST"])
    def api_config():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        cfg = agent.load_config()
        if "target_free_gb" in data:
            cfg["target_free_gb"] = max(1.0, float(data["target_free_gb"]))
        if "leave_cloudstub" in data:
            cfg["leave_cloudstub"] = bool(data["leave_cloudstub"])
        if "verify_sha256" in data:
            cfg["verify_sha256"] = bool(data["verify_sha256"])
        agent.save_config(cfg)
        return jsonify({"ok": True, "config": cfg, "telemetry": agent.get_disk_telemetry()})

    @app.route("/api/add-provider", methods=["POST"])
    @app.route("/api/providers/custom", methods=["POST"])
    def api_add_prov():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        vault_path = (data.get("vault_path") or data.get("path") or "").strip()
        if not name or not vault_path:
            return jsonify({"ok": False, "error": "Provider name and vault path are required."}), 400
        cfg = agent.load_config()
        custom_list = cfg.get("custom_providers", [])
        new_prov = {
            "id": f"custom_{len(custom_list) + 1}_{int(datetime.datetime.now().timestamp())}",
            "name": name,
            "tier": data.get("tier", "Custom Free/Paid Tier"),
            "type": data.get("type", "s3-compatible"),
            "vault_path": vault_path,
            "account_hint": data.get("account_hint", "Connected Container"),
        }
        custom_list.append(new_prov)
        cfg["custom_providers"] = custom_list
        agent.save_config(cfg)
        return jsonify({"ok": True, "provider": new_prov, "providers": agent.discover_cloud_providers()})

    @app.route("/api/offload", methods=["POST"])
    def api_offload():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        file_path = data.get("file_path") or data.get("path") or ""
        provider_id = data.get("provider_id") or data.get("provider") or "gdrive"
        res = agent.verify_and_offload_file(
            file_path_str=file_path,
            provider_id=provider_id,
            leave_stub=bool(data.get("leave_stub", True)),
            dry_run=bool(data.get("dry_run", False)),
        )
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/restore", methods=["POST"])
    def api_restore():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        res = agent.restore_from_stub(data.get("stub_path", ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/clean-cache", methods=["POST"])
    def api_clean():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        res = agent.clean_safe_cache(data.get("cache_id", ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/clean-all-safe", methods=["POST"])
    def api_clean_all():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        dry_run = bool(data.get("dry_run", False))
        caches = agent.scan_system_caches(force_refresh=True)
        eligible = [c for c in caches if c.get("safe_level") == "safe" and c.get("size_mb", 0) > 0]
        if dry_run:
            return jsonify({
                "ok": True,
                "dry_run": True,
                "eligible_count": len(eligible),
                "total_reclaimable_mb": round(sum(float(c.get("size_mb", 0.0)) for c in eligible), 2),
                "targets": [{"id": c["id"], "name": c["name"], "path": c.get("path", ""), "size_mb": c.get("size_mb", 0)} for c in eligible],
                "telemetry": agent.get_disk_telemetry(),
            })
        cleaned, total_mb = [], 0.0
        for c in eligible:
            r = agent.clean_safe_cache(c["id"])
            if r.get("ok"):
                cleaned.append(c["name"])
                total_mb += r.get("freed_mb", 0.0)
        return jsonify({
            "ok": True,
            "dry_run": False,
            "cleaned_count": len(cleaned),
            "cleaned_names": cleaned,
            "freed_mb": round(total_mb, 2),
            "telemetry": agent.get_disk_telemetry(),
        })

    @app.route("/api/storage-tree", methods=["POST"])
    def api_storage_tree():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        res = agent.scan_storage_tree(data.get("path") or None)
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/duplicates", methods=["POST"])
    def api_duplicates():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data = request.get_json(force=True, silent=True) or {}
        res = agent.scan_exact_duplicates(
            root_str=data.get("path") or None,
            min_kb=int(data.get("min_kb", 512)),
        )
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/<path:unknown>", methods=["GET", "POST", "PUT", "DELETE"])
    def api_not_found(unknown):
        return jsonify({"ok": False, "error": f"Unknown API endpoint: /api/{unknown}"}), 404

    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
