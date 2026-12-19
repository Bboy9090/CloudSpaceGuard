"""CloudSpaceGuard — Hardened Native Desktop Backend sharing space_guard_agent.py."""
from __future__ import annotations

import datetime
import hmac
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Tuple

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


def _require_json_object() -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[Any, int]]]:
    if not request.data:
        return {}, None
    if not request.is_json:
        return None, (jsonify({"ok": False, "error": "POST requests require application/json"}), 415)
    try:
        data = request.get_json(force=False, silent=False)
    except Exception:
        return None, (jsonify({"ok": False, "error": "Malformed JSON request body"}), 400)
    if not isinstance(data, dict):
        return None, (jsonify({"ok": False, "error": "JSON request body must be an object"}), 400)
    return data, None


def create_app(bundle_root: Path, meta: dict) -> Flask:
    agent = _load_agent(bundle_root)
    web_dir = bundle_root / "web"
    if not (web_dir / "index.html").exists():
        web_dir = bundle_root.parent / "web"
    app = Flask(__name__)

    @app.before_request
    def _security_boundary():
        raw_host = (request.host or "").strip().lower()
        host_only = raw_host.rsplit(":", 1)[0] if ":" in raw_host else raw_host
        if host_only not in ("127.0.0.1", "localhost"):
            return jsonify({"ok": False, "error": "Invalid localhost Host header"}), 403

        allowed_origins = {
            f"http://127.0.0.1:{request.host.split(':', 1)[1]}" if ":" in request.host else "http://127.0.0.1",
            f"http://localhost:{request.host.split(':', 1)[1]}" if ":" in request.host else "http://localhost",
            request.host_url.rstrip("/"),
        }
        origin = request.headers.get("Origin")
        if origin and origin.rstrip("/") not in allowed_origins:
            return jsonify({"ok": False, "error": "Cross-origin localhost API access denied"}), 403
        referer = request.headers.get("Referer")
        if referer:
            parsed_ref = urllib.parse.urlparse(referer)
            ref_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}".rstrip("/")
            if ref_origin not in allowed_origins:
                return jsonify({"ok": False, "error": "Cross-origin Referer rejected"}), 403

        if request.method == "POST" and (origin or referer) and agent is not None:
            tok = request.headers.get("X-CSG-CSRF-Token")
            if tok is None or not tok.isascii() or not hmac.compare_digest(tok, agent._CSRF_TOKEN):
                return jsonify({"ok": False, "error": "Invalid session CSRF token"}), 403

    @app.route("/")
    def index():
        return send_from_directory(web_dir, "index.html")

    @app.route("/assets/<path:f>")
    def assets(f):
        return send_from_directory(bundle_root / "assets", f)

    @app.route("/api/health")
    def health():
        return jsonify({"ok": True, "app": meta["title"], "real_agent": agent is not None})

    @app.route("/api/session")
    def api_session():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "csrf_token": agent._CSRF_TOKEN, "version": agent.APP_VERSION})

    @app.route("/api/platform")
    def plat():
        return jsonify(platform_exclusive.get_system_overview())

    @app.route("/api/status")
    def api_status():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        target_param = request.args.get("target_gb")
        try:
            target_val = float(target_param) if target_param else None
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid target_gb"}), 400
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
        force = request.args.get("force", request.args.get("refresh", "")).lower() in ("1", "true", "yes")
        return jsonify({"ok": True, "caches": agent.scan_system_caches(force_refresh=force)})

    @app.route("/api/cache-inspect")
    def api_cache_inspect():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        res = agent.inspect_cache_target(request.args.get("id", ""))
        return jsonify(res), (200 if res.get("ok") else 404)

    @app.route("/api/candidates")
    def api_candidates():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        try:
            min_mb = float(request.args.get("min_mb", "25"))
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid min_mb"}), 400
        force = request.args.get("force", request.args.get("refresh", "")).lower() in ("1", "true", "yes")
        return jsonify({"ok": True, "candidates": agent.scan_offload_candidates(min_size_mb=min_mb, force_refresh=force)})

    @app.route("/api/ledger")
    def api_ledger():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "ledger": agent.load_ledger()[:100]})

    @app.route("/api/journal")
    def api_journal():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "journal": agent.load_journal()})

    @app.route("/api/jobs")
    def api_jobs():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "jobs": agent.get_active_jobs()})

    @app.route("/api/scan")
    def api_scan():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        try:
            min_mb = float(request.args.get("min_mb", "25"))
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid min_mb"}), 400
        return jsonify({
            "ok": True,
            "telemetry": agent.get_disk_telemetry(),
            "caches": agent.scan_system_caches(force_refresh=True),
            "candidates": agent.scan_offload_candidates(min_size_mb=min_mb, force_refresh=True),
            "ledger": agent.load_ledger()[:50],
        })

    @app.route("/api/explore")
    def api_explore():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        res = agent.explore_directory(request.args.get("path") or None)
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/project-targets")
    def api_project_targets():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify({"ok": True, "targets": agent.list_granular_clean_targets()})

    @app.route("/api/trash")
    def api_trash():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        res = agent.list_trash_items()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/rclone-status")
    def api_rclone_status():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        return jsonify(agent.get_rclone_status())

    @app.route("/api/smart-plan")
    def api_smart_plan():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        tgt = request.args.get("target_gb")
        return jsonify(agent.build_smart_cleanup_plan(float(tgt) if tgt else None))

    @app.route("/api/target", methods=["POST"])
    def api_target():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        cfg = agent.load_config()
        cfg["target_free_gb"] = max(1.0, float(data.get("target_free_gb", 74.0)))
        agent.save_config(cfg)
        return jsonify({"ok": True, "config": cfg, "telemetry": agent.get_disk_telemetry(cfg["target_free_gb"])})

    @app.route("/api/config", methods=["POST"])
    def api_config():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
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
        data, err = _require_json_object()
        if err:
            return err
        name = str(data.get("name") or "").strip()
        vault_path = str(data.get("vault_path") or data.get("path") or "").strip()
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
        data, err = _require_json_object()
        if err:
            return err
        res = agent.verify_and_offload_file(
            file_path_str=str(data.get("file_path") or data.get("path") or ""),
            provider_id=str(data.get("provider_id") or data.get("provider") or "gdrive"),
            leave_stub=bool(data.get("leave_stub", True)),
            dry_run=bool(data.get("dry_run", False)),
        )
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/restore", methods=["POST"])
    def api_restore():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.restore_from_stub(str(data.get("stub_path") or ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/clean-cache", methods=["POST"])
    def api_clean():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.clean_safe_cache(str(data.get("cache_id") or ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/clean-project-target", methods=["POST"])
    def api_clean_proj():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.clean_granular_target(str(data.get("path") or ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/rclone-verify", methods=["POST"])
    def api_rclone_verify():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.run_rclone_verify(
            source_path_str=str(data.get("source_path") or ""),
            remote_target=str(data.get("remote_target") or ""),
            dry_run=bool(data.get("dry_run", True)),
            delete_source_after_remote_verify=bool(data.get("delete_source_after_remote_verify", False)),
        )
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/delete-local-path", methods=["POST"])
    def api_delete_local():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.delete_local_path(str(data.get("path") or ""), confirm_delete=bool(data.get("confirm_delete", False)))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/evict-cloud-download", methods=["POST"])
    def api_evict_cloud():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.evict_cloud_download(str(data.get("path") or ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/trash-move", methods=["POST"])
    def api_trash_move():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.move_to_trash(str(data.get("path") or ""), confirm_trash=bool(data.get("confirm_trash", False)))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/trash-restore", methods=["POST"])
    def api_trash_restore():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.restore_from_trash(str(data.get("trash_name") or ""))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/trash-empty", methods=["POST"])
    def api_trash_empty():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        names = data.get("item_names")
        if not isinstance(names, list):
            return jsonify({"ok": False, "error": "item_names must be a list"}), 400
        res = agent.empty_trash_items([str(n) for n in names], confirm_permanent=bool(data.get("confirm_permanent", False)))
        res["telemetry"] = agent.get_disk_telemetry()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/reveal-path", methods=["POST"])
    def api_reveal():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.reveal_local_path(str(data.get("path") or ""))
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/clean-all-safe", methods=["POST"])
    def api_clean_all():
        return jsonify({
            "ok": False,
            "error": "Bulk cache cleaning is disabled pending per-target safety qualification. Clean individual verified caches instead.",
        }), 403

    @app.route("/api/storage-tree", methods=["POST"])
    def api_storage_tree():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        data, err = _require_json_object()
        if err:
            return err
        res = agent.scan_storage_tree(data.get("path") or None)
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/duplicates", methods=["GET", "POST"])
    def api_duplicates():
        if agent is None:
            return jsonify({"ok": False, "error": "space_guard_agent backend unavailable"}), 503
        if request.method == "GET":
            res = agent.find_duplicate_files(request.args.get("root") or None, min_mb=float(request.args.get("min_mb", "1")))
            return jsonify(res), (200 if res.get("ok") else 400)
        data, err = _require_json_object()
        if err:
            return err
        res = agent.scan_exact_duplicates(root_str=data.get("path") or None, min_kb=int(data.get("min_kb", 512)))
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.route("/api/<path:unknown>", methods=["GET", "POST", "PUT", "DELETE"])
    def api_not_found(unknown):
        return jsonify({"ok": False, "error": f"Unknown API endpoint: /api/{unknown}"}), 404

    return app


def start_server(port: int, bundle_root: Path, meta: dict):
    create_app(bundle_root, meta).run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
