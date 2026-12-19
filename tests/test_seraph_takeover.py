"""Security boundary, receipt HMAC, Trash Commander, hardlink accounting, and Flask parity tests."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import space_guard_agent as guard

DESKTOP_DIR = Path(__file__).resolve().parent.parent / "desktop_suite"
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))
try:
    import app_engine  # noqa: E402
    HAS_FLASK = True
except ImportError:
    app_engine = None  # type: ignore
    HAS_FLASK = False


class SeraphTakeoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.vault_dir = self.root / "vault"
        self.trash_dir = self.root / "trash"
        self.trash_dir.mkdir(parents=True, exist_ok=True)
        self._patches = [
            patch.object(guard, "STATE_DIR", self.state_dir),
            patch.object(guard, "CONFIG_FILE", self.state_dir / "config.json"),
            patch.object(guard, "LEDGER_FILE", self.state_dir / "ledger.json"),
            patch.object(guard, "JOURNAL_FILE", self.state_dir / "journal.jsonl"),
            patch.object(guard, "RECEIPT_KEY_FILE", self.state_dir / "receipt.key"),
            patch.object(guard, "TRASH_MANIFEST_FILE", self.state_dir / "trash_manifest.json"),
            patch.object(guard, "_get_trash_dir", return_value=self.trash_dir),
            patch.object(
                guard,
                "discover_cloud_providers",
                return_value=[{
                    "id": "test",
                    "name": "Test Vault",
                    "tier": "Test",
                    "type": "test",
                    "vault_path": str(self.vault_dir),
                    "connected": True,
                    "account_hint": "Test",
                }],
            ),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def test_wsl_release_is_not_chromeos(self) -> None:
        with patch.object(guard.platform, "system", return_value="Linux"), patch.object(
            Path, "exists", return_value=False
        ):
            for release, expected in [
                ("4.4.0-19041-microsoft", "linux"),
                ("6.6.87.2-microsoft-standard-WSL2", "linux"),
                ("5.15.0-cros", "chromeos"),
            ]:
                with self.subTest(release=release), patch.object(guard.platform, "release", return_value=release):
                    self.assertEqual(guard.detect_os_profile(), expected)

    def test_trash_file_with_windows_stat_shape(self) -> None:
        item = self.trash_dir / "fixture.bin"
        item.write_bytes(b"fixture")
        real_stat, real_lstat = Path.stat, Path.lstat
        def without_blocks(result):
            return SimpleNamespace(st_mode=result.st_mode, st_mtime=result.st_mtime, st_size=result.st_size)
        def stat_for_fixture(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            return without_blocks(result) if path == item else result
        def lstat_for_fixture(path, *args, **kwargs):
            result = real_lstat(path, *args, **kwargs)
            return without_blocks(result) if path == item else result
        with patch.object(Path, "stat", stat_for_fixture), patch.object(Path, "lstat", lstat_for_fixture):
            result = guard.list_trash_items()
            self.assertTrue(result["ok"])
            self.assertEqual(result["total_bytes"], 7)
            self.assertFalse(guard.empty_trash_items([item.name])["ok"])
            self.assertTrue(item.exists())
            result = guard.empty_trash_items([item.name], confirm_permanent=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["freed_bytes"], 0)
        self.assertFalse(item.exists())

    @unittest.skipUnless(HAS_FLASK, "flask not installed in test python")
    def test_flask_security_boundary_rejects_evil_host_origin_csrf_and_silent_json(self) -> None:
        app = app_engine.create_app(Path(__file__).resolve().parent.parent, {"title": "CloudSpaceGuard"})
        client = app.test_client()

        # 1. Non-localhost Host rejected
        r_host = client.get("/api/health", headers={"Host": "evil.example:7474"})
        self.assertEqual(r_host.status_code, 403)

        # 2. Cross-origin rejected
        r_orig = client.get("/api/health", headers={"Host": "127.0.0.1:7474", "Origin": "https://evil.example"})
        self.assertEqual(r_orig.status_code, 403)

        # Browser mutations must fail closed when the token is absent or malformed.
        prior_config = (self.state_dir / "config.json")
        before = prior_config.read_bytes() if prior_config.exists() else None
        for header, value in (("Origin", "http://127.0.0.1:7474"),
                              ("Referer", "http://127.0.0.1:7474/")):
            for malformed in (None, "é"):
                with self.subTest(header=header, token=malformed):
                    headers = {"Host": "127.0.0.1:7474", header: value}
                    if malformed is not None:
                        headers["X-CSG-CSRF-Token"] = malformed
                    rejected = client.post("/api/target", headers=headers,
                                           json={"target_free_gb": 39})
                    self.assertEqual(rejected.status_code, 403)
                    self.assertEqual(prior_config.read_bytes() if prior_config.exists() else None,
                                     before)

        # 3. Same-origin browser POST with invalid CSRF token rejected
        r_nocsrf = client.post(
            "/api/target",
            headers={
                "Host": "127.0.0.1:7474",
                "Origin": "http://127.0.0.1:7474",
                "X-CSG-CSRF-Token": "invalid-forged-token",
            },
            json={"target_free_gb": 50},
        )
        self.assertEqual(r_nocsrf.status_code, 403)

        # 4. text/plain POST rejected (no silent force=True JSON bypass)
        r_plain = client.post(
            "/api/target",
            headers={"Host": "127.0.0.1:7474", "Content-Type": "text/plain"},
            data='{"target_free_gb": 50}',
        )
        self.assertEqual(r_plain.status_code, 415)

        # 5. Non-dict JSON rejected
        r_list = client.post(
            "/api/target",
            headers={"Host": "127.0.0.1:7474"},
            json=["bad"],
        )
        self.assertEqual(r_list.status_code, 400)

        # 6. Bulk clean disabled even with dry_run=True
        r_bulk = client.post(
            "/api/clean-all-safe",
            headers={"Host": "127.0.0.1:7474"},
            json={"dry_run": True},
        )
        self.assertEqual(r_bulk.status_code, 403)

        # 7. Valid session CSRF token succeeds
        sess = client.get("/api/session", headers={"Host": "127.0.0.1:7474"}).get_json()
        tok = sess["csrf_token"]
        r_ok = client.post(
            "/api/target",
            headers={"Host": "127.0.0.1:7474", "Origin": "http://127.0.0.1:7474", "X-CSG-CSRF-Token": tok},
            json={"target_free_gb": 50},
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertTrue(r_ok.get_json()["ok"])

        # 8. storage-tree & duplicates routes exist and work
        sub = self.root / "scan_here"
        sub.mkdir()
        (sub / "a.bin").write_bytes(b"A" * 2048)
        r_tree = client.post("/api/storage-tree", headers={"Host": "127.0.0.1:7474"}, json={"path": str(sub)})
        self.assertEqual(r_tree.status_code, 200)
        self.assertTrue(r_tree.get_json()["ok"])

    def test_standalone_http_csrf_origin_host_and_json_schema_boundary(self) -> None:
        srv = guard.ThreadedTCPServer(("127.0.0.1", 0), guard.SpaceGuardRequestHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Cross-origin POST rejected (403)
            req_cross = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/target",
                data=b'{"target_free_gb": 42}',
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_cross)
            self.assertEqual(ctx.exception.code, 403)

            # 2. Browser POST with invalid CSRF token rejected (403)
            req_nocsrf = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/target",
                data=b'{"target_free_gb": 42}',
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                    "X-CSG-CSRF-Token": "invalid-forged-token",
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_nocsrf)
            self.assertEqual(ctx2.exception.code, 403)

            # 3. Valid session CSRF token succeeds
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/session") as resp:
                tok = json.loads(resp.read().decode("utf-8"))["csrf_token"]
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/target",
                data=b'{"target_free_gb": 42}',
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                    "X-CSG-CSRF-Token": tok,
                },
                method="POST",
            )
            with urllib.request.urlopen(req_ok) as resp_ok:
                payload = json.loads(resp_ok.read().decode("utf-8"))
            self.assertTrue(payload["ok"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_receipt_hmac_tamper_and_path_containment_rejected(self) -> None:
        src = self.root / "important.bin"
        src.write_bytes(b"SECRET_DATA_" * 50)
        off = guard.verify_and_offload_file(str(src), "test", leave_stub=True)
        self.assertTrue(off["ok"])
        stub_path = Path(off["entry"]["stub_path"])
        meta = json.loads(stub_path.read_text(encoding="utf-8"))
        self.assertIn("hmac_sha256", meta)

        # Tamper original_path in receipt -> rejected by HMAC check
        meta["original_path"] = "/etc/evil_target"
        stub_path.write_text(json.dumps(meta), encoding="utf-8")
        res = guard.restore_from_stub(str(stub_path))
        self.assertFalse(res["ok"])
        self.assertIn("HMAC", res["error"])

        # Legacy v1 receipt (no HMAC) pointing outside authorized roots -> rejected by containment
        legacy = {
            "schema": "cloud-space-guard.stub/v1",
            "cloud_vault_path": off["entry"]["cloud_destination"],
            "original_path": "/etc/outside_root_target",
            "sha256": off["entry"]["sha256"],
        }
        legacy_stub = self.root / "legacy.cloudstub"
        legacy_stub.write_text(json.dumps(legacy), encoding="utf-8")
        res_legacy = guard.restore_from_stub(str(legacy_stub))
        self.assertFalse(res_legacy["ok"])
        self.assertIn("outside authorized", res_legacy["error"])

    def test_hardlinks_are_not_double_counted_or_reported_as_duplicates(self) -> None:
        hl_dir = self.root / "hardlinks"
        hl_dir.mkdir()
        f1 = hl_dir / "orig.bin"
        f1.write_bytes(b"H" * 16384)
        f2 = hl_dir / "hardlink.bin"
        os.link(f1, f2)

        dups = guard.find_duplicate_files(str(hl_dir), min_mb=0.001)
        self.assertTrue(dups["ok"])
        self.assertEqual(len(dups["duplicate_groups"]), 0)
        self.assertEqual(dups["hardlinks_excluded"], 1)

        parent = guard.explore_directory(str(self.root))
        hl_entry = next(i for i in parent["items"] if i["name"] == "hardlinks")
        self.assertLess(hl_entry["logical_bytes"], 20000)

    def test_trash_commander_lifecycle_move_restore_and_selective_empty(self) -> None:
        with patch.object(Path, "home", return_value=self.root):
            docs = self.root / "Documents"
            docs.mkdir(exist_ok=True)
            a = docs / "alpha.txt"
            b = docs / "beta.txt"
            a.write_text("alpha", encoding="utf-8")
            b.write_text("beta", encoding="utf-8")

            # Requires confirmation
            self.assertFalse(guard.move_to_trash(str(a), confirm_trash=False)["ok"])
            self.assertTrue(a.exists())

            m1 = guard.move_to_trash(str(a), confirm_trash=True)
            m2 = guard.move_to_trash(str(b), confirm_trash=True)
            self.assertTrue(m1["ok"] and m2["ok"])
            self.assertEqual(m1["reclaimed_bytes"], 0)
            self.assertFalse(a.exists() or b.exists())

            listed = guard.list_trash_items()
            self.assertEqual(len(listed["items"]), 2)

            # Restore alpha cleanly
            rest = guard.restore_from_trash(m1["trash_name"])
            self.assertTrue(rest["ok"])
            self.assertTrue(a.exists())

            # Empty only beta permanently
            self.assertFalse(guard.empty_trash_items([m2["trash_name"]], confirm_permanent=False)["ok"])
            emp = guard.empty_trash_items([m2["trash_name"]], confirm_permanent=True)
            self.assertTrue(emp["ok"])
            self.assertEqual(emp["deleted_count"], 1)
            self.assertEqual(len(guard.list_trash_items()["items"]), 0)

    def test_scale_unicode_empty_readonly_and_throughput(self) -> None:
        import time

        proj = self.root / "unicode_proj_🚀"
        nested = proj / "sub_café_日本語"
        nested.mkdir(parents=True)
        empty_f = nested / "empty_zero.txt"
        empty_f.write_bytes(b"")
        ro_f = nested / "readonly_🔒.txt"
        ro_f.write_text("immutable-content", encoding="utf-8")
        os.chmod(ro_f, 0o444)
        big_f = proj / "payload_20mb.bin"
        big_f.write_bytes(os.urandom(20 * 1024 * 1024))

        t0 = time.perf_counter()
        off = guard.verify_and_offload_file(str(proj), "test", leave_stub=True)
        elapsed = max(0.0001, time.perf_counter() - t0)
        self.assertTrue(off["ok"], off)
        mb_per_s = 20.0 / elapsed
        self.assertGreater(mb_per_s, 1.0)

        # Remove original (restoring write perms on ro_f first for rmtree) and verify Unicode/empty/readonly restore
        os.chmod(ro_f, 0o644)
        import shutil
        shutil.rmtree(proj)
        rest = guard.restore_from_stub(off["entry"]["stub_path"])
        self.assertTrue(rest["ok"], rest)
        self.assertTrue((nested / "empty_zero.txt").exists())
        self.assertEqual((nested / "empty_zero.txt").stat().st_size, 0)
        self.assertEqual((nested / "readonly_🔒.txt").read_text(encoding="utf-8"), "immutable-content")
        self.assertEqual((proj / "payload_20mb.bin").stat().st_size, 20 * 1024 * 1024)

    def test_full_live_http_mutation_workflows_end_to_end(self) -> None:
        """Exercise every real mutation endpoint over live HTTP with CSRF + sacrificial fixtures."""
        import shutil
        srv = guard.ThreadedTCPServer(("127.0.0.1", 0), guard.SpaceGuardRequestHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/session") as r:
                tok = json.loads(r.read().decode("utf-8"))["csrf_token"]

            def _post(path: str, body: dict) -> dict:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(body).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Origin": f"http://127.0.0.1:{port}",
                        "X-CSG-CSRF-Token": tok,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            with patch.object(Path, "home", return_value=self.root):
                work_dir = self.root / "Downloads"
                work_dir.mkdir(exist_ok=True)
                sample = work_dir / "movie_clip.bin"
                sample.write_bytes(b"MOVIE" * 4096)

                # 1. Offload -> Restore round-trip over HTTP
                off = _post("/api/offload", {"file_path": str(sample), "provider_id": "test", "leave_stub": True, "dry_run": False})
                self.assertTrue(off["ok"])
                stub_path = off["entry"]["stub_path"]
                sample.unlink()
                rest = _post("/api/restore", {"stub_path": stub_path})
                self.assertTrue(rest["ok"])
                self.assertTrue(sample.exists())

                # 2. Trash move -> restore -> move -> empty over HTTP
                tm = _post("/api/trash-move", {"path": str(sample), "confirm_trash": True})
                self.assertTrue(tm["ok"])
                tr = _post("/api/trash-restore", {"trash_name": tm["trash_name"]})
                self.assertTrue(tr["ok"])
                tm2 = _post("/api/trash-move", {"path": str(sample), "confirm_trash": True})
                te = _post("/api/trash-empty", {"item_names": [tm2["trash_name"]], "confirm_permanent": True})
                self.assertTrue(te["ok"])
                self.assertEqual(te["deleted_count"], 1)

                # 3. Direct confirmed delete over HTTP
                victim = work_dir / "disposable.bin"
                victim.write_bytes(b"DEL" * 2048)
                dl = _post("/api/delete-local-path", {"path": str(victim), "confirm_delete": True})
                self.assertTrue(dl["ok"])
                self.assertFalse(victim.exists())

                # 4. Journal & smart-plan GET endpoints
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/journal") as rj:
                    self.assertTrue(json.loads(rj.read().decode("utf-8"))["ok"])
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/smart-plan") as rsp:
                    sp = json.loads(rsp.read().decode("utf-8"))
                    self.assertTrue(sp["ok"])
                    self.assertIn("elapsed_s", sp)
                    self.assertIn("scan_truncated", sp)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_icloud_placeholder_skip_and_bounded_duplicate_scan(self):
        from types import SimpleNamespace
        self.assertTrue(guard._is_icloud_placeholder(SimpleNamespace(st_flags=0, st_blocks=8, st_size=1024), ".video.mp4.icloud"))
        self.assertTrue(guard._should_skip_dirname("limine.dSYM"))
        self.assertTrue(guard._should_skip_dirname("App.xcodeproj"))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload = b"DUPLICATE-PAYLOAD-" * 200
            (root / "copy1.bin").write_bytes(payload)
            (root / "copy2.bin").write_bytes(payload)
            (root / ".ghost.bin.icloud").write_bytes(payload)
            dsym = root / "App.dSYM"
            dsym.mkdir()
            (dsym / "copy3.bin").write_bytes(payload)
            res = guard.find_duplicate_files(root_str=str(root), min_mb=0.001, time_budget_s=3.0)
            self.assertTrue(res["ok"])
            self.assertIn("elapsed_s", res)
            self.assertIn("scan_truncated", res)
            self.assertEqual(len(res["duplicate_groups"]), 1)
            self.assertEqual(res["duplicate_groups"][0]["count"], 2)


if __name__ == "__main__":
    unittest.main()
