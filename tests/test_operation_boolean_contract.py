"""Actual loopback/Flask requests on disposable storage; strict JSON operation flags."""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import space_guard_agent as guard

DESKTOP_DIR = Path(__file__).resolve().parent.parent / "desktop_suite"
sys.path.insert(0, str(DESKTOP_DIR))
try:
    import app_engine
except ImportError:
    app_engine = None


class OperationBooleanContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        # Keep the real authorization guard active while mapping HOME to
        # the test-owned directory, including runners with TMPDIR outside HOME.
        fake_home = patch.object(Path, "home", return_value=self.root)
        fake_home.start()
        self.addCleanup(fake_home.stop)
        self.trash = self.root / "Trash"
        self.trash.mkdir()
        self.vault = self.root / "Vault"
        self.vault.mkdir()
        state = self.root / "state"
        patches = {
            "STATE_DIR": state,
            "CONFIG_FILE": state / "config.json",
            "LEDGER_FILE": state / "ledger.json",
            "JOURNAL_FILE": state / "journal.jsonl",
            "RECEIPT_KEY_FILE": state / "receipt.key",
            "TRASH_MANIFEST_FILE": state / "trash_manifest.json",
        }
        for name, value in patches.items():
            p = patch.object(guard, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(guard, "_get_trash_dir", return_value=self.trash)
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(guard, "discover_cloud_providers", return_value=[
            {"id": "fixture", "name": "Synthetic Vault", "vault_path": str(self.vault), "connected": True}])
        p.start()
        self.addCleanup(p.stop)
        # No configured remote may be contacted. Assert malformed flags never
        # even reach rclone's discovery routine in the interface test below.
        self.rclone_status = patch.object(guard, "get_rclone_status", return_value={"installed": False})
        self.rclone_probe = self.rclone_status.start()
        self.addCleanup(self.rclone_status.stop)
        guard.ensure_state_dir()

    def _live_request(self):
        server = guard.ThreadedTCPServer(("127.0.0.1", 0), guard.SpaceGuardRequestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.addCleanup(cleanup)

        def request(path, body):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            try:
                connection.request("POST", path, body if isinstance(body, bytes) else json.dumps(body), {"Content-Type": "application/json"})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()
        return request

    def _flask_request(self):
        app = app_engine.create_app(Path(__file__).resolve().parent.parent, {"title": "CloudSpaceGuard"})
        client = app.test_client()

        def request(path, body):
            response = (client.post(path, data=body, content_type="application/json")
                        if isinstance(body, bytes) else client.post(path, json=body))
            return response.status_code, response.get_json()
        return request

    def _assert_rejected(self, request, route, field, body):
        status, result = request(route, body)
        self.assertEqual(status, 400, result)
        self.assertFalse(result["ok"])
        self.assertIn(field, result["error"])
        self.assertIn("boolean", result["error"])

    def _assert_contract(self, request, config=False):
        invalid = ("false", "true", 0, 1, None, [], {})
        for route, field in (("/api/delete-local-path", "confirm_delete"),
                             ("/api/trash-move", "confirm_trash"),
                             ("/api/trash-empty", "confirm_permanent")):
            for index, bad in enumerate(invalid):
                with self.subTest(route=route, field=field, bad=bad):
                    victim = (self.trash if route == "/api/trash-empty" else self.root) / f"keep-{field}-{index}"
                    victim.write_bytes(b"fixture bytes")
                    before = guard.LEDGER_FILE.read_bytes()
                    body = {"item_names": [victim.name]} if route == "/api/trash-empty" else {"path": str(victim)}
                    body[field] = bad
                    self._assert_rejected(request, route, field, body)
                    self.assertEqual(victim.read_bytes(), b"fixture bytes")
                    self.assertEqual(guard.LEDGER_FILE.read_bytes(), before)
        for field in ("dry_run", "leave_stub"):
            for index, bad in enumerate(invalid):
                with self.subTest(route="/api/offload", field=field, bad=bad):
                    victim = self.root / f"offload-{field}-{index}"
                    victim.write_bytes(b"retain this")
                    before = sorted(self.vault.rglob("*"))
                    body = {"file_path": str(victim), "provider_id": "fixture",
                            "dry_run": True, "leave_stub": True}
                    body[field] = bad
                    self._assert_rejected(request, "/api/offload", field, body)
                    self.assertEqual(victim.read_bytes(), b"retain this")
                    self.assertEqual(sorted(self.vault.rglob("*")), before)
                    self.assertFalse(Path(f"{victim}.cloudstub").exists())

        for field in ("delete_source_after_remote_verify", "dry_run"):
            for bad in invalid:
                with self.subTest(route="/api/rclone-verify", field=field, bad=bad):
                    self.rclone_probe.reset_mock()
                    self._assert_rejected(request, "/api/rclone-verify", field, {field: bad})
                    self.rclone_probe.assert_not_called()

        if config:
            for field in ("leave_cloudstub", "verify_sha256"):
                for bad in invalid:
                    with self.subTest(route="/api/config", field=field, bad=bad):
                        before = guard.CONFIG_FILE.read_bytes()
                        self._assert_rejected(request, "/api/config", field, {field: bad})
                        self.assertEqual(guard.CONFIG_FILE.read_bytes(), before)
            status, body = request("/api/config", {"leave_cloudstub": False})
            self.assertEqual(status, 200, body)
            self.assertIs(guard.load_config()["leave_cloudstub"], False)

    def _assert_valid_booleans(self, request):
        victim = self.root / "explicit.txt"
        victim.write_bytes(b"confirmed sample")
        for route, field in (("/api/delete-local-path", "confirm_delete"),
                              ("/api/trash-move", "confirm_trash")):
            for body in ({"path": str(victim), field: False}, {"path": str(victim)}):
                status, result = request(route, body)
                self.assertEqual(status, 400, result)
                self.assertEqual(victim.read_bytes(), b"confirmed sample")

        status, result = request("/api/offload", {"file_path": str(victim), "provider_id": "fixture",
                                                   "dry_run": True, "leave_stub": False})
        self.assertEqual(status, 200, result)
        self.assertTrue(result["source_retained"])
        self.assertEqual(victim.read_bytes(), b"confirmed sample")
        self.assertEqual(sorted(self.vault.rglob("*")), [])

        status, result = request("/api/trash-move", {"path": str(victim), "confirm_trash": True})
        self.assertEqual(status, 200, result)
        self.assertFalse(victim.exists())
        trash_item = self.trash / result["trash_name"]
        self.assertEqual(trash_item.read_bytes(), b"confirmed sample")
        for payload in ({"item_names": [trash_item.name]},
                        {"item_names": [trash_item.name], "confirm_permanent": False}):
            status, result = request("/api/trash-empty", payload)
            self.assertEqual(status, 400, result)
            self.assertEqual(trash_item.read_bytes(), b"confirmed sample")
        status, result = request("/api/trash-empty", {"item_names": [trash_item.name], "confirm_permanent": True})
        self.assertEqual(status, 200, result)
        self.assertFalse(trash_item.exists())
        victim.write_bytes(b"delete synthetic file")
        status, result = request("/api/delete-local-path", {"path": str(victim), "confirm_delete": True})
        self.assertEqual(status, 200, result)
        self.assertFalse(victim.exists())

    def _assert_strict_wire_contract(self, request):
        # The last duplicate key must not silently override the first, even
        # when all individual values satisfy the boolean route contract.
        malformed_fields = (
            (b'"confirm_delete":false,"confirm_delete":true', "duplicate"),
            (b'"confirm_delete":false,"confirm_\\u0064elete":true', "duplicate"),
            (b'"confirm_delete":true,"extra":{"option":false,"option":true}', "duplicate"),
            (b'"confirm_delete":true,"extra":NaN', "malformed"),
            (b'"confirm_delete":true,"extra":Infinity', "malformed"),
            (b'"confirm_delete":true,"extra":-Infinity', "malformed"),
            (b'"confirm_delete":true,"extra":"\xff"', "malformed"),
        )
        for index, (fields, error) in enumerate(malformed_fields):
            with self.subTest(payload=fields):
                victim = self.root / f"strict-{index}.txt"
                victim.write_bytes(b"must keep")
                before = guard.LEDGER_FILE.read_bytes()
                raw = b'{"path":' + json.dumps(str(victim)).encode() + b',' + fields + b'}'
                status, result = request("/api/delete-local-path", raw)
                self.assertEqual(status, 400, (result, victim.exists()))
                self.assertIn(error, result["error"].lower())
                self.assertFalse(result["ok"])
                self.assertEqual(victim.read_bytes(), b"must keep")
                self.assertEqual(guard.LEDGER_FILE.read_bytes(), before)
        victim = self.root / "preview.txt"
        victim.write_bytes(b"do not offload")
        body = b'{"file_path":' + json.dumps(str(victim)).encode() + (
            b',"provider_id":"fixture","dry_run":true,"dry_run":false,"leave_stub":true}'
        )
        status, result = request("/api/offload", body)
        self.assertEqual(status, 400, (result, sorted(self.vault.rglob("*"))))
        self.assertIn("duplicate", result["error"].lower())
        self.assertEqual(victim.read_bytes(), b"do not offload")
        self.assertEqual(sorted(self.vault.rglob("*")), [])
        self.assertFalse(Path(f"{victim}.cloudstub").exists())
        status, result = request("/api/offload", {"file_path":str(victim), "provider_id":"fixture", "dry_run":True})
        self.assertEqual(status, 200, result)
        self.assertEqual(victim.read_bytes(), b"do not offload")
        self.assertEqual(sorted(self.vault.rglob("*")), [])

    def test_standalone_rejects_ambiguous_and_malformed_json(self):
        self._assert_strict_wire_contract(self._live_request())

    @unittest.skipIf(app_engine is None, "Flask not installed")
    def test_flask_rejects_ambiguous_and_malformed_json(self):
        self._assert_strict_wire_contract(self._flask_request())

    def test_standalone_rejects_non_boolean_operations(self):
        self._assert_contract(self._live_request())

    def test_standalone_preserves_explicit_booleans(self):
        self._assert_valid_booleans(self._live_request())

    @unittest.skipIf(app_engine is None, "Flask not installed")
    def test_flask_rejects_non_boolean_operations(self):
        self._assert_contract(self._flask_request(), config=True)

    @unittest.skipIf(app_engine is None, "Flask not installed")
    def test_flask_preserves_explicit_booleans(self):
        self._assert_valid_booleans(self._flask_request())
