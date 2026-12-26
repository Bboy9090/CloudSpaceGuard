"""Windows and macOS credential-store, browser-profile and .env coverage.

Runs on a disposable fake home. Path matching is case-insensitive, so the same
checks cover Windows and macOS spellings on every platform the suite runs on.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import space_guard_agent as guard


class WindowsCredentialStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="csg-winmac-")
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name).resolve() / "home"
        self.home.mkdir()
        self.state = self.home / ".cloud-space-guard-state"
        self.state.mkdir()
        for target in (
            patch.object(Path, "home", return_value=self.home),
            patch.object(guard, "STATE_DIR", self.state),
            patch.object(guard, "CONFIG_FILE", self.state / "config.json"),
            patch.object(guard, "LEDGER_FILE", self.state / "ledger.json"),
        ):
            target.start()
            self.addCleanup(target.stop)

    def _file(self, *parts, body="protected"):
        path = self.home.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return path

    def assertRefusedAndKept(self, path):
        for action in ("delete", "trash"):
            with self.subTest(action=action, path=str(path.relative_to(self.home))):
                if action == "delete":
                    res = guard.delete_local_path(str(path), confirm_delete=True)
                else:
                    res = guard.move_to_trash(str(path), confirm_trash=True)
                self.assertFalse(res["ok"], res)
                self.assertTrue(path.exists(), f"{action} must not remove a protected path")

    # ---- Windows credential stores -----------------------------------------

    def test_windows_credential_vault_and_dpapi_protect_refused(self):
        for parts in (
            ("AppData", "Roaming", "Microsoft", "Credentials", "ABC123"),
            ("AppData", "Roaming", "Microsoft", "Protect", "S-1-5-21", "masterkey"),
            ("AppData", "Local", "Microsoft", "Credentials", "DFE"),
            ("AppData", "Local", "Microsoft", "Vault", "entry.vcrd"),
        ):
            with self.subTest(parts=parts):
                self.assertRefusedAndKept(self._file(*parts))

    def test_browser_profiles_refused_for_windows_and_macos(self):
        for parts in (
            ("AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cookies"),
            ("AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Login Data"),
            ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles", "x.default", "logins.json"),
            ("Library", "Application Support", "Google", "Chrome", "Default", "History"),
            ("Library", "Application Support", "Firefox", "Profiles", "x.default", "key4.db"),
            (".mozilla", "firefox", "x.default", "cert9.db"),
        ):
            with self.subTest(parts=parts):
                self.assertRefusedAndKept(self._file(*parts))

    def test_password_manager_stores_refused(self):
        self.assertRefusedAndKept(self._file("AppData", "Roaming", "1Password", "data.sqlite"))
        self.assertRefusedAndKept(self._file("AppData", "Roaming", "Bitwarden", "data.json"))
        self.assertRefusedAndKept(self._file("Library", "Application Support", "1Password", "vault.opvault"))

    def test_matching_is_case_insensitive(self):
        path = self._file("appdata", "roaming", "MICROSOFT", "credentials", "x")
        self.assertRefusedAndKept(path)

    def test_ancestor_folders_of_protected_stores_refused(self):
        self._file("AppData", "Roaming", "Microsoft", "Credentials", "k")
        self._file("Library", "Application Support", "Google", "Chrome", "Default", "History")
        for ancestor in (
            self.home / "AppData",
            self.home / "AppData" / "Roaming",
            self.home / "AppData" / "Roaming" / "Microsoft",
            self.home / "Library" / "Application Support",
        ):
            with self.subTest(ancestor=str(ancestor.relative_to(self.home))):
                res = guard.delete_local_path(str(ancestor), confirm_delete=True)
                self.assertFalse(res["ok"], res)
                self.assertTrue(ancestor.exists())

    def test_restore_into_windows_credential_store_refused(self):
        trash = guard._get_trash_dir()
        trash.mkdir(parents=True, exist_ok=True)
        item = trash / "planted.txt"
        item.write_text("planted", encoding="utf-8")
        manifest = guard._load_trash_manifest()
        manifest["planted.txt"] = {
            "original_path": str(self.home / "AppData" / "Roaming" / "Microsoft" / "Credentials" / "planted"),
            "trashed_at": "2026-12-26T00:00:00",
            "size_bytes": 7,
        }
        guard._save_trash_manifest(manifest)
        res = guard.restore_from_trash("planted.txt")
        self.assertFalse(res["ok"], res)
        self.assertFalse((self.home / "AppData" / "Roaming" / "Microsoft" / "Credentials" / "planted").exists())
        self.assertTrue(item.exists())

    # ---- .env files ----------------------------------------------------------

    def test_env_secret_files_refused(self):
        for name in (".env", ".env.production", ".env.local"):
            with self.subTest(name=name):
                self.assertRefusedAndKept(self._file("Projects", "app", name, body="API_KEY=secret"))

    def test_env_templates_and_similar_names_remain_deletable(self):
        # Positive controls: templates and ordinary names must not be blocked.
        for name in (".env.example", ".env.sample"):
            path = self._file("Projects", "app", name, body="API_KEY=")
            with self.subTest(name=name):
                res = guard.delete_local_path(str(path), confirm_delete=True)
                self.assertTrue(res["ok"], res)
                self.assertFalse(path.exists())
        src_file = self._file("Projects", "app", "src", "env.rs", body="fn main() {}")
        res = guard.move_to_trash(str(src_file), confirm_trash=True)
        self.assertTrue(res["ok"], res)

    # ---- positive controls ---------------------------------------------------

    def test_ordinary_windows_and_macos_locations_remain_usable(self):
        temp_file = self._file("AppData", "Local", "Temp", "build-cache.tmp")
        app_cache = self._file("Library", "Application Support", "SomeApp", "cache.db")
        for path in (temp_file, app_cache):
            with self.subTest(path=str(path.relative_to(self.home))):
                res = guard.move_to_trash(str(path), confirm_trash=True)
                self.assertTrue(res["ok"], res)
                self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
