"""Hardening regressions for user-initiated delete, Trash and restore.

Runs entirely on a disposable fake home directory. Each refusal case also checks
that the protected file is still present afterwards.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import space_guard_agent as guard


class TrashAndDeleteHardeningTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="csg-harden-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.outside = self.root / "elsewhere"
        self.outside.mkdir()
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

    def _secret(self, *parts, body="PRIVATE KEY MATERIAL"):
        path = self.home.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return path

    # ---- delete_local_path -------------------------------------------------

    def test_delete_refuses_credential_and_config_locations(self):
        secrets = [
            self._secret(".ssh", "id_ed25519"),
            self._secret(".gnupg", "private-keys-v1.d", "key.key"),
            self._secret(".aws", "credentials"),
            self._secret(".config", "gh", "hosts.yml"),
            self._secret(".local", "share", "keyrings", "login.keyring"),
            self._secret("Library", "Keychains", "login.keychain-db"),
            self._secret(".netrc"),
        ]
        for path in secrets:
            with self.subTest(path=str(path.relative_to(self.home))):
                res = guard.delete_local_path(str(path), confirm_delete=True)
                self.assertFalse(res["ok"], res)
                self.assertIn("Refused", res["error"])
                self.assertTrue(path.exists(), "credential file must survive a refused delete")

    def test_delete_refuses_credential_directory_itself(self):
        ssh = self.home / ".ssh"
        self._secret(".ssh", "config")
        res = guard.delete_local_path(str(ssh), confirm_delete=True)
        self.assertFalse(res["ok"])
        self.assertTrue((ssh / "config").exists())

    def test_delete_refuses_symlink_alias_into_credential_store(self):
        ssh_key = self._secret(".ssh", "id_rsa")
        alias_dir = self.home / "Projects"
        alias_dir.mkdir()
        (alias_dir / "alias").symlink_to(self.home / ".ssh", target_is_directory=True)
        res = guard.delete_local_path(str(alias_dir / "alias" / "id_rsa"), confirm_delete=True)
        self.assertFalse(res["ok"], res)
        self.assertTrue(ssh_key.exists(), "a symlinked route into .ssh must not reach the key")

    def test_delete_still_removes_ordinary_build_output(self):
        # Positive control: the hardening must not block normal confirmed cleanup.
        target = self.home / "Projects" / "demo" / "target"
        (target / "debug").mkdir(parents=True)
        (target / "debug" / "app.bin").write_bytes(b"x" * 4096)
        res = guard.delete_local_path(str(target), confirm_delete=True)
        self.assertTrue(res["ok"], res)
        self.assertFalse(target.exists())

    # ---- move_to_trash -------------------------------------------------------

    def test_trash_refuses_credential_store_and_keeps_it_in_place(self):
        key = self._secret(".ssh", "id_ed25519")
        res = guard.move_to_trash(str(key), confirm_trash=True)
        self.assertFalse(res["ok"], res)
        self.assertTrue(key.exists())
        trash = guard._get_trash_dir()
        self.assertFalse(trash.exists() and any(trash.iterdir()))

    def test_trash_refuses_moving_the_trash_folder_into_itself(self):
        trash = guard._get_trash_dir()
        trash.mkdir(parents=True)
        item = trash / "earlier.txt"
        item.write_text("already trashed", encoding="utf-8")
        for victim in (trash, item):
            with self.subTest(victim=victim.name):
                res = guard.move_to_trash(str(victim), confirm_trash=True)
                self.assertFalse(res["ok"], res)
        self.assertEqual(item.read_text(encoding="utf-8"), "already trashed")

    def test_trash_and_restore_round_trip_still_works(self):
        doc = self.home / "Documents" / "notes.txt"
        doc.parent.mkdir()
        doc.write_text("keep me", encoding="utf-8")
        moved = guard.move_to_trash(str(doc), confirm_trash=True)
        self.assertTrue(moved["ok"], moved)
        self.assertFalse(doc.exists())
        restored = guard.restore_from_trash(moved["trash_name"])
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(doc.read_text(encoding="utf-8"), "keep me")

    # ---- restore_from_trash ------------------------------------------------

    def _trashed_item(self, name="item.txt", body="trashed body"):
        trash = guard._get_trash_dir()
        trash.mkdir(parents=True, exist_ok=True)
        item = trash / name
        item.write_text(body, encoding="utf-8")
        return item

    def _write_manifest(self, name, original_path):
        manifest = guard._load_trash_manifest()
        manifest[name] = {"original_path": str(original_path), "trashed_at": "2026-12-24T00:00:00", "size_bytes": 1}
        guard._save_trash_manifest(manifest)

    def test_restore_refuses_tampered_manifest_pointing_into_credential_store(self):
        item = self._trashed_item("harmless.txt")
        self._write_manifest("harmless.txt", self.home / ".ssh" / "authorized_keys")
        res = guard.restore_from_trash("harmless.txt")
        self.assertFalse(res["ok"], res)
        self.assertFalse((self.home / ".ssh" / "authorized_keys").exists())
        self.assertTrue(item.exists(), "refused restore must leave the Trash item in place")

    def test_restore_refuses_destination_outside_home(self):
        item = self._trashed_item("escape.txt")
        self._write_manifest("escape.txt", self.outside / "escape.txt")
        res = guard.restore_from_trash("escape.txt")
        self.assertFalse(res["ok"], res)
        self.assertFalse((self.outside / "escape.txt").exists())
        self.assertTrue(item.exists())

    def test_restore_refuses_existing_destination(self):
        item = self._trashed_item("dup.txt", body="from trash")
        dest = self.home / "Documents" / "dup.txt"
        dest.parent.mkdir()
        dest.write_text("user's current file", encoding="utf-8")
        self._write_manifest("dup.txt", dest)
        res = guard.restore_from_trash("dup.txt")
        self.assertFalse(res["ok"])
        self.assertEqual(dest.read_text(encoding="utf-8"), "user's current file")
        self.assertTrue(item.exists())

    def test_restore_race_never_replaces_file_created_after_check(self):
        item = self._trashed_item("race.txt", body="from trash")
        dest = self.home / "Documents" / "race.txt"
        dest.parent.mkdir()
        self._write_manifest("race.txt", dest)
        real_move = guard._move_no_replace

        def concurrent_writer_wins(source, destination):
            # A user creates the destination after the existence check, before publish.
            Path(destination).write_text("written during restore", encoding="utf-8")
            return real_move(source, destination)

        with patch.object(guard, "_move_no_replace", side_effect=concurrent_writer_wins):
            res = guard.restore_from_trash("race.txt")
        self.assertFalse(res["ok"], res)
        self.assertEqual(dest.read_text(encoding="utf-8"), "written during restore")
        self.assertTrue(item.exists(), "item must stay in Trash when publish loses the race")


class NoReplaceMoveTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="csg-noreplace-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_file_is_never_overwritten(self):
        src = self.root / "src.bin"
        dst = self.root / "dst.bin"
        src.write_bytes(b"source")
        dst.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            guard._move_no_replace(src, dst)
        self.assertEqual(dst.read_bytes(), b"existing")
        self.assertEqual(src.read_bytes(), b"source")

    def test_directory_is_never_merged_or_replaced(self):
        src = self.root / "src_dir"
        dst = self.root / "dst_dir"
        src.mkdir()
        (src / "new.txt").write_text("new", encoding="utf-8")
        dst.mkdir()
        (dst / "keep.txt").write_text("keep", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            guard._move_no_replace(src, dst)
        self.assertEqual((dst / "keep.txt").read_text(encoding="utf-8"), "keep")
        self.assertTrue((src / "new.txt").exists())

    def test_absent_destination_moves_normally(self):
        src = self.root / "a.txt"
        dst = self.root / "b.txt"
        src.write_text("moved", encoding="utf-8")
        guard._move_no_replace(src, dst)
        self.assertFalse(src.exists())
        self.assertEqual(dst.read_text(encoding="utf-8"), "moved")


if __name__ == "__main__":
    unittest.main()
