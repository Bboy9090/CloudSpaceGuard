"""Data-safety scenarios for the 2026-12-04 lane, run only on disposable fixtures.

Every test works inside a fresh temporary directory with state, ledger and the
provider vault redirected there; nothing touches real user data or cloud mounts.
"""
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import space_guard_agent as guard


def tree_snapshot(root: Path):
    snap = {}
    for base, dirs, files in os.walk(root):
        for name in dirs:
            snap[(Path(base) / name).relative_to(root).as_posix() + "/"] = None
        for name in files:
            item = Path(base) / name
            snap[item.relative_to(root).as_posix()] = hashlib.sha256(item.read_bytes()).hexdigest()
    return snap


class LaneSafetyBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="csg-lane-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.vault = self.root / "vault"
        self.vault.mkdir()
        for name, value in [
            ("STATE_DIR", self.state),
            ("CONFIG_FILE", self.state / "config.json"),
            ("LEDGER_FILE", self.state / "ledger.json"),
        ]:
            p = patch.object(guard, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(
            guard,
            "discover_cloud_providers",
            return_value=[{"id": "fixture", "name": "Fixture Vault", "vault_path": str(self.vault)}],
        )
        p.start()
        self.addCleanup(p.stop)

    def make_project(self, name="project"):
        proj = self.root / "work" / name
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (proj / "target" / "debug").mkdir(parents=True)
        (proj / "target" / "debug" / "app.bin").write_bytes(os.urandom(4096))
        (proj / "node_modules" / "pkg").mkdir(parents=True)
        (proj / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        (proj / "empty_dir").mkdir()
        return proj


class OffloadRestoreRoundTrip(LaneSafetyBase):
    def test_file_offload_then_restore_round_trip(self):
        src = self.root / "work" / "report.pdf"
        src.parent.mkdir(parents=True)
        payload = os.urandom(256 * 1024)
        src.write_bytes(payload)

        res = guard.verify_and_offload_file(str(src), "fixture")
        self.assertTrue(res["ok"], res)
        self.assertEqual(src.read_bytes(), payload, "source must be byte-identical after offload")
        vault_copy = Path(res["entry"]["cloud_destination"])
        self.assertEqual(vault_copy.read_bytes(), payload)
        self.assertTrue(vault_copy.resolve().is_relative_to(self.vault.resolve()))

        src.unlink()  # the user, not the tool, removes the original
        restored = guard.restore_from_stub(f"{src}.cloudstub")
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(src.read_bytes(), payload)
        self.assertFalse(Path(f"{src}.cloudstub").exists())
        self.assertTrue(vault_copy.exists(), "restore must not consume the vault copy")

    def test_directory_offload_keeps_previously_excluded_files_and_restores_identically(self):
        proj = self.make_project()
        before = tree_snapshot(proj)

        res = guard.verify_and_offload_file(str(proj), "fixture")
        self.assertTrue(res["ok"], res)
        self.assertEqual(tree_snapshot(proj), before, "target/ and node_modules/ must stay intact in the source")

        shutil.rmtree(proj)
        restored = guard.restore_from_stub(f"{proj}.cloudstub")
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(tree_snapshot(proj), before, "restored tree must match the original, including former exclusions")


@unittest.skipIf(os.name != "posix", "POSIX permission bits")
class MetadataPreserved(LaneSafetyBase):
    def test_mode_and_mtime_survive_vault_copy_and_restore(self):
        import stat
        src = self.root / "work" / "tool.sh"
        src.parent.mkdir(parents=True)
        src.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        os.chmod(src, 0o700)
        os.utime(src, (1_000_000_000, 1_000_000_000))

        res = guard.verify_and_offload_file(str(src), "fixture")
        self.assertTrue(res["ok"], res)
        vault_copy = Path(res["entry"]["cloud_destination"])
        self.assertEqual(stat.S_IMODE(vault_copy.stat().st_mode), 0o700)
        self.assertEqual(int(vault_copy.stat().st_mtime), 1_000_000_000)

        src.unlink()
        self.assertTrue(guard.restore_from_stub(f"{src}.cloudstub")["ok"])
        self.assertEqual(stat.S_IMODE(src.stat().st_mode), 0o700, "executable bit must survive the round trip")
        self.assertEqual(int(src.stat().st_mtime), 1_000_000_000)

    def test_private_file_is_never_world_readable_in_vault(self):
        import stat
        src = self.root / "work" / "id_key"
        src.parent.mkdir(parents=True)
        src.write_bytes(b"secret")
        os.chmod(src, 0o600)
        seen_modes = []
        real_copystat = shutil.copystat

        def spy_copystat(a, b, *args, **kw):
            seen_modes.append(stat.S_IMODE(os.stat(b).st_mode))  # mode while bytes were being written
            return real_copystat(a, b, *args, **kw)

        with patch.object(guard.shutil, "copystat", spy_copystat):
            res = guard.verify_and_offload_file(str(src), "fixture")
        self.assertTrue(res["ok"], res)
        self.assertTrue(seen_modes and all(m & 0o077 == 0 for m in seen_modes), seen_modes)
        self.assertEqual(stat.S_IMODE(Path(res["entry"]["cloud_destination"]).stat().st_mode), 0o600)


class SourceNeverDeleted(LaneSafetyBase):
    def test_offload_never_calls_delete_primitives_on_source(self):
        proj = self.make_project()
        single = self.root / "work" / "single.bin"
        single.write_bytes(b"x" * 1024)
        deleted = []
        real_rmtree, real_unlink, real_remove = shutil.rmtree, os.unlink, os.remove

        def spy_rmtree(path, *a, **k):
            deleted.append(str(path))
            return real_rmtree(path, *a, **k)

        def spy_unlink(path, *a, **k):
            deleted.append(str(path))
            return real_unlink(path, *a, **k)

        def spy_remove(path, *a, **k):
            deleted.append(str(path))
            return real_remove(path, *a, **k)

        with patch.object(shutil, "rmtree", spy_rmtree), patch.object(os, "unlink", spy_unlink), patch.object(os, "remove", spy_remove):
            for item in (proj, single):
                res = guard.verify_and_offload_file(str(item), "fixture")
                self.assertTrue(res["ok"], res)
        work = str((self.root / "work").resolve())
        self.assertFalse([d for d in deleted if str(Path(d).resolve()).startswith(work)],
                         f"offload deleted source paths: {deleted}")
        self.assertTrue(single.exists() and proj.exists())

    def test_verification_failure_keeps_source_and_writes_no_receipt(self):
        src = self.root / "work" / "doc.txt"
        src.parent.mkdir(parents=True)
        src.write_text("keep me", encoding="utf-8")
        real = guard.compute_sha256
        calls = {"n": 0}

        def flaky(path, *a, **k):
            calls["n"] += 1
            return "0" * 64 if calls["n"] == 2 else real(path, *a, **k)  # corrupt the copy's hash

        with patch.object(guard, "compute_sha256", flaky):
            res = guard.verify_and_offload_file(str(src), "fixture")
        self.assertFalse(res["ok"])
        self.assertTrue(res["source_retained"])
        self.assertEqual(src.read_text(encoding="utf-8"), "keep me")
        self.assertFalse(Path(f"{src}.cloudstub").exists())


class CompetingDestinationsFailClosed(LaneSafetyBase):
    def test_concurrent_offloads_of_same_source_yield_exactly_one_receipt(self):
        src = self.root / "work" / "shared.bin"
        src.parent.mkdir(parents=True)
        src.write_bytes(os.urandom(512 * 1024))
        original = src.read_bytes()
        barrier = threading.Barrier(4)
        results = []

        def worker():
            barrier.wait()
            results.append(guard.verify_and_offload_file(str(src), "fixture"))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        oks = [r for r in results if r["ok"]]
        self.assertEqual(len(oks), 1, results)
        receipt = json.loads(Path(f"{src}.cloudstub").read_text(encoding="utf-8"))
        self.assertEqual(receipt["cloud_vault_path"], oks[0]["entry"]["cloud_destination"])
        self.assertEqual(src.read_bytes(), original)

    def test_same_name_sources_never_share_or_overwrite_a_vault_slot(self):
        a = self.root / "one" / "app" / "data.db"
        b = self.root / "two" / "app" / "data.db"
        for i, p in enumerate((a, b)):
            p.parent.mkdir(parents=True)
            p.write_bytes(bytes([i]) * 2048)
        ra = guard.verify_and_offload_file(str(a), "fixture")
        rb = guard.verify_and_offload_file(str(b), "fixture")
        self.assertTrue(ra["ok"] and rb["ok"])
        da, db = Path(ra["entry"]["cloud_destination"]), Path(rb["entry"]["cloud_destination"])
        self.assertNotEqual(da, db)
        self.assertEqual(da.read_bytes(), a.read_bytes())
        self.assertEqual(db.read_bytes(), b.read_bytes())

    def test_directory_restore_rejects_vault_swap_between_hash_and_extract(self):
        proj = self.make_project("swap")
        res = guard.verify_and_offload_file(str(proj), "fixture")
        self.assertTrue(res["ok"], res)
        archive = Path(res["entry"]["cloud_destination"])
        shutil.rmtree(proj)

        evil = io.BytesIO()
        with tarfile.open(fileobj=evil, mode="w:gz") as tar:
            d = tarfile.TarInfo("swap"); d.type = tarfile.DIRTYPE; tar.addfile(d)
            body = b"attacker content"
            f = tarfile.TarInfo("swap/src/main.rs"); f.size = len(body); tar.addfile(f, io.BytesIO(body))
        real = guard.compute_sha256
        swapped = {"done": False}

        def hash_then_swap(path, *a, **k):
            digest = real(path, *a, **k)
            if Path(path) == archive and not swapped["done"]:
                swapped["done"] = True
                archive.write_bytes(evil.getvalue())  # concurrent writer replaces vault content
            return digest

        stub = f"{proj}.cloudstub"
        with patch.object(guard, "compute_sha256", hash_then_swap):
            restored = guard.restore_from_stub(stub)
        self.assertTrue(swapped["done"])
        self.assertFalse(restored["ok"], "restore must not publish content that differs from the receipt")
        self.assertFalse(proj.exists(), "no destination may be created from swapped content")
        self.assertTrue(Path(stub).exists(), "receipt must survive a failed restore")
        self.assertEqual([p.name for p in proj.parent.iterdir() if p.name.startswith("csg-restore-")], [])

    def test_restore_does_not_replace_concurrently_created_file(self):
        src = self.root / "work" / "note.txt"
        src.parent.mkdir(parents=True)
        src.write_text("vault version", encoding="utf-8")
        self.assertTrue(guard.verify_and_offload_file(str(src), "fixture")["ok"])
        src.unlink()
        real_link = os.link

        def racing_link(a, b, *args, **kw):
            Path(b).write_text("user wrote this first", encoding="utf-8")
            return real_link(a, b, *args, **kw)

        with patch.object(os, "link", racing_link):
            res = guard.restore_from_stub(f"{src}.cloudstub")
        self.assertFalse(res["ok"])
        self.assertEqual(src.read_text(encoding="utf-8"), "user wrote this first")
        self.assertTrue(Path(f"{src}.cloudstub").exists())


class InterruptedTransferRecovery(LaneSafetyBase):
    def test_interrupted_copy_then_retry_succeeds_without_data_loss(self):
        src = self.root / "work" / "big.iso"
        src.parent.mkdir(parents=True)
        payload = os.urandom(3 * 1024 * 1024)
        src.write_bytes(payload)
        real_copy = shutil.copyfileobj

        def dies_midway(fsrc, fdst, *a, **k):
            fdst.write(fsrc.read(1024 * 1024))
            raise OSError(5, "simulated I/O failure mid-transfer")

        with patch.object(shutil, "copyfileobj", dies_midway):
            failed = guard.verify_and_offload_file(str(src), "fixture")
        self.assertFalse(failed["ok"])
        self.assertEqual(src.read_bytes(), payload)
        self.assertFalse(Path(f"{src}.cloudstub").exists(), "no receipt may point at a partial copy")
        partial = Path(failed["partial_copy"])
        self.assertLess(partial.stat().st_size, len(payload), "partial copy is preserved for inspection, not trusted")

        with patch.object(shutil, "copyfileobj", real_copy):
            retry = guard.verify_and_offload_file(str(src), "fixture")
        self.assertTrue(retry["ok"], retry)
        self.assertNotEqual(Path(retry["entry"]["cloud_destination"]), partial)
        src.unlink()
        self.assertTrue(guard.restore_from_stub(f"{src}.cloudstub")["ok"])
        self.assertEqual(src.read_bytes(), payload)

    def test_interrupted_restore_leaves_no_destination_and_keeps_receipt(self):
        src = self.root / "work" / "photo.raw"
        src.parent.mkdir(parents=True)
        src.write_bytes(os.urandom(64 * 1024))
        self.assertTrue(guard.verify_and_offload_file(str(src), "fixture")["ok"])
        src.unlink()

        def dies(fsrc, fdst, *a, **k):
            fdst.write(fsrc.read(10))
            raise OSError(28, "No space left on device")

        with patch.object(shutil, "copyfileobj", dies):
            res = guard.restore_from_stub(f"{src}.cloudstub")
        self.assertFalse(res["ok"])
        self.assertFalse(src.exists())
        self.assertTrue(Path(f"{src}.cloudstub").exists())
        self.assertEqual([p for p in src.parent.iterdir() if p.name.startswith("csg-file-restore-")], [])


class TruthfulSpaceNumbers(LaneSafetyBase):
    def _cache(self, path):
        return [{
            "id": "fixture_cache", "name": "Fixture Cache", "path": str(path), "category": "Developer Cache",
            "safe_level": "safe", "clean_cmd": "n/a", "description": "fixture", "size_bytes": 10 ** 12,
        }]

    def test_offload_claims_no_space_reclaimed(self):
        src = self.root / "work" / "a.bin"
        src.parent.mkdir(parents=True)
        src.write_bytes(b"z" * 4096)
        res = guard.verify_and_offload_file(str(src), "fixture")
        self.assertTrue(res["ok"])
        self.assertFalse(res["remote_durability_verified"])
        self.assertTrue(res["source_retained"])
        self.assertNotIn("freed_bytes", res)
        self.assertIn("no space was reclaimed", res["message"])
        ledger = json.loads((self.state / "ledger.json").read_text(encoding="utf-8"))
        self.assertTrue(all(e.get("source_retained") for e in ledger if e["action"] == "verified_local_vault_copy"))

    def test_partial_cache_clean_reports_only_measured_savings(self):
        cache = self.root / "cache"
        (cache / "locked").mkdir(parents=True)
        (cache / "gone.bin").write_bytes(b"a" * 200_000)
        (cache / "locked" / "stays.bin").write_bytes(b"b" * 300_000)
        real_rmtree = shutil.rmtree

        def refuse_locked(path, *a, **k):
            if Path(path).name == "locked":
                k["onerror"](os.rmdir, str(path), (PermissionError, PermissionError("busy"), None))
                return None
            return real_rmtree(path, *a, **k)

        with patch.object(guard, "scan_system_caches", return_value=self._cache(cache)), \
                patch.object(shutil, "rmtree", refuse_locked):
            res = guard.clean_safe_cache("fixture_cache")
        self.assertTrue(res["ok"], res)
        self.assertTrue((cache / "locked" / "stays.bin").exists())
        self.assertEqual(res["freed_bytes"], res["before_bytes"] - res["after_bytes"])
        self.assertLess(res["freed_bytes"], 10 ** 12, "stale scan estimate must never be reported")
        self.assertGreater(res["after_bytes"], 0)
        self.assertTrue(res["partial_errors"])
        self.assertEqual(res["cleanup_status"], "partial")
        self.assertEqual(res["removed_top_level_entries"], 1)
        self.assertEqual(res["remaining_top_level_entries"], 1)
        self.assertEqual(res["entry"]["cleanup_status"], "partial")
        self.assertFalse(res["entry"]["verified"], "a partial clean must not be marked verified")
        self.assertIn("disk_free_delta_bytes", res)

    def test_completed_cache_cleanup_records_observed_top_level_removals(self):
        cache = self.root / "complete_cache"
        cache.mkdir()
        (cache / "a").write_bytes(b"a" * 8192)
        (cache / "b").write_bytes(b"b" * 8192)
        with patch.object(guard, "scan_system_caches", return_value=self._cache(cache)):
            res = guard.clean_safe_cache("fixture_cache")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["cleanup_status"], "completed")
        self.assertEqual(res["removed_top_level_entries"], 2)
        self.assertEqual(res["remaining_top_level_entries"], 0)
        self.assertEqual(list(cache.iterdir()), [])
        self.assertEqual(res["entry"]["disk_free_delta_bytes"], res["disk_free_delta_bytes"])

    def test_empty_cache_does_not_report_completed_removal(self):
        cache = self.root / "empty_cache"
        cache.mkdir()
        with patch.object(guard, "scan_system_caches", return_value=self._cache(cache)):
            res = guard.clean_safe_cache("fixture_cache")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["cleanup_status"], "no_change")
        self.assertEqual(res["removed_top_level_entries"], 0)
        self.assertFalse(res["entry"]["verified"])

    def test_symlinked_cache_root_is_refused_and_target_untouched(self):
        precious = self.root / "precious"
        precious.mkdir()
        (precious / "thesis.docx").write_bytes(b"irreplaceable" * 1000)
        link = self.root / "cache_link"
        link.symlink_to(precious, target_is_directory=True)
        with patch.object(guard, "scan_system_caches", return_value=self._cache(link)):
            res = guard.clean_safe_cache("fixture_cache")
        self.assertFalse(res["ok"])
        self.assertIn("symlink", res["error"].lower())
        self.assertTrue((precious / "thesis.docx").exists())

    def test_accounting_walk_is_not_truncated_when_du_is_unavailable(self):
        tree = self.root / "many"
        tree.mkdir()
        for i in range(60):
            (tree / f"f{i}").write_bytes(b"q" * 100)
        with patch.object(guard.subprocess, "run", side_effect=OSError("no du")):
            capped = guard.dir_size_bytes(tree, max_entries=10)
            exact = guard.dir_size_bytes(tree, max_entries=None)
        self.assertEqual(exact, 6000)
        self.assertLess(capped, exact)


if __name__ == "__main__":
    unittest.main()
