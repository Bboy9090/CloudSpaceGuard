"""Tracked Linux package must contain the current engine and reject unsafe intent."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist_linux"
APPDIR = DIST / "CloudSpaceGuard.AppDir"
ARCHIVE = DIST / "CloudSpaceGuard-Linux-Universal.tar.gz"
ENGINE_PATH = Path("usr/lib/cloud-space-guard/space_guard_agent.py")
WEB_PATH = Path("usr/lib/cloud-space-guard/web/index.html")


class LinuxPackageParity(unittest.TestCase):
    def test_tracked_package_matches_source_and_archive(self):
        self.assertEqual((ROOT / "space_guard_agent.py").read_bytes(),
                         (APPDIR / ENGINE_PATH).read_bytes())
        self.assertEqual((ROOT / "web/index.html").read_bytes(),
                         (APPDIR / WEB_PATH).read_bytes())
        with tarfile.open(ARCHIVE, "r:gz") as bundle:
            names = set()
            for member in bundle.getmembers():
                path = Path(member.name)
                self.assertEqual(path.parts[0], APPDIR.name)
                self.assertNotIn("..", path.parts)
                self.assertNotIn(member.name, names)
                names.add(member.name)
                if member.isfile():
                    self.assertEqual(bundle.extractfile(member).read(),
                                     (DIST / path).read_bytes(), member.name)
                else:
                    self.assertTrue(member.isdir(), member.name)
            expected = {str(p.relative_to(DIST)) for p in APPDIR.rglob("*") if p.is_file()}
            actual = {m.name for m in bundle.getmembers() if m.isfile()}
            self.assertEqual(expected, actual)
            self.assertTrue(bundle.getmember(f"{APPDIR.name}/AppRun").mode & 0o100)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux AppRun only")
    def test_extracted_launcher_rejects_invalid_intent(self):
        with tempfile.TemporaryDirectory(prefix="csg-package-fixture-") as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            fixture = home / "synthetic.txt"
            fixture.write_bytes(b"disposable fixture, must retain")
            with tarfile.open(ARCHIVE, "r:gz") as bundle:
                bundle.extractall(root, filter="data")
            with socket.socket() as selected:
                selected.bind(("127.0.0.1", 0))
                port = selected.getsockname()[1]
            env = os.environ | {
                "HOME": str(home), "USERPROFILE": str(home), "TMPDIR": str(root),
                "XDG_CONFIG_HOME": str(home / ".config"), "PYTHONDONTWRITEBYTECODE": "1"
            }

            def request(method, path, body=None, token=None, browser=False):
                headers = {"Content-Type": "application/json"}
                if browser:
                    headers["Origin"] = f"http://127.0.0.1:{port}"
                if token:
                    headers["X-CSG-CSRF-Token"] = token
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    connection.request(method, path, body=body, headers=headers)
                    response = connection.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    connection.close()

            with (root / "launch.log").open("w+") as output:
                proc = subprocess.Popen(
                    [str(root / APPDIR.name / "AppRun"), "--port", str(port)],
                    cwd=root, env=env, stdout=output, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 8
                    while True:
                        self.assertIsNone(proc.poll(), "AppRun exited before session")
                        try:
                            status, session = request("GET", "/api/session")
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                self.fail("AppRun session endpoint timed out")
                            time.sleep(0.1)
                    self.assertEqual(status, 200)
                    token = session["csrf_token"]
                    self.assertTrue(token)
                    state_dir = home / ".cloud-space-guard"
                    def state_hashes():
                        return {str(p.relative_to(state_dir)): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in state_dir.rglob("*") if p.is_file()}
                    initial = state_hashes()
                    path_bytes = json.dumps(str(fixture)).encode()
                    for fields in (b'"confirm_delete":"false"',
                                   b'"confirm_delete":false,"confirm_delete":true',
                                   b'"confirm_delete":true,"extra":{"x":0,"x":1}',
                                   b'"confirm_delete":true,"extra":NaN'):
                        with self.subTest(fields=fields):
                            body = b'{"path":' + path_bytes + b',' + fields + b'}'
                            code, result = request("POST", "/api/delete-local-path", body, token, True)
                            self.assertEqual(code, 400, result)
                            self.assertFalse(result["ok"])
                            self.assertEqual(fixture.read_bytes(), b"disposable fixture, must retain")
                            self.assertEqual(state_hashes(), initial)
                    body = b'{"path":' + path_bytes + b',"confirm_delete":true}'
                    code, result = request("POST", "/api/delete-local-path", body, browser=True)
                    self.assertEqual(code, 403, result)
                    self.assertEqual(fixture.read_bytes(), b"disposable fixture, must retain")
                    self.assertEqual(state_hashes(), initial)
                    # Positive control: valid confirmed deletion of the synthetic fixture only.
                    code, result = request("POST", "/api/delete-local-path", body, token, True)
                    self.assertEqual(code, 200, result)
                    self.assertTrue(result["ok"])
                    self.assertFalse(fixture.exists())
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
