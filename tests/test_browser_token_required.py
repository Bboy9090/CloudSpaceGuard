"""Real loopback request test; all state is confined to temporary regular files."""
import json
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from unittest.mock import patch
import space_guard_agent as guard

class TokenRequired(unittest.TestCase):
    def test_browser_origin_and_referer_require_valid_token(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "config.json"
            with patch.object(guard,"STATE_DIR",root), patch.object(guard,"CONFIG_FILE",cfg):
                srv=guard.ThreadedTCPServer(("127.0.0.1",0),guard.SpaceGuardRequestHandler)
                port=srv.server_address[1]
                url=f"http://127.0.0.1:{port}"
                t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
                def request(path, headers=None, body=None):
                    req=urllib.request.Request(url+path,headers=headers or {},data=body)
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            return r.status,json.loads(r.read())
                    except urllib.error.HTTPError as e:
                        return e.code,json.loads(e.read())
                try:
                    before=cfg.read_bytes() if cfg.exists() else None
                    for header,value in (("Origin",url),("Referer",url+"/")):
                        with self.subTest(header=header):
                            status,result=request("/api/target",{header:value,"Content-Type":"application/json"},b'{"target_free_gb":39}')
                            self.assertEqual(status,403,result)
                            self.assertEqual(cfg.read_bytes() if cfg.exists() else None,before)
                    for invalid in ("forged", "é"):
                        with self.subTest(invalid_token=invalid):
                            status,result=request("/api/target",{"Origin":url,"Content-Type":"application/json","X-CSG-CSRF-Token":invalid},b'{"target_free_gb":39}')
                            self.assertEqual(status,403,result)
                            self.assertEqual(cfg.read_bytes() if cfg.exists() else None,before)
                    token=request("/api/session")[1]["csrf_token"]
                    status,result=request("/api/target",{"Origin":url,"Content-Type":"application/json","X-CSG-CSRF-Token":token},b'{"target_free_gb":50}')
                    self.assertEqual(status,200,result)
                    self.assertEqual(json.loads(cfg.read_text())["target_free_gb"],50)
                    # Explicitly preserve the existing local non-browser client contract.
                    status,result=request("/api/target",{"Content-Type":"application/json"},b'{"target_free_gb":51}')
                    self.assertEqual(status,200,result)
                    self.assertEqual(json.loads(cfg.read_text())["target_free_gb"],51)
                finally:
                    srv.shutdown();srv.server_close();t.join(timeout=5)
