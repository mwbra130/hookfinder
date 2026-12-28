import io, json, sys, threading, unittest, urllib.request, zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dexbuilder import build_dex
from hookfinder.server import App, make_handler

class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = App()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls): cls.server.shutdown()
    def req(self, path, data=None, raw=None, ctype="application/json"):
        url = f"http://127.0.0.1:{self.port}{path}"
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
        r = urllib.request.Request(url, data=body, headers={"Content-Type": ctype},
                                   method="POST" if body is not None else "GET")
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read()
    def test_ui_and_state(self):
        code, body = self.req("/")
        self.assertEqual(code, 200); self.assertIn(b"HookFinder", body)
        self.assertIn(b"Results only", body)
        code, body = self.req("/api/state")
        state = json.loads(body)
        self.assertEqual(state["settings"]["mode"], "results")
        self.assertIn("ads", state["profiles"])
    def test_upload_scan_export_flow(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z: z.writestr("classes.dex", build_dex())
        code, body = self.req("/api/upload?filename=test.apk", raw=buf.getvalue(),
                              ctype="application/octet-stream")
        uid = json.loads(body)["upload_id"]
        code, body = self.req("/api/scan", {"category": "ads", "mode": "results", "upload_id": uid})
        job = json.loads(body)["job_id"]
        import time
        for _ in range(100):
            _c, body = self.req(f"/api/job/{job}")
            j = json.loads(body)
            if j["status"] in ("done", "error"): break
            time.sleep(0.2)
        self.assertEqual(j["status"], "done", j.get("error"))
        result = j["result"]
        self.assertTrue(result["candidates"])
        code, body = self.req("/api/export/patch", {"result": result, "selected": [result["candidates"][0]["id"]]})
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            names = z.namelist()
            kt = z.read("HookFinderPatch.kt").decode()
        self.assertIn("Flip.java", names)
        self.assertIn("addInstructions", kt)
        code, body = self.req("/api/export/report", {"result": result})
        self.assertIn(b"HookFinder report", body)

if __name__ == "__main__": unittest.main()
