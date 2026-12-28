import copy, io, json, os, shutil, socket, sys, tempfile, threading, time
import unittest, urllib.error, urllib.request, zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dexbuilder import build_dex
from hookfinder import container, profiles as profiles_mod, server as server_mod
from hookfinder.profiles import (Store, merge_profiles, validate_profile,
                                 validate_settings, DEFAULT_SETTINGS)
from hookfinder.server import App, make_handler, sanitize_upload_name, _host_ok

ROOT = Path(__file__).resolve().parent.parent

def make_root(tmp):
    root = Path(tmp)
    shutil.copytree(ROOT / "profiles", root / "profiles")
    shutil.copy(ROOT / "settings.json", root / "settings.json")
    (root / "hookfinder").mkdir()
    shutil.copy(ROOT / "hookfinder" / "ui.html", root / "hookfinder" / "ui.html")
    return root

class HardeningServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = make_root(cls.tmp.name)
        cls.app = App(cls.root)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.tmp.cleanup()
    def req(self, path, data=None, raw=None, ctype="application/json", headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
        h = {"Content-Type": ctype}; h.update(headers or {})
        r = urllib.request.Request(url, data=body, headers=h,
                                   method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    def test_cross_origin_post_rejected(self):
        code, _ = self.req("/api/settings", {"settings": {}},
                           headers={"Origin": "https://evil.example"})
        self.assertEqual(code, 403)
        code, _ = self.req("/api/upload?filename=x.apk", raw=b"1234",
                           ctype="application/octet-stream",
                           headers={"Referer": "https://evil.example/page"})
        self.assertEqual(code, 403)
    def test_bad_host_rejected(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET /api/state HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
            resp = s.recv(4096)
        self.assertIn(b"403", resp.split(b"\r\n")[0])
    def test_json_content_type_required(self):
        code, _ = self.req("/api/settings", raw=b"{}", ctype="text/plain")
        self.assertEqual(code, 415)
    def test_bad_content_length_rejected(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Content-Type: application/json\r\nContent-Length: -5\r\n"
                      b"Connection: close\r\n\r\n{}")
            resp = s.recv(4096)
        self.assertTrue(b"400" in resp.split(b"\r\n")[0] or b"413" in resp.split(b"\r\n")[0], resp[:200])
    def test_export_empty_selection_is_error_absent_is_all(self):
        result = {"category": "ads", "app": {"package": "com.x"},
                  "candidates": [{"id": "Lcom/x/A;->show()V", "class": "Lcom/x/A;",
                                  "name": "show", "return": "V", "params": [],
                                  "action": "return-early", "strings": []}],
                  "rejected": []}
        code, body = self.req("/api/export/patch", {"result": result, "selected": []})
        self.assertEqual(code, 400); self.assertIn(b"no candidates selected", body)
        code, body = self.req("/api/export/patch", {"result": result})
        self.assertEqual(code, 200)
        code, _ = self.req("/api/export/patch", {"result": result, "selected": None})
        self.assertEqual(code, 200)
    def test_unknown_profile_export_404(self):
        code, _ = self.req("/api/profile/nope/export")
        self.assertEqual(code, 404)
    def test_emulator_busy_conflict(self):
        with self.app.lock:
            self.app.busy = True
        try:
            code, _ = self.req("/api/emulator/test", {"result": {"category": "ads", "candidates": []}})
            self.assertEqual(code, 409)
            code, _ = self.req("/api/scan", {"category": "ads", "path": "x.apk"})
            self.assertEqual(code, 409)
        finally:
            with self.app.lock:
                self.app.busy = False
    def test_upload_name_sanitized(self):
        self.assertEqual(sanitize_upload_name("evil.apk:ads"), "evil.apk")
        self.assertNotIn("<", sanitize_upload_name('a<b>c?.apk'))
        self.assertTrue(sanitize_upload_name("CON.apk").startswith("_"))
        self.assertLessEqual(len(sanitize_upload_name("a" * 300 + ".apk")), 95)
    def test_partial_upload_rejected_and_deleted(self):
        before = set((self.root / "cache" / "uploads").glob("*"))
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST /api/upload?filename=part.apk HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Content-Type: application/octet-stream\r\nContent-Length: 100\r\n"
                      b"Connection: close\r\n\r\n12345")
            s.shutdown(socket.SHUT_WR)
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk
            except OSError:
                pass
        self.assertIn(b"400", resp.split(b"\r\n")[0])
        after = set((self.root / "cache" / "uploads").glob("*"))
        self.assertEqual(before, after)

class ValidationTest(unittest.TestCase):
    def profile(self):
        return Store().load_profile("ads")
    def test_profile_strict(self):
        p = self.profile(); p["sdk_prefixes"] = {"X": ""}
        with self.assertRaises(ValueError): validate_profile(p)
        p = self.profile(); p["known_hooks"] = [{"class": "Lx;", "name": "show",
                                                 "return": "V", "params": [3]}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = self.profile(); p["sinks"] = [{"name_in": "show"}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = self.profile(); p["sinks"] = [{"class_prefix": 4}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = self.profile(); p["locations"] = {"dex": "yes"}
        with self.assertRaises(ValueError): validate_profile(p)
        p = self.profile(); p["locations"] = {"bogus": True}
        with self.assertRaises(ValueError): validate_profile(p)
    def test_settings_strict(self):
        def bad(mut):
            s = copy.deepcopy(DEFAULT_SETTINGS); mut(s)
            with self.assertRaises(ValueError): validate_settings(s)
        bad(lambda s: s.update(depth=True))
        bad(lambda s: s.update(depth=2.5))
        bad(lambda s: s["thresholds"].update(tier2=80))
        bad(lambda s: s["weights"].update(known_hook=float("nan")))
        bad(lambda s: s["weights"].update(known_hook=True))
        bad(lambda s: s["scan"].update(rejected_cap=-1))
        bad(lambda s: s["scan"].update(max_upload_mb=0))
        bad(lambda s: s["emulator"].update(wait_seconds=-1))
        bad(lambda s: s["emulator"].update(max_tier=9))
        bad(lambda s: s["emulator"].update(adb_path=5))
    def test_corrupt_settings_and_profile_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp); store = Store(root)
            (root / "settings.json").write_bytes(b"\xef\xbb\xbf{corrupt")
            self.assertEqual(store.load_settings()["mode"], "results")
            (root / "settings.json").write_bytes(b"\xef\xbb\xbf" +
                json.dumps({"mode": "emulator"}).encode())
            self.assertEqual(store.load_settings()["mode"], "emulator")
            (root / "profiles" / "ads.json").write_text("{corrupt", encoding="utf-8")
            self.assertEqual(store.load_profile("ads")["id"], "ads")
    def test_merge_signin_census_only(self):
        store = Store()
        merged = merge_profiles([store.load_profile(p) for p in
                                 ("ads", "telemetry", "update", "signin")])
        self.assertIn("Lcom/google/firebase/auth/", merged["census_only_classes"])
        self.assertTrue(any(h.get("action") == "census-only"
                            for h in merged["known_hooks"]))

class ContainerHardeningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profile = Store().load_profile("ads")
    def tearDown(self): self.tmp.cleanup()
    def zip_path(self, entries, name="app.apk"):
        p = self.root / name
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            for n, data in entries.items(): z.writestr(n, data)
        return p
    def test_wrapper_folder_dex_accepted_assets_ignored(self):
        p = self.zip_path({"app/classes.dex": build_dex(),
                           "assets/classes2.dex": build_dex()}, "plain.zip")
        extract, meta = container.extract_container(p, self.profile, self.root / "cache")
        self.assertEqual(meta["dex_count"], 1)
        self.assertTrue((extract / "classes.dex").exists())
    def test_entry_count_cap(self):
        entries = {f"f{i}.txt": b"x" for i in range(50)}
        entries["classes.dex"] = build_dex()
        p = self.zip_path(entries)
        old = container.MAX_ENTRY_COUNT
        container.MAX_ENTRY_COUNT = 10
        try:
            with self.assertRaises(container.ContainerError):
                container.extract_container(p, self.profile, self.root / "cache")
        finally:
            container.MAX_ENTRY_COUNT = old
        # partial extract cleaned
        leftovers = list((self.root / "cache" / "extract").glob("*")) \
            if (self.root / "cache" / "extract").exists() else []
        self.assertEqual(leftovers, [])
    def test_total_size_cap(self):
        p = self.zip_path({"classes.dex": build_dex(), "big.bin": b"\0" * 5000})
        old = container.MAX_TOTAL_UNCOMPRESSED
        container.MAX_TOTAL_UNCOMPRESSED = 1000
        try:
            with self.assertRaises(container.ContainerError):
                container.extract_container(p, self.profile, self.root / "cache")
        finally:
            container.MAX_TOTAL_UNCOMPRESSED = old
    def test_manifest_cap(self):
        p = self.zip_path({"classes.dex": build_dex(),
                           "AndroidManifest.xml": b"\x03\x00" + b"\0" * 5000})
        old = container.MAX_MANIFEST_BYTES
        container.MAX_MANIFEST_BYTES = 100
        try:
            with self.assertRaises(container.ContainerError):
                container.extract_container(p, self.profile, self.root / "cache")
        finally:
            container.MAX_MANIFEST_BYTES = old
    def test_corrupt_cache_rebuilt(self):
        p = self.zip_path({"classes.dex": build_dex()})
        extract, meta = container.extract_container(p, self.profile, self.root / "cache")
        (extract / "meta.json").write_text("{corrupt", encoding="utf-8")
        extract2, meta2 = container.extract_container(p, self.profile, self.root / "cache")
        self.assertEqual(meta2["dex_count"], 1)
        # missing dex file also rebuilds
        (extract2 / "classes.dex").unlink()
        extract3, meta3 = container.extract_container(p, self.profile, self.root / "cache")
        self.assertTrue((extract3 / "classes.dex").exists())
    def test_jadx_cache_invalidation_and_brace_attribution(self):
        src = self.root / "jadx" / "sources" / "com" / "example"
        src.mkdir(parents=True)
        f = src / "Ads.java"
        f.write_text('package com.example;\npublic class Ads {\n'
                     ' public void showAd() { String x = "admob first"; }\n'
                     ' public void other() { String y = "outside string"; }\n}\n',
                     encoding="utf-8")
        extract, meta = container.extract_container(self.root / "jadx", self.profile,
                                                    self.root / "cache")
        methods = json.loads((extract / "jadx_methods.json").read_text())
        show = [m for m in methods if m["name"] == "showAd"][0]
        self.assertIn("admob first", show["strings"])
        self.assertNotIn("outside string", show["strings"])
        time.sleep(0.02)
        f.write_text('package com.example;\npublic class Ads {\n'
                     ' public void showAd() { String x = "admob second"; }\n}\n',
                     encoding="utf-8")
        extract2, meta2 = container.extract_container(self.root / "jadx", self.profile,
                                                      self.root / "cache")
        methods2 = json.loads((extract2 / "jadx_methods.json").read_text())
        self.assertIn("admob second", methods2[0]["strings"])
        self.assertNotEqual(meta["sha256"], meta2["sha256"])

class Round2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = make_root(cls.tmp.name)
        cls.app = App(cls.root)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.tmp.cleanup()
    def req(self, path, data=None, raw=None, ctype="application/json", headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
        h = {"Content-Type": ctype}; h.update(headers or {})
        r = urllib.request.Request(url, data=body, headers=h,
                                   method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_empty_settings_post_does_not_reset(self):
        code, _ = self.req("/api/settings", {"settings": {"depth": 5, "mode": "emulator"}})
        self.assertEqual(code, 200)
        for body in ({}, {"settings": {}}, {"unrelated": 1}):
            code, _ = self.req("/api/settings", body)
            self.assertEqual(code, 400, body)
        code, body = self.req("/api/state")
        state = json.loads(body)
        self.assertEqual(state["settings"]["depth"], 5)
        self.assertIn("warnings", state)
        self.req("/api/settings", {"settings": {"depth": 1, "mode": "results"}})

    def test_origin_other_localhost_port_rejected(self):
        code, _ = self.req("/api/settings", {"settings": {"depth": 2}},
                           headers={"Origin": "http://localhost:9999"})
        self.assertEqual(code, 403)
        code, _ = self.req("/api/settings", {"settings": {"depth": 2}},
                           headers={"Origin": f"https://127.0.0.1:{self.port}"})
        self.assertEqual(code, 403)
        code, _ = self.req("/api/settings", {"settings": {"depth": 1}},
                           headers={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(code, 200)

    def test_duplicate_content_length_and_transfer_encoding_rejected(self):
        for raw in (b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\nContent-Length: 2\r\n"
                    b"Content-Length: 9999\r\nConnection: close\r\n\r\n{}",
                    b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n0\r\n\r\n"):
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
                s.sendall(raw)
                resp = s.recv(4096)
            self.assertIn(b"400", resp.split(b"\r\n")[0])

    def test_upload_eviction_skips_in_use(self):
        app = self.app
        with app.lock:
            app.uploads.clear(); app.uploads_in_use.clear()
            for i in range(10):
                f = self.root / "cache" / "uploads" / f"u{i}.apk"
                f.write_bytes(b"x"); app.uploads[f"u{i}"] = str(f)
            app.uploads_in_use.add("u0")
            evicted = app._evict_uploads_locked(10)
            self.assertNotIn("u0", app.uploads_in_use - {"u0"})
            self.assertIn("u0", app.uploads)          # in-use survives
            self.assertNotIn("u1", app.uploads)       # oldest unused evicted
            app.uploads.clear(); app.uploads_in_use.clear()
        for path in evicted:
            Path(path).unlink(missing_ok=True)

    def test_export_report_json_honor_selection(self):
        cand = lambda i: {"id": f"Lcom/x/A{i};->show()V", "class": f"Lcom/x/A{i};",
                          "name": "show", "return": "V", "params": [],
                          "action": "return-early", "strings": [], "tier": 1, "score": 90}
        result = {"category": "ads", "app": {"package": "com.x"},
                  "candidates": [cand(1), cand(2)], "rejected": [cand(3)]}
        code, body = self.req("/api/export/json",
                              {"result": result, "selected": [cand(1)["id"]]})
        self.assertEqual(code, 200)
        out = json.loads(body)
        self.assertEqual([c["id"] for c in out["candidates"]], [cand(1)["id"]])
        self.assertEqual(out["rejected"], [])
        code, body = self.req("/api/export/report",
                              {"result": result, "selected": [cand(1)["id"]]})
        self.assertEqual(code, 200)
        self.assertIn(b"A1", body); self.assertNotIn(b"A2", body)

    def test_emulator_endpoint_validates_category_keywords(self):
        code, _ = self.req("/api/emulator/test",
                           {"result": {"category": "evil-cat", "candidates": []}})
        self.assertEqual(code, 400)
        code, _ = self.req("/api/emulator/test",
                           {"result": {"category": "custom", "candidates": [],
                                       "profile_snapshot": {"keywords": "admob"}}})
        self.assertEqual(code, 400)

    def test_bad_snapshot_falls_back_to_stored_profile(self):
        result = {"category": "ads", "app": {"package": "com.x"},
                  "profile_snapshot": {"id": "ads", "keywords": "not-a-list"},
                  "candidates": [{"id": "Lcom/x/A;->show()V", "class": "Lcom/x/A;",
                                  "name": "show", "return": "V", "params": [],
                                  "action": "return-early", "strings": []}],
                  "rejected": []}
        code, _ = self.req("/api/export/patch", {"result": result})
        self.assertEqual(code, 200)

    def test_validation_round2(self):
        store = Store()
        p = store.load_profile("ads"); p["sdk_prefixes"] = {"Everything": "L"}
        with self.assertRaises(ValueError): validate_profile(p)
        p = store.load_profile("ads"); p["sinks"] = [{"class_prefix": "L"}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = store.load_profile("ads")
        p["known_hooks"] = [{"class": "Lcom/x/A;", "name": "show", "return": "V",
                             "params": [], "action": "return-everything"}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = store.load_profile("ads"); p["keywords"] = ["x"] * 5001
        with self.assertRaises(ValueError): validate_profile(p)
        p = store.load_profile("ads"); p["bogus_key"] = 1
        self.assertNotIn("bogus_key", validate_profile(p))
        def bad(mut):
            s = copy.deepcopy(DEFAULT_SETTINGS); mut(s)
            with self.assertRaises(ValueError): validate_settings(s)
        bad(lambda s: s["weights"].update(known_hook=1e308))
        bad(lambda s: s["thresholds"].update(tier1=1e308))
        bad(lambda s: s["scan"].update(max_upload_mb=1.9))
        s = copy.deepcopy(DEFAULT_SETTINGS); s["bogus"] = 1; s["weights"]["bogus"] = 3
        out = validate_settings(s)
        self.assertNotIn("bogus", out); self.assertNotIn("bogus", out["weights"])

    def test_corrupt_warning_and_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp); store = Store(root)
            (root / "settings.json").write_text("{corrupt", encoding="utf-8")
            store.load_settings()
            self.assertTrue(any("settings.json" in w for w in store.warnings))
            store.save_settings({"depth": 2})
            self.assertEqual((root / "settings.json.bak").read_text(), "{corrupt")
            (root / "profiles" / "ads.json").write_text("{corrupt", encoding="utf-8")
            store.load_profile("ads")
            self.assertTrue(any("ads.json" in w for w in store.warnings))
            store.save_profile(store.load_profile("ads"))
            self.assertTrue((root / "profiles" / "ads.json.bak").exists())

    def test_merge_dedupe_and_scoped_excludes(self):
        store = Store()
        merged = merge_profiles([store.load_profile(p) for p in
                                 ("ads", "telemetry", "update", "signin")])
        keys = [(h["class"], h["name"], tuple(h["params"])) for h in merged["known_hooks"]]
        self.assertEqual(len(keys), len(set(keys)))
        for dropped in ("adapter", "thread", "head", "download", "loading",
                        "signal", "design", "assign", "signature"):
            self.assertNotIn(dropped, merged["excludes"])

class Round2ContainerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profile = Store().load_profile("ads")
    def tearDown(self): self.tmp.cleanup()
    def zip_path(self, entries, name="app.apk"):
        p = self.root / name
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            for n, data in entries.items(): z.writestr(n, data)
        return p

    def test_nested_apk_not_double_counted(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w", zipfile.ZIP_STORED) as z:
            z.writestr("classes.dex", build_dex())
            z.writestr("pad.bin", b"\0" * 100_000)
        p = self.zip_path({"base.apk": inner.getvalue()}, "app.xapk")
        old = container.MAX_TOTAL_UNCOMPRESSED
        container.MAX_TOTAL_UNCOMPRESSED = 150_000
        try:
            extract, meta = container.extract_container(p, self.profile, self.root / "cache")
            self.assertEqual(meta["dex_count"], 1)
        finally:
            container.MAX_TOTAL_UNCOMPRESSED = old

    def test_oversized_location_entry_accounted(self):
        p = self.zip_path({"classes.dex": build_dex(),
                           "res/big.bin": b"\0" * 70_000_000})
        old = container.MAX_TOTAL_UNCOMPRESSED
        container.MAX_TOTAL_UNCOMPRESSED = 60_000_000
        try:
            with self.assertRaises(container.ContainerError):
                container.extract_container(p, self.profile, self.root / "cache")
        finally:
            container.MAX_TOTAL_UNCOMPRESSED = old

    def test_corrupt_cached_dex_rebuilt(self):
        p = self.zip_path({"classes.dex": build_dex()})
        extract, meta = container.extract_container(p, self.profile, self.root / "cache")
        self.assertTrue(meta["dex_info"][0]["sha256"])
        (extract / "classes.dex").write_bytes(b"GARBAGE")
        extract2, meta2 = container.extract_container(p, self.profile, self.root / "cache")
        self.assertNotEqual((extract2 / "classes.dex").read_bytes(), b"GARBAGE")

    def test_axml_count_capped_and_plain_xml(self):
        import struct as _st
        # string pool claiming 2M strings in a tiny chunk
        raw = _st.pack("<HHI", 0x0003, 8, 8 + 8 + 16)
        raw += _st.pack("<HHI", 0x0001, 8, 8 + 16)
        raw += _st.pack("<IIII", 2_000_000, 0, 0x100, 24)
        strings = container.axml_strings(raw)
        self.assertLessEqual(len(strings), container.MAX_AXML_STRINGS)
        plain = b'<manifest package="com.example.app" versionName="1.2.3">' \
                b'<activity android:name=".Main"/></manifest>'
        strings = container.axml_strings(plain)
        self.assertIn("com.example.app", strings)
        self.assertIn("1.2.3", strings)

    def test_manifest_json_root_only_first_wins_typed(self):
        p = self.zip_path({
            "classes.dex": build_dex(),
            "manifest.json": json.dumps({"package_name": "com.real.app",
                                         "version_name": "2.0"}),
            "assets/manifest.json": json.dumps({"package_name": 12345,
                                                "version_name": {"x": 1}})}, "app.xapk")
        extract, meta = container.extract_container(p, self.profile, self.root / "cache")
        self.assertEqual(meta["package"], "com.real.app")
        self.assertEqual(meta["version"], "2.0")

    def test_jadx_same_size_same_mtime_edit_invalidates(self):
        src = self.root / "jadx" / "com" / "example"
        src.mkdir(parents=True)
        f = src / "Ads.java"
        f.write_text('package com.example;\npublic class Ads {\n'
                     ' public void showAd() { String x = "first_marker"; }\n}\n',
                     encoding="utf-8")
        extract, meta = container.extract_container(self.root / "jadx", self.profile,
                                                    self.root / "cache")
        st = f.stat()
        f.write_text('package com.example;\npublic class Ads {\n'
                     ' public void showAd() { String x = "secnd_marker"; }\n}\n',
                     encoding="utf-8")
        os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
        extract2, meta2 = container.extract_container(self.root / "jadx", self.profile,
                                                      self.root / "cache")
        self.assertNotEqual(meta["sha256"], meta2["sha256"])
        methods = json.loads((extract2 / "jadx_methods.json").read_text())
        self.assertIn("secnd_marker", methods[0]["strings"])

    def test_extract_lock_stale_stolen(self):
        extract_dir = self.root / "cache" / "extract" / "abc"
        extract_dir.parent.mkdir(parents=True)
        lock = container._ExtractLock(extract_dir)
        lock.lock_path.write_text("99999")
        old = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 10
        os.utime(lock.lock_path, (old, old))
        with container._ExtractLock(extract_dir) as held:
            self.assertTrue(held.acquired)
        self.assertFalse(lock.lock_path.exists())


class Round3Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()

    def test_axml_duplicate_offsets_char_cap(self):
        import struct as _st
        # 20k offsets all pointing at one 10k-char UTF-16 string
        text = "A" * 10000
        pool = _st.pack("<H", len(text)) + text.encode("utf-16le") + b"\x00\x00"
        count = 20000
        hsize = 28
        strings_start = hsize + count * 4
        chunk_size = strings_start + len(pool)
        raw = _st.pack("<HHI", 0x0003, 8, 8 + chunk_size)
        raw += _st.pack("<HHI", 0x0001, hsize, chunk_size)
        raw += _st.pack("<IIII", count, 0, 0, strings_start)
        raw += b"\x00\x00\x00\x00" * count
        raw += pool
        strings = container.axml_strings(raw)
        self.assertEqual(len(strings), 1)               # deduped offset
        self.assertLessEqual(sum(len(x) for x in strings), container.MAX_AXML_CHARS)
        # room limit honored
        self.assertEqual(container.axml_strings(raw, max_strings=0), [])

    def test_plain_xml_single_quotes(self):
        plain = b"<manifest package='com.example.app' versionName='1.2'>"
        strings = container.axml_strings(plain)
        self.assertIn("com.example.app", strings)
        self.assertIn("1.2", strings)

    def test_lock_token_ownership(self):
        extract_dir = self.root / "cache" / "extract" / "tok"
        extract_dir.parent.mkdir(parents=True)
        a = container._ExtractLock(extract_dir)
        with a:
            self.assertTrue(a.acquired)
            # Simulate steal: another holder replaces the lock file.
            a.lock_path.write_text("4242:thieftoken")
        # A's exit must not unlink the thief's lock.
        self.assertTrue(a.lock_path.exists())
        self.assertEqual(a.lock_path.read_text(), "4242:thieftoken")

    def test_lock_live_pid_not_stolen(self):
        extract_dir = self.root / "cache" / "extract" / "live"
        extract_dir.parent.mkdir(parents=True)
        lock_path = Path(str(extract_dir) + ".lock")
        lock_path.write_text(f"{os.getpid()}:sometoken")
        old = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 10
        os.utime(lock_path, (old, old))
        # Holder pid is alive (us): a contender must not steal; it proceeds
        # unlocked only after deadline, so just check steal predicate path
        # via a short-deadline monkeypatch-free check of _pid_alive.
        self.assertTrue(container._pid_alive(os.getpid()))
        self.assertFalse(container._pid_alive(99999999))

    def test_legacy_cache_and_extra_dex_rebuild(self):
        profile = {"keywords": ["ad"], "locations": {}}
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        extract, meta = container.extract_container(apk, profile, self.root / "cache")
        # Legacy meta without dex_info + garbage dex -> rebuild, not trust.
        legacy = dict(meta); legacy.pop("dex_info", None)
        (extract / "meta.json").write_text(json.dumps(legacy))
        (extract / "classes.dex").write_bytes(b"GARBAGE!")
        extract2, meta2 = container.extract_container(apk, profile, self.root / "cache")
        self.assertNotEqual((extract2 / "classes.dex").read_bytes(), b"GARBAGE!")
        self.assertTrue(meta2.get("dex_info"))
        # Extra planted dex -> rebuild removes it.
        (extract2 / "classes99.dex").write_bytes(build_dex())
        extract3, _ = container.extract_container(apk, profile, self.root / "cache")
        self.assertFalse((extract3 / "classes99.dex").exists())

    def test_location_hits_capped_during_accumulation(self):
        acc = {"location_hits": {"manifest": [], "resources": [], "assets": [], "native": []}}
        for _ in range(50):
            container._add_hits(acc, "manifest", ["admob"] * 200)
        self.assertLessEqual(len(acc["location_hits"]["manifest"]),
                             container.MAX_LOCATION_HITS)

    def test_package_version_linear_first(self):
        strings = [f"com.example.app{i}" for i in range(20000)]
        pkg, _ver = container._package_version(strings, {})
        self.assertEqual(pkg, "com.example.app0")

    def test_partial_settings_merge_over_current(self):
        store = Store(self.root)
        store.save_settings({"mode": "emulator", "depth": 5,
                             "emulator": {"serial": "ABC123"}})
        out = store.save_settings({"depth": 2})
        self.assertEqual(out["depth"], 2)
        self.assertEqual(out["mode"], "emulator")
        self.assertEqual(out["emulator"]["serial"], "ABC123")

    def test_schema_invalid_settings_bak_and_warning_clear(self):
        store = Store(self.root)
        store.settings_path.write_text(json.dumps({"depth": 99}))
        store.load_settings()
        self.assertTrue(any("settings.json" in w for w in store.warnings))
        store.save_settings({"depth": 3})
        bak = store.settings_path.with_name("settings.json.bak")
        self.assertTrue(bak.exists())
        self.assertIn("99", bak.read_text())
        self.assertFalse(any("corrupt or invalid" in w and "settings.json" in w
                             for w in store.warnings))

    def test_ensure_defaults_rejects_corrupt_snapshot(self):
        shutil.rmtree(self.root / "profiles" / "defaults")
        (self.root / "profiles" / "ads.json").write_text("{corrupt")
        store = Store(self.root)
        store.ensure_defaults()
        self.assertFalse((self.root / "profiles" / "defaults" / "ads.json").exists())
        self.assertTrue((self.root / "profiles" / "defaults" / "telemetry.json").exists())

    def test_stripped_keys_reported(self):
        from hookfinder.profiles import stripped_settings_keys, stripped_profile_keys
        self.assertEqual(stripped_settings_keys(
            {"depth": 2, "bogus": 1, "weights": {"known_hook": 1, "nope": 2},
             "emulator": {"serial": "x", "zzz": 1}}),
            ["bogus", "emulator.zzz", "weights.nope"])
        self.assertEqual(stripped_profile_keys({"id": "ads", "extra": 1}), ["extra"])

    def test_upload_kept_for_rescan_and_orphan_sweep(self):
        app = App(self.root)
        dest = self.root / "cache" / "uploads" / "u1-app.apk"
        dest.write_bytes(b"1234")
        app.uploads["u1"] = str(dest)
        app.uploads_in_use.add("u1")
        # Simulate run_job finally: release in-use only, file stays.
        with app.lock:
            app.uploads_in_use.discard("u1")
        self.assertTrue(dest.exists())
        self.assertIn("u1", app.uploads)
        # Orphan sweep: old file removed, fresh kept.
        old = self.root / "cache" / "uploads" / "orphan.apk"
        old.write_bytes(b"x")
        past = time.time() - 25 * 3600
        os.utime(old, (past, past))
        App(self.root)
        self.assertFalse(old.exists())
        self.assertTrue(dest.exists())

    def test_evidence_shape_validation(self):
        from hookfinder.server import _valid_evidence
        self.assertFalse(_valid_evidence({"candidates": "x"}))
        self.assertFalse(_valid_evidence({"candidates": [1]}))
        self.assertTrue(_valid_evidence({"candidates": [], "rejected": []}))
        self.assertTrue(_valid_evidence({"candidates": [{"id": "a"}]}))


class Round3ServerTest(HardeningServerTest):
    # Reuses req(); own app/server via setUpClass of parent? Parent class
    # attrs are per-class, so this subclass gets a fresh server/root.
    def test_export_selection_matching_nothing_400(self):
        result = {"category": "ads", "app": {"package": "com.x"},
                  "candidates": [{"id": "c1", "class": "Lcom/x/A;", "name": "show",
                                  "return": "V", "params": [], "action": "return-early",
                                  "strings": [], "flip_index": 1, "local_registers": 1}],
                  "rejected": []}
        for path in ("/api/export/patch", "/api/export/report", "/api/export/json"):
            code, body = self.req(path, {"result": result, "selected": ["nope"]})
            self.assertEqual(code, 400, path)
            self.assertIn(b"match no", body)

    def test_snapshot_category_mismatch_falls_back(self):
        telemetry = self.app.store.load_profile("telemetry")
        result = {"category": "ads", "app": {"package": "com.x"},
                  "profile_snapshot": telemetry,
                  "candidates": [{"id": "c1", "class": "Lcom/x/A;", "name": "show",
                                  "return": "V", "params": [], "action": "return-early",
                                  "strings": [], "flip_index": 1, "local_registers": 1}],
                  "rejected": []}
        code, body = self.req("/api/export/report", {"result": result, "selected": ["c1"]})
        self.assertEqual(code, 200)
        self.assertNotIn(b"Remove telemetry", body)

    def test_save_responses_surface_stripped_keys(self):
        code, body = self.req("/api/settings",
                              {"settings": {"depth": 2, "bogus_key": 1}})
        self.assertEqual(code, 200)
        self.assertIn("bogus_key", json.loads(body)["stripped_keys"])
        profile = self.app.store.load_profile("ads")
        profile["mystery"] = 1
        code, body = self.req("/api/profile/ads", {"profile": profile})
        self.assertEqual(code, 200)
        self.assertIn("mystery", json.loads(body)["stripped_keys"])

    def test_upload_rescan_same_id(self):
        code, body = self.req("/api/upload?filename=app.apk", raw=b"notazip!",
                              ctype="application/octet-stream")
        self.assertEqual(code, 200)
        uid = json.loads(body)["upload_id"]
        for _ in range(2):
            code, body = self.req("/api/scan", {"upload_id": uid,
                                                "category": "ads", "mode": "results"})
            self.assertEqual(code, 200, body)   # second scan: not "unknown upload"
            job_id = json.loads(body)["job_id"]
            for _ in range(100):
                code, body = self.req(f"/api/job/{job_id}")
                if json.loads(body)["status"] != "running":
                    break
                time.sleep(0.05)

class Round4Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()

    def test_plain_xml_honors_max_strings_and_char_cap(self):
        plain = ("<manifest package='com.example.app'>" +
                 "".join(f"<a x='v{i}'/>" for i in range(5000)) + "</manifest>").encode()
        self.assertEqual(container.axml_strings(plain, max_strings=0), [])
        self.assertLessEqual(len(container.axml_strings(plain, max_strings=5)), 5)
        big = ("<manifest>" + "".join(
            f"<a x='{'A'*300}{i}'/>" for i in range(20000)) + "</manifest>").encode()
        strings = container.axml_strings(big)
        self.assertLessEqual(sum(len(x) for x in strings), container.MAX_AXML_CHARS)

    def test_jadx_cache_rejects_planted_dex_and_vice_versa(self):
        src = self.root / "jadx" / "com" / "example"
        src.mkdir(parents=True)
        (src / "Ads.java").write_text(
            'package com.example;\npublic class Ads {\n'
            ' public void showAd() { String x = "marker_one"; }\n}\n')
        profile = {"keywords": ["ad"], "locations": {}}
        extract, meta = container.extract_container(self.root / "jadx", profile,
                                                    self.root / "cache")
        (extract / "classes.dex").write_bytes(build_dex())
        self.assertFalse(container._valid_cached_extract(extract, meta))
        extract2, _ = container.extract_container(self.root / "jadx", profile,
                                                  self.root / "cache")
        self.assertFalse((extract2 / "classes.dex").exists())
        # Dex extract with stray jadx_methods.json also rebuilds.
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        extract3, meta3 = container.extract_container(apk, profile, self.root / "cache")
        (extract3 / "jadx_methods.json").write_text("[]")
        self.assertFalse(container._valid_cached_extract(extract3, meta3))

    def test_dex_spot_hash_catches_same_size_same_mtime_poison(self):
        profile = {"keywords": ["ad"], "locations": {}}
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        extract, meta = container.extract_container(apk, profile, self.root / "cache")
        self.assertTrue(meta["dex_info"][0].get("spot_sha256"))
        dex = extract / "classes.dex"
        st = dex.stat()
        dex.write_bytes(b"G" * st.st_size)
        os.utime(dex, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertFalse(container._valid_cached_extract(extract, meta))
        extract2, _ = container.extract_container(apk, profile, self.root / "cache")
        self.assertNotEqual((extract2 / "classes.dex").read_bytes()[:1], b"G")

    def test_lock_heartbeat_survives_corrupt_token(self):
        extract_dir = self.root / "cache" / "extract" / "beat"
        extract_dir.parent.mkdir(parents=True)
        lock = container._ExtractLock(extract_dir)
        with lock:
            lock.lock_path.write_bytes(b"\xff\xfe binary")
            waits = iter([False, True])         # one beat, then stop
            lock._stop.wait = lambda t: next(waits)
            lock._beat()                        # must not raise
        # Corrupt lock file left alone by exit (token mismatch).
        self.assertTrue(lock.lock_path.exists())

    def test_warnings_clear_backup_and_on_successful_load(self):
        store = Store(self.root)
        store.settings_path.write_text(json.dumps({"depth": 99}))
        store.load_settings()
        store.save_settings({"depth": 3})
        self.assertFalse(any("settings.json" in w for w in store.warnings),
                         store.warnings)
        # Hand-fix a corrupt profile: successful load clears its warning.
        (self.root / "profiles" / "ads.json").write_text("{corrupt")
        store.load_profile("ads")
        self.assertTrue(any("ads.json" in w for w in store.warnings))
        good = json.loads((self.root / "profiles" / "defaults" / "ads.json").read_text())
        (self.root / "profiles" / "ads.json").write_text(json.dumps(good))
        store.load_profile("ads")
        self.assertFalse(any("ads.json" in w for w in store.warnings),
                         store.warnings)

    def test_nested_profile_keys_stripped_and_reported(self):
        from hookfinder.profiles import stripped_profile_keys
        profile = Store(self.root).load_profile("ads")
        profile["known_hooks"][0]["bogus_hook_key"] = 1
        profile["sinks"].append({"name_in": ["showAd"], "bogus_sink_key": 2})
        stripped = stripped_profile_keys(profile)
        self.assertIn("known_hooks[0].bogus_hook_key", stripped)
        self.assertTrue(any(x.endswith(".bogus_sink_key") for x in stripped))
        clean = validate_profile(profile)
        self.assertNotIn("bogus_hook_key", clean["known_hooks"][0])
        self.assertTrue(all("bogus_sink_key" not in x for x in clean["sinks"]))

    def test_upload_registry_protects_other_process_upload(self):
        app1 = App(self.root)
        dest = self.root / "cache" / "uploads" / "old1-app.apk"
        dest.write_bytes(b"1234")
        app1.uploads["old1"] = str(dest)
        app1._write_upload_registry()
        past = time.time() - 25 * 3600
        os.utime(dest, (past, past))
        App(self.root)                      # startup sweep, fresh registry
        self.assertTrue(dest.exists())
        # Dead process: registry heartbeat stale -> sweep removes upload.
        for reg in (self.root / "cache" / "uploads").glob(".registry-*.json"):
            os.utime(reg, (past, past))
        App(self.root)
        self.assertFalse(dest.exists())

    def test_evidence_scoring_failure_no_rescan_loop(self):
        from hookfinder import server as server_mod
        app = App(self.root)
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        scans = {"n": 0}
        orig_scan = server_mod.scanner_py.scan_with_core_or_fallback
        orig_score = server_mod.scoring.apply_scoring
        def fake_scan(*a, **k):
            scans["n"] += 1
            return {"candidates": [], "rejected": [], "app": {}, "funnel": {}}
        def bad_score(*a, **k):
            raise ValueError("scoring rejects")
        server_mod.scanner_py.scan_with_core_or_fallback = fake_scan
        server_mod.scoring.apply_scoring = bad_score
        try:
            for _ in range(3):
                with self.assertRaises(ValueError):
                    app.scan(str(apk), "ads", "results", lambda *a: None)
        finally:
            server_mod.scanner_py.scan_with_core_or_fallback = orig_scan
            server_mod.scoring.apply_scoring = orig_score
        # Fresh scan once; cache never written (scoring never succeeded),
        # so each attempt scans fresh evidence -- but crucially no
        # cached-evidence delete+rescan double-scan per attempt.
        self.assertEqual(scans["n"], 3)
        self.assertEqual(list((self.root / "cache").glob("evidence-*.json")), [])
        # Now seed a valid cache, scoring still rejects: one rescan to
        # verify, then remembered key -> fail fast without rescanning.
        scans["n"] = 0
        def good_score(ev, profile, settings):
            return {"candidates": [], "rejected": [], "app": {}, "funnel": {}}
        server_mod.scanner_py.scan_with_core_or_fallback = fake_scan
        server_mod.scoring.apply_scoring = good_score
        try:
            app.scan(str(apk), "ads", "results", lambda *a: None)
            self.assertEqual(len(list((self.root / "cache").glob("evidence-*.json"))), 1)
            server_mod.scoring.apply_scoring = bad_score
            scans["n"] = 0
            for _ in range(3):
                with self.assertRaises(ValueError):
                    app.scan(str(apk), "ads", "results", lambda *a: None)
        finally:
            server_mod.scanner_py.scan_with_core_or_fallback = orig_scan
            server_mod.scoring.apply_scoring = orig_score
        self.assertEqual(scans["n"], 1)     # verify-rescan once, then cached fail-fast


class Round5ServerTest(HardeningServerTest):
    def _raw_exchange(self, payload):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(payload)
            resp = b""
            try:
                while b"\r\n\r\n" not in resp:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk
                # read body per content-length if present
                head, _, body = resp.partition(b"\r\n\r\n")
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        need = int(line.split(b":")[1]) - len(body)
                        while need > 0:
                            chunk = s.recv(4096)
                            if not chunk: break
                            body += chunk; need -= len(chunk)
                resp = head + b"\r\n\r\n" + body
            except OSError:
                pass
            return resp

    def test_early_rejects_close_connection_no_keepalive_desync(self):
        cases = [
            # cross-origin POST with body
            (b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             b"Origin: https://evil.example\r\nContent-Type: application/json\r\n"
             b"Content-Length: 2\r\n\r\n{}", b"403"),
            # wrong content type
            (b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             b"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}", b"415"),
            # bad host with body
            (b"POST /api/settings HTTP/1.1\r\nHost: evil.example\r\n"
             b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", b"403"),
            # oversized JSON body declared, not sent in full
            (b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             b"Content-Type: application/json\r\n"
             b"Content-Length: 999999999\r\n\r\n{}", b"413"),
            # invalid content length
            (b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             b"Content-Type: application/json\r\nContent-Length: -5\r\n\r\n{}", b"400"),
        ]
        for payload, code in cases:
            resp = self._raw_exchange(payload)
            self.assertIn(code, resp.split(b"\r\n")[0], resp[:200])
            self.assertIn(b"connection: close", resp.lower(), resp[:300])
        # Server still healthy on a fresh connection afterwards.
        code, _ = self.req("/api/state")
        self.assertEqual(code, 200)

    def test_upload_too_large_closes_connection(self):
        resp = self._raw_exchange(
            b"POST /api/upload?filename=x.apk HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: 99999999999\r\n\r\n1234")
        self.assertIn(b"413", resp.split(b"\r\n")[0], resp[:200])
        self.assertIn(b"connection: close", resp.lower(), resp[:300])

    def test_lone_surrogate_profile_and_settings_rejected(self):
        profile = self.app.store.load_profile("ads")
        profile["label"] = "bad\ud800label"
        code, body = self.req("/api/profile/ads", {"profile": profile})
        self.assertEqual(code, 400, body)
        self.assertIn(b"surrogate", body)
        code, body = self.req("/api/settings",
                              {"settings": {"emulator": {"serial": "x\udfff"}}})
        self.assertEqual(code, 400, body)
        self.assertIn(b"surrogate", body)

class Round5ContainerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()

    def test_lock_deadline_honored_when_steal_unlink_fails(self):
        from unittest import mock
        extract_dir = self.root / "cache" / "extract" / "spin"
        extract_dir.parent.mkdir(parents=True)
        lock_path = Path(str(extract_dir) + ".lock")
        lock_path.write_text("99999999:deadtoken")
        old = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 10
        os.utime(lock_path, (old, old))
        real_unlink = Path.unlink
        def failing_unlink(self, missing_ok=False):
            if self.name.endswith(".lock"):
                raise PermissionError("cannot unlink lock")
            return real_unlink(self, missing_ok=missing_ok)
        # Steal is rename-verify-restore now, so the rename of the
        # lock must fail too for the steal to be impossible.
        real_rename = os.rename
        def failing_rename(src, dst):
            if str(src).endswith(".lock"):
                raise PermissionError("cannot rename lock")
            return real_rename(src, dst)
        start = time.time()
        with mock.patch.object(Path, "unlink", failing_unlink), \
                mock.patch.object(container.os, "rename", failing_rename):
            with container._ExtractLock(extract_dir, deadline_seconds=0.3) as held:
                self.assertFalse(held.acquired)   # proceeded unlocked
        self.assertLess(time.time() - start, 3)

    def test_lock_deadline_honored_when_lock_unreadable(self):
        extract_dir = self.root / "cache" / "extract" / "binlock"
        extract_dir.parent.mkdir(parents=True)
        lock_path = Path(str(extract_dir) + ".lock")
        lock_path.write_bytes(b"\xff\xfe binary token")
        start = time.time()
        with container._ExtractLock(extract_dir, deadline_seconds=0.3) as held:
            self.assertFalse(held.acquired)
        self.assertLess(time.time() - start, 3)

    def test_two_segment_package_name(self):
        pkg, ver = container._package_version(
            ["com.whatsapp", "2.24.1"], {})
        self.assertEqual((pkg, ver), ("com.whatsapp", "2.24.1"))
        # End to end: plain-XML manifest in an APK.
        apk = self.root / "wa.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
            zf.writestr("AndroidManifest.xml",
                        "<manifest package='com.whatsapp' "
                        "versionName='2.24.1' android:label='WhatsApp'>")
        _extract, meta = container.extract_container(
            apk, {"keywords": ["ad"], "locations": {"manifest": True}},
            self.root / "cache")
        self.assertEqual(meta["package"], "com.whatsapp")
        self.assertEqual(meta["version"], "2.24.1")

    def test_plain_xml_duplicate_does_not_stop_collection(self):
        plain = ("<manifest package='com.whatsapp' versionName='2.24.1' "
                 "android:label='WhatsApp'>").encode()
        strings = container.axml_strings(plain)
        self.assertIn("WhatsApp", strings)
        many = ("<manifest package='com.example.app'>" +
                "".join(f"<a x='dup'/><a x='v{i}'/>" for i in range(5000)) +
                "</manifest>").encode()
        strings = container.axml_strings(many, max_strings=5)
        self.assertEqual(len(strings), 5)

    def test_lone_surrogates_rejected_in_validation(self):
        profile = Store(self.root).load_profile("ads")
        profile["keywords"] = ["ad\ud800"]
        with self.assertRaises(ValueError):
            validate_profile(profile)
        profile = Store(self.root).load_profile("ads")
        profile["known_hooks"][0]["name"] = "show\udfff"
        with self.assertRaises(ValueError):
            validate_profile(profile)
        settings = copy.deepcopy(DEFAULT_SETTINGS)
        settings["emulator"]["adb_path"] = "C:\\adb\ud800.exe"
        with self.assertRaises(ValueError):
            validate_settings(settings)
        settings = copy.deepcopy(DEFAULT_SETTINGS)
        settings["bogus\ud800"] = 1
        with self.assertRaises(ValueError):
            validate_settings(settings)
        # Real emoji / paired surrogates are fine.
        profile = Store(self.root).load_profile("ads")
        profile["label"] = "Ads \U0001F600"
        self.assertEqual(validate_profile(profile)["label"], "Ads \U0001F600")

    def test_entries_and_warnings_capped_during_accumulation(self):
        acc = {"entries": [], "warnings": []}
        for i in range(container.MAX_ENTRIES + 500):
            container._add_entry(acc, f"f{i}.txt")
        for i in range(container.MAX_WARNINGS + 500):
            container._add_warning(acc, f"w{i}")
        self.assertEqual(len(acc["entries"]), container.MAX_ENTRIES)
        self.assertEqual(len(acc["warnings"]), container.MAX_WARNINGS)
        # Through a real zip scan: 6000 entries held, not 6000+.
        apk = self.root / "many.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
            for i in range(6000):
                zf.writestr(f"f{i}.txt", b"x")
        extract_dir = self.root / "extract-many"
        extract_dir.mkdir()
        acc = {"entries": [], "dexes": [], "dex_hashes": set(),
               "extract_dir": extract_dir, "manifest_strings": [],
               "total_bytes": 0, "entry_count": 0, "container_meta": {},
               "jadx_methods": [], "warnings": [], "temp_bytes": 0,
               "location_hits": {"manifest": [], "resources": [],
                                 "assets": [], "native": []}}
        with zipfile.ZipFile(apk) as zf:
            container._scan_zip(zf, "", ["ad"], {}, acc)
        self.assertLessEqual(len(acc["entries"]), container.MAX_ENTRIES)


class Round6Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def test_cumulative_manifest_chars_and_truncation(self):
        apk = self.root / "many-manifests.apk"
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("classes.dex", build_dex())
            for i in range(30):
                zf.writestr(f"split{i}/AndroidManifest.xml",
                            "<manifest package='com.example.app' a='" + "x" * 500_000 + "'/>")
        _extract, meta = container.extract_container(apk, self.profile, self.root / "cache")
        total = sum(len(x) for x in meta["manifest_strings"])
        self.assertLessEqual(total, container.MAX_MANIFEST_CHARS)
        self.assertTrue(all(len(x) <= container.MAX_MANIFEST_STRING_CHARS
                            for x in meta["manifest_strings"]))
    def test_fifo_rejected_not_hung(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        fifo = self.root / "pipe.apk"
        os.mkfifo(fifo)
        with self.assertRaises(container.ContainerError):
            container.extract_container(fifo, self.profile, self.root / "cache")
    def test_extract_cache_prune_lru_skips_locked_and_keep(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        dirs = []
        for i in range(6):
            d = root / f"d{i}"; d.mkdir(); (d / "classes.dex").write_bytes(b"x" * 100)
            os.utime(d, (1000 + i, 1000 + i)); dirs.append(d)
        lock = Path(str(dirs[0]) + ".lock"); lock.write_text("1:tok")
        removed = container.prune_extract_cache(cache, keep_dir=dirs[1],
                                                max_dirs=3, max_bytes=10**9)
        self.assertGreaterEqual(removed, 2)
        self.assertTrue(dirs[0].exists())   # locked
        self.assertTrue(dirs[1].exists())   # keep
        self.assertTrue(dirs[5].exists())   # newest
        self.assertFalse(dirs[2].exists())
    def test_package_uppercase_and_permission_deprioritized(self):
        self.assertEqual(container._package_version(["Com.Example.App", "1.2.3"], {}),
                         ("Com.Example.App", "1.2.3"))
        pkg, _ = container._package_version(
            ["com.example.permission", "com.real.app", "com.real.app.Main", "1.0"], {})
        self.assertEqual(pkg, "com.real.app")
        pkg, _ = container._package_version(
            ["com.example.permission", "com.real.app", "1.0"], {})
        self.assertEqual(pkg, "com.real.app")
    def test_jadx_methods_strings_capped(self):
        jadx = self.root / "jadx"; jadx.mkdir()
        old_m, old_c = container.MAX_JADX_METHODS, container.MAX_JADX_STRING_CHARS
        container.MAX_JADX_METHODS = 50
        container.MAX_JADX_STRING_CHARS = 5000
        try:
            for f in range(5):
                lines = ["package com.example;\npublic class A%d {" % f]
                for i in range(40):
                    lines.append(f' public void m{i}() {{ String s = "' + "y" * 500 + '"; }')
                lines.append("}")
                (jadx / f"A{f}.java").write_text("\n".join(lines))
            extract, meta = container.extract_container(jadx, self.profile, self.root / "cache")
            methods = json.loads((extract / "jadx_methods.json").read_text())
            self.assertLessEqual(len(methods), 50)
            self.assertLessEqual(sum(len(x) for m in methods for x in m["strings"]), 5000)
            self.assertTrue(any("truncated" in w for w in meta["warnings"]))
        finally:
            container.MAX_JADX_METHODS, container.MAX_JADX_STRING_CHARS = old_m, old_c
    def test_profile_nested_caps_and_depth(self):
        p = copy.deepcopy(self.profile)
        p["known_hooks"] = [{"class": "Lcom/x/A;", "name": "show", "return": "V",
                             "params": ["I"] * 100000}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = copy.deepcopy(self.profile)
        p["sinks"] = [{"name_in": ["show"] * 100000}]
        with self.assertRaises(ValueError): validate_profile(p)
        p = copy.deepcopy(self.profile); p["keywords"] = ["x" * 1000000]
        with self.assertRaises(ValueError): validate_profile(p)
        deep = cur = {}
        for _ in range(2000):
            cur["a"] = {}; cur = cur["a"]
        with self.assertRaises(ValueError): validate_settings(deep)
        with self.assertRaises(ValueError): validate_profile({"id": "ads", "x": deep})
    def test_host_strict(self):
        for good in ("127.0.0.1", "127.0.0.1:8765", "localhost:8765", "[::1]:8765"):
            self.assertTrue(_host_ok(good), good)
        for bad in ("[::1]evil", "127.0.0.1:8765@evil", "127.0.0.1:99999",
                    "evil.example", "127.1", "127.0.0.1:"):
            self.assertFalse(_host_ok(bad), bad)
    def test_get_with_body_keepalive(self):
        app = App(self.root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Length: 7\r\n\r\n1234567"
                          b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Connection: close\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            self.assertEqual(resp.count(b"HTTP/1.1 200"), 2, resp[:500])
        finally:
            server.shutdown()


class Round7Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def test_package_detection_linear(self):
        strings = [f"com.example{i}.app" for i in range(10000)]
        strings += ["com.real.app"] + [f"com.real.app.Act{i}" for i in range(50)]
        strings += ["com.real.app/.MainActivity", "1.2.3"]
        start = time.time()
        pkg, ver = container._package_version(strings, {})
        elapsed = time.time() - start
        self.assertEqual((pkg, ver), ("com.real.app", "1.2.3"))
        # Quadratic scoring took ~37s at this size; linear is <0.1s.
        self.assertLess(elapsed, 5)
    def test_jadx_inner_fifo_and_devzero_skipped(self):
        jadx = self.root / "jadx"; jadx.mkdir()
        (jadx / "A.java").write_text(
            "package com.example;\npublic class A {\n"
            " public void showAd() { String s = \"admob\"; }\n}\n")
        made = []
        if hasattr(os, "mkfifo"):
            os.mkfifo(jadx / "B.java"); made.append("fifo")
        if Path("/dev/zero").exists():
            try:
                os.symlink("/dev/zero", jadx / "C.java"); made.append("devzero")
            except OSError:
                pass
        if not made:
            self.skipTest("no fifo/devzero available")
        extract, meta = container.extract_container(
            jadx, self.profile, self.root / "cache")
        methods = json.loads((extract / "jadx_methods.json").read_text())
        self.assertEqual([m["name"] for m in methods], ["showAd"])
        self.assertTrue(any("not regular" in w for w in meta["warnings"]),
                        meta["warnings"])
    def test_jadx_param_chars_capped(self):
        jadx = self.root / "jadx"; jadx.mkdir()
        old = container.MAX_JADX_PARAM_CHARS
        container.MAX_JADX_PARAM_CHARS = 5000
        try:
            lines = ["package com.example;\npublic class A {"]
            for i in range(20):
                lines.append(f" public void m{i}(com.example." + "X" * 1000 + " arg) { }")
            lines.append("}")
            (jadx / "A.java").write_text("\n".join(lines))
            extract, meta = container.extract_container(
                jadx, self.profile, self.root / "cache")
            methods = json.loads((extract / "jadx_methods.json").read_text())
            self.assertLessEqual(
                sum(len(p) for m in methods for p in m["params"]), 5000)
            self.assertTrue(any("param" in w and "truncated" in w
                                for w in meta["warnings"]), meta["warnings"])
        finally:
            container.MAX_JADX_PARAM_CHARS = old
    def test_prune_skips_fresh_in_use_marker(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        dirs = []
        for i in range(6):
            d = root / f"d{i}"; d.mkdir(); (d / "classes.dex").write_bytes(b"x" * 100)
            os.utime(d, (1000 + i, 1000 + i)); dirs.append(d)
        with container.extract_in_use(dirs[0]):
            markers = list(root.glob("d0.inuse-*"))
            self.assertEqual(len(markers), 1)
            removed = container.prune_extract_cache(
                cache, max_dirs=3, max_bytes=10**9)
            self.assertTrue(dirs[0].exists())   # in use: never pruned
            self.assertGreaterEqual(removed, 2)
        self.assertEqual(list(root.glob("d0.inuse-*")), [])  # marker cleaned
        # Stale marker (crashed holder) does not protect the dir.
        stale = Path(str(dirs[0]) + ".inuse-999-deadbeef")
        stale.write_text("999:tok")
        old = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        os.utime(stale, (old, old)); os.utime(dirs[0], (1000, 1000))
        container.prune_extract_cache(cache, max_dirs=1, max_bytes=10**9)
        self.assertFalse(dirs[0].exists())
        self.assertFalse(stale.exists())
    def test_app_scan_holds_in_use_marker(self):
        from hookfinder import server as server_mod
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        app = App(self.root)
        seen = {}
        real = server_mod.scanner_py.scan_with_core_or_fallback
        def fake_scan(extract_dir, profile, meta, root, **kw):
            seen["markers"] = list(
                Path(extract_dir).parent.glob(Path(extract_dir).name + ".inuse-*"))
            raise RuntimeError("stop after marker check")
        server_mod.scanner_py.scan_with_core_or_fallback = fake_scan
        try:
            with self.assertRaises(RuntimeError):
                app.scan(str(apk), "ads", "results", lambda *a: None)
        finally:
            server_mod.scanner_py.scan_with_core_or_fallback = real
        self.assertEqual(len(seen.get("markers", [])), 1)
        # Marker released when the scan ends, even on error.
        extract_root = self.root / "cache" / "extract"
        self.assertEqual(list(extract_root.glob("*.inuse-*")), [])
    def test_get_negative_content_length_closes(self):
        app = App(self.root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Length: -5\r\n\r\n1234567"
                          b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Connection: close\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            self.assertIn(b"HTTP/1.1 200", resp)
            self.assertIn(b"Connection: close", resp)
            self.assertNotIn(b"501", resp)
            self.assertEqual(resp.count(b"HTTP/1.1"), 1, resp[:500])
        finally:
            server.shutdown()


class Round8Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def test_keyword_matcher_fast(self):
        # Regex metacharacters in keywords are literal substrings.
        matcher = container._keyword_matcher(["a+b", "x.y", "AdMob"])
        self.assertTrue(matcher.matches("prefix A+B suffix"))
        self.assertFalse(matcher.matches("prefix aab suffix"))
        self.assertTrue(matcher.matches("see x.y here"))
        self.assertFalse(matcher.matches("see xzy here"))
        self.assertTrue(matcher.matches("ADMOB sdk"))
        self.assertFalse(container._keyword_matcher([]).matches("admob"))
        kws = [f"keyword{i}zz" for i in range(50)]
        matcher = container._keyword_matcher(kws)
        self.assertTrue(matcher.matches("xx KEYWORD49ZZ yy"))
        self.assertFalse(matcher.matches("xx keyword50zz yy"))
        # Timing: 5,000 keywords over asset-like data was 83s with
        # per-string any(k in low); Aho-Corasick is linear in the
        # candidate text, independent of keyword count.
        raw = (b"hello world this is a printable string 12345\n" * 100000)
        kws = [f"keyword{i}zz" for i in range(5000)]
        start = time.time()
        hits = container._strings_from_bytes(raw, kws, 100)
        elapsed = time.time() - start
        self.assertEqual(hits, [])
        self.assertLess(elapsed, 10)
        hits = container._strings_from_bytes(
            raw + b"\x00has KEYWORD4999ZZ inside\x00", kws, 100)
        self.assertEqual(hits, ["has KEYWORD4999ZZ inside"])
    def test_extract_held_marker_before_validation(self):
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
        extract, _meta = container.extract_container(
            apk, self.profile, self.root / "cache")
        # Simulate another process pruning with caps exceeded during
        # cache validation: the marker must already exist, so the
        # extract survives and the scan cannot silently see 0 dexes.
        real_valid = container._valid_cached_extract
        seen = {}
        def pruning_valid(extract_dir, meta):
            seen["markers"] = list(Path(extract_dir).parent.glob(
                Path(extract_dir).name + ".inuse-*"))
            container.prune_extract_cache(self.root / "cache",
                                          max_dirs=0, max_bytes=0)
            seen["survived"] = Path(extract_dir).exists()
            return real_valid(extract_dir, meta)
        container._valid_cached_extract = pruning_valid
        try:
            with container.extract_container_held(
                    apk, self.profile, self.root / "cache") as (held, meta):
                self.assertEqual(held, extract)
                self.assertEqual(meta["dex_count"], 1)
                self.assertTrue((held / "classes.dex").exists())
        finally:
            container._valid_cached_extract = real_valid
        self.assertEqual(len(seen.get("markers", [])), 1)
        self.assertTrue(seen.get("survived"))
        # Marker released after the held context.
        self.assertEqual(
            list((self.root / "cache" / "extract").glob("*.inuse-*")), [])
    def test_missing_dex_is_error_not_silent_zero(self):
        from hookfinder.server import _check_extract_present
        extract = self.root / "cache" / "extract" / "gone"
        extract.mkdir(parents=True)
        with self.assertRaises(RuntimeError):
            _check_extract_present(extract, {
                "dex_count": 1, "dex_files": ["classes.dex"]})
        with self.assertRaises(RuntimeError):
            _check_extract_present(extract, {"jadx": True})
        (extract / "classes.dex").write_bytes(b"dex")
        _check_extract_present(extract, {
            "dex_count": 1, "dex_files": ["classes.dex"]})
    def test_huge_digit_content_length(self):
        app = App(self.root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        huge = b"9" * 5000
        try:
            # GET: previously unhandled ValueError, empty response.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Length: " + huge + b"\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            self.assertIn(b"HTTP/1.1 200", resp)
            self.assertIn(b"Connection: close", resp)
            # POST: clean 400, no Python digit-limit text leaked.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Type: application/json\r\n"
                          b"Content-Length: " + huge + b"\r\n"
                          b"Connection: close\r\n\r\n{}")
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            self.assertIn(b"400", resp.split(b"\r\n")[0])
            self.assertIn(b"invalid Content-Length", resp)
            self.assertNotIn(b"digits", resp)
            # Leading zeros still parse as the small number they are.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Length: 0000000000007\r\n\r\n1234567"
                          b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Connection: close\r\n\r\n")
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            self.assertEqual(resp.count(b"HTTP/1.1 200"), 2, resp[:500])
        finally:
            server.shutdown()
    def test_package_long_dotted_strings_fast(self):
        long = ".".join(["a"] * 500)            # 999 chars, 500 segments
        strings = [long] * 2000
        strings += [".".join([f"s{i}"] + ["x"] * 499) for i in range(2000)]
        strings += ["com.real.app", "com.real.app.Main", "1.0"]
        start = time.time()
        pkg, ver = container._package_version(strings, {})
        elapsed = time.time() - start
        self.assertEqual((pkg, ver), ("com.real.app", "1.0"))
        # Was 4.8-5.1s for the duplicate shape alone.
        self.assertLess(elapsed, 2)
    def test_merge_profiles_set_dedupe_fast(self):
        def prof(pid, off):
            return {"id": pid, "label": pid,
                    "keywords": [f"kw{off + i}" for i in range(5000)],
                    "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
                    "excludes": [f"ex{off + i}" for i in range(2000)],
                    "locations": {}}
        start = time.time()
        merged = merge_profiles([prof("ads", 0), prof("telemetry", 2500),
                                 prof("update", 5000), prof("signin", 7500)])
        elapsed = time.time() - start
        # Was 3.39s with list-membership dedupe.
        self.assertLess(elapsed, 2)
        self.assertEqual(len(merged["keywords"]), 12500)
        self.assertEqual(len(merged["excludes"]), 8000)
        self.assertEqual(merged["keywords"][:3], ["kw0", "kw1", "kw2"])
        # Duplicates within one profile dedupe too, order preserved.
        dup = prof("ads", 0); dup["keywords"] = ["b", "a", "b", "c", "a"]
        other = prof("update", 0); other["keywords"] = ["a", "d"]
        merged = merge_profiles([dup, other])
        self.assertEqual(merged["keywords"], ["b", "a", "c", "d"])


class Round9Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def test_keyword_matcher_prefix_chain_linear(self):
        # Alternation regex: 500 prefix-chain keywords vs a 200k-char
        # string took 26s (each alternative matches a long prefix
        # then fails). Aho-Corasick is linear in the text.
        kws = ["a" * i + "b" for i in range(1, 501)]
        start = time.time()
        matcher = container._keyword_matcher(kws)
        self.assertFalse(matcher.matches_lower("a" * 200000))
        self.assertTrue(matcher.matches_lower("a" * 499 + "b"))
        self.assertLess(time.time() - start, 5)
        # Same shape through asset string extraction.
        start = time.time()
        hits = container._strings_from_bytes(b"a" * 200000, kws, 100)
        self.assertEqual(hits, [])
        self.assertLess(time.time() - start, 5)
        # Suffix outputs: a keyword that is a suffix of another still
        # matches (failure-link output propagation).
        m = container._keyword_matcher(["abcd", "bcd", "cd"])
        self.assertTrue(m.matches("xabcd"))
        self.assertTrue(m.matches("xbcd"))
        self.assertFalse(m.matches("xabce"))
    def test_profile_total_keyword_chars_capped(self):
        from hookfinder.profiles import MAX_PROFILE_LIST_CHARS
        p = copy.deepcopy(self.profile)
        p["keywords"] = ["x" * 1000] * 5000      # 5M chars at old caps
        with self.assertRaises(ValueError):
            validate_profile(p)
        p["keywords"] = ["k" * 20] * 5000        # exactly at the cap
        self.assertEqual(sum(len(k) for k in p["keywords"]),
                         MAX_PROFILE_LIST_CHARS)
        validate_profile(p)
        p = copy.deepcopy(self.profile)
        p["excludes"] = ["x" * 1000] * 5000
        with self.assertRaises(ValueError):
            validate_profile(p)
    def test_content_length_leading_zeros_and_unicode_digits(self):
        app = App(self.root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        def raw_req(payload):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(payload)
                resp = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            return resp
        try:
            # 5,001-digit header, value 7: int() digit limit counts
            # leading zeros; GET used to return an empty response.
            resp = raw_req(
                b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Length: " + b"0" * 5000 + b"7\r\n\r\n1234567"
                b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Connection: close\r\n\r\n")
            self.assertEqual(resp.count(b"HTTP/1.1 200"), 2, resp[:500])
            # POST with the same header parses as 7, no leaked error.
            resp = raw_req(
                b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + b"0" * 5000 + b"7\r\n"
                b"Connection: close\r\n\r\n{\"x\":1}")
            self.assertNotIn(b"digits", resp)
            self.assertNotIn(b"invalid Content-Length", resp)
            # Arabic-Indic digit 7 is not an ASCII Content-Length.
            resp = raw_req(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Content-Length: \u0667\r\n\r\n1234567".encode("utf-8"))
            self.assertIn(b"HTTP/1.1 200", resp)
            self.assertIn(b"Connection: close", resp)
            self.assertEqual(resp.count(b"HTTP/1.1"), 1, resp[:500])
        finally:
            server.shutdown()
    def test_manifest_json_package_ascii_and_revalidated(self):
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", build_dex())
            zf.writestr("manifest.json", json.dumps(
                {"package_name": "com.ex\u00e4mple", "version_name": "1.0"}))
        _extract, meta = container.extract_container(
            apk, self.profile, self.root / "cache")
        self.assertNotEqual(meta["package"], "com.ex\u00e4mple")
        # Re-validation in _package_version itself, whatever the source.
        pkg, _ = container._package_version(
            ["com.real.app", "com.real.app.Main", "1.0"],
            {"package_name": "com.ex\u00e4mple"})
        self.assertEqual(pkg, "com.real.app")
        pkg, _ = container._package_version(
            [], {"package_name": "com.real.app"})
        self.assertEqual(pkg, "com.real.app")
    def test_package_32_segments_prefix_credit(self):
        pkg32 = ".".join(["a"] * 32)
        pkg, _ = container._package_version(
            ["com.decoy.app", pkg32, pkg32 + ".MainActivity"], {})
        self.assertEqual(pkg, pkg32)
    def test_prune_marker_appearing_during_delete_restores(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        dirs = []
        for i in range(4):
            d = root / f"d{i}"; d.mkdir()
            (d / "classes.dex").write_bytes(b"x" * 100)
            os.utime(d, (1000 + i, 1000 + i)); dirs.append(d)
        # Marker appears after prune's freshness check, during the
        # rename-to-trash window: the extract must be restored, not
        # deleted under the scan that just claimed it.
        real_rename = os.rename
        claimed = {}
        def claiming_rename(src, dst):
            result = real_rename(src, dst)
            if Path(dst).name.startswith(".prune-") and "marker" not in claimed:
                marker = Path(str(src) + ".inuse-4242-deadbeef")
                marker.write_text("4242:tok")
                claimed["marker"] = marker
                claimed["dir"] = Path(src)
            return result
        container.os.rename = claiming_rename
        try:
            container.prune_extract_cache(cache, max_dirs=1, max_bytes=10**9)
        finally:
            container.os.rename = real_rename
        self.assertIn("dir", claimed)
        self.assertTrue(claimed["dir"].exists())
        self.assertTrue((claimed["dir"] / "classes.dex").exists())
        self.assertEqual(list(root.glob(".prune-*")), [])


class Round10Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def test_heartbeats_survive_transient_read_error(self):
        # One corrupt/unreadable beat must not kill either heartbeat:
        # the next beat still refreshes mtime, so the lock/marker
        # never goes stale under a >10min rebuild/scan.
        extract_dir = self.root / "cache" / "extract" / "beat"
        extract_dir.parent.mkdir(parents=True)
        for holder, path in (
                (container._ExtractLock(extract_dir), None),
                (container._ExtractInUse(extract_dir), None)):
            path = getattr(holder, "lock_path", None) or holder.marker_path
            path.write_bytes(b"\xff\xfe binary")    # beat 1: read error
            old = time.time() - 3600
            os.utime(path, (old, old))
            calls = {"n": 0}
            def wait(_t, holder=holder, path=path, calls=calls):
                calls["n"] += 1
                if calls["n"] == 2:
                    path.write_text(holder.token)   # readable again
                    os.utime(path, (old, old))
                    return False                    # beat 2 runs
                return calls["n"] > 2               # then stop
            holder._stop.wait = wait
            holder._beat()
            self.assertGreater(path.stat().st_mtime, old + 60,
                               f"{type(holder).__name__} heartbeat died")
    def test_prune_does_not_unlink_replaced_lock(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        dirs = []
        for i in range(3):
            d = root / f"d{i}"; d.mkdir()
            (d / "classes.dex").write_bytes(b"x" * 100)
            os.utime(d, (1000 + i, 1000 + i)); dirs.append(d)
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        lock0 = Path(str(dirs[0]) + ".lock")
        lock0.write_text("111:oldtoken"); os.utime(lock0, (stale, stale))
        lock1 = Path(str(dirs[1]) + ".lock")
        lock1.write_text("222:oldtoken"); os.utime(lock1, (stale, stale))
        # During the trash delete of d0, a scan steals its stale lock
        # and installs its own (backdated here so only the identity
        # check, not the freshness check, can save it).
        real_rmtree = shutil.rmtree
        replaced = {}
        def replacing_rmtree(path, *a, **k):
            if "done" not in replaced:
                replaced["done"] = True
                lock0.write_text("999:newholder")
                os.utime(lock0, (stale, stale))
            return real_rmtree(path, *a, **k)
        container.shutil.rmtree = replacing_rmtree
        try:
            container.prune_extract_cache(cache, max_dirs=1, max_bytes=10**9)
        finally:
            container.shutil.rmtree = real_rmtree
        self.assertFalse(dirs[0].exists())
        self.assertTrue(lock0.exists())             # new holder's lock kept
        self.assertEqual(lock0.read_text(), "999:newholder")
        # The unchanged stale lock beside d1 is still cleaned up.
        self.assertFalse(dirs[1].exists())
        self.assertFalse(lock1.exists())
    def test_merged_snapshot_scaled_caps(self):
        def prof(pid, off):
            return {"id": pid, "label": pid,
                    "keywords": [f"kw{off + i:017d}" for i in range(3000)],
                    "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
                    "excludes": [], "locations": {}}
        parts = [prof(pid, n * 3000) for n, pid in
                 enumerate(("ads", "telemetry", "update", "signin"))]
        for p in parts:
            validate_profile(p)                     # each valid alone
        merged = merge_profiles(parts)
        merged["id"] = "custom"; merged["label"] = "All categories"
        self.assertEqual(len(merged["keywords"]), 12000)
        with self.assertRaises(ValueError):
            validate_profile(merged)                # per-profile caps
        with self.assertRaises(ValueError):
            validate_profile(merged, merged_count=2)
        ok = validate_profile(merged, merged_count=4)
        self.assertEqual(len(ok["keywords"]), 12000)
        # Per-entry caps do not scale.
        bad = copy.deepcopy(merged); bad["keywords"][0] = "x" * 1001
        with self.assertRaises(ValueError):
            validate_profile(bad, merged_count=4)
    def test_export_uses_large_merged_snapshot_not_stored(self):
        from hookfinder import server as server_mod
        app = App(self.root)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        captured = {}
        real_report = server_mod.export_patch.report_html
        def fake_report(result, profile):
            captured["profile"] = profile
            return "<html>ok</html>"
        server_mod.export_patch.report_html = fake_report
        try:
            def prof(pid, off):
                return {"id": pid, "label": pid,
                        "keywords": [f"kw{off + i:017d}" for i in range(3000)],
                        "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
                        "excludes": [], "locations": {}}
            merged = merge_profiles([prof(pid, n * 3000) for n, pid in
                enumerate(("ads", "telemetry", "update", "signin"))])
            merged["id"] = "custom"; merged["label"] = "All categories"
            body = json.dumps({"result": {
                "category": "all", "candidates": [], "rejected": [],
                "app": {}, "profile_snapshot": merged}}).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/export/report", data=body,
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            server_mod.export_patch.report_html = real_report
            server.shutdown()
        # Snapshot (12,000 keywords) used, not the stored merged
        # profile (shipped keywords only).
        self.assertEqual(len(captured["profile"]["keywords"]), 12000)


class Round11Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()
    def test_merged_census_cap_includes_signin_sdk_prefixes(self):
        # Merged census = sum of census_only_classes (4x5000) plus
        # sign-in sdk_prefixes values (5000) = 25,000 > scaled cap
        # 20,000; snapshot validation must not discard it.
        parts = []
        for n, pid in enumerate(("ads", "telemetry", "update", "signin")):
            p = {"id": pid, "label": pid, "keywords": [],
                 "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
                 "excludes": [], "locations": {},
                 "census_only_classes":
                     [f"Lcom/p{n}c{i}/" for i in range(5000)]}
            if pid == "signin":
                p["sdk_prefixes"] = {f"s{i}": f"Lcom/sdk{i}/"
                                     for i in range(5000)}
            validate_profile(copy.deepcopy(p))      # each valid alone
            parts.append(p)
        merged = merge_profiles(parts)
        merged["id"] = "custom"; merged["label"] = "All categories"
        self.assertEqual(len(merged["census_only_classes"]), 25000)
        ok = validate_profile(copy.deepcopy(merged), merged_count=4)
        self.assertEqual(len(ok["census_only_classes"]), 25000)
        over = copy.deepcopy(merged)
        # Round 12: cap is list_cap + merged_count * MAX_PROFILE_LIST
        # = 40,000 (every merged profile may contribute sdk_prefixes).
        over["census_only_classes"] += \
            [f"Lcom/extra{i}/" for i in range(15001)]
        with self.assertRaises(ValueError):
            validate_profile(over, merged_count=4)
        # Unmerged cap unchanged.
        single = copy.deepcopy(parts[0])
        single["census_only_classes"].append("Lcom/extra/")
        with self.assertRaises(ValueError):
            validate_profile(single)
    def test_pid_alive_unknown_for_corrupt_holder(self):
        self.assertIsNone(container._pid_alive(None))
        self.assertIsNone(container._pid_alive(0))
        self.assertIsNone(container._pid_alive(-5))
        self.assertIsNone(container._pid_alive("garbage"))
        self.assertTrue(container._pid_alive(os.getpid()))
    def test_stale_corrupt_lock_is_stolen(self):
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        for i, content in enumerate(
                (b"", b"garbage", b"0:tok", b"-5:tok", b"\xff\xfe\x00")):
            with self.subTest(content=content):
                extract_dir = (self.root / "cache" / "extract" / f"c{i}")
                extract_dir.parent.mkdir(parents=True, exist_ok=True)
                lock_path = Path(str(extract_dir) + ".lock")
                lock_path.write_bytes(content)
                os.utime(lock_path, (stale, stale))
                with container._ExtractLock(extract_dir,
                                            deadline_seconds=5) as lock:
                    self.assertTrue(lock.acquired)
                    self.assertEqual(lock_path.read_text(), lock.token)
                self.assertFalse(lock_path.exists())
        # A fresh corrupt lock is not stolen (holder may be mid-write).
        extract_dir = self.root / "cache" / "extract" / "fresh"
        lock_path = Path(str(extract_dir) + ".lock")
        lock_path.write_bytes(b"")
        with container._ExtractLock(extract_dir, deadline_seconds=0) as lock:
            self.assertFalse(lock.acquired)
        self.assertTrue(lock_path.exists())
    def test_heartbeat_recreates_deleted_lock_and_marker(self):
        extract_dir = self.root / "cache" / "extract" / "beat2"
        extract_dir.parent.mkdir(parents=True)
        for holder in (container._ExtractLock(extract_dir),
                       container._ExtractInUse(extract_dir)):
            path = getattr(holder, "lock_path", None) or holder.marker_path
            path.write_text(holder.token)
            calls = {"n": 0}
            def wait(_t, path=path, calls=calls):
                calls["n"] += 1
                if calls["n"] == 1:
                    path.unlink()       # deleted under the holder
                    return False        # beat runs: must recreate
                return True
            holder._stop.wait = wait
            holder._beat()
            self.assertTrue(path.exists(),
                            f"{type(holder).__name__} not recreated")
            self.assertEqual(path.read_text(), holder.token)
            holder.acquired = True
            holder.__exit__()
            self.assertFalse(path.exists())
            # No resurrection after exit.
            holder._stop.wait = lambda _t: False
            holder._beat()
            self.assertFalse(path.exists())
    def test_unlink_verified_restores_replaced_file(self):
        path = self.root / "x.lock"
        path.write_text("111:old")
        identity = container._file_identity(path)
        path.unlink(); path.write_text("999:newholder")
        self.assertFalse(container._unlink_verified(path, identity))
        self.assertEqual(path.read_text(), "999:newholder")
        identity = container._file_identity(path)
        self.assertTrue(container._unlink_verified(path, identity))
        self.assertFalse(path.exists())
        self.assertEqual(list(self.root.glob(".unlink-*")), [])
    def test_prune_lock_replaced_in_final_window_survives(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        dirs = []
        for i in range(2):
            d = root / f"d{i}"; d.mkdir()
            (d / "classes.dex").write_bytes(b"x" * 100)
            os.utime(d, (1000 + i, 1000 + i)); dirs.append(d)
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        lock0 = Path(str(dirs[0]) + ".lock")
        lock0.write_text("111:oldtoken"); os.utime(lock0, (stale, stale))
        # Replacement lands after prune's identity capture, inside
        # the final check->unlink window itself.
        real = container._unlink_verified
        done = {}
        def racing(path, identity):
            if Path(path) == lock0 and "done" not in done:
                done["done"] = True
                lock0.write_text("999:newholder")
            return real(path, identity)
        container._unlink_verified = racing
        try:
            container.prune_extract_cache(cache, max_dirs=1,
                                          max_bytes=10**9)
        finally:
            container._unlink_verified = real
        self.assertFalse(dirs[0].exists())
        self.assertEqual(lock0.read_text(), "999:newholder")
    def test_stale_marker_heartbeating_in_window_survives(self):
        extract_dir = self.root / "cache" / "extract" / "m1"
        extract_dir.parent.mkdir(parents=True); extract_dir.mkdir()
        marker = Path(str(extract_dir) + ".inuse-111-abcdef12")
        marker.write_text("111:tok")
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        os.utime(marker, (stale, stale))
        real = container._unlink_verified
        def racing(path, identity):
            os.utime(marker, None)      # holder wakes and heartbeats
            return real(path, identity)
        container._unlink_verified = racing
        try:
            self.assertTrue(container._extract_in_use_fresh(extract_dir))
        finally:
            container._unlink_verified = real
        self.assertTrue(marker.exists())


class Round12Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()
    def test_merged_census_cap_all_profiles_census_hint(self):
        # merge_profiles appends sdk_prefixes for ANY profile with
        # action_hint "census", not just sign-in: 4 profiles at caps
        # merge to 40,000 census classes and must still validate.
        parts = []
        for n, pid in enumerate(("ads", "telemetry", "update", "signin")):
            p = {"id": pid, "label": pid, "keywords": [],
                 "sdk_prefixes": {f"s{i}": f"Lcom/p{n}sdk{i}/"
                                  for i in range(5000)},
                 "known_hooks": [], "sinks": [], "excludes": [],
                 "locations": {}, "action_hint": "census",
                 "census_only_classes":
                     [f"Lcom/p{n}c{i}/" for i in range(5000)]}
            validate_profile(copy.deepcopy(p))
            parts.append(p)
        merged = merge_profiles(parts)
        merged["id"] = "custom"; merged["label"] = "All categories"
        self.assertEqual(len(merged["census_only_classes"]), 40000)
        ok = validate_profile(copy.deepcopy(merged), merged_count=4)
        self.assertEqual(len(ok["census_only_classes"]), 40000)
        over = copy.deepcopy(merged)
        over["census_only_classes"].append("Lcom/extra/")
        with self.assertRaises(ValueError):
            validate_profile(over, merged_count=4)
    def test_unlink_restore_does_not_overwrite_third_holder(self):
        path = self.root / "x.lock"
        path.write_text("111:old")
        identity = container._file_identity(path)
        path.unlink(); path.write_text("222:holderB")
        real_link = os.link
        def racing_link(src, dst):
            # Third holder retakes the name inside the restore window.
            Path(dst).write_text("333:holderC")
            return real_link(src, dst)
        os.link = racing_link
        try:
            self.assertFalse(container._unlink_verified(path, identity))
        finally:
            os.link = real_link
        self.assertEqual(path.read_text(), "333:holderC")
        self.assertEqual(list(self.root.glob(".unlink-*")), [])
    def test_huge_corrupt_lock_identity_and_steal_capped(self):
        extract_dir = self.root / "cache" / "extract" / "huge"
        extract_dir.parent.mkdir(parents=True)
        lock_path = Path(str(extract_dir) + ".lock")
        with open(lock_path, "wb") as f:
            f.write(b"garbage:")
            f.truncate(50 * 1024 * 1024)   # sparse 50 MB corrupt lock
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        os.utime(lock_path, (stale, stale))
        identity = container._file_identity(lock_path)
        self.assertEqual(identity[2], 50 * 1024 * 1024)
        self.assertLessEqual(len(identity[3]),
                             container._IDENTITY_READ_CAP)
        lock = container._ExtractLock(extract_dir, deadline_seconds=5)
        self.assertIsNone(lock._holder_pid())
        start = time.time()
        with lock:
            self.assertTrue(lock.acquired)
            self.assertEqual(lock_path.read_text(), lock.token)
        self.assertLess(time.time() - start, 5)
        self.assertFalse(lock_path.exists())


class Round13Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def _fifo(self, path):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        path.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(path)
        return path
    def _stale(self, path):
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        os.utime(path, (stale, stale), follow_symlinks=False)
    def test_nonregular_stale_lock_and_marker_stealable(self):
        # FIFO/dir/dangling-symlink locks: identity must not hang or
        # return None (120s deadline stall + unlocked rebuild).
        extract_root = self.root / "cache" / "extract"
        extract_root.mkdir(parents=True)
        makers = [
            lambda p: self._fifo(p),
            lambda p: p.mkdir(),
            lambda p: p.symlink_to(self.root / "missing-target"),
            lambda p: p.symlink_to(self._fifo(self.root / "fifo-target")),
        ]
        for i, make in enumerate(makers):
            with self.subTest(i=i):
                extract_dir = extract_root / f"nr{i}"
                lock_path = Path(str(extract_dir) + ".lock")
                make(lock_path)
                self._stale(lock_path)
                identity = container._file_identity(lock_path)
                self.assertIsNotNone(identity)
                self.assertEqual(identity[3], b"")
                start = time.time()
                with container._ExtractLock(extract_dir,
                                            deadline_seconds=5) as lock:
                    self.assertTrue(lock.acquired)
                    self.assertEqual(lock_path.read_text(), lock.token)
                self.assertLess(time.time() - start, 5)
                self.assertFalse(os.path.lexists(lock_path))
        # FIFO marker: fresh reports fresh, stale is cleaned, no hang.
        extract_dir = extract_root / "m1"; extract_dir.mkdir()
        marker = self._fifo(Path(str(extract_dir) + ".inuse-111-abcdef12"))
        self.assertTrue(container._extract_in_use_fresh(extract_dir))
        self._stale(marker)
        self.assertFalse(container._extract_in_use_fresh(extract_dir))
        self.assertFalse(os.path.lexists(marker))
        # Directory marker likewise.
        marker.mkdir()
        self.assertTrue(container._extract_in_use_fresh(extract_dir))
        self._stale(marker)
        self.assertFalse(container._extract_in_use_fresh(extract_dir))
        self.assertFalse(os.path.lexists(marker))
    def test_cache_json_fifo_and_huge_rejected(self):
        # jadx_methods.json / dex FIFO + huge sparse jadx_methods.
        extract = self.root / "cache" / "extract" / "j1"
        extract.mkdir(parents=True)
        meta = {"jadx": True, "jadx_methods_sha256": "x" * 64}
        self._fifo(extract / "jadx_methods.json")
        self.assertFalse(container._valid_cached_extract(extract, meta))
        (extract / "jadx_methods.json").unlink()
        with open(extract / "jadx_methods.json", "wb") as f:
            f.truncate(container.MAX_JADX_METHODS_JSON_BYTES + 1)
        self.assertFalse(container._valid_cached_extract(extract, meta))
        # Size-0 FIFO dex matching meta size must not hang hashing.
        extract2 = self.root / "cache" / "extract" / "d1"
        extract2.mkdir(parents=True)
        self._fifo(extract2 / "classes.dex")
        meta2 = {"dex_info": [{"name": "classes.dex", "sha256": "x" * 64,
                               "size": 0, "spot_sha256": "y" * 64,
                               "mtime_ns": 0}]}
        self.assertFalse(container._valid_cached_extract(extract2, meta2))
        # FIFO meta.json: extract rebuilds instead of hanging.
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", build_dex())
        extract3, meta3 = container.extract_container(
            apk, self.profile, self.root / "cache")
        (extract3 / "meta.json").unlink()
        self._fifo(extract3 / "meta.json")
        extract4, meta4 = container.extract_container(
            apk, self.profile, self.root / "cache")
        self.assertEqual(meta4["dex_count"], 1)
        self.assertTrue((extract4 / "meta.json").is_file())
        self.assertFalse((extract4 / "meta.json").is_symlink())
    def test_fifo_registry_profile_settings_do_not_hang(self):
        uploads = self.root / "cache" / "uploads"
        reg = self._fifo(uploads / ".registry-999-deadbeef.json")
        app = App(self.root)        # startup sweep must not hang
        self.assertFalse(os.path.lexists(reg))
        store = Store(self.root)
        (self.root / "settings.json").unlink()
        self._fifo(self.root / "settings.json")
        self.assertEqual(store.load_settings()["depth"], 1)
        saved = store.save_settings({"depth": 2})
        self.assertEqual(saved["depth"], 2)
        self.assertTrue((self.root / "settings.json").is_file())
        ads = self.root / "profiles" / "ads.json"
        ads.unlink(); self._fifo(ads)
        self.assertEqual(store.load_profile("ads")["id"], "ads")
        store.save_profile(store.load_profile("ads"))
        self.assertTrue(ads.is_file() and not ads.is_symlink())
        # Huge sparse settings/profile rejected by cap, not read whole.
        with open(self.root / "settings.json", "wb") as f:
            f.truncate(5 * 1024**2)
        self.assertEqual(store.load_settings()["depth"], 1)
    def test_fifo_and_huge_evidence_cache_rescans(self):
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", build_dex())
        app = App(self.root)
        settings = app.store.load_settings()
        extract, meta = container.extract_container(
            apk, self.profile, self.root / "cache")
        progress = lambda *a: None
        result = app._scan_extracted(extract, meta, self.profile,
                                     settings, "ads", "results", progress)
        self.assertIn("candidates", result)
        evidence = list((self.root / "cache").glob("evidence-*.json"))
        self.assertEqual(len(evidence), 1)
        evidence[0].unlink(); self._fifo(evidence[0])
        result = app._scan_extracted(extract, meta, self.profile,
                                     settings, "ads", "results", progress)
        self.assertIn("candidates", result)
        self.assertTrue(evidence[0].is_file())
        with open(evidence[0], "wb") as f:
            f.truncate(129 * 1024**2)      # sparse, over read cap
        result = app._scan_extracted(extract, meta, self.profile,
                                     settings, "ads", "results", progress)
        self.assertIn("candidates", result)
        self.assertLess(evidence[0].stat().st_size, 129 * 1024**2)
    def test_symlinked_extract_prune_and_rebuild_leave_target(self):
        outside = self.root / "outside"; outside.mkdir()
        (outside / "meta.json").write_text('{"keep": true}')
        (outside / "classes.dex").write_bytes(b"keep")
        self._stale(outside)
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        link = root / "linkdir"; link.symlink_to(outside)
        self._stale(link)
        real = root / "real"; real.mkdir()
        (real / "classes.dex").write_bytes(b"x" * 10)
        removed = container.prune_extract_cache(cache, max_dirs=1,
                                                max_bytes=10**9)
        self.assertEqual(removed, 1)
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(real.exists())
        # Target untouched: contents and old mtime intact.
        self.assertEqual((outside / "classes.dex").read_bytes(), b"keep")
        self.assertLess(outside.stat().st_mtime,
                        time.time() - container.EXTRACT_LOCK_STALE_SECONDS)
        # Rebuild at a symlinked extract path replaces the link.
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", build_dex())
        extract, _ = container.extract_container(apk, self.profile, cache)
        shutil.rmtree(extract)
        extract.symlink_to(outside)
        extract2, meta = container.extract_container(apk, self.profile,
                                                    cache)
        self.assertFalse(extract2.is_symlink())
        self.assertEqual(meta["dex_count"], 1)
        self.assertEqual((outside / "meta.json").read_text(),
                         '{"keep": true}')
        self.assertEqual((outside / "classes.dex").read_bytes(), b"keep")
    def test_unlink_fallback_drops_instead_of_overwriting(self):
        path = self.root / "x.lock"
        path.write_text("111:old")
        identity = container._file_identity(path)
        path.unlink(); path.write_text("222:holderB")
        real_link = os.link
        def no_hardlinks(src, dst, **kw):
            Path(dst).write_text("333:holderC")   # third holder retakes
            raise PermissionError("no hardlinks")
        os.link = no_hardlinks
        try:
            self.assertFalse(container._unlink_verified(path, identity))
        finally:
            os.link = real_link
        self.assertEqual(path.read_text(), "333:holderC")
        self.assertEqual(list(self.root.glob(".unlink-*")), [])
    def test_jadx_files_early_stop_at_cap(self):
        src = self.root / "jadx"
        for i in range(30):
            d = src / f"pkg{i}"; d.mkdir(parents=True)
            (d / "A.java").write_text("class A {}")
        old = container.MAX_JADX_FILES
        container.MAX_JADX_FILES = 5
        try:
            files = container._jadx_files(src)
        finally:
            container.MAX_JADX_FILES = old
        self.assertEqual(len(files), 6)     # cap + 1 truncation signal
        self.assertEqual(files, sorted(files))

class Round14Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_root(self.tmp.name)
        self.profile = Store(self.root).load_profile("ads")
    def tearDown(self):
        self.tmp.cleanup()
    def _stale(self, path):
        stale = time.time() - container.EXTRACT_LOCK_STALE_SECONDS - 60
        os.utime(path, (stale, stale), follow_symlinks=False)
    def test_generated_cache_bounds(self):
        acc = {"entries": [], "warnings": []}
        container._add_entry(acc, "x" * 100_000)
        container._add_warning(acc, "y" * 100_000)
        self.assertEqual(len(acc["entries"][0]), container.MAX_ENTRY_NAME_CHARS)
        self.assertEqual(len(acc["warnings"][0]), container.MAX_WARNING_CHARS)
        meta = {"entries": ["e" * 300] * 100, "manifest_strings": ["m" * 300] * 100,
                "warnings": ["w" * 300] * 100,
                "location_hits": {"manifest": ["h" * 300] * 100},
                "dex_info": [{"name": "classes.dex", "sha256": "x" * 64}]}
        old = container.MAX_META_JSON_BYTES
        container.MAX_META_JSON_BYTES = 4096
        try:
            raw = container._bounded_meta_bytes(meta)
        finally:
            container.MAX_META_JSON_BYTES = old
        self.assertLessEqual(len(raw), 4096)
        self.assertEqual(len(meta["dex_info"]), 1)   # never trimmed
        methods = [{"class": "Lx;", "name": "m" * 500, "strings": ["s" * 500]}
                   for _ in range(100)]
        old = container.MAX_JADX_METHODS_JSON_BYTES
        container.MAX_JADX_METHODS_JSON_BYTES = 4096
        try:
            raw, kept = container._bounded_jadx_methods_bytes(methods)
        finally:
            container.MAX_JADX_METHODS_JSON_BYTES = old
        self.assertLessEqual(len(raw), 4096)
        self.assertLess(len(kept), len(methods))
    def test_jadx_identity_fields_bounded(self):
        src = self.root / "jadx"; src.mkdir()
        pkg = ".".join(["a" * 100] * 50)
        (src / "A.java").write_text(
            f"package {pkg};\npublic class A {{\n"
            f"public {'R' * 5000} {'m' * 5000}() {{ return null; }}\n}}\n")
        acc = {"entries": [], "warnings": []}
        container._jadx_folder(src, [], acc)
        self.assertEqual(len(acc["jadx_methods"]), 1)
        method = acc["jadx_methods"][0]
        for key in ("class", "file", "name", "return"):
            self.assertLessEqual(len(method[key]),
                                 container.MAX_JADX_IDENTITY_FIELD_CHARS)
    def test_dex_info_unique_and_count_cap(self):
        extract = self.root / "extract"; extract.mkdir()
        (extract / "classes.dex").write_bytes(b"dex")
        entry = {"name": "classes.dex", "sha256": "x" * 64, "size": 3}
        self.assertFalse(container._valid_cached_extract(
            extract, {"dex_info": [entry, dict(entry)]}))
        dup_hash = dict(entry, name="classes2.dex")
        (extract / "classes2.dex").write_bytes(b"dex")
        self.assertFalse(container._valid_cached_extract(
            extract, {"dex_info": [entry, dup_hash]}))
        old = container.MAX_DEX_COUNT
        container.MAX_DEX_COUNT = 1
        try:
            self.assertFalse(container._valid_cached_extract(
                extract, {"dex_info": [entry, dict(entry, name="classes2.dex",
                                                    sha256="y" * 64)]}))
        finally:
            container.MAX_DEX_COUNT = old
    def test_sink_and_hook_aggregate_caps(self):
        p = copy.deepcopy(self.profile)
        p["sinks"] = [{"name_in": ["n" * 100] * 3000} for _ in range(10)]
        with self.assertRaises(ValueError):
            validate_profile(p)          # total names/chars, not per-rule
        p = copy.deepcopy(self.profile)
        p["known_hooks"] = [{"class": "Lx;", "name": "m", "return": "V",
                             "params": ["L" + "a" * 100 + ";"] * 200}
                            for _ in range(200)]
        with self.assertRaises(ValueError):
            validate_profile(p)          # aggregate params/chars
        # Merged validation scales the aggregate caps.
        p["known_hooks"] = p["known_hooks"][:25]
        validate_profile(p, merged_count=4)
    def test_ensure_dir_and_nonempty_dir_file_paths(self):
        (self.root / "cache").write_text("blocker")
        (self.root / "output").write_text("blocker")
        app = App(self.root)             # must not brick on non-dirs
        self.assertTrue((self.root / "cache" / "uploads").is_dir())
        self.assertTrue((self.root / "output").is_dir())
        self.assertTrue(list(self.root.glob(".cache.blocked-*")))
        store = Store(self.root)
        settings = self.root / "settings.json"
        settings.unlink(); settings.mkdir()
        (settings / "keep.txt").write_text("keep")
        store.save_settings({"depth": 2})
        self.assertTrue(settings.is_file())
        blocked = list(self.root.glob(".settings.json.blocked-*"))
        self.assertEqual((blocked[0] / "keep.txt").read_text(), "keep")
        ads = self.root / "profiles" / "ads.json"
        ads.unlink(); ads.mkdir(); (ads / "keep.txt").write_text("keep")
        store.save_profile(store.load_profile("ads"))
        self.assertTrue(ads.is_file())
    def test_source_zip_opened_as_regular_file_object(self):
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", build_dex())
        seen = []
        real_zip = container.zipfile.ZipFile
        def capturing(file, *a, **k):
            seen.append(file)
            return real_zip(file, *a, **k)
        container.zipfile.ZipFile = capturing
        try:
            _, meta = container.extract_container(
                apk, self.profile, self.root / "cache")
        finally:
            container.zipfile.ZipFile = real_zip
        self.assertEqual(meta["dex_count"], 1)
        self.assertTrue(seen)
        self.assertTrue(all(hasattr(f, "read") and hasattr(f, "seek")
                            for f in seen))
    def test_prune_and_sweep_orphan_sidecar_dirs(self):
        cache = self.root / "cache"
        root = cache / "extract"; root.mkdir(parents=True)
        for name in ("gone.lock", "gone.inuse-111-abcdef12", ".unlink-111-abc"):
            d = root / name; d.mkdir(); (d / "x").write_text("x")
            self._stale(d)
        removed = container.prune_extract_cache(cache)
        self.assertEqual(removed, 3)
        self.assertEqual(list(root.iterdir()), [])
        # Fresh orphan sidecar counts toward the dir cap.
        keep = root / "keep"; keep.mkdir()
        (keep / "classes.dex").write_bytes(b"x")
        fresh = root / "gone.inuse-222-abcdef12"; fresh.mkdir()
        removed = container.prune_extract_cache(cache, max_dirs=1,
                                                max_bytes=10**9)
        self.assertEqual(removed, 1)     # keep pruned: fresh counts
        self.assertTrue(fresh.exists())
        # Upload sweep: old orphan dir + fresh registry dir removed.
        uploads = cache / "uploads"; uploads.mkdir(parents=True, exist_ok=True)
        old_dir = uploads / "orphan-dir"; old_dir.mkdir()
        (old_dir / "x").write_text("x")
        old = time.time() - server_mod.MAX_UPLOAD_AGE_SECONDS - 60
        os.utime(old_dir, (old, old))
        reg_dir = uploads / ".registry-999-deadbeef.json"; reg_dir.mkdir()
        App(self.root)
        self.assertFalse(os.path.lexists(old_dir))
        self.assertFalse(os.path.lexists(reg_dir))
    def test_jadx_hash_capped_reads_and_walk_visited_cap(self):
        src = self.root / "jadx"; src.mkdir()
        for i in range(20):
            (src / f"F{i}.java").write_text(
                "class F%d { String s = \"%s\"; }" % (i, "x" * 10000))
        files = container._jadx_files(src)
        read_bytes = [0]
        real_open = container._open_regular
        class Counting:
            def __init__(self, f): self.f = f
            def read(self, n=-1):
                data = self.f.read(n); read_bytes[0] += len(data); return data
            def seek(self, *a): return self.f.seek(*a)
            def fileno(self): return self.f.fileno()
            def __enter__(self): return self
            def __exit__(self, *a): return self.f.__exit__(*a)
        container._open_regular = lambda p: Counting(real_open(p))
        old = container.MAX_JADX_HASH_BYTES
        container.MAX_JADX_HASH_BYTES = 4096
        try:
            digest = container._jadx_manifest_hash(src, files)
        finally:
            container.MAX_JADX_HASH_BYTES = old
            container._open_regular = real_open
        self.assertTrue(digest.startswith("jadx-"))
        self.assertLessEqual(read_bytes[0], 4096)
        # Walk visited cap: many non-java entries stop collection.
        many = self.root / "many"; many.mkdir()
        for i in range(100):
            (many / f"f{i}.txt").write_text("x")
        (many / "A.java").write_text("class A {}")
        old = container.MAX_JADX_WALK_VISITED
        container.MAX_JADX_WALK_VISITED = 10
        try:
            collected = container._jadx_files(many)
        finally:
            container.MAX_JADX_WALK_VISITED = old
        self.assertTrue(collected.truncated)
    def test_evidence_over_cap_not_cached(self):
        apk = self.root / "app.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", build_dex())
        app = App(self.root)
        extract, meta = container.extract_container(
            apk, self.profile, self.root / "cache")
        old = server_mod.MAX_EVIDENCE_JSON_BYTES
        server_mod.MAX_EVIDENCE_JSON_BYTES = 10
        try:
            result = app._scan_extracted(
                extract, meta, self.profile, app.store.load_settings(),
                "ads", "results", lambda *a: None)
        finally:
            server_mod.MAX_EVIDENCE_JSON_BYTES = old
        self.assertIn("candidates", result)
        self.assertEqual(list((self.root / "cache").glob("evidence-*.json")), [])


if __name__ == "__main__":
    unittest.main()
