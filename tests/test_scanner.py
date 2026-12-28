import io, json, os, stat, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dexbuilder import build_dex
from hookfinder import container, scanner_py
from hookfinder.profiles import Store

class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profile = Store().load_profile("ads")
    def tearDown(self): self.tmp.cleanup()
    def _extract(self, files):
        d = self.root / "extract"; d.mkdir()
        for name, data in files.items(): (d / name).write_bytes(data)
        meta = {"package": "com.example", "version": "1.0", "sha256": "x",
                "manifest_strings": ["com.example.Main"], "location_hits": {}, "warnings": []}
        (d / "meta.json").write_text(json.dumps(meta))
        return d, meta
    def test_synthetic_dex_known_hook(self):
        d, meta = self._extract({"classes.dex": build_dex()})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        ids = [c["id"] for c in ev["candidates"]]
        self.assertTrue(any("InterstitialAd;->show" in i for i in ids), ids)
        show = [c for c in ev["candidates"] if "InterstitialAd;->show" in c["id"]][0]
        self.assertTrue(show["known_hook"]); self.assertTrue(show["reachable"])
        self.assertEqual(show["fingerprint_matches"], 1)
        self.assertIn("AdMob", ev["sdks_found"])
    def test_container_nested_xapk_and_zipslip(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("classes.dex", build_dex())
            z.writestr("../../evil.dex", build_dex())
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 100)
        outer = self.root / "app.xapk"
        with zipfile.ZipFile(outer, "w") as z:
            z.writestr("base.apk", inner.getvalue())
            z.writestr("manifest.json", json.dumps({"package_name": "com.example", "version_name": "2.0"}))
        extract_dir, meta = container.extract_container(outer, self.profile, self.root / "cache")
        self.assertEqual(meta["package"], "com.example")
        self.assertGreaterEqual(meta["dex_count"], 1)
        self.assertFalse((self.root / "evil.dex").exists())
        ev = scanner_py.scan_extract(extract_dir, self.profile, meta)
        self.assertTrue(ev["candidates"])
    def test_corrupt_container(self):
        bad = self.root / "bad.apk"; bad.write_bytes(b"not a zip")
        with self.assertRaises(container.ContainerError):
            container.extract_container(bad, self.profile, self.root / "cache")
    def test_jadx_folder(self):
        src = self.root / "jadx" / "sources" / "com" / "example"
        src.mkdir(parents=True)
        (src / "Ads.java").write_text(
            'package com.example;\npublic class Ads {\n'
            ' public void showAd() { String x = "ad_unit_id admob"; }\n}\n')
        extract_dir, meta = container.extract_container(self.root / "jadx", self.profile, self.root / "cache")
        ev = scanner_py.scan_extract(extract_dir, self.profile, meta)
        self.assertTrue(any("showAd" in c["id"] for c in ev["candidates"] + ev["rejected"]))

    @unittest.skipIf(os.name == "nt", "fake core is a POSIX shell script")
    def test_core_invoked_with_named_flags(self):
        d, meta = self._extract({"classes.dex": build_dex()})
        core_dir = self.root / "core"; core_dir.mkdir()
        fake = core_dir / "core"
        fake.write_text(
            "#!/bin/sh\n"
            'echo "$@" > "' + str(self.root / "argv.txt") + '"\n'
            'out=""; prev=""\n'
            'for a in "$@"; do if [ "$prev" = "--output" ]; then out="$a"; fi; prev="$a"; done\n'
            'printf \'{"schema":1,"engine":"rust-core","candidates":[]}\' > "$out"\n')
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        ev = scanner_py.scan_with_core_or_fallback(d, self.profile, meta, self.root)
        self.assertEqual(ev["engine"], "rust-core")
        argv = (self.root / "argv.txt").read_text()
        self.assertIn("--input-dir", argv); self.assertIn("--profile", argv)
        self.assertIn("--output", argv)

if __name__ == "__main__": unittest.main()
