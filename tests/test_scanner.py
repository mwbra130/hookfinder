import io, json, os, stat, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dexbuilder import build_dex
from hookfinder import container, scanner_py
from hookfinder.profiles import Store


def build_custom_dex(classes, extra_refs=(), extra_strings=()):
    """classes: [(class, super, [(name, access, code_units_or_None, ret, params, invoke_idx_map)])]
    Simplified: methods list built from classes; code units given raw with
    placeholder invoke indexes resolved by caller via method order."""
    import struct as _st
    def uleb(n):
        out = bytearray()
        while True:
            b = n & 0x7F; n >>= 7
            if n: out.append(b | 0x80)
            else: out.append(b); return bytes(out)
    classes = [(c[0], c[1], c[2], list(c[3]) if len(c) > 3 else [])
               for c in classes]
    methods = []  # (class, name, ret, params, access, code)
    for cls, sup, meths, _ifaces in classes:
        for name, access, code, ret, params in meths:
            methods.append((cls, name, ret, params, access, code))
    defined_count = len(methods)
    for cls, name, ret, params in extra_refs:
        methods.append((cls, name, ret, params, 0x1, None))
    strings = set(extra_strings)
    for cls, sup, meths, ifaces in classes:
        strings.add(cls); strings.add(sup); strings.update(ifaces)
        for name, access, code, ret, params in meths:
            strings.add(name); strings.add(ret); strings.update(params)
    for cls, name, ret, params in extra_refs:
        strings.add(cls); strings.add(name); strings.add(ret)
        strings.update(params)
    strings = sorted(strings)
    sidx = {x: i for i, x in enumerate(strings)}
    types = sorted({x for x in strings if x.startswith("L") or x in ("V", "Z", "I")})
    tidx = {t: i for i, t in enumerate(types)}
    protos = []
    for cls, name, ret, params, access, code in methods:
        if (ret, tuple(params)) not in protos:
            protos.append((ret, tuple(params)))
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    proto_ids_off = type_ids_off + 4 * len(types)
    method_ids_off = proto_ids_off + 12 * len(protos)
    class_defs_off = method_ids_off + 8 * len(methods)
    data_off = class_defs_off + 32 * len(classes)
    data = bytearray()
    def align4():
        while (data_off + len(data)) % 4: data.append(0)
    string_offsets = []
    for x in strings:
        string_offsets.append(data_off + len(data))
        data += uleb(len(x)) + x.encode() + b"\x00"
    align4()
    proto_param_offsets = []
    for ret, params in protos:
        if not params:
            proto_param_offsets.append(0)
        else:
            proto_param_offsets.append(data_off + len(data))
            data += _st.pack("<I", len(params))
            for q in params: data += _st.pack("<H", tidx[q])
            align4()
    code_offsets = {}
    for i, (cls, name, ret, params, access, code) in enumerate(methods):
        if code is None: continue
        align4()
        code_offsets[i] = data_off + len(data)
        data += _st.pack("<HHHHII", 2, 1, 1, 0, 0, len(code))
        for u in code: data += _st.pack("<H", u)
    interface_offsets = []
    for cls, sup, meths, ifaces in classes:
        if ifaces:
            align4()
            interface_offsets.append(data_off + len(data))
            data += _st.pack("<I", len(ifaces))
            for iface in ifaces: data += _st.pack("<H", tidx[iface])
            align4()
        else:
            interface_offsets.append(0)
    class_data_offsets = []
    midx_of = {}
    for i in range(defined_count):
        midx_of.setdefault(methods[i][0], []).append(i)
    for cls, sup, meths, _ifaces in classes:
        class_data_offsets.append(data_off + len(data))
        idxs = midx_of.get(cls, [])
        direct = [i for i in idxs if methods[i][4] & 0x8]
        virtual = [i for i in idxs if not methods[i][4] & 0x8]
        data += uleb(0) + uleb(0) + uleb(len(direct)) + uleb(len(virtual))
        for group in (direct, virtual):
            prev = 0
            for i in group:
                data += uleb(i - prev) + uleb(methods[i][4]) + uleb(code_offsets.get(i, 0))
                prev = i
    out = bytearray(b"dex\n035\x00" + b"\x00" * 24)
    out += _st.pack("<IIIIIIIIIIIIIIIIIIII", 0, header_size, 0x12345678, 0, 0, 0,
                    len(strings), string_ids_off, len(types), type_ids_off,
                    len(protos), proto_ids_off, 0, method_ids_off,
                    len(methods), method_ids_off, len(classes), class_defs_off, 0, 0)
    for off in string_offsets: out += _st.pack("<I", off)
    for t in types: out += _st.pack("<I", sidx[t])
    for ret, params in protos:
        out += _st.pack("<III", 0, tidx[ret],
                        proto_param_offsets[protos.index((ret, tuple(params)))])
    for cls, name, ret, params, access, code in methods:
        out += _st.pack("<HHI", tidx[cls], protos.index((ret, tuple(params))), sidx[name])
    for i, (cls, sup, meths, _ifaces) in enumerate(classes):
        out += _st.pack("<IIIIIIII", tidx[cls], 0x1, tidx[sup],
                        interface_offsets[i],
                        0xFFFFFFFF, 0, class_data_offsets[i], 0)
    assert len(out) == data_off, (len(out), data_off)
    out += data
    _st.pack_into("<I", out, 0x20, len(out))
    return bytes(out)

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
        self.assertIn("--rejected-cap", argv)

    def test_dispatch_final_no_expand_and_obfuscated_fp(self):
        # method order: 0 Main.onCreate, 1 Base.showAd(final), 2 Sub.showAd,
        # 3 dhk.show, 4 abc.show ; onCreate invokes Base.showAd + dhk.show
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x106E, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0x11, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Lcom/example/Base;",
             [("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/pangle/dhk;", "Ljava/lang/Object;",
             [("show", 0x1, [0x000E], "V", [])]),
            ("Lcom/x/abc;", "Ljava/lang/Object;",
             [("show", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ])
        d, meta = self._extract({"classes.dex": dex})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        sub = [c for i, c in rows.items() if "Sub;->showAd" in i]
        if sub:  # final callee: no dispatch edge, so Sub is not reachable
            self.assertFalse(sub[0]["reachable"], sub)
        dhk = [c for i, c in rows.items() if "dhk;->show" in i]
        self.assertTrue(dhk, list(rows))
        self.assertNotEqual(dhk[0]["fingerprint_matches"], 1, dhk)

    def test_fingerprint_exact_flags_and_cap2(self):
        # dhk.uef public vs oa.uef public+final, same anchor string:
        # exact flag matching makes both unique; subset matching
        # rejected the public one as ambiguous.
        def anchor_code(classes):
            strings = set()
            for cls, sup, meths in classes:
                strings.add(cls); strings.add(sup)
                for name, access, code, ret, params in meths:
                    strings.add(name); strings.add(ret); strings.update(params)
            idx = sorted(strings).index("showAd")
            return [0x001A, idx, 0x000E]  # const-string v0, "showAd"; return
        classes = [
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
            ("Lcom/pangle/dhk;", "Ljava/lang/Object;",
             [("uef", 0x1, None, "V", []),
              ("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/x/oa;", "Ljava/lang/Object;",
             [("uef", 0x11, None, "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ]
        code = anchor_code(classes)
        classes[1][2][0] = ("uef", 0x1, code, "V", [])
        classes[2][2][0] = ("uef", 0x11, code, "V", [])
        d, meta = self._extract({"classes.dex": build_custom_dex(classes)})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        dhk = [c for i, c in rows.items() if "dhk;->uef" in i]
        self.assertTrue(dhk, list(rows))
        self.assertEqual(dhk[0]["fingerprint_matches"], 1, dhk)
        self.assertNotIn("AMBIGUOUS_FINGERPRINT", dhk[0]["reject_reasons"])
        # Three identical-shape obfuscated methods sharing the anchor:
        # count caps at 2 ("2+"), never exact-counts the whole group.
        classes = [
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 2, 0x0000, 0x000E], "V", []),
              ("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/pangle/dhk;", "Ljava/lang/Object;",
             [("uef", 0x1, None, "V", [])]),
            ("Lcom/x/oa;", "Ljava/lang/Object;",
             [("uef", 0x1, None, "V", [])]),
            ("Lcom/x/abc;", "Ljava/lang/Object;",
             [("uef", 0x1, None, "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ]
        code = anchor_code(classes)
        for i in (1, 2, 3):
            classes[i][2][0] = ("uef", 0x1, code, "V", [])
        d2 = self.root / "extract2"; d2.mkdir()
        (d2 / "classes.dex").write_bytes(build_custom_dex(classes))
        ev = scanner_py.scan_extract(d2, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        dhk = [c for i, c in rows.items() if "dhk;->uef" in i]
        self.assertTrue(dhk, list(rows))
        self.assertEqual(dhk[0]["fingerprint_matches"], 2, dhk)

    def test_dispatch_truncated_only_past_cap(self):
        classes = [
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0x1, [0x000E], "V", [])]),
        ]
        for i in range(40):
            classes.append((f"Lcom/example/Sub{i:02d};", "Lcom/example/Base;",
                            [("showAd", 0x1, [0x000E], "V", [])]))
        classes.append(("Landroid/app/Activity;", "Ljava/lang/Object;", []))
        dex = build_custom_dex(classes)
        d, meta = self._extract({"classes.dex": dex})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        def row(part):
            hits = [c for i, c in rows.items() if part in i]
            self.assertTrue(hits, (part, list(rows)[:5]))
            return hits[0]
        # Stored overrides received edges: no truncation penalty.
        self.assertNotIn("DISPATCH_TRUNCATED", row("Sub00;->showAd")["evidence"])
        self.assertTrue(row("Sub00;->showAd")["reachable"])
        # Past-cap members + callee carry the evidence.
        self.assertIn("DISPATCH_TRUNCATED", row("Sub39;->showAd")["evidence"])
        self.assertIn("DISPATCH_TRUNCATED", row("Base;->showAd")["evidence"])

    def test_inherited_dispatch_resolves_ancestor(self):
        # Main.onCreate invoke-virtual Sub.showAd (ref idx 3, undefined in
        # Sub); only Base.showAd is defined. Base must be reachable.
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Lcom/example/Base;",
             [("dummy", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])])
        d, meta = self._extract({"classes.dex": dex})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        base = [c for i, c in rows.items() if "Base;->showAd" in i]
        self.assertTrue(base, list(rows))
        self.assertTrue(base[0]["reachable"], base)
        self.assertTrue(any("Main;->onCreate" in x for x in base[0]["callers"]))

    def test_private_static_packageprivate_not_overrides(self):
        for label, access, subcls in [
                ("private", 0x2, "Lcom/example/Sub;"),
                ("static", 0x9, "Lcom/example/Sub;"),
                ("package-private-cross", 0x0, "Lcom/other/Sub;")]:
            dex = build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
                ("Lcom/example/Base;", "Ljava/lang/Object;",
                 [("showAd", 0x1, [0x000E], "V", [])]),
                (subcls, "Lcom/example/Base;",
                 [("showAd", access, [0x000E], "V", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ])
            d = self.root / ("extract_" + label.replace("-", "_")); d.mkdir()
            (d / "classes.dex").write_bytes(dex)
            meta = {"package": "com.example", "version": "1.0",
                    "manifest_strings": ["com.example.Main"],
                    "location_hits": {}, "warnings": []}
            ev = scanner_py.scan_extract(d, self.profile, meta)
            rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
            sub = [c for i, c in rows.items() if "Sub;->showAd" in i]
            if sub:
                self.assertFalse(sub[0]["reachable"], (label, sub))

    def test_zero_flag_fingerprint_unconstrained(self):
        # dhk.uef access 0 vs oa.uef public, same anchor: export omits
        # accessFlags for zero flags, so simulation must count both.
        classes = [
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 2, 0x0000, 0x000E], "V", []),
              ("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/pangle/dhk;", "Ljava/lang/Object;",
             [("uef", 0x0, None, "V", [])]),
            ("Lcom/x/oa;", "Ljava/lang/Object;",
             [("uef", 0x1, None, "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ]
        strings = set()
        for cls, sup, meths in classes:
            strings.add(cls); strings.add(sup)
            for name, access, code, ret, params in meths:
                strings.add(name); strings.add(ret); strings.update(params)
        idx = sorted(strings).index("showAd")
        code = [0x001A, idx, 0x000E]
        classes[1][2][0] = ("uef", 0x0, code, "V", [])
        classes[2][2][0] = ("uef", 0x1, code, "V", [])
        d, meta = self._extract({"classes.dex": build_custom_dex(classes)})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        rows = {c["id"]: c for c in ev["candidates"] + ev["rejected"]}
        dhk = [c for i, c in rows.items() if "dhk;->uef" in i]
        self.assertTrue(dhk, list(rows))
        self.assertEqual(dhk[0]["fingerprint_matches"], 2, dhk)

    def test_malformed_refs_ignored_not_dex_skip(self):
        # onCreate: invoke idx 999 (bad), const-string idx 999 (bad),
        # then invoke InterstitialAd.show idx1. Dex must still scan.
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1,
               [0x106E, 999, 0x0000, 0x001A, 999, 0x106E, 1, 0x0000, 0x000E],
               "V", [])]),
            ("Lcom/google/android/gms/ads/interstitial/InterstitialAd;",
             "Ljava/lang/Object;", [("show", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ])
        d, meta = self._extract({"classes.dex": dex})
        ev = scanner_py.scan_extract(d, self.profile, meta)
        self.assertTrue(any("malformed reference" in w
                            for w in ev["warnings"]), ev["warnings"])
        self.assertTrue(any("InterstitialAd;->show" in c["id"]
                            for c in ev["candidates"]), ev["candidates"])

    def _rows(self, dex):
        self._rows_n = getattr(self, "_rows_n", 0) + 1
        d = self.root / f"extract{self._rows_n}"; d.mkdir()
        (d / "classes.dex").write_bytes(dex)
        meta = {"package": "com.example", "version": "1.0", "sha256": "x",
                "manifest_strings": ["com.example.Main"],
                "location_hits": {}, "warnings": []}
        (d / "meta.json").write_text(json.dumps(meta))
        ev = scanner_py.scan_extract(d, self.profile, meta)
        return ev, {c["id"]: c for c in ev["candidates"] + ev["rejected"]}

    def test_inherited_static_dispatch(self):
        # invoke-static Sub.showAd, only Base.showAd (public static) defined
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x1071, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0x9, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Lcom/example/Base;",
             [("dummy", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])])
        ev, rows = self._rows(dex)
        base = rows["Lcom/example/Base;->showAd()V"]
        self.assertTrue(base["reachable"], base)
        self.assertTrue(any("Main;->onCreate" in c for c in base["callers"]))
        self.assertIn(base["id"], [c["id"] for c in ev["candidates"]])

    def test_static_not_inherited_from_interface_or_private(self):
        # Interface statics are not inherited.
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x1071, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Iface;", "Ljava/lang/Object;",
             [("showAd", 0x9, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Ljava/lang/Object;",
             [("dummy", 0x1, [0x000E], "V", [])],
             ["Lcom/example/Iface;"]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])])
        _ev, rows = self._rows(dex)
        self.assertFalse(rows["Lcom/example/Iface;->showAd()V"]["reachable"])
        # Private static in superclass is not inherited either.
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x1071, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0xA, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Lcom/example/Base;",
             [("dummy", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])])
        _ev, rows = self._rows(dex)
        self.assertFalse(rows["Lcom/example/Base;->showAd()V"]["reachable"])

    def test_package_private_callee_override_same_package_only(self):
        def dex_for(sub_class):
            return build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
                ("Lcom/a/Base;", "Ljava/lang/Object;",
                 [("showAd", 0x0, [0x000E], "V", [])]),
                (sub_class, "Lcom/a/Base;",
                 [("showAd", 0x1, [0x000E], "V", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ])
        _ev, rows = self._rows(dex_for("Lcom/b/Sub;"))
        self.assertFalse(rows["Lcom/b/Sub;->showAd()V"]["reachable"], rows)
        _ev, rows = self._rows(dex_for("Lcom/a/Sub;"))
        self.assertTrue(rows["Lcom/a/Sub;->showAd()V"]["reachable"], rows)

    def test_never_gate_candidate(self):
        dex = build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1,
               [0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E], "V", [])]),
            ("Lcom/example/Ads;", "Ljava/lang/Object;",
             [("neverShowAd", 0x1, [0x1200 | 0x12, 0x000F], "Z", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ])
        ev, rows = self._rows(dex)
        row = rows["Lcom/example/Ads;->neverShowAd()Z"]
        self.assertIn("BOOLEAN_GATE", row["evidence"], row)
        self.assertIn(row["id"], [c["id"] for c in ev["candidates"]])

    def test_scan_units_overwrite_and_switch(self):
        # move-result v0; instance-of v0, v1, type; if-eqz v0 -> overwrite
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x1020, 0x0001, 0x0038, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # const-method-handle v0 / const-method-type v0 overwrite
        for op in (0xFE, 0xFF):
            _i, _s, _f, d = scanner_py.scan_units(
                [0x0071, 2, 0x0000, 0x000A, op, 0x0001, 0x0038, 0x0003, 0x000E])
            self.assertFalse(d[0]["result_branched"], hex(op))
        # packed-switch / sparse-switch on result register -> branched
        for op in (0x2B, 0x2C):
            _i, _s, _f, d = scanner_py.scan_units(
                [0x0071, 2, 0x0000, 0x000A, op, 0x0005, 0x0000, 0x000E])
            self.assertTrue(d[0]["result_branched"], hex(op))
        # switch on another register -> not branched by itself
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x012B, 0x0005, 0x0000, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # ...but switch falls through: a later branch on the result
        # still counts (Round 7).
        for op in (0x2B, 0x2C):
            _i, _s, _f, d = scanner_py.scan_units(
                [0x0071, 2, 0x0000, 0x000A, 0x0100 | op, 0x0005, 0x0000,
                 0x0038, 0x0003, 0x000E])
            self.assertTrue(d[0]["result_branched"], hex(op))
        # Wide overwrite clears both halves: move-result v1;
        # const-wide v0, ...; if-eqz v1 -> not branched.
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x0018, 0, 0, 0, 0,
             0x0138, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # move-wide overwrite of the high half likewise.
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x4004, 0x0138, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # Wide copy aliases at the same pair offset:
        # move-result v0; move-wide v2, v0; if-eqz v2 -> branched,
        # if-eqz v3 (high half) -> not.
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x0204, 0x0238, 0x0003, 0x000E])
        self.assertTrue(d[0]["result_branched"])
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x0204, 0x0338, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # Result in the high half: move-result v1; move-wide v2, v0;
        # if-eqz v3 -> branched.
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x0204, 0x0338, 0x0003, 0x000E])
        self.assertTrue(d[0]["result_branched"])
        # Stores read the value register, they do not overwrite it
        # (Round 8): aput/iput/sput-boolean v0 then branch on v0.
        for store in ([0x004E, 0x0201], [0x105C, 0x0000], [0x006A, 0x0000]):
            _i, _s, _f, d = scanner_py.scan_units(
                [0x0071, 2, 0x0000, 0x000A] + store
                + [0x0038, 0x0003, 0x000E])
            self.assertTrue(d[0]["result_branched"], store)
        # The get halves do overwrite: aget/iget/sget-boolean v0.
        for get in ([0x0047, 0x0201], [0x1055, 0x0000], [0x0063, 0x0000]):
            _i, _s, _f, d = scanner_py.scan_units(
                [0x0071, 2, 0x0000, 0x000A] + get
                + [0x0038, 0x0003, 0x000E])
            self.assertFalse(d[0]["result_branched"], get)


if __name__ == "__main__": unittest.main()
