import json, os, struct, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dexbuilder import build_dex
from hookfinder import scanner_py, scoring
from hookfinder.profiles import Store

ROOT = Path(__file__).resolve().parent.parent

def cand(**kw):
    base = {"id": "Lcom/x/A;->show()V", "class": "Lcom/x/A;", "name": "show",
            "return": "V", "params": [], "known_hook": "", "known_hook_action": "",
            "sdk": "", "reachable": True, "sink_reachable": True, "strings": [],
            "callers": [], "evidence": [], "result_branched": False,
            "result_ignored": False, "callback_param": False,
            "fingerprint_matches": 1, "local_registers": 1}
    base.update(kw)
    return base

class ContractTest(unittest.TestCase):
    def setUp(self):
        self.settings = Store().load_settings()
        self.profile = Store().load_profile("ads")

    def test_flip_index_permanent_sorted_and_rejected_none(self):
        ev = {"candidates": [cand(id="Lcom/x/B;->show()V", evidence=[]),
                             cand(id="Lcom/x/A;->show()V", known_hook="AdMob show",
                                  sdk="AdMob", evidence=["KNOWN_HOOK"])],
              "rejected": [cand(id="Lcom/x/C;->show()V")]}
        out = scoring.apply_scoring(ev, self.profile, self.settings)
        self.assertEqual([c["flip_index"] for c in out["candidates"]], [1, 2])
        self.assertEqual(out["candidates"][0]["id"], "Lcom/x/A;->show()V")
        self.assertIsNone(out["rejected"][0]["flip_index"])

    def test_callback_param_capped_below_tier1(self):
        ev = {"candidates": [cand(known_hook="AdMob show", sdk="AdMob",
                                  callback_param=True,
                                  evidence=["KNOWN_HOOK", "SDK_ACTION"])],
              "rejected": []}
        out = scoring.apply_scoring(ev, self.profile, self.settings)
        self.assertGreaterEqual(out["candidates"][0]["tier"], 2)

    def test_census_only_classes_win_in_merged_profile(self):
        profile = dict(self.profile)
        profile["census_only_classes"] = ["Lcom/google/android/gms/auth/"]
        c = cand(**{"class": "Lcom/google/android/gms/auth/api/signin/GoogleSignInClient;",
                    "name": "getSignInIntent", "return": "Landroid/content/Intent;"})
        action, _ = scoring.calculate_action(c, profile)
        self.assertEqual(action, "census-only")

    def test_polarity_tokenized(self):
        cases = {"casinoAds": "unknown", "hasAdapter": "unknown",
                 "hideAdsEnabled": "unknown", "hideAds": "return-true",
                 "canShowAd": "return-false", "hasAd": "return-false",
                 "isAdFree": "return-true"}
        for name, want in cases.items():
            action, _ = scoring.calculate_action(
                cand(name=name, **{"return": "Z"}), self.profile)
            self.assertEqual(action, want, name)

    def test_known_return_true(self):
        c = cand(name="mystery", known_hook="X mystery",
                 known_hook_action="return-true", **{"return": "Z"})
        self.assertEqual(scoring.calculate_action(c, self.profile)[0], "return-true")

    def test_evidence_codes_all_scored(self):
        for code in ("KEYWORD_NAME", "KEYWORD_STRING", "KEYWORD_MATCH",
                     "STRING_MATCH", "SDK_ACTION", "CALLS_KNOWN_HOOK",
                     "UNIQUE_ANCHOR"):
            score, reasons = scoring.score_candidate(
                cand(evidence=[code]), self.profile, self.settings)
            self.assertTrue(reasons, code)

    def test_adapter_class_keyword_match(self):
        m = scanner_py.Matcher(self.profile["keywords"], self.profile["excludes"])
        self.assertTrue(m.match(
            "Lcom/google/android/gms/ads/mediation/GoogleAdManagerMediationAdapter; showAd"))
        self.assertTrue(m.match("Lcom/example/AdMobAdapter; loadAd"))
        self.assertTrue(m.match("Ljava/lang/Thread; loadAd"))
    def test_obfuscated_fingerprint_names(self):
        self.assertTrue(scanner_py._class_obfuscated("Lcom/pangle/dhk;"))
        self.assertTrue(scanner_py._class_obfuscated("Lcom/x/oa;"))
        self.assertTrue(scanner_py._name_obfuscated("uef"))
        self.assertFalse(scanner_py._name_obfuscated("show"))
        self.assertFalse(scanner_py._class_obfuscated(
            "Lcom/google/android/gms/ads/interstitial/InterstitialAd;"))
    def test_matcher_token_boundaries_and_multiword(self):
        m = scanner_py.Matcher(["banner ad", "admob", "showad"],
                               ["read", "head", "thread", "adapter"])
        self.assertTrue(m.match("Lcom/example/Ads;->showBannerAd"))
        self.assertTrue(m.match("Lcom/google/AdMobManager;->load"))
        self.assertFalse(m.match("Lcom/example/Reader;->alreadyShown"))
        self.assertFalse(m.match("Lcom/example/Header;->loadHeader"))
        self.assertFalse(m.match("Ljava/lang/Thread;->run"))
        # full descriptor tokens: package segment keyword hits
        m2 = scanner_py.Matcher(["interstitial"], [])
        self.assertTrue(m2.match(
            "Lcom/google/android/gms/ads/interstitial/InterstitialAd; show"))

    def test_normalize_profile_tolerance(self):
        p = scanner_py.normalize_profile({
            "keywords": ["ads", 42, None], "exclude_keywords": "read",
            "sdk_prefixes": [{"name": "AdMob", "prefix": "Lcom/google/ads/"},
                             "Lcom/unity3d/ads/"],
            "sinks": ["show", {"name": "load"}, {"class_prefix": "Lcom/x/"}],
            "known_hooks": [{"class": "Lcom/x/A;", "name": "show"}, "junk", 7]})
        self.assertEqual(p["keywords"], ["ads"])
        self.assertEqual(p["excludes"], ["read"])
        self.assertIn("AdMob", p["sdk_prefixes"])
        self.assertEqual(p["known_hooks"][0]["return"], "V")
        self.assertEqual(len(p["known_hooks"]), 1)
        self.assertEqual(len(p["sinks"]), 3)

    def test_scan_units_invoke_custom_and_result_register(self):
        # invoke-custom (0xfc) must not be treated as a method invoke.
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x00FC, 5, 0x0000, 0x000E])
        self.assertEqual(details, [])
        # Branch on a different register than the move-result register:
        # invoke-static idx2; move-result v0; if-eqz v1 -> not branched.
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x0138, 0x0003, 0x000E])
        self.assertTrue(details[0]["result_used"])
        self.assertFalse(details[0]["result_branched"])
        # Const operand that looks like a branch opcode must not count:
        # invoke; move-result v0; const/16 v1, 0x0038; return-void
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x0113, 0x0038, 0x000E])
        self.assertFalse(details[0]["result_branched"])

    def test_malformed_dex_contained_other_dex_scans(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bad = bytearray(build_dex())
            struct.pack_into("<I", bad, 0x38, 0xFFFFFFF0)  # string count
            (d / "classes.dex").write_bytes(bytes(bad))
            (d / "classes2.dex").write_bytes(build_dex())
            meta = {"package": "com.example", "version": "1.0", "sha256": "x",
                    "manifest_strings": ["com.example.Main"],
                    "location_hits": {}, "warnings": []}
            ev = scanner_py.scan_extract(d, self.profile, meta)
            self.assertTrue(any("malformed" in w for w in ev["warnings"]), ev["warnings"])
            self.assertTrue(any("InterstitialAd;->show" in c["id"]
                                for c in ev["candidates"]))

    def test_python_evidence_contract_fields(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "classes.dex").write_bytes(build_dex())
            meta = {"package": "com.example", "version": "1.0", "sha256": "x",
                    "manifest_strings": ["com.example.Main"],
                    "location_hits": {}, "warnings": []}
            ev = scanner_py.scan_extract(d, self.profile, meta)
            self.assertEqual(ev["app"]["method_count"], 4)
            # Boolean gate: canShowAd branched by caller, no sink path,
            # still a candidate (both engines port this exemption).
            self.assertTrue(any("canShowAd" in c["id"]
                                for c in ev["candidates"]), ev["candidates"])
            for c in ev["candidates"] + ev["rejected"]:
                self.assertIsInstance(c["known_hook"], str)
                self.assertIsInstance(c["sdk"], str)
                self.assertIsInstance(c["known_hook_action"], str)
                self.assertGreaterEqual(c["local_registers"], 0)
                if not c["sink_reachable"]:
                    self.assertEqual(c["chain_sink"], [])
                for s in c["strings"]:
                    self.assertGreaterEqual(s["count"], 1)

    @unittest.skipIf(os.name == "nt", "native core binary name differs on Windows")
    def test_rust_core_contract_and_rejected_cap(self):
        core = ROOT / "core" / "core"
        if not core.exists():
            self.skipTest("native Rust core not built")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "classes.dex").write_bytes(build_dex())
            (d / "meta.json").write_text(json.dumps(
                {"package": "com.example", "version": "1.0",
                 "manifest_strings": ["com.example.Main"],
                 "location_hits": {}}))
            prof = d / "profile.json"
            prof.write_text(json.dumps(self.profile))
            out = d / "evidence.json"
            proc = subprocess.run(
                [str(core), "--input-dir", str(d), "--profile", str(prof),
                 "--output", str(out), "--rejected-cap", "1"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ev = json.loads(out.read_text())
            self.assertEqual(ev["engine"], "rust-core")
            self.assertLessEqual(len(ev["rejected"]), 1)
            self.assertTrue(any("InterstitialAd;->show" in c["id"]
                                for c in ev["candidates"]), ev["candidates"])
            for c in ev["candidates"] + ev["rejected"]:
                self.assertIsInstance(c["known_hook"], str)
                self.assertIsInstance(c["sdk"], str)
                self.assertIsInstance(c["known_hook_action"], str)
                self.assertIn("local_registers", c)
                if not c["sink_reachable"]:
                    self.assertEqual(c["chain_sink"], [])

    @unittest.skipIf(os.name == "nt", "native core binary name differs on Windows")
    def test_rust_malformed_dex_no_panic(self):
        core = ROOT / "core" / "core"
        if not core.exists():
            self.skipTest("native Rust core not built")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bad = bytearray(build_dex())
            struct.pack_into("<I", bad, 0x38, 0xFFFFFFF0)
            struct.pack_into("<I", bad, 0x58, 0xFFFFFFF0)
            (d / "classes.dex").write_bytes(bytes(bad))
            (d / "meta.json").write_text("{}")
            prof = d / "profile.json"
            prof.write_text(json.dumps(self.profile))
            proc = subprocess.run(
                [str(core), "--input-dir", str(d), "--profile", str(prof),
                 "--output", str(d / "out.json")],
                capture_output=True, text=True, timeout=60)
            self.assertIn(proc.returncode, (0, 2))
            self.assertNotIn("panicked", proc.stderr)

    def test_obfuscation_matrix_shared_spec(self):
        for cls in ("La;", "Lcom/x/dhk;", "Lcom/x/oa;", "Lcom/x/AB;",
                    "Lcom/x/A1;", "Lcom/x/Ab;", "Lads;", "Lfoo;"):
            self.assertTrue(scanner_py._class_obfuscated(cls), cls)
        for cls in ("Lcom/x/Load;", "Lcom/x/Login;", "Lcom/x/Label;",
                    "Lcom/x/InterstitialAd;", "Lcom/x/Lfoo;"):
            self.assertFalse(scanner_py._class_obfuscated(cls), cls)
        for name in ("uef", "ab", "abcd"):
            self.assertTrue(scanner_py._name_obfuscated(name), name)
        for name in ("show", "load", "fetch", "close", "abcde"):
            self.assertFalse(scanner_py._name_obfuscated(name), name)

    def test_funnel_parity_synthetic_both_engines(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "classes.dex").write_bytes(build_dex())
            meta = {"package": "com.example", "version": "1.0",
                    "manifest_strings": ["com.example.Main"],
                    "location_hits": {}, "warnings": []}
            (d / "meta.json").write_text(json.dumps(meta))
            py = scanner_py.scan_extract(d, self.profile, meta)
            prof = d / "profile.json"
            prof.write_text(json.dumps(self.profile))
            out = d / "evidence.json"
            proc = subprocess.run(
                [str(core), "--input-dir", str(d), "--profile", str(prof),
                 "--output", str(out)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rs = json.loads(out.read_text())
            self.assertEqual(py["funnel"], rs["funnel"])
            self.assertEqual(py["funnel"]["raw_hits"],
                             py["funnel"]["unique_methods"])
            py_rows = {c["id"]: c for c in py["candidates"] + py["rejected"]}
            rs_rows = {c["id"]: c for c in rs["candidates"] + rs["rejected"]}
            self.assertEqual(set(py_rows), set(rs_rows))
            for cid in py_rows:
                for field in ("proof", "fingerprint_matches", "merged_hits",
                              "evidence", "callers", "callees", "chain_entry",
                              "chain_sink", "sdk", "known_hook"):
                    self.assertEqual(py_rows[cid][field],
                                     rs_rows[cid][field], (cid, field))
                self.assertEqual(py_rows[cid]["evidence"],
                                 sorted(py_rows[cid]["evidence"]), cid)

    def test_scan_units_two_register_branch(self):
        # invoke-static idx2; move-result v1; if-eq v1, v2 -> branched.
        # if-eq is 0x32, high byte = vA | vB<<4 = 1 | 2<<4 = 0x21.
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x2132, 0x0003, 0x000E])
        self.assertTrue(details[0]["result_branched"])
        # if-eq v2, v3 (result in neither) -> not branched.
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x3232, 0x0003, 0x000E])
        self.assertFalse(details[0]["result_branched"])
        # Result as second operand: if-eq v2, v1 -> branched.
        _inv, _s, _f, details = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x010A, 0x1232, 0x0003, 0x000E])
        self.assertTrue(details[0]["result_branched"])

    def test_empty_sdk_prefix_ignored_rust(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "classes.dex").write_bytes(build_dex())
            (d / "meta.json").write_text(json.dumps(
                {"package": "com.example", "version": "1.0",
                 "manifest_strings": ["com.example.Main"],
                 "location_hits": {}}))
            profile = dict(self.profile)
            profile["sdk_prefixes"] = {"Everything": ""}
            prof = d / "profile.json"
            prof.write_text(json.dumps(profile))
            out = d / "evidence.json"
            proc = subprocess.run(
                [str(core), "--input-dir", str(d), "--profile", str(prof),
                 "--output", str(out)], capture_output=True, text=True,
                timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ev = json.loads(out.read_text())
            self.assertNotIn("Everything", ev["sdks_found"])
            for c in ev["candidates"] + ev["rejected"]:
                self.assertNotEqual(c["sdk"], "Everything", c["id"])

    def test_scan_units_copy_and_overwrite(self):
        # move-result v0; move v1, v0; if-eqz v1 -> branched via copy
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x0101, 0x0138, 0x0003, 0x000E])
        self.assertTrue(d[0]["result_branched"])
        # move-result v0; const/4 v0, 1; if-eqz v0 -> overwritten
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x1012, 0x0038, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])
        # move-result v0; add-int/2addr v0, v1; if-eqz v0 -> transformed
        _i, _s, _f, d = scanner_py.scan_units(
            [0x0071, 2, 0x0000, 0x000A, 0x10B0, 0x0038, 0x0003, 0x000E])
        self.assertFalse(d[0]["result_branched"])

    def test_unicode_obfuscation_char_length(self):
        self.assertTrue(scanner_py._class_obfuscated("L\u00e9\u00e9;"))
        self.assertTrue(scanner_py._name_obfuscated("\u00e9\u00e9"))

    def test_inherited_manifest_undefined_known_parity(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        from test_scanner import build_custom_dex
        cases = []
        # Inherited impl + uppercase manifest package segment.
        cases.append((build_custom_dex([
            ("Lorg/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Base;", "Ljava/lang/Object;",
             [("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Lcom/example/Base;",
             [("dummy", 0x1, [0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])]),
            {"manifest_strings": ["Org.example.Main"]}))
        # Interface default impl via invoke-interface on Sub.
        cases.append((build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x1072, 3, 0x0000, 0x000E], "V", [])]),
            ("Lcom/example/Iface;", "Ljava/lang/Object;",
             [("showAd", 0x1, [0x000E], "V", [])]),
            ("Lcom/example/Sub;", "Ljava/lang/Object;",
             [("dummy", 0x1, [0x000E], "V", [])],
             ["Lcom/example/Iface;"]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])]),
            {"manifest_strings": ["com.example.Main"]}))
        # Undefined known hook: evidence + sdks_found (defined only).
        cases.append((build_custom_dex([
            ("Lcom/example/Main;", "Landroid/app/Activity;",
             [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
            ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
        ], extra_refs=[("Lcom/google/android/gms/ads/interstitial/"
                        "InterstitialAd;", "show", "V",
                        ["Landroid/app/Activity;"])]),
            {"manifest_strings": ["com.example.Main"]}))
        # app.entry_points meta (no manifest strings).
        cases.append((build_dex(),
                      {"manifest_strings": [],
                       "app": {"entry_points": ["com.example.Main"]}}))
        for dex, extra_meta in cases:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "classes.dex").write_bytes(dex)
                meta = {"package": "com.example", "version": "1.0",
                        "location_hits": {}, "warnings": []}
                meta.update(extra_meta)
                (d / "meta.json").write_text(json.dumps(meta))
                py = scanner_py.scan_extract(d, self.profile, meta)
                prof = d / "profile.json"
                prof.write_text(json.dumps(self.profile))
                out = d / "evidence.json"
                proc = subprocess.run(
                    [str(core), "--input-dir", str(d), "--profile", str(prof),
                     "--output", str(out)], capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rs = json.loads(out.read_text())
                self.assertEqual(py["funnel"], rs["funnel"], extra_meta)
                self.assertEqual(py["sdks_found"], rs["sdks_found"])
                py_rows = {c["id"]: c for c in py["candidates"] + py["rejected"]}
                rs_rows = {c["id"]: c for c in rs["candidates"] + rs["rejected"]}
                self.assertEqual(set(py_rows), set(rs_rows))
                for cid in py_rows:
                    for field in ("reachable", "evidence", "callers",
                                  "reject_reasons", "proof"):
                        self.assertEqual(py_rows[cid][field],
                                         rs_rows[cid][field], (cid, field))

    def test_round6_dispatch_and_shape_parity(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        from test_scanner import build_custom_dex
        cases = [
            # Inherited static via subclass reference.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, [0x1071, 3, 0x0000, 0x000E], "V", [])]),
                ("Lcom/example/Base;", "Ljava/lang/Object;",
                 [("showAd", 0x9, [0x000E], "V", [])]),
                ("Lcom/example/Sub;", "Lcom/example/Base;",
                 [("dummy", 0x1, [0x000E], "V", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ], extra_refs=[("Lcom/example/Sub;", "showAd", "V", [])]),
            # Package-private callee, different-package subclass.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
                ("Lcom/a/Base;", "Ljava/lang/Object;",
                 [("showAd", 0x0, [0x000E], "V", [])]),
                ("Lcom/b/Sub;", "Lcom/a/Base;",
                 [("showAd", 0x1, [0x000E], "V", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ]),
            # Package-private callee, same-package subclass.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, [0x106E, 1, 0x0000, 0x000E], "V", [])]),
                ("Lcom/a/Base;", "Ljava/lang/Object;",
                 [("showAd", 0x0, [0x000E], "V", [])]),
                ("Lcom/a/Sub;", "Lcom/a/Base;",
                 [("showAd", 0x1, [0x000E], "V", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ]),
            # never gate + switch-branched gate.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1,
                   [0x106E, 1, 0x0000, 0x000A, 0x002B, 0x0005, 0x0000,
                    0x000E], "V", [])]),
                ("Lcom/example/Ads;", "Ljava/lang/Object;",
                 [("neverShowAd", 0x1, [0x1212, 0x000F], "Z", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ]),
        ]
        for dex in cases:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "classes.dex").write_bytes(dex)
                meta = {"package": "com.example", "version": "1.0",
                        "manifest_strings": ["com.example.Main"],
                        "location_hits": {}, "warnings": []}
                (d / "meta.json").write_text(json.dumps(meta))
                py = scanner_py.scan_extract(d, self.profile, meta)
                prof = d / "profile.json"
                prof.write_text(json.dumps(self.profile))
                out = d / "evidence.json"
                proc = subprocess.run(
                    [str(core), "--input-dir", str(d), "--profile", str(prof),
                     "--output", str(out)], capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rs = json.loads(out.read_text())
                self.assertEqual(py["funnel"], rs["funnel"])
                self.assertEqual([c["id"] for c in py["candidates"]],
                                 [c["id"] for c in rs["candidates"]])
                self.assertEqual([c["id"] for c in py["rejected"]],
                                 [c["id"] for c in rs["rejected"]])
                self.assertEqual(py["location_hits"], rs["location_hits"])
                self.assertEqual(set(py["location_hits"]),
                                 {"manifest", "resources", "assets", "native"})
                py_rows = {c["id"]: c for c in py["candidates"] + py["rejected"]}
                rs_rows = {c["id"]: c for c in rs["candidates"] + rs["rejected"]}
                self.assertEqual(set(py_rows), set(rs_rows))
                for cid in py_rows:
                    for field in ("reachable", "evidence", "callers",
                                  "reject_reasons", "proof",
                                  "result_branched"):
                        self.assertEqual(py_rows[cid][field],
                                         rs_rows[cid][field], (cid, field))

    def test_round7_branch_and_location_parity(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        from test_scanner import build_custom_dex
        cases = [
            # Switch on a non-result register falls through to a
            # branch on the result: gate stays a candidate.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1,
                   [0x106E, 1, 0x0000, 0x000A, 0x012B, 0x0005, 0x0000,
                    0x0038, 0x0003, 0x000E], "V", [])]),
                ("Lcom/example/Ads;", "Ljava/lang/Object;",
                 [("neverShowAd", 0x1, [0x1212, 0x000F], "Z", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ]),
            # Wide overwrite clears the alias in the high half:
            # move-result v1; const-wide v0; if-eqz v1 -> no gate.
            build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1,
                   [0x106E, 1, 0x0000, 0x010A, 0x0018, 0, 0, 0, 0,
                    0x0138, 0x0003, 0x000E], "V", [])]),
                ("Lcom/example/Ads;", "Ljava/lang/Object;",
                 [("neverShowAd", 0x1, [0x1212, 0x000F], "Z", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ]),
        ]
        for dex in cases:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "classes.dex").write_bytes(dex)
                # Malformed location_hits shapes coerce identically.
                meta = {"package": "com.example", "version": "1.0",
                        "manifest_strings": ["com.example.Main"],
                        "location_hits": {"manifest": "oops",
                                          "resources": [1, 2],
                                          "extra": ["x"]},
                        "warnings": []}
                (d / "meta.json").write_text(json.dumps(meta))
                py = scanner_py.scan_extract(d, self.profile, meta)
                prof = d / "profile.json"
                prof.write_text(json.dumps(self.profile))
                out = d / "evidence.json"
                proc = subprocess.run(
                    [str(core), "--input-dir", str(d), "--profile", str(prof),
                     "--output", str(out)], capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rs = json.loads(out.read_text())
                self.assertEqual(py["location_hits"], rs["location_hits"])
                self.assertEqual(py["location_hits"],
                                 {"manifest": [], "resources": [1, 2],
                                  "assets": [], "native": []})
                self.assertEqual(py["funnel"], rs["funnel"])
                py_rows = {c["id"]: c
                           for c in py["candidates"] + py["rejected"]}
                rs_rows = {c["id"]: c
                           for c in rs["candidates"] + rs["rejected"]}
                self.assertEqual(set(py_rows), set(rs_rows))
                for cid in py_rows:
                    for field in ("reachable", "evidence", "proof",
                                  "result_branched", "reject_reasons"):
                        self.assertEqual(py_rows[cid][field],
                                         rs_rows[cid][field], (cid, field))

    def test_round8_store_warnings_overflow_parity(self):
        core = ROOT / "core" / "core"
        if os.name == "nt" or not core.exists():
            self.skipTest("native Rust core not built")
        from test_scanner import build_custom_dex
        def dex_with(main_code, ads_name="neverShowAd"):
            return build_custom_dex([
                ("Lcom/example/Main;", "Landroid/app/Activity;",
                 [("onCreate", 0x1, main_code, "V", [])]),
                ("Lcom/example/Ads;", "Ljava/lang/Object;",
                 [(ads_name, 0x1, [0x1212, 0x000F], "Z", [])]),
                ("Landroid/app/Activity;", "Ljava/lang/Object;", []),
            ])
        cases = [
            # Store of the result keeps the alias: aput-boolean v0
            # between move-result and the branch (gate candidate).
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x004E, 0x0201,
                      0x0038, 0x0003, 0x000E]),
            # Wide copy from v65535 must not wrap-alias v0/v3.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0006, 2, 65535,
                      0x0338, 0x0003, 0x000E]),
            # Grammar-separated Disabled polarity known in both.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsHasBeenDisabled"),
            # Ambiguous Disabled: polarity unknown in both.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isHideAdsButtonDisabled"),
            # Round 9: no distance cap. Disabled far past the
            # proposition after unrecognized tokens: unknown in both.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsButtonInTheSettingsPageIsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "showAdsButtonInTheSettingsPageIsDisabled"),
            # Long grammar-only separation still inverts in both.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsFeatureIsCurrentlyStateModeSettingOptionNowDisabled"),
            # Round 10: disable-word before the proposition, digit-
            # suffixed disabled, active-voice has-disabled-object,
            # and UI-subject names: polarity agrees in both engines.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isDisabledHideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "shouldDisableShowAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isDisableAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isDisabledAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDisabled2"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsHasDisabledTracking"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isButtonHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isPremiumHideAdsDisabled"),
            # Round 11: off/inactive/turned-off negation, digit
            # suffix on the disable family, disabled+object and
            # has-disabled active voice, wider UI nouns: polarity
            # agrees in both engines.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsOff"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "showAdsTurnedOff"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isInactiveHideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsOn"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isDisable2HideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "disable2Ads"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDisabledTracking"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsHasDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isSwitchHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isCheckboxAdsOff"),
            # Round 12: paused/suspended state negation, subject
            # patterns, digit/plural/fab UI subjects, enabled and
            # digit+letter suffixes: polarity agrees in both.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isHideAdsPaused"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isShowAdsSuspended"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isPausedHideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsPaused"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "trackingSuspended"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsPausedTracking"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isButton2HideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isButtonsHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isFabHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isCheckboxesShowAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isFabAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsEnabled2"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsEnabled2"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDisabled2a"),
            # Round 13: verb/gerund negator families, frozen/
            # unavailable state negation, UI abbreviations and
            # digit+letter subjects, repeated suffix groups:
            # polarity agrees in both engines.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isHideAdsPausing"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsSuspending"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsPause"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isPauseHideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "blockAdsPaused"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "suppressAdsPaused"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isHideAdsFrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isShowAdsFrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsUnavailable"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isFrozenHideAds"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsFrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "trackingUnavailable"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsResumed"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "showAdsUnblocked"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isBtnHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isButton2aHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isCtaHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDisabled2a3"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsEnabled2a3"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsFrozen2a3"),
            # Round 14: verb/gerund negator families, removed/
            # hidden/deleted and dormant/banned state negation,
            # gerund-trailing ambiguity, widget abbreviations:
            # polarity agrees in both engines.
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isHideAdsFreezing"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isShowAdsFreezing"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsLocking"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsFreeze"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "freezeAdsFrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsFreezing2"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsRemoved"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsHidden"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsRemoved"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsHidden"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsDeleted"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "trackingRemoved"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDeleting"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "showAdsRemoving"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsDormant"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsBanned"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "adsDormant"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "trackingForbidden"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsUnfrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "showAdsUnfrozen"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isTxtHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "isRvHideAdsDisabled"),
            dex_with([0x106E, 1, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
                     "hideAdsOff2"),
        ]
        for dex in cases:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "classes.dex").write_bytes(dex)
                meta = {"package": "com.example", "version": "1.0",
                        "manifest_strings": ["com.example.Main"],
                        "warnings": ["META WARN", 42, None]}
                (d / "meta.json").write_text(json.dumps(meta))
                py = scanner_py.scan_extract(d, self.profile, meta)
                prof = d / "profile.json"
                prof.write_text(json.dumps(self.profile))
                out = d / "evidence.json"
                proc = subprocess.run(
                    [str(core), "--input-dir", str(d), "--profile", str(prof),
                     "--output", str(out)], capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                rs = json.loads(out.read_text())
                # Meta warnings surface identically on both engines.
                self.assertEqual(py["warnings"], rs["warnings"])
                self.assertIn("META WARN", rs["warnings"])
                self.assertEqual(py["funnel"], rs["funnel"])
                py_rows = {c["id"]: c
                           for c in py["candidates"] + py["rejected"]}
                rs_rows = {c["id"]: c
                           for c in rs["candidates"] + rs["rejected"]}
                self.assertEqual(set(py_rows), set(rs_rows))
                for cid in py_rows:
                    for field in ("reachable", "evidence", "proof",
                                  "result_branched", "reject_reasons"):
                        self.assertEqual(py_rows[cid][field],
                                         rs_rows[cid][field], (cid, field))


if __name__ == "__main__":
    unittest.main()
