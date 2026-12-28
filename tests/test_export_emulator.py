import binascii, struct, sys, tempfile, unittest, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hookfinder import emulator, export_patch
from hookfinder.profiles import Store

class ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 9, "action": "return-early",
                "strings": [{"value": 'ad"unit$\\x<script>', "count": 1}], "tier": 1, "score": 90,
                "flip_index": 5, "local_registers": 2}
        base.update(kw); return base
    def test_kotlin_escaping_and_import(self):
        files = export_patch.generate_patch_files([self.cand()], {"id": "ads", "label": "Remove ads"},
                                                  {"package": "com.x"})
        kt = files["HookFinderPatch.kt"]
        self.assertIn("import app.morphe.patcher.extensions.InstructionExtensions.addInstructions", kt)
        self.assertIn('ad\\"unit\\$', kt)
        self.assertIn("hookfinder_test", files["Flip.java"])
    def test_obfuscated_class_not_pinned(self):
        files = export_patch.generate_patch_files(
            [self.cand(**{"class": "La;", "name": "b", "id": "La;->b()V"})],
            {"id": "ads", "label": "Remove ads"}, {"package": "com.x"})
        self.assertNotIn('definingClass = "La;"', files["HookFinderPatch.kt"])
    def test_report_escapes(self):
        result = {"app": {"package": "<script>"}, "funnel": {}, "candidates": [self.cand()],
                  "rejected_by_reason": {}, "sdks_found": [], "engine": "test"}
        html = export_patch.report_html(result, {"label": "Remove ads"})
        self.assertNotIn("<script>", html.replace("&lt;script&gt;", ""))


def ecand(cid, tier=1, flip=1, **kw):
    """Export-usable emulator candidate (class/name/return/anchors/registers
    present, so export _classify passes)."""
    c = {"id": cid, "tier": tier, "action": "return-early", "flip_index": flip,
         "class": "Lcom/x/Ads;", "name": "show", "return": "V", "params": [],
         "strings": [{"value": "admob", "count": 1}], "local_registers": 2}
    c.update(kw); return c

def png_chunk(ctype, data):
    return (struct.pack(">I", len(data)) + ctype + data
            + struct.pack(">I", binascii.crc32(ctype + data) & 0xffffffff))

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_IHDR_DATA = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
# Structurally complete PNG: IHDR + ancillary filler (>100 bytes total,
# like a real screencap) + IDAT + IEND, all lengths/CRCs correct.
VALID_PNG = (PNG_MAGIC + png_chunk(b"IHDR", PNG_IHDR_DATA)
             + png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
             + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
             + png_chunk(b"IEND", b""))

class FakeAdb:
    adb = "fake-adb"
    def __init__(self, baseline_signals=True, devices=("emulator-5554",)):
        self.calls = []; self.flip = "0"; self.baseline_signals = baseline_signals
        self.serial = None; self.devices = devices
    def _argv(self, args):
        args = list(args)
        if self.serial and args and args[0] not in ("devices", "version"):
            return ["-s", self.serial] + args
        return args
    def run(self, args, timeout=None, binary=False):
        self.calls.append(self._argv(args))
        args = list(args)
        if args == ["devices"]:
            return 0, "List of devices attached\n" + "".join(d + "\tdevice\n" for d in self.devices), ""
        if args[:2] == ["exec-out", "screencap"]:
            return 0, VALID_PNG, ""
        return 0, "", ""
    def shell(self, *args, **kw):
        self.calls.append(self._argv(["shell"] + list(args)))
        if args[:4] == ("settings", "put", "global", "hookfinder_test"):
            self.flip = args[4]; return 0, "", ""
        if args[0] == "cat":
            # baseline (flip 0) shows ad; flip bit1 on hides it
            if self.flip == "0" and self.baseline_signals:
                return 0, '<node class="com.google.android.gms.ads.AdView" text="admob"/>', ""
            return 0, '<node text="home"/>', ""
        if args[0] == "dumpsys":
            return 0, "mCurrentFocus=Window{abc com.example/com.example.Main}", ""
        if args[0] == "getprop":
            return 0, "1\n", ""
        if args[0] == "logcat" and "-d" in args:
            return 0, "I Ads: admob loadAd" if (self.flip == "0" and self.baseline_signals) else "I App: home", ""
        return 0, "", ""

class EmulatorTest(unittest.TestCase):
    def settings(self):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        return s
    def test_verdict_logic(self):
        base = {"signals": {"admob": 3}, "crashed": False}
        self.assertEqual(emulator.verdict_for(base, {"signals": {}, "crashed": False}, "ads")[0], "worked")
        self.assertEqual(emulator.verdict_for(base, {"signals": {"admob": 3}, "crashed": False}, "ads")[0], "failed")
        self.assertEqual(emulator.verdict_for({"signals": {}}, {"signals": {}}, "ads")[0], "inconclusive")
        self.assertEqual(emulator.verdict_for(base, {"signals": {}, "crashed": True}, "ads")[0], "crashed")
    def test_fake_adb_waterfall_and_reset(self):
        import hookfinder.emulator as em
        orig_sleep = em.time.sleep; em.time.sleep = lambda s: None
        try:
            fake = FakeAdb()
            tester = em.EmulatorTester(self.settings(), "ads", adb_obj=fake)
            cands = [ecand("A", 1, 1),
                     ecand("B", 2, 2)]
            out = tester.test(cands, "com.example")
        finally:
            em.time.sleep = orig_sleep
        self.assertEqual(out["status"], "done")
        self.assertEqual(out["results"][0]["verdict"], "worked")
        self.assertEqual(fake.flip, "0")  # reset at end
    def test_no_adb_not_run(self):
        s = self.settings(); s["emulator"]["adb_path"] = "/nonexistent/adb"
        tester = emulator.EmulatorTester(s, "ads")
        tester.adb_path = None; tester.adb = None
        out = tester.test([{"id": "A", "tier": 1}], "com.example")
        self.assertEqual(out["status"], "not-run")

class ExportRound1Test(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 0x1049,
                "action": "return-early", "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 37, "local_registers": 2}
        base.update(kw); return base
    def files(self, cands):
        return export_patch.generate_patch_files(
            cands, {"id": "ads", "label": "Remove ads"}, {"package": "com.x"})
    def test_flip_index_preserved_past_30(self):
        files = self.files([self.cand()])
        kt = files["HookFinderPatch.kt"]
        self.assertIn("Hook37Fingerprint", kt)
        self.assertIn("const v0, 37", kt)
        self.assertIn('"1,5,9"', files["Flip.java"] + files["README.txt"])
        self.assertNotIn("1 << (candidate", files["Flip.java"])
    def test_parameters_empty_and_all_flags(self):
        kt = self.files([self.cand()])["HookFinderPatch.kt"]
        self.assertIn("parameters = emptyList()", kt)
        self.assertIn("AccessFlags.BRIDGE", kt)       # 0x40
        self.assertIn("AccessFlags.SYNTHETIC", kt)    # 0x1000
        self.assertIn("AccessFlags.PUBLIC", kt)
    def test_unsafe_register_skipped(self):
        for lr in (None, 0):
            c = self.cand(); c["local_registers"] = lr
            files = self.files([c])
            self.assertIn("SKIPPED (unsafe-register)", files["HookFinderPatch.kt"])
            self.assertNotIn("addInstructions(0", files["HookFinderPatch.kt"])
            self.assertIn("unsafe-register 1", files["README.txt"])
    def test_weak_fingerprint_skipped(self):
        c = self.cand(**{"class": "La;", "name": "b", "id": "La;->b()V", "strings": []})
        files = self.files([c])
        self.assertIn("SKIPPED (weak)", files["HookFinderPatch.kt"])
        self.assertNotIn("addInstructions(0", files["HookFinderPatch.kt"])
    def test_invalid_action_return_skipped(self):
        c = self.cand(action="return-true")  # void return
        files = self.files([c])
        self.assertIn("SKIPPED (invalid)", files["HookFinderPatch.kt"])
        c2 = self.cand(action="return-null")  # void return
        self.assertIn("SKIPPED (invalid)", self.files([c2])["HookFinderPatch.kt"])
    def test_control_char_and_comment_injection(self):
        c = self.cand(strings=[{"value": "a\x01b\x7fc", "count": 1}],
                      id="Lcom/x/Ads;->show()V\nval evil = 1 //")
        files = export_patch.generate_patch_files(
            [c], {"id": "ads", "label": "Ads\nval evil2 = 2"},
            {"package": "com.x\nval evil3 = 3"})
        kt = files["HookFinderPatch.kt"]
        self.assertIn("\\u0001", kt); self.assertIn("\\u007f", kt)
        self.assertNotIn("\nval evil", kt)
        self.assertNotIn("\nval evil3", files["README.txt"])
    def test_report_escapes_numbers(self):
        result = {"app": {}, "funnel": {"raw_hits": "<b>9</b>"},
                  "candidates": [self.cand(tier="<i>1</i>", score="<u>9</u>")],
                  "rejected_by_reason": {"x": "<s>3</s>"}, "sdks_found": []}
        html = export_patch.report_html(result, {"label": "Ads"})
        self.assertNotIn("<b>9</b>", html); self.assertNotIn("<i>1</i>", html)
        self.assertNotIn("<s>3</s>", html)

class EmulatorRound1Test(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, category="ads", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), category,
                                       adb_obj=fake, **kw)
            return tester.test(cands, "com.example")
        finally:
            em.time.sleep = orig
    def test_verdict_substantial_and_baseline_crash(self):
        v = emulator.verdict_for
        self.assertEqual(v({"signals": {"a": 10}}, {"signals": {"a": 9}}, "ads")[0], "failed")
        self.assertEqual(v({"signals": {"a": 10}}, {"signals": {"a": 5}}, "ads")[0], "worked")
        self.assertEqual(v({"signals": {"a": 10}, "crashed": True},
                           {"signals": {}}, "ads")[0], "inconclusive")
        self.assertEqual(v({"signals": {"a": 10}},
                           {"signals": {}, "capture_ok": False,
                            "capture_error": "dump"}, "ads")[0], "inconclusive")
    def test_flip_string_list_and_index_preserved(self):
        fake = FakeAdb()
        cands = [ecand("A", 1, 37),
                 ecand("B", 1, 52)]
        out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        self.assertEqual(out["results"][0]["flip"], 37)
        self.assertTrue(out["results"][0]["confirmed"])
        puts = [c[-1] for c in fake.calls if "hookfinder_test" in c]
        self.assertIn("37", puts); self.assertEqual(fake.flip, "0")
        self.assertTrue(Path(out["results"][0]["screenshot_path"]).exists())
    def test_combined_flip_string_list(self):
        class CombinedFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "cat":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    if self.flip == "37,52":
                        return 0, '<node text="home"/>', ""
                    return 0, '<node class="AdView" text="admob"/>', ""
                return super().shell(*args, **kw)
        fake = CombinedFake()
        cands = [ecand("A", 1, 37),
                 ecand("B", 1, 52)]
        out = self.run_tester(fake, cands)
        combined = [r for r in out["results"] if r["id"] == "tier1-combined"]
        self.assertEqual(len(combined), 1)
        self.assertEqual(combined[0]["flip"], "37,52")
        self.assertEqual(combined[0]["flips"], [37, 52])
        self.assertTrue(combined[0]["confirmed"])
        self.assertEqual(out["winner"]["id"], "tier1-combined")
    def test_multiple_devices_serial(self):
        fake = FakeAdb(devices=("emulator-5554", "emulator-5556"))
        out = self.run_tester(fake, [ecand("A", 1, 1)],
                              settings=self.settings(serial="emulator-5556"))
        self.assertEqual(out["device_serial"], "emulator-5556")
        shell_calls = [c for c in fake.calls if "shell" in c]
        self.assertTrue(shell_calls)
        self.assertTrue(all(c[:2] == ["-s", "emulator-5556"] for c in shell_calls))
    def test_custom_without_keywords_not_run(self):
        out = self.run_tester(FakeAdb(), [{"id": "A", "tier": 1}], category="custom")
        self.assertEqual(out["status"], "not-run")
        self.assertIn("keywords", out["reason"])
    def test_invalid_numeric_settings_not_run(self):
        out = self.run_tester(FakeAdb(), [{"id": "A", "tier": 1}],
                              settings=self.settings(wait_seconds="soon"))
        self.assertEqual(out["status"], "not-run")
    def test_signal_categories(self):
        self.assertIn("updateavailable",
                      emulator.signal_counts("UpdateAvailable now", "update"))
        self.assertIn("signin", emulator.signal_counts("SignIn button", "signin"))
        self.assertIn("myword", emulator.signal_counts("my word here", "custom",
                                                      keywords=["my word"]))

class UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_selection_persistence(self):
        self.assertIn("selectedSet=new Set((result.candidates||[]).filter(c=>c.action!==\"census-only\")", self.html)
        self.assertIn("selectedSet.has(c.id)", self.html)
        self.assertIn("selectedSet.add(c.id)", self.html)  # resurrect
    def test_stale_banner_and_zero_export_block(self):
        self.assertIn('id="staleBanner"', self.html)
        self.assertIn("markStale(", self.html)
        self.assertIn("Select at least one candidate", self.html)
    def test_upload_race_and_depth(self):
        self.assertIn("uploadSeq", self.html)
        self.assertIn("shownTier=depth", self.html)
        self.assertIn('fileInput.value=""', self.html)
    def test_profile_sink_idempotent_and_await(self):
        self.assertIn("filter(s=>!s.class&&!s.class_prefix)", self.html)
        self.assertIn("await saveProfile(collectProfile())", self.html)

class Round2ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 9,
                "action": "return-early", "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 1, "local_registers": 2}
        base.update(kw); return base
    def files(self, cands):
        return export_patch.generate_patch_files(
            cands, {"id": "ads", "label": "Remove ads"}, {"package": "com.x"})
    def test_missing_flip_skipped_never_invented(self):
        legacy = self.cand(id="Lcom/x/Ads;->load()V", name="load")
        del legacy["flip_index"]
        files = self.files([legacy, self.cand()])
        kt = files["HookFinderPatch.kt"]
        self.assertEqual(kt.count("object Hook1Fingerprint"), 1)
        self.assertNotIn("Hook2Fingerprint", kt)
        self.assertIn("SKIPPED (missing-flip)", kt)
        self.assertIn("missing-flip 1", files["README.txt"])
    def test_duplicate_flip_skipped_with_warning(self):
        # Round 5: duplicate flips rejected outright, every row.
        files = self.files([self.cand(), self.cand(id="Lcom/x/Ads;->load()V", name="load")])
        kt = files["HookFinderPatch.kt"]
        self.assertEqual(kt.count("object Hook1Fingerprint"), 0)
        self.assertEqual(kt.count("SKIPPED (duplicate)"), 2)
        self.assertIn("usable 0", files["README.txt"])
        self.assertIn("duplicate-flip 2", files["README.txt"])
    def test_const_32bit_large_flip(self):
        kt = self.files([self.cand(flip_index=40000)])["HookFinderPatch.kt"]
        self.assertIn("const v0, 40000", kt)
        self.assertNotIn("const/16", kt)
    def test_malformed_fields_invalid_not_crash(self):
        for kw in ({"return": None, "action": "return-null"},
                   {"params": "Landroid/app/Activity;"},
                   {"access_flags": "public"},
                   {"class": None}, {"name": 7}):
            files = self.files([self.cand(**kw)])
            kt = files["HookFinderPatch.kt"]
            self.assertNotIn('listOf("L","a"', kt)
        self.assertIn("SKIPPED (invalid)",
                      self.files([self.cand(**{"return": None,
                                               "action": "return-null"})])["HookFinderPatch.kt"])
        self.assertIn("SKIPPED (invalid)",
                      self.files([self.cand(params="Landroid/app/Activity;")])["HookFinderPatch.kt"])

class Round2EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, "com.example")
        finally:
            em.time.sleep = orig
    def test_verdict_baseline_floors(self):
        v = emulator.verdict_for
        self.assertEqual(v({"signals": {"a": 2}}, {"signals": {}}, "ads")[0],
                         "inconclusive")
        self.assertEqual(v({"signals": {"a": 4}}, {"signals": {"a": 1}}, "ads")[0],
                         "failed")  # proportional path needs baseline >= 6
        self.assertEqual(v({"signals": {"a": 4}}, {"signals": {}}, "ads")[0],
                         "worked")
    def test_settings_put_failure_no_verdict(self):
        class DeniedFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[:4] == ("settings", "put", "global", "hookfinder_test") \
                        and args[4] != "0":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 1, "", "permission denied"
                return super().shell(*args, **kw)
        _t, out = self.run_tester(DeniedFake(),
                                  [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertEqual(out["results"][0]["verdict"], "inconclusive")
        self.assertFalse(out["results"][0]["capture_ok"])
    def test_baseline_reset_failure_not_run(self):
        class DeniedFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[:4] == ("settings", "put", "global", "hookfinder_test"):
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 1, "", "permission denied"
                return super().shell(*args, **kw)
        _t, out = self.run_tester(DeniedFake(),
                                  [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "not-run")
        self.assertIn("baseline", out["reason"])
    def test_missing_flip_and_duplicates_skipped_recorded(self):
        class OnlyOneFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "cat":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    if self.flip == "1":
                        return 0, '<node text="home"/>', ""
                    return 0, '<node class="AdView" text="admob"/>', ""
                if args[0] == "logcat" and "-d" in args:
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, ("I App: home" if self.flip == "1"
                               else "I Ads: admob loadAd"), ""
                return super().shell(*args, **kw)
        fake = OnlyOneFake()
        cands = [ecand("R", 1, None),
                 ecand("A", 1, 1),
                 ecand("A2", 1, 1),
                 ecand("B", 1, 3)]
        _t, out = self.run_tester(fake, cands)
        flips = [r["flip"] for r in out["results"]]
        self.assertNotIn(1, flips)  # duplicate flip: neither row tested
        self.assertNotIn(2, flips)  # missing flip never invented
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"R": "missing-flip", "A": "duplicate-flip",
                                   "A2": "duplicate-flip"})
    def test_screenshot_run_dirs_unique_and_settings_output_wins(self):
        base = tempfile.mkdtemp(prefix="hf-shots-")
        server_dir = tempfile.mkdtemp(prefix="hf-server-")
        paths = []
        for _ in range(2):
            _t, out = self.run_tester(
                FakeAdb(), [ecand("A", 1, 1)],
                settings=self.settings(output_dir=base), output_dir=server_dir)
            paths.append(out["baseline"]["screenshot_path"])
            self.assertTrue(out["screenshot_dir"].startswith(base))
            self.assertIn("emulator-run-", out["screenshot_dir"])
        self.assertNotEqual(paths[0], paths[1])
        self.assertTrue(all(Path(pth).exists() for pth in paths))
    def test_foreground_substring_elsewhere_rejected(self):
        class BgFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, ("mCurrentFocus=Window{x com.other/com.other.Main}\n"
                               "Window{y com.example/com.example.Main}"), ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(BgFake(),
                                  [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "not-run")  # baseline capture failed

class Round2UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_serial_output_dir_settings(self):
        self.assertIn('id="setSerial"', self.html)
        self.assertIn('id="setOutputDir"', self.html)
        self.assertIn('serial:$("setSerial").value.trim()', self.html)
        self.assertIn('output_dir:$("setOutputDir").value.trim()', self.html)
    def test_scan_snapshot_stale_and_refresh(self):
        self.assertIn("scanSnapshot=currentInputs()", self.html)
        self.assertIn("inputs changed while the scan was running", self.html)
        self.assertIn("refreshStale()", self.html)
    def test_failed_upload_clears_previous(self):
        self.assertIn("uploadId=null;uploadName=""", self.html)
    def test_rejected_no_checkbox_resurrect_flip_counts(self):
        self.assertIn("selectable=true", self.html)
        self.assertIn("c.flip_index=maxFlip+1", self.html)
        self.assertIn("if(census)c.flip_index=null", self.html)
        self.assertIn("result.funnel.candidates", self.html)
    def test_stale_handlers_and_finally(self):
        self.assertIn("btn.disabled=resultsStale", self.html)
        self.assertIn("Rescan before emulator testing", self.html)
        self.assertIn("Rescan before exporting", self.html)
    def test_show_more_next_nonempty_and_confirm_shots(self):
        self.assertIn("more.dataset.nextTier=nextTier", self.html)
        self.assertIn("confirm_screenshot_path", self.html)
    def test_sink_preserve_locations_sdk_warn(self):
        self.assertIn("keptGeneric", self.html)
        self.assertIn("p.locations[k]=false", self.html)
        self.assertIn("SDK prefix lines need", self.html)


class Round3ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 9,
                "action": "return-early", "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 1, "local_registers": 2}
        base.update(kw); return base
    def files(self, cands, profile=None, app=None):
        return export_patch.generate_patch_files(
            cands, profile or {"id": "ads", "label": "Remove ads"},
            app or {"package": "com.x"})
    def test_obfuscation_matrix(self):
        for cls in ("La;", "Lcom/x/dhk;", "Lcom/x/AB;", "Lcom/x/A1;",
                    "Lcom/x/Ab;", "Lads;", "Lfoo;"):
            self.assertTrue(export_patch._is_obfuscated(cls), cls)
        for cls in ("Lcom/foo/Load;", "Lcom/foo/Login;", "Lcom/foo/Label;",
                    "Lcom/x/InterstitialAd;"):
            self.assertFalse(export_patch._is_obfuscated(cls), cls)
        # Load.show with anchors keeps definingClass; without anchors not weak
        kt = self.files([self.cand(**{"class": "Lcom/foo/Load;",
                                      "id": "Lcom/foo/Load;->show()V",
                                      "strings": []})])["HookFinderPatch.kt"]
        self.assertIn('definingClass = "Lcom/foo/Load;"', kt)
        self.assertIn("addInstructions(0", kt)
    def test_name_pinnable_matrix(self):
        for name in ("show", "flush", "screen", "fetch", "close", "abcde"):
            self.assertTrue(export_patch._name_pinnable(name), name)
        for name in ("uef", "ab", "abcd", "b"):
            self.assertFalse(export_patch._name_pinnable(name), name)
    def test_census_missing_flip_is_census_not_missing(self):
        c = self.cand(action="census-only"); del c["flip_index"]
        files = self.files([c])
        self.assertIn("SKIPPED (census)", files["HookFinderPatch.kt"])
        self.assertIn("missing-flip 0", files["README.txt"])
    def test_flip_upper_bound(self):
        kt = self.files([self.cand(flip_index=2**31 - 1)])["HookFinderPatch.kt"]
        self.assertIn(f"const v0, {2**31 - 1}", kt)
        files = self.files([self.cand(flip_index=3000000000)])
        self.assertIn("SKIPPED (missing-flip)", files["HookFinderPatch.kt"])
        self.assertNotIn("3000000000", files["HookFinderPatch.kt"])
    def test_duplicate_flip_first_usable_owns(self):
        # Round 5 supersedes first-usable: both rows rejected so export
        # subset and emulator tier scope cannot disagree on identity.
        unknown = self.cand(action="unknown")
        usable = self.cand(id="Lcom/x/Ads;->load()V", name="load")
        files = self.files([unknown, usable])
        kt = files["HookFinderPatch.kt"]
        self.assertIn("usable 0", files["README.txt"])
        self.assertIn("duplicate-flip 2", files["README.txt"])
        self.assertNotIn("addInstructions(0", kt)
    def test_package_injection_placeholder(self):
        files = self.files([self.cand()],
                           app={"package": "com.x; echo PWNED #"})
        self.assertNotIn("echo PWNED", files["README.txt"])
        self.assertNotIn("echo PWNED", files["HookFinderPatch.kt"])
        self.assertIn("<your.package.name>", files["README.txt"])
    def test_surrogate_anchor_zip(self):
        c = self.cand(strings=[{"value": "bad\ud800anchor", "count": 1}])
        files = self.files([c])
        self.assertIn("\\ud800", files["HookFinderPatch.kt"])
        data = export_patch.patch_zip([c], {"id": "ads", "label": "Ads"},
                                      {"package": "com.x"})
        self.assertTrue(data.startswith(b"PK"))
    def test_malformed_rows_profile_app(self):
        files = export_patch.generate_patch_files(
            [None, "x", self.cand()], None, None)
        self.assertIn("usable 1", files["README.txt"])
        self.assertIn("invalid-action 2", files["README.txt"])
        html = export_patch.report_html(
            {"candidates": ["x", None, self.cand()], "app": "x",
             "funnel": [], "rejected_by_reason": []}, None)
        self.assertIn("HookFinder report", html)
        self.assertIn("SKIPPED (invalid)",
                      self.files([self.cand(**{"class": ""})])["HookFinderPatch.kt"])
        self.assertIn("SKIPPED (invalid)",
                      self.files([self.cand(name="")])["HookFinderPatch.kt"])

class Round3EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, package="com.example", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, package)
        finally:
            em.time.sleep = orig
    def test_census_unknown_missing_never_flip_tested(self):
        fake = FakeAdb()
        cands = [
            {"id": "C", "tier": 3, "action": "census-only", "flip_index": None},
            {"id": "U", "tier": 1, "action": "unknown", "flip_index": 7},
            {"id": "E", "tier": 1, "action": "", "flip_index": 8},
            ecand("A", 1, 1),
        ]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        puts = [c[-1] for c in fake.calls if "hookfinder_test" in c]
        self.assertNotIn("7", puts); self.assertNotIn("8", puts)
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"C": "census-only", "U": "unknown-action",
                                   "E": "unknown-action"})
    def test_all_census_not_run_no_baseline(self):
        fake = FakeAdb()
        _t, out = self.run_tester(fake, [
            {"id": "C", "tier": 5, "action": "census-only", "flip_index": None}],
            settings=self.settings(max_tier=5))
        self.assertEqual(out["status"], "not-run")
        self.assertEqual(out["skipped"][0]["reason"], "census-only")
        self.assertFalse(any("hookfinder_test" in c for c in fake.calls))
    def test_invalid_package_refused(self):
        _t, out = self.run_tester(
            FakeAdb(), [ecand("A", 1, 1)],
            package="com.x; echo PWNED #")
        self.assertEqual(out["status"], "not-run")
        self.assertIn("invalid package", out["reason"])
    def test_foreground_prefix_package_rejected(self):
        class PrefixFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, "mCurrentFocus=Window{x com.example2/com.example2.Main}", ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(PrefixFake(), [
            ecand("A", 1, 1)])
        self.assertEqual(out["status"], "not-run")  # baseline capture failed
    def test_flip_cap_and_minor_guards(self):
        self.assertIsNone(emulator.EmulatorTester._flip_of(
            {"flip_index": 3000000000}))
        self.assertEqual(emulator.EmulatorTester._flip_of(
            {"flip_index": 2**31 - 1}), 2**31 - 1)
        self.assertEqual(emulator.signal_words("custom", "admob"), ("admob",))
        self.assertEqual(emulator._clamp_int(float("inf"), 1, 60, 6), (6, False))

class Round3UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_state_warnings_rendered(self):
        self.assertIn('id="stateWarnings"', self.html)
        self.assertIn("renderStateWarnings()", self.html)
        self.assertIn("state.warnings", self.html)
        self.assertIn("refreshStateWarnings()", self.html)
    def test_config_version_in_snapshot(self):
        self.assertIn("configVersion", self.html)
        self.assertIn("a.configVersion===b.configVersion", self.html)
        self.assertGreaterEqual(self.html.count("configVersion++"), 4)
    def test_sink_names_preserved_and_import_reset(self):
        self.assertIn("sinkRuleNames", self.html)
        self.assertIn("delete copy.names", self.html)  # canonical name_in write
        self.assertIn("sink_names", self.html)
        self.assertIn('input.value="";if(!f)return;', self.html)
    def test_esc_tier_profile_and_census_selection(self):
        self.assertIn("tierNum", self.html)
        self.assertIn('data-prof="${esc(id)}"', self.html)
        self.assertIn('c.action!=="census-only"', self.html)
        self.assertIn("existingFlips.has(c.flip_index)", self.html)


class Round4ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 9,
                "action": "return-early", "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 5, "local_registers": 2}
        base.update(kw); return base
    def files(self, cands):
        return export_patch.generate_patch_files(
            cands, {"id": "ads", "label": "Remove ads"}, {"package": "com.x"})
    def test_skipped_then_usable_same_flip_one_declaration(self):
        unknown = self.cand(action="unknown", name="load",
                            id="Lcom/x/Ads;->load()V",
                            strings=[{"value": "unknownanchor", "count": 1}])
        files = self.files([unknown, self.cand()])
        kt = files["HookFinderPatch.kt"]
        self.assertEqual(kt.count("object Hook5Fingerprint"), 0)
        self.assertEqual(kt.count("SKIPPED (duplicate)"), 2)
        self.assertIn("duplicate-flip 2", files["README.txt"])
    def test_two_skipped_same_flip_one_declaration(self):
        a = self.cand(action="unknown")
        b = self.cand(action="census-only", name="load",
                      id="Lcom/x/Ads;->load()V")
        kt = self.files([a, b])["HookFinderPatch.kt"]
        self.assertEqual(kt.count("object Hook5Fingerprint"), 0)
        self.assertEqual(kt.count("Fingerprint omitted: duplicate."), 2)
    def test_report_fingerprint_matches_2plus(self):
        html = export_patch.report_html(
            {"candidates": [self.cand(fingerprint_matches=2),
                            self.cand(fingerprint_matches=1, flip_index=6)],
             "app": {}, "funnel": {}, "rejected_by_reason": {},
             "sdks_found": []}, {"label": "Ads"})
        self.assertIn("<td>2+</td>", html)
        self.assertIn("<td>1</td>", html)

class Round4EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, package="com.example", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, package)
        finally:
            em.time.sleep = orig
    def test_weak_unsafe_invalid_never_flip_tested(self):
        fake = FakeAdb()
        cands = [
            ecand("W", 1, 11, **{"class": "La;", "name": "b", "strings": []}),
            ecand("R", 1, 12, local_registers=0),
            ecand("I", 1, 13, action="return-true"),  # void return
            ecand("A", 1, 1),
        ]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        puts = [c[-1] for c in fake.calls if "hookfinder_test" in c]
        for bad in ("11", "12", "13"):
            self.assertNotIn(bad, puts)
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"W": "weak", "R": "unsafe-register",
                                   "I": "invalid"})
    def test_duplicate_flip_first_usable_tested(self):
        # Round 5: neither duplicate is tested, even first-usable.
        fake = FakeAdb()
        cands = [ecand("W", 1, 5, **{"class": "La;", "name": "b",
                                     "strings": []}),
                 ecand("A", 1, 5), ecand("B", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        self.assertEqual([r["id"] for r in out["results"]], ["B"])
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"W": "duplicate-flip", "A": "duplicate-flip"})
    def test_skipped_present_on_device_error(self):
        fake = FakeAdb(devices=())
        cands = [{"id": "C", "tier": 1, "action": "census-only",
                  "flip_index": None},
                 ecand("A", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "not-run")
        self.assertEqual(out["skipped"][0]["reason"], "census-only")
    def test_invalid_tiers_recorded_tier0_not_tested(self):
        fake = FakeAdb()
        cands = [ecand("S", "1", 21), ecand("Z", 0, 22),
                 ecand("B", True, 23), ecand("A", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        puts = [c[-1] for c in fake.calls if "hookfinder_test" in c]
        for bad in ("21", "22", "23"):
            self.assertNotIn(bad, puts)
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"S": "invalid-tier", "Z": "invalid-tier",
                                   "B": "invalid-tier"})
    def test_foreground_current_focus_wins_over_resumed(self):
        class MultiFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, ("mCurrentFocus=Window{x com.other/com.other.Main}\n"
                               "topResumedActivity=ActivityRecord{y com.example/com.example.Main}"), ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(MultiFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "not-run")  # baseline capture failed
    def test_foreground_resumed_fallback_without_current_focus(self):
        class ResumedFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, "topResumedActivity=ActivityRecord{y com.example/com.example.Main}", ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(ResumedFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")

class Round4UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_census_checkbox_disabled_and_zero_check(self):
        self.assertIn('type="checkbox" disabled', self.html)
        self.assertIn("Census only, not selectable", self.html)
        self.assertIn("selectedIds().length===0", self.html)
        self.assertNotIn("selectedSet.size===0", self.html)
    def test_sink_multi_key_union_canonical(self):
        self.assertIn("[s.name_in,s.names,s.sink_names,s.name]", self.html)
        self.assertIn("delete copy.names;delete copy.sink_names;delete copy.name;",
                      self.html)
        self.assertIn("copy.name_in=kept", self.html)
    def test_resurrect_invalid_flip_reassigned(self):
        self.assertIn("Number.isInteger(f)&&f>=1&&f<=2147483647", self.html)
        self.assertIn("!validFlip(c.flip_index)", self.html)
    def test_fingerprint_matches_2plus(self):
        self.assertIn('>=2?"2+"', self.html)


class Round5ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": "Lcom/x/Ads;->show()V", "class": "Lcom/x/Ads;",
                "name": "show", "return": "V", "params": [],
                "access_flags": 9, "action": "return-early",
                "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 5,
                "local_registers": 2}
        base.update(kw); return base
    def files(self, cands):
        return export_patch.generate_patch_files(
            cands, {"id": "ads", "label": "Remove ads"}, {"package": "com.x"})
    def test_classify_ambiguous_no_body_malformed(self):
        cases = [
            ({"fingerprint_matches": 2}, "ambiguous"),
            ({"fingerprint_matches": 0}, "ambiguous"),
            ({"fingerprint_matches": True}, "ambiguous"),
            ({"has_body": False}, "no-body"),
            ({"access_flags": 0x401}, "no-body"),   # abstract
            ({"access_flags": 0x109}, "no-body"),   # native
            ({"access_flags": 0x10001}, "no-body"), # constructor
            ({"name": "<init>"}, "no-body"),
            ({"name": "<clinit>"}, "no-body"),
            ({"action": "return-null", "return": "L"}, "invalid"),
            ({"action": "return-null", "return": "["}, "invalid"),
            ({"params": ["L"]}, "invalid"),
            ({"class": "La;", "name": "b",
              "strings": [{"value": "ab", "count": 1}]}, "weak"),
        ]
        for kw, reason in cases:
            self.assertEqual(export_patch._classify(self.cand(**kw)), reason, kw)
            kt = self.files([self.cand(**kw)])["HookFinderPatch.kt"]
            self.assertIn(f"SKIPPED ({reason})", kt, kw)
            self.assertNotIn("addInstructions(0", kt, kw)
        self.assertIsNone(export_patch._classify(
            self.cand(fingerprint_matches=1, has_body=True)))
    def test_report_sdks_found_malformed(self):
        for sdks in (123, None, "admob", {"x": 1}):
            html = export_patch.report_html(
                {"candidates": [], "sdks_found": sdks}, {"label": "Ads"})
            self.assertIn("SDKs found:", html)

class Round5EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, package="com.example", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, package)
        finally:
            em.time.sleep = orig
    def test_ambiguous_and_no_body_never_tested(self):
        fake = FakeAdb()
        cands = [ecand("M", 1, 11, fingerprint_matches=2),
                 ecand("N", 1, 12, has_body=False),
                 ecand("A", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"M": "ambiguous", "N": "no-body"})
    def test_logcat_clear_and_dump_rm_failure_capture_error(self):
        for fail_args in (("logcat", "-c"), ("rm", "-f")):
            class FailFake(FakeAdb):
                def shell(self, *args, **kw):
                    if args[:2] == fail_args:
                        self.calls.append(self._argv(["shell"] + list(args)))
                        return 1, "", "denied"
                    return super().shell(*args, **kw)
            _t, out = self.run_tester(FailFake(), [ecand("A", 1, 1)])
            self.assertEqual(out["status"], "not-run", fail_args)
            self.assertIn("baseline", out["reason"])
    def test_foreground_brace_and_popup_fallback(self):
        class BraceFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, "mCurrentFocus=Window{x com.example}", ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(BraceFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        class PopupFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 0, ("mCurrentFocus=Window{x PopupWindow:123}\n"
                               "topResumedActivity=ActivityRecord{y com.example/com.example.Main}"), ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(PopupFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
    def test_duplicate_across_tier_scope_rejected(self):
        fake = FakeAdb()
        cands = [ecand("A", 4, 5), ecand("B", 1, 5), ecand("C", 1, 1)]
        _t, out = self.run_tester(fake, cands)  # max_tier default 3
        self.assertEqual([r["id"] for r in out["results"]], ["C"])
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"B": "duplicate-flip"})

class Round5UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_settings_save_applies_mode_depth_render(self):
        self.assertIn("shownTier=depth;", self.html)
        self.assertIn('[name=mode][value="${d.settings.mode', self.html)
        self.assertIn("if(result)renderResults();", self.html)
    def test_resurrect_ceiling_leaves_null_with_message(self):
        self.assertIn("maxFlip>=2147483647", self.html)
        self.assertIn("flipCeiling", self.html)
        self.assertIn("cannot be exported or flip-tested", self.html)


class Round6ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": "Lcom/x/Ads;->show()V", "class": "Lcom/x/Ads;",
                "name": "show", "return": "V", "params": [],
                "access_flags": 9, "action": "return-early",
                "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 5,
                "local_registers": 2}
        base.update(kw); return base
    def test_classify_garbage_class_name_has_body(self):
        cases = [({"class": "not a descriptor !!!"}, "invalid"),
                 ({"class": "com.x.Ads"}, "invalid"),
                 ({"class": "[Lcom/x/Ads;"}, "invalid"),
                 ({"name": "show\tAd"}, "invalid"),
                 ({"has_body": 0}, "no-body"),
                 ({"has_body": "yes"}, "no-body"),
                 ({"has_body": None}, "no-body")]
        for kw, reason in cases:
            self.assertEqual(export_patch._classify(self.cand(**kw)), reason, kw)
        self.assertIsNone(export_patch._classify(self.cand(has_body=True)))
        self.assertIsNone(export_patch._classify(self.cand()))  # absent = legacy
        # Space names are legal dex SimpleNames (Kotlin backtick names).
        self.assertIsNone(export_patch._classify(
            self.cand(name="show Ad now")))

class Round6EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, package="com.example", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, package)
        finally:
            em.time.sleep = orig
    def test_logcat_read_failure_capture_error(self):
        class FailFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[:2] == ("logcat", "-d"):
                    self.calls.append(self._argv(["shell"] + list(args)))
                    return 1, "", "permission denied"
                return super().shell(*args, **kw)
        _t, out = self.run_tester(FailFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "not-run")
        self.assertIn("logcat read failed", out["reason"])
    def test_final_reset_failure_surfaced_and_retried(self):
        class ResetFailFake(FakeAdb):
            def __init__(self):
                super().__init__(); self.reset_attempts = 0
            def shell(self, *args, **kw):
                # Only the final reset fails: flip is "1" (winner) and
                # the value being written is "0" after testing. Baseline
                # reset writes 0 while flip is already 0, so gate on
                # having seen a non-zero flip first.
                if args[:4] == ("settings", "put", "global", "hookfinder_test") \
                        and args[4] == "0" and self.flip != "0":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    self.reset_attempts += 1
                    return 1, "", "denied"
                return super().shell(*args, **kw)
        fake = ResetFailFake()
        _t, out = self.run_tester(fake, [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertIn("reset_error", out)
        self.assertIn("hooks active", out["reset_error"])
        self.assertEqual(fake.reset_attempts, 2)  # retried once
        self.assertEqual(fake.flip, "1")  # still on, but now reported
    def test_final_reset_transient_failure_recovers(self):
        class FlakyFake(FakeAdb):
            def __init__(self):
                super().__init__(); self.failed_once = False
            def shell(self, *args, **kw):
                if args[:4] == ("settings", "put", "global", "hookfinder_test") \
                        and args[4] == "0" and self.flip != "0" \
                        and not self.failed_once:
                    self.calls.append(self._argv(["shell"] + list(args)))
                    self.failed_once = True
                    return 1, "", "denied"
                return super().shell(*args, **kw)
        fake = FlakyFake()
        _t, out = self.run_tester(fake, [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertNotIn("reset_error", out)
        self.assertEqual(fake.flip, "0")
    def test_foreground_activity_fallback_no_focus_line(self):
        class NoFocusFake(FakeAdb):
            def shell(self, *args, **kw):
                if args[0] == "dumpsys":
                    self.calls.append(self._argv(["shell"] + list(args)))
                    if args[1] == "window":
                        return 0, "WINDOW MANAGER WINDOWS (dumpsys window windows)\n  Window #0: x", ""
                    return 0, "topResumedActivity=ActivityRecord{y com.example/com.example.Main}", ""
                return super().shell(*args, **kw)
        _t, out = self.run_tester(NoFocusFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
    def test_garbage_class_name_never_tested(self):
        fake = FakeAdb()
        cands = [ecand("G", 1, 11, **{"class": "not a descriptor !!!"}),
                 ecand("H", 1, 12, has_body=0),
                 ecand("A", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"G": "invalid", "H": "no-body"})

class Round6UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_emulator_sends_selected_candidates_only(self):
        self.assertIn("candidates:(result.candidates||[]).filter(c=>sel.has(c.id))",
                      self.html)
        self.assertIn("body:JSON.stringify({result:testResult})", self.html)
        self.assertIn("Select at least one candidate before emulator testing",
                      self.html)
    def test_reset_error_shown(self):
        self.assertIn("emu.reset_error", self.html)
        self.assertIn("Flip reset failed", self.html)
    def test_stripped_keys_surfaced_and_form_refreshed(self):
        self.assertIn("function strippedNote(d)", self.html)
        self.assertIn("Stripped unknown keys: ", self.html)
        # settings + profile save + reset + import all surface it
        self.assertGreaterEqual(self.html.count("strippedNote(d)"), 4)
        self.assertIn("fillSettings();  // form must match persisted settings",
                      self.html)


class Round7ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": "Lcom/x/Ads;->show()V", "class": "Lcom/x/Ads;",
                "name": "show", "return": "V", "params": [],
                "access_flags": 9, "action": "return-early",
                "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 5,
                "local_registers": 2}
        base.update(kw); return base
    def test_trailing_newline_package_and_descriptors_rejected(self):
        self.assertFalse(export_patch.valid_package("com.example\n"))
        self.assertFalse(emulator.valid_package("com.example\n"))
        self.assertTrue(export_patch.valid_package("com.example"))
        self.assertTrue(emulator.valid_package("com.example"))
        cases = [
            {"class": "Lcom/x/Ads;\n"},
            {"params": ["I\n"]},
            {"action": "return-null", "return": "Lcom/x/Ads;\n"},
            {"return": "V\n"},
        ]
        for kw in cases:
            self.assertEqual(export_patch._classify(self.cand(**kw)),
                             "invalid", kw)
        files = export_patch.generate_patch_files(
            [self.cand()], {"id": "ads", "label": "Remove ads"},
            {"package": "com.example\n"})
        self.assertIn("<your.package.name>", files["README.txt"])
        self.assertNotIn("com.example\n", files["README.txt"])
    def test_dex_simple_name_validation(self):
        # Forbidden in a dex SimpleName: . ; [ / < > and control chars.
        for name in ("showAd;evil", "show/Ad", "show.Ad",
                     "show[Ad", "show<Ad>", "show\tAd", ""):
            self.assertEqual(export_patch._classify(self.cand(name=name)),
                             "invalid", name)
        # Legal SimpleNames (Kotlin backtick / obfuscated shapes).
        for name in ("showAd", "access$000", "lambda$show$0",
                     "$deserializeLambda$", "_show", "a1", "9show",
                     "-show", "show-ad", "show ad", "show:ad"):
            self.assertIsNone(export_patch._classify(self.cand(name=name)),
                              name)
        # Angle-bracket constructors stay no-body, not invalid.
        for name in ("<init>", "<clinit>"):
            self.assertEqual(export_patch._classify(self.cand(name=name)),
                             "no-body", name)

class Round7EmulatorTest(unittest.TestCase):
    def settings(self, **emu):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        s["emulator"]["output_dir"] = tempfile.mkdtemp(prefix="hf-emu-")
        s["emulator"].update(emu); return s
    def run_tester(self, fake, cands, settings=None, package="com.example", **kw):
        import hookfinder.emulator as em
        orig = em.time.sleep; em.time.sleep = lambda s: None
        try:
            tester = em.EmulatorTester(settings or self.settings(), "ads",
                                       adb_obj=fake, **kw)
            return tester, tester.test(cands, package)
        finally:
            em.time.sleep = orig
    def test_screencap_failure_and_non_png_not_saved(self):
        class ShotFake(FakeAdb):
            def __init__(self, rc, payload):
                super().__init__(); self.shot_rc = rc; self.payload = payload
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return self.shot_rc, self.payload, "denied"
                return super().run(args, timeout=timeout, binary=binary)
        for rc, payload in ((1, b"x" * 300), (0, b"x" * 300),
                            (0, b"\x89PNG" + b"x" * 300),
                            (0, b"\x89PNG\r\n\x1a\n" + b"x" * 50)):
            _t, out = self.run_tester(ShotFake(rc, payload),
                                      [ecand("A", 1, 1)])
            # Verdict still issued from UI/logcat; only the image is lost.
            self.assertEqual(out["status"], "done", (rc, payload[:8]))
            self.assertIsNone(out["baseline"]["screenshot_path"])
            self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
            self.assertIn("screenshot", out["baseline"]["screenshot_warning"])
            self.assertIsNone(out["results"][0]["screenshot_path"])
            self.assertIn("screenshot",
                          out["results"][0]["screenshot_warning"])
            self.assertIsNone(out["screenshot_dir"])
        # Trailing-newline package refused before adb shell use.
        _t, out = self.run_tester(FakeAdb(), [ecand("A", 1, 1)],
                                  package="com.example\n")
        self.assertEqual(out["status"], "not-run")
        self.assertIn("invalid package", out["reason"])
    def test_non_dex_name_never_tested(self):
        fake = FakeAdb()
        cands = [ecand("G", 1, 11, name="showAd;evil"),
                 ecand("H", 1, 12, name="show/Ad"),
                 ecand("A", 1, 1)]
        _t, out = self.run_tester(fake, cands)
        self.assertEqual(out["status"], "done")
        reasons = {r["id"]: r["reason"] for r in out["skipped"]}
        self.assertEqual(reasons, {"G": "invalid", "H": "invalid"})

class Round7UiStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parent.parent /
                    "hookfinder" / "ui.html").read_text(encoding="utf-8")
    def test_screenshot_warning_shown(self):
        self.assertIn("screenshot_warning", self.html)
        self.assertIn("confirm_screenshot_warning", self.html)
        self.assertIn("Screenshot warning: ", self.html)


class Round8ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": "Lcom/x/Ads;->show()V", "class": "Lcom/x/Ads;",
                "name": "show", "return": "V", "params": [],
                "access_flags": 9, "action": "return-early",
                "strings": [{"value": "admob", "count": 1}],
                "tier": 1, "score": 90, "flip_index": 5,
                "local_registers": 2}
        base.update(kw); return base
    def test_package_ascii_only(self):
        for pkg in ("com.exämple", "com.example.äpp", "cöm.example"):
            self.assertFalse(export_patch.valid_package(pkg), pkg)
            self.assertFalse(emulator.valid_package(pkg), pkg)
        for pkg in ("com.example", "com.example_app2", "a.b"):
            self.assertTrue(export_patch.valid_package(pkg), pkg)
            self.assertTrue(emulator.valid_package(pkg), pkg)
        files = export_patch.generate_patch_files(
            [self.cand()], {"id": "ads", "label": "Remove ads"},
            {"package": "com.exämple"})
        self.assertIn("<your.package.name>", files["README.txt"])
        self.assertNotIn("exämple", files["README.txt"])
    def test_simple_name_consistency(self):
        # Head/tail Unicode position no longer matters.
        for name in ("showÉ", "éshow", "show-ad", "show ad", "show:ad"):
            self.assertIsNone(export_patch._classify(self.cand(name=name)),
                              name)
        for cls in ("Lcom/x/Adé;", "Lcom/x/Éds;", "Lcom/x/2Ads;",
                    "Lcom/x/A-B;", "Lcom/x/My Ads;"):
            self.assertIsNone(
                export_patch._classify(self.cand(**{"class": cls})), cls)
        for name in ("show;ad", "show/ad", "show.ad", "show[ad",
                     "show<ad", "show>ad", "show\x01ad", "show\x7fad"):
            self.assertEqual(export_patch._classify(self.cand(name=name)),
                             "invalid", name)
        for cls in ("Lcom/x/Ad;s;", "Lcom//Ads;", "L;", "Lcom/x/Ads",
                    "Lcom/x/Ads;;", "[Lcom/x/Ads;", "com.x.Ads"):
            self.assertEqual(
                export_patch._classify(self.cand(**{"class": cls})),
                "invalid", cls)
        # Params/return descriptors follow the same segment rules.
        self.assertIsNone(export_patch._classify(
            self.cand(params=["Lcom/x/2Ads;", "[I", "[[Lcom/x/A-B;"])))
        self.assertIsNone(export_patch._classify(
            self.cand(action="return-null", **{"return": "Lcom/x/Éds;"})))
        for kw in ({"params": ["[V"]}, {"params": ["L;"]},
                   {"params": ["Lcom/x/Ads"]},
                   {"action": "return-null", "return": "Lcom/x/Ad;s;"}):
            self.assertEqual(export_patch._classify(self.cand(**kw)),
                             "invalid", kw)

class Round8EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def test_truncated_png_not_saved(self):
        class ShotFake(FakeAdb):
            def __init__(self, payload):
                super().__init__(); self.payload = payload
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return 0, self.payload, ""
                return super().run(args, timeout=timeout, binary=binary)
        magic = b"\x89PNG\r\n\x1a\n"
        ihdr = b"\x00\x00\x00\x0dIHDR"
        iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
        for payload in (magic + b"x" * 300,                # no IHDR/IEND
                        magic + ihdr + b"\x00" * 200,      # no IEND
                        magic + ihdr + b"x" * 200,         # truncated body
                        VALID_PNG + b"junk",               # IEND not last
                        magic + b"\x00\x00\x00\x0cIHDR" + b"x" * 200 + iend,
                        magic + ihdr + b"x" * 10 + iend):  # <=100 bytes
            _t, out = self.run_tester(ShotFake(payload), [ecand("A", 1, 1)])
            self.assertEqual(out["status"], "done", payload[:16])
            self.assertIsNone(out["baseline"]["screenshot_path"])
            self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
            self.assertIn("screenshot", out["baseline"]["screenshot_warning"])
            self.assertIsNone(out["screenshot_dir"])
        # Complete PNG still saved and counted, no warning.
        _t, out = self.run_tester(ShotFake(VALID_PNG), [ecand("A", 1, 1)])
        self.assertEqual(out["baseline"]["screenshot_bytes"], len(VALID_PNG))
        self.assertTrue(Path(out["baseline"]["screenshot_path"]).exists())
        self.assertIsNone(out["baseline"]["screenshot_warning"])
    def test_non_ascii_package_refused(self):
        _t, out = self.run_tester(FakeAdb(), [ecand("A", 1, 1)],
                                  package="com.exämple")
        self.assertEqual(out["status"], "not-run")
        self.assertIn("invalid package", out["reason"])

class Round9EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def test_png_chunk_structure_required(self):
        ihdr = png_chunk(b"IHDR", PNG_IHDR_DATA)
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        idat = png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        iend = png_chunk(b"IEND", b"")
        def corrupt_crc(chunk):
            return chunk[:-1] + bytes([chunk[-1] ^ 0xff])
        bad_payloads = (
            # Round 9 repro: IHDR header + padding + IEND, no IHDR
            # data/CRC and no IDAT at all.
            PNG_MAGIC + b"\x00\x00\x00\x0dIHDR" + b"\x00" * 200 + iend,
            PNG_MAGIC + ihdr + text + iend,            # no IDAT
            PNG_MAGIC + ihdr + text
            + png_chunk(b"IDAT", b"") + iend,          # empty IDAT only
            PNG_MAGIC + corrupt_crc(ihdr) + text + idat + iend,
            PNG_MAGIC + ihdr + text + corrupt_crc(idat) + iend,
            PNG_MAGIC + ihdr + text + idat + corrupt_crc(iend),
            # Chunk length claims more data than the payload holds.
            PNG_MAGIC + ihdr + struct.pack(">I", 100000) + b"IDAT"
            + b"x" * 200 + iend,
            PNG_MAGIC + text + ihdr + idat + iend,     # IHDR not first
            PNG_MAGIC + ihdr + ihdr + text + idat + iend,  # duplicate IHDR
            PNG_MAGIC + ihdr + text + idat + iend + text,  # chunk after IEND
            PNG_MAGIC + ihdr + text + idat[:-3] + iend,    # truncated CRC
            # Complete IHDR chunk but impossible header fields.
            PNG_MAGIC + png_chunk(
                b"IHDR", struct.pack(">IIBBBBB", 0, 1, 8, 2, 0, 0, 0))
            + text + idat + iend,
        )
        for payload in bad_payloads:
            self.assertFalse(emulator._valid_png(payload), payload[:24])
        class ShotFake(FakeAdb):
            def __init__(self, payload):
                super().__init__(); self.payload = payload
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return 0, self.payload, ""
                return super().run(args, timeout=timeout, binary=binary)
        # Structurally empty image is not saved/counted end to end;
        # verdict still issues from UI/logcat evidence.
        _t, out = self.run_tester(ShotFake(bad_payloads[0]),
                                  [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertIsNone(out["baseline"]["screenshot_path"])
        self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
        self.assertIn("screenshot", out["baseline"]["screenshot_warning"])
        self.assertIsNone(out["screenshot_dir"])
        # Split IDAT chunks with correct CRCs are a real screenshot.
        split = (PNG_MAGIC + ihdr + text
                 + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")[:4])
                 + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")[4:])
                 + iend)
        self.assertTrue(emulator._valid_png(split))
        self.assertTrue(emulator._valid_png(VALID_PNG))
        _t, out = self.run_tester(ShotFake(split), [ecand("A", 1, 1)])
        self.assertEqual(out["baseline"]["screenshot_bytes"], len(split))
        self.assertTrue(Path(out["baseline"]["screenshot_path"]).exists())
        self.assertIsNone(out["baseline"]["screenshot_warning"])

class Round10EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def make_png(self, width=1, height=1, bit_depth=8, color_type=2,
                 interlace=0, raw=None, idat_payload=None, extra_chunks=()):
        ihdr = png_chunk(b"IHDR", struct.pack(
            ">IIBBBBB", width, height, bit_depth, color_type, 0, 0,
            interlace))
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        if idat_payload is None:
            idat_payload = zlib.compress(raw)
        plte = b""
        if color_type == 3:
            entries = min(2 ** bit_depth, 256)
            plte = png_chunk(b"PLTE", b"\x00\x00\x00" * entries)
        return (PNG_MAGIC + ihdr + text + plte
                + png_chunk(b"IDAT", idat_payload)
                + b"".join(extra_chunks) + png_chunk(b"IEND", b""))
    def test_png_idat_contents_validated(self):
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        good_raw = b"\x00\x00\x00\x00"  # 1x1 RGB8: filter + 3 bytes
        bad_payloads = (
            # Round 10 repro: framed/CRC-correct IDAT that is not a
            # zlib stream at all.
            self.make_png(idat_payload=b"x" * 200),
            # Zlib stream decompressing to the wrong scanline size.
            self.make_png(raw=b"\x00\x00\x00"),          # one short
            self.make_png(raw=good_raw + b"\x00"),       # one long
            self.make_png(raw=b""),                      # empty image
            # Invalid filter byte.
            self.make_png(raw=b"\x09\x00\x00\x00"),
            # Trailing garbage / truncation inside the zlib stream.
            self.make_png(idat_payload=zlib.compress(good_raw) + b"junk"),
            self.make_png(idat_payload=zlib.compress(good_raw)[:-3]),
            # Dimensions past the PNG limit (2**31-1), either axis.
            self.make_png(width=0xffffffff, raw=good_raw),
            self.make_png(height=0x80000000, raw=good_raw),
            # Legal dimensions the IDAT cannot possibly cover.
            self.make_png(width=100000, height=100000, raw=good_raw),
        )
        for payload in bad_payloads:
            self.assertFalse(emulator._valid_png(payload), payload[:24])
        # Non-consecutive IDAT: split by an ancillary chunk.
        ihdr = png_chunk(b"IHDR", PNG_IHDR_DATA)
        comp = zlib.compress(good_raw)
        split_bad = (PNG_MAGIC + ihdr + text
                     + png_chunk(b"IDAT", comp[:4]) + text
                     + png_chunk(b"IDAT", comp[4:])
                     + png_chunk(b"IEND", b""))
        self.assertFalse(emulator._valid_png(split_bad))
        # End to end: undecodable IDAT is not saved/counted, warning
        # shown, verdict still issues from UI/logcat evidence.
        class ShotFake(FakeAdb):
            def __init__(self, payload):
                super().__init__(); self.payload = payload
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return 0, self.payload, ""
                return super().run(args, timeout=timeout, binary=binary)
        _t, out = self.run_tester(ShotFake(bad_payloads[0]),
                                  [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertIsNone(out["baseline"]["screenshot_path"])
        self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
        self.assertIn("screenshot", out["baseline"]["screenshot_warning"])
        self.assertIsNone(out["screenshot_dir"])
    def test_png_scanline_sizes_by_color_bit_interlace(self):
        # (width, height, bit_depth, color_type, interlace, raw)
        # Raw built from the spec row sizes; each must validate, and
        # dropping one byte must break it.
        def raw_for(rows):
            return b"".join(bytes([i % 5]) + b"\x00" * (n - 1)
                            for i, n in enumerate(rows))
        cases = []
        cases.append((9, 2, 1, 0, 0, raw_for([3, 3])))       # gray 1-bit packed
        cases.append((5, 3, 2, 0, 0, raw_for([3, 3, 3])))    # gray 2-bit
        cases.append((3, 2, 4, 3, 0, raw_for([3, 3])))       # palette 4-bit
        cases.append((4, 2, 8, 3, 0, raw_for([5, 5])))       # palette 8
        cases.append((2, 2, 16, 2, 0, raw_for([13, 13])))    # RGB 16
        cases.append((3, 2, 8, 6, 0, raw_for([13, 13])))     # RGBA 8
        cases.append((3, 2, 16, 4, 0, raw_for([13, 13])))    # gray+alpha 16
        cases.append((2, 3, 8, 0, 0, raw_for([3, 3, 3])))    # gray 8
        # Adam7 8x8 RGB8 pass dims: 1x1,1x1,2x1,2x2,4x2,4x4,8x4.
        adam_rows = ([4] + [4] + [7] + [7, 7] + [13, 13]
                     + [13] * 4 + [25] * 4)
        cases.append((8, 8, 8, 2, 1, raw_for(adam_rows)))
        # Adam7 1x1: only pass 1 has a pixel.
        cases.append((1, 1, 8, 2, 1, raw_for([4])))
        # Adam7 sub-byte: 9x9 gray 1-bit pass widths 2,1,3,3,5,4,9
        # -> row bytes 1+ceil(pw/8); pass heights 2,2,1,3,2,5,4.
        sub_rows = ([2, 2] + [2, 2] + [2] + [2, 2, 2] + [2, 2]
                    + [2] * 5 + [3] * 4)
        cases.append((9, 9, 1, 0, 1, raw_for(sub_rows)))
        for w, h, depth, color, inter, raw in cases:
            png = self.make_png(w, h, depth, color, inter, raw=raw)
            self.assertTrue(emulator._valid_png(png), (w, h, depth, color, inter))
            short = self.make_png(w, h, depth, color, inter,
                                  raw=raw[:-1])
            self.assertFalse(emulator._valid_png(short),
                             (w, h, depth, color, inter))
        # Bad filter byte in a later Adam7 pass, exact total length.
        raw = bytearray(raw_for(adam_rows))
        raw[-25] = 9  # first byte of the last row
        self.assertFalse(emulator._valid_png(
            self.make_png(8, 8, 8, 2, 1, raw=bytes(raw))))
        # Highly compressible IDAT under huge claimed dimensions:
        # streamed/capped validation rejects on size mismatch
        # without materializing the claimed image.
        bomb = self.make_png(width=100000, height=100000,
                             idat_payload=zlib.compress(b"\x00" * (2 << 20)))
        self.assertFalse(emulator._valid_png(bomb))

class Round11EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def build(self, color_type=2, bit_depth=8, before_idat=(),
              after_idat=(), raw=None):
        if raw is None:
            raw = {0: b"\x00\x00", 2: b"\x00\x00\x00\x00",
                   3: b"\x00\x00", 4: b"\x00\x00\x00",
                   6: b"\x00\x00\x00\x00\x00"}[color_type]
            if bit_depth == 1:
                raw = b"\x00\x00"
        ihdr = png_chunk(b"IHDR", struct.pack(
            ">IIBBBBB", 1, 1, bit_depth, color_type, 0, 0, 0))
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        return (PNG_MAGIC + ihdr + text + b"".join(before_idat)
                + png_chunk(b"IDAT", zlib.compress(raw))
                + b"".join(after_idat) + png_chunk(b"IEND", b""))
    def test_png_chunk_spec_rules(self):
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        gama = png_chunk(b"gAMA", struct.pack(">I", 45455))
        bad = (
            # Palette image with no PLTE at all.
            self.build(color_type=3),
            # PLTE after IDAT.
            self.build(color_type=3, after_idat=(plte2,)),
            # PLTE length not divisible by 3.
            self.build(color_type=3,
                       before_idat=(png_chunk(b"PLTE", b"\x00" * 4),)),
            # More palette entries than bit depth allows (1-bit: max 2).
            self.build(color_type=3, bit_depth=1,
                       before_idat=(png_chunk(b"PLTE", b"\x00" * 9),)),
            # PLTE forbidden for grayscale / gray+alpha.
            self.build(color_type=0, before_idat=(plte2,)),
            self.build(color_type=4, before_idat=(plte2,)),
            # Unknown critical chunk and reserved-bit-set type.
            self.build(before_idat=(png_chunk(b"ABCD", b"x"),)),
            self.build(before_idat=(png_chunk(b"ABcD", b"x"),)),
            # Duplicate singletons.
            self.build(color_type=3, before_idat=(plte2, plte2)),
            self.build(before_idat=(gama, gama)),
            self.build(before_idat=(
                png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 1, 1, 0, 0, 0)),
                png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 1, 1, 0, 0, 0)))),
            # tRNS forbidden for RGBA, wrong length for gray/RGB,
            # longer than the palette for palette images.
            self.build(color_type=6,
                       before_idat=(png_chunk(b"tRNS", b"\x00" * 6),)),
            self.build(color_type=0,
                       before_idat=(png_chunk(b"tRNS", b"\x00" * 3),)),
            self.build(color_type=2,
                       before_idat=(png_chunk(b"tRNS", b"\x00" * 2),)),
            self.build(color_type=3, before_idat=(
                plte2, png_chunk(b"tRNS", b"\x00\xff\x80"))),
            # Ordering: gAMA after PLTE / after IDAT; tRNS before PLTE.
            self.build(color_type=3, before_idat=(plte2, gama)),
            self.build(after_idat=(gama,)),
            self.build(color_type=3, before_idat=(
                png_chunk(b"tRNS", b"\x00"), plte2)),
            # sBIT wrong length / out-of-range value for the color type.
            self.build(before_idat=(png_chunk(b"sBIT", b"\x08\x08"),)),
            self.build(before_idat=(png_chunk(b"sBIT", b"\x08\x08\x09"),)),
            self.build(color_type=0,
                       before_idat=(png_chunk(b"sBIT", b"\x08\x08\x08"),)),
            # Fixed lengths and value ranges.
            self.build(before_idat=(png_chunk(b"gAMA", b"\x00" * 3),)),
            self.build(before_idat=(png_chunk(b"gAMA", b"\x00" * 4),)),
            self.build(before_idat=(png_chunk(b"sRGB", b"\x04"),)),
            self.build(before_idat=(png_chunk(b"cHRM", b"\x00" * 31),)),
            self.build(before_idat=(png_chunk(
                b"pHYs", struct.pack(">IIB", 2835, 2835, 2)),)),
            self.build(before_idat=(png_chunk(
                b"tIME", struct.pack(">HBBBBB", 2026, 13, 1, 0, 0, 0)),)),
            # bKGD wrong length / palette index out of range;
            # hIST without PLTE / wrong length for the palette.
            self.build(before_idat=(png_chunk(b"bKGD", b"\x00" * 2),)),
            self.build(color_type=3, before_idat=(
                plte2, png_chunk(b"bKGD", b"\x02"))),
            self.build(before_idat=(png_chunk(b"hIST", b"\x00" * 4),)),
            self.build(color_type=3, before_idat=(
                plte2, png_chunk(b"hIST", b"\x00" * 2))),
            # Malformed text/profile chunks.
            self.build(before_idat=(png_chunk(b"tEXt", b"NoNulHere"),)),
            self.build(before_idat=(png_chunk(
                b"zTXt", b"K\x00\x00" + b"not zlib"),)),
            self.build(before_idat=(png_chunk(
                b"iCCP", b"P\x00\x00" + b"not zlib"),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(),
            self.build(color_type=3, before_idat=(plte2,)),
            self.build(color_type=3, bit_depth=1,
                       before_idat=(plte2,)),
            # PLTE optional for RGB/RGBA (suggested palette).
            self.build(color_type=2, before_idat=(plte2,)),
            self.build(color_type=6, before_idat=(plte2,)),
            self.build(before_idat=(gama,
                                    png_chunk(b"sRGB", b"\x00"),
                                    png_chunk(b"sBIT", b"\x08\x08\x08"),
                                    png_chunk(b"pHYs", struct.pack(
                                        ">IIB", 2835, 2835, 1)))),
            self.build(color_type=3, before_idat=(
                gama, plte2, png_chunk(b"tRNS", b"\x00\xff"),
                png_chunk(b"bKGD", b"\x01"),
                png_chunk(b"hIST", b"\x00\x01\x00\x02"))),
            # Unknown ancillary chunk is fine; text after IDAT is fine.
            self.build(before_idat=(png_chunk(b"abCD", b"private"),)),
            self.build(after_idat=(png_chunk(
                b"tEXt", b"Comment\x00after"),)),
            self.build(before_idat=(png_chunk(
                b"iCCP", b"P\x00\x00" + zlib.compress(
                    struct.pack(">I", 128) + b"\x00" * 12 + b"RGB "
                    + b"\x00" * 16 + b"acsp" + b"\x00" * 88)),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
        # End to end: palette-without-PLTE is not saved/counted.
        class ShotFake(FakeAdb):
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return 0, bad[0], ""
                return super().run(args, timeout=timeout, binary=binary)
        _t, out = self.run_tester(ShotFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertIsNone(out["baseline"]["screenshot_path"])
        self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
        self.assertIn("screenshot", out["baseline"]["screenshot_warning"])


class Round12EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def build(self, color_type=2, bit_depth=8, width=1, height=1,
              interlace=0, before_idat=(), after_idat=(), raw=None):
        if raw is None:
            raw = {0: b"\x00\x00", 2: b"\x00\x00\x00\x00",
                   3: b"\x00\x00", 4: b"\x00\x00\x00",
                   6: b"\x00\x00\x00\x00\x00"}[color_type]
        ihdr = png_chunk(b"IHDR", struct.pack(
            ">IIBBBBB", width, height, bit_depth, color_type, 0, 0,
            interlace))
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        return (PNG_MAGIC + ihdr + text + b"".join(before_idat)
                + png_chunk(b"IDAT", zlib.compress(raw))
                + b"".join(after_idat) + png_chunk(b"IEND", b""))
    def test_png_palette_indices_and_sample_ranges(self):
        plte1 = png_chunk(b"PLTE", b"\x00\x00\x00")
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        # Adam7 palette 2-bit 3x3: six rows of filter+1 packed byte;
        # last row carries pixels 0,1,2 (index 2 has no PLTE entry).
        adam_bad = b"\x00\x00" * 5 + b"\x00\x18"
        adam_good = b"\x00\x00" * 5 + b"\x00\x17"  # 0,1,1 + pad bits
        bad = (
            # Palette index past the PLTE entries, every depth shape.
            self.build(3, 8, before_idat=(plte2,), raw=b"\x00\xc8"),
            self.build(3, 1, before_idat=(plte1,), raw=b"\x00\x80"),
            self.build(3, 2, width=4, before_idat=(plte2,),
                       raw=b"\x00\x12"),
            self.build(3, 2, width=3, height=3, interlace=1,
                       before_idat=(plte2,), raw=adam_bad),
            # bKGD/tRNS samples past 2**bit_depth - 1.
            self.build(0, 1, before_idat=(
                png_chunk(b"bKGD", b"\xff\xff"),), raw=b"\x00\x00"),
            self.build(2, 8, before_idat=(
                png_chunk(b"bKGD", b"\xff\xff" * 3),)),
            self.build(0, 1, before_idat=(
                png_chunk(b"tRNS", b"\xff\xff"),), raw=b"\x00\x00"),
            self.build(2, 8, before_idat=(
                png_chunk(b"tRNS", b"\xff\xff" * 3),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(3, 8, before_idat=(plte2,), raw=b"\x00\x01"),
            # Sub-byte padding bits past the row width are ignored.
            self.build(3, 1, before_idat=(plte2,), raw=b"\x00\x7f"),
            self.build(3, 2, width=3, height=3, interlace=1,
                       before_idat=(plte2,), raw=adam_good),
            # Sample values exactly at the bit-depth limit.
            self.build(0, 1, before_idat=(
                png_chunk(b"bKGD", b"\x00\x01"),), raw=b"\x00\x00"),
            self.build(2, 8, before_idat=(
                png_chunk(b"tRNS", b"\x00\xff" * 3),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_png_text_charset_and_splt_names(self):
        splt = lambda name: png_chunk(b"sPLT", name + b"\x00\x08"
                                      + b"\x00" * 6)
        icc = struct.pack(">I", 128) + b"\x00" * 12 + b"RGB " \
            + b"\x00" * 16 + b"acsp" + b"\x00" * 88
        bad = (
            # Keyword charset: C1 control, NBSP lead.
            self.build(before_idat=(png_chunk(
                b"tEXt", b"K\x85ey\x00v"),)),
            self.build(before_idat=(png_chunk(
                b"tEXt", b"\xa0Key\x00v"),)),
            # zTXt text held to the tEXt Latin-1 rules.
            self.build(before_idat=(png_chunk(
                b"zTXt", b"K\x00\x00"
                + zlib.compress(b"a\x00\x01\x85")),)),
            # iTXt language tag / translated keyword / text.
            self.build(before_idat=(png_chunk(
                b"iTXt", b"K\x00\x00\x00\xff\xfe!\x00t\x00x"),)),
            self.build(before_idat=(png_chunk(
                b"iTXt", b"K\x00\x00\x00en\x00\xff\xfe\x00x"),)),
            self.build(before_idat=(png_chunk(
                b"iTXt", b"K\x00\x00\x00en\x00t\x00te\x00xt"),)),
            # sPLT name charset and duplicate palette names.
            self.build(before_idat=(splt(b"Pa\x85l"),)),
            self.build(before_idat=(splt(b"Pal"), splt(b"Pal"))),
            # iCCP payload that is not an ICC profile.
            self.build(before_idat=(png_chunk(
                b"iCCP", b"P\x00\x00" + zlib.compress(b"hello")),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            # Empty zTXt/tEXt text is legal.
            self.build(before_idat=(png_chunk(
                b"zTXt", b"K\x00\x00" + zlib.compress(b"")),)),
            self.build(before_idat=(png_chunk(b"tEXt", b"K\x00"),)),
            # Latin-1 keyword/text past ASCII.
            self.build(before_idat=(png_chunk(
                b"tEXt", b"caf\xe9\x00cr\xe8me"),)),
            self.build(before_idat=(png_chunk(
                b"iTXt", b"K\x00\x00\x00en-US\x00caf\xc3\xa9"
                b"\x00hello"),)),
            self.build(before_idat=(png_chunk(
                b"iTXt", b"K\x00\x01\x00\x00\x00"
                + zlib.compress("caf\xe9".encode("utf-8"))),)),
            self.build(before_idat=(splt(b"Pal"), splt(b"Other"))),
            self.build(before_idat=(png_chunk(
                b"iCCP", b"P\x00\x00" + zlib.compress(icc)),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_png_third_edition_and_apng_chunks(self):
        actl = lambda frames: png_chunk(
            b"acTL", struct.pack(">II", frames, 0))
        fctl = lambda seq, **kw: png_chunk(b"fcTL", struct.pack(
            ">IIIIIHHBB", seq, kw.get("w", 1), kw.get("h", 1), 0, 0,
            1, 30, kw.get("dispose", 0), kw.get("blend", 0)))
        cicp = png_chunk(b"cICP", bytes([9, 16, 0, 1]))
        mdcv = png_chunk(b"mDCV", struct.pack(
            ">8HII", 31270, 32900, 64000 // 2, 33000, 30000, 60000 // 2,
            15000, 6000, 10000000, 500))
        clli = png_chunk(b"cLLI", struct.pack(">II", 10000000, 4000000))
        exif = png_chunk(b"eXIf", b"II*\x00\x08\x00\x00\x00"
                         + struct.pack("<HI", 0, 0))
        bad = (
            # Singletons duplicated.
            self.build(before_idat=(actl(1), actl(1), fctl(0))),
            self.build(before_idat=(cicp, cicp)),
            self.build(before_idat=(mdcv, mdcv)),
            self.build(before_idat=(clli, clli)),
            self.build(before_idat=(exif, exif)),
            # Singletons after IDAT.
            self.build(after_idat=(actl(1),)),
            self.build(after_idat=(cicp,)),
            self.build(after_idat=(mdcv,)),
            self.build(after_idat=(clli,)),
            self.build(after_idat=(exif,)),
            # Lengths and values.
            self.build(before_idat=(actl(0),)),
            self.build(before_idat=(png_chunk(b"cICP", b"\x09\x10\x00"),)),
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([9, 16, 0, 2])),)),
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([0, 16, 0, 1])),)),
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([9, 16, 9, 1])),)),
            self.build(before_idat=(png_chunk(b"mDCV", b"\x00" * 23),)),
            self.build(before_idat=(png_chunk(b"mDCV", struct.pack(
                ">8HII", 50001, 0, 0, 0, 0, 0, 0, 0, 100, 50)),)),
            self.build(before_idat=(png_chunk(b"cLLI", struct.pack(
                ">II", 100, 200)),)),
            self.build(before_idat=(png_chunk(b"eXIf", b"garbage!"),)),
            # APNG frame chunks without acTL, frame-count mismatch,
            # bad fcTL fields, out-of-order sequence.
            self.build(before_idat=(fctl(0),)),
            self.build(after_idat=(png_chunk(
                b"fdAT", struct.pack(">I", 0) + zlib.compress(
                    b"\x00\x00\x00\x00")),)),
            self.build(before_idat=(actl(2), fctl(0))),
            self.build(before_idat=(actl(1), fctl(0, dispose=3))),
            self.build(before_idat=(actl(1), fctl(0, w=2))),
            self.build(before_idat=(actl(1), fctl(1))),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(before_idat=(cicp, mdcv, clli, exif)),
            # One-frame APNG and two-frame APNG with fdAT.
            self.build(before_idat=(actl(1), fctl(0))),
            self.build(before_idat=(actl(2), fctl(0)),
                       after_idat=(fctl(1), png_chunk(
                           b"fdAT", struct.pack(">I", 2)
                           + zlib.compress(b"\x00\x00\x00\x00")))),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])

class Round13EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    def build(self, color_type=2, bit_depth=8, width=1, height=1,
              before_idat=(), after_idat=(), raw=None):
        if raw is None:
            raw = {0: b"\x00\x00", 2: b"\x00\x00\x00\x00",
                   3: b"\x00\x00", 4: b"\x00\x00\x00",
                   6: b"\x00\x00\x00\x00\x00"}[color_type]
        ihdr = png_chunk(b"IHDR", struct.pack(
            ">IIBBBBB", width, height, bit_depth, color_type, 0, 0, 0))
        text = png_chunk(b"tEXt", b"Comment\x00" + b"x" * 200)
        return (PNG_MAGIC + ihdr + text + b"".join(before_idat)
                + png_chunk(b"IDAT", zlib.compress(raw))
                + b"".join(after_idat) + png_chunk(b"IEND", b""))
    @staticmethod
    def actl(frames, plays=0):
        return png_chunk(b"acTL", struct.pack(">II", frames, plays))
    @staticmethod
    def fctl(seq, w=1, h=1, x=0, y=0):
        return png_chunk(b"fcTL", struct.pack(
            ">IIIIIHHBB", seq, w, h, x, y, 1, 30, 0, 0))
    @staticmethod
    def fdat(seq, payload):
        return png_chunk(b"fdAT", struct.pack(">I", seq) + payload)
    def test_apng_fdat_payload_validated(self):
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        frame = b"\x00\x00\x00\x00"  # 1x1 RGB scanline
        two = lambda payload: self.build(
            before_idat=(self.actl(2), self.fctl(0)),
            after_idat=(self.fctl(1), self.fdat(2, payload)))
        bad = (
            # fdAT payload is not a zlib scanline stream at all,
            # decompresses to the wrong size, has a bad filter
            # byte, or is a single stray byte.
            two(b"garbagegarbage"),
            two(zlib.compress(b"\x00\x00")),
            two(zlib.compress(b"\x09\x00\x00\x00")),
            two(b"x"),
            # Palette frame index past the PLTE entries.
            self.build(color_type=3, before_idat=(
                self.actl(2), self.fctl(0), plte2),
                after_idat=(self.fctl(1), self.fdat(
                    2, zlib.compress(b"\x00\xc8")))),
            # Frame data sized for the fcTL rect, not the image:
            # a 2x2 frame carrying 1x1 scanlines.
            self.build(width=4, height=4,
                       raw=(b"\x00" + b"\x00" * 12) * 4,
                       before_idat=(self.actl(2), self.fctl(0, 4, 4)),
                       after_idat=(self.fctl(1, 2, 2, 1, 1),
                                   self.fdat(2, zlib.compress(frame)))),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        stream = zlib.compress(frame)
        good = (
            two(stream),
            # One zlib stream split across consecutive fdAT chunks.
            self.build(before_idat=(self.actl(2), self.fctl(0)),
                       after_idat=(self.fctl(1),
                                   self.fdat(2, stream[:4]),
                                   self.fdat(3, stream[4:]))),
            # Sub-rectangle second frame at its fcTL dimensions.
            self.build(width=4, height=4,
                       raw=(b"\x00" + b"\x00" * 12) * 4,
                       before_idat=(self.actl(2), self.fctl(0, 4, 4)),
                       after_idat=(self.fctl(1, 2, 2, 1, 1),
                                   self.fdat(2, zlib.compress(
                                       (b"\x00" + b"\x00" * 6) * 2)))),
            # Default image not in the animation: first fcTL after
            # IDAT may be a sub-rectangle, data via fdAT.
            self.build(width=4, height=4,
                       raw=(b"\x00" + b"\x00" * 12) * 4,
                       before_idat=(self.actl(1),),
                       after_idat=(self.fctl(0, 2, 2, 1, 1),
                                   self.fdat(1, zlib.compress(
                                       (b"\x00" + b"\x00" * 6) * 2)))),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
        # End to end: garbage fdAT frame is not saved/counted.
        class ShotFake(FakeAdb):
            def run(self, args, timeout=None, binary=False):
                if list(args)[:2] == ["exec-out", "screencap"]:
                    self.calls.append(self._argv(args))
                    return 0, bad[0], ""
                return super().run(args, timeout=timeout, binary=binary)
        _t, out = self.run_tester(ShotFake(), [ecand("A", 1, 1)])
        self.assertEqual(out["status"], "done")
        self.assertIsNone(out["baseline"]["screenshot_path"])
        self.assertEqual(out["baseline"]["screenshot_bytes"], 0)
        self.assertIn("screenshot", out["baseline"]["screenshot_warning"])
    def test_apng_frame_structure(self):
        raw44 = (b"\x00" + b"\x00" * 12) * 4
        frame = zlib.compress(b"\x00\x00\x00\x00")
        bad = (
            # Default-image fcTL must cover the whole IHDR at 0,0.
            self.build(width=4, height=4, raw=raw44,
                       before_idat=(self.actl(1), self.fctl(0))),
            self.build(width=4, height=4, raw=raw44,
                       before_idat=(self.actl(1),
                                    self.fctl(0, 2, 2, 1, 1))),
            # Two fcTL before IDAT.
            self.build(width=4, height=4, raw=raw44,
                       before_idat=(self.actl(2), self.fctl(0, 4, 4),
                                    self.fctl(1, 4, 4)),
                       after_idat=(self.fdat(2, frame),)),
            # fdAT before any fcTL.
            self.build(before_idat=(self.actl(1),),
                       after_idat=(self.fdat(0, frame), self.fctl(1))),
            # Frames with no data: second frame, and a lone
            # post-IDAT frame.
            self.build(before_idat=(self.actl(2), self.fctl(0)),
                       after_idat=(self.fctl(1),)),
            self.build(before_idat=(self.actl(1),),
                       after_idat=(self.fctl(0),)),
            # fdAT for the default-image frame (data is IDAT).
            self.build(before_idat=(self.actl(1), self.fctl(0)),
                       after_idat=(self.fdat(1, frame),)),
            # acTL fields past the PNG unsigned-int limit.
            self.build(before_idat=(self.actl(1, 0xffffffff),
                                    self.fctl(0))),
            self.build(before_idat=(self.actl(0x80000000),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
    def test_mdcv_clli_correct_case(self):
        mdcv = png_chunk(b"mDCV", struct.pack(
            ">8HII", 31270, 32900, 32000, 33000, 30000, 30000,
            15000, 6000, 10000000, 500))
        clli = png_chunk(b"cLLI", struct.pack(">II", 10000000, 4000000))
        bad = (
            self.build(before_idat=(mdcv, mdcv)),
            self.build(after_idat=(mdcv,)),
            self.build(before_idat=(png_chunk(b"mDCV", b"\x00" * 23),)),
            self.build(before_idat=(clli, clli)),
            self.build(after_idat=(clli,)),
            self.build(before_idat=(png_chunk(
                b"cLLI", struct.pack(">II", 100, 200)),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        cicp = png_chunk(b"cICP", bytes([9, 16, 0, 1]))
        good = (
            self.build(before_idat=(cicp, mdcv, clli)),
            # The pre-final spellings are unknown ancillary chunks.
            self.build(before_idat=(png_chunk(b"mDCv", b"\x00" * 23),
                                    png_chunk(b"mDCv", b"\x00" * 23),
                                    png_chunk(b"cLLi", b"\x00" * 7))),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_splt_freq_hist_used_and_itxt_language(self):
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        def splt(freqs):
            entries = b"".join(b"\x00\x00\x00\xff"
                               + struct.pack(">H", f) for f in freqs)
            return png_chunk(b"sPLT", b"Pal\x00\x08" + entries)
        def itxt(tag, flag=0, method=0, text=b"hello"):
            if flag:
                text = zlib.compress(text)
            return png_chunk(b"iTXt", b"K\x00" + bytes([flag, method])
                             + tag + b"\x00trans\x00" + text)
        bad = (
            # sPLT frequencies must decrease.
            self.build(before_idat=(splt([1, 100]),)),
            # hIST entry zero for a palette index the IDAT uses.
            self.build(color_type=3, raw=b"\x00\x01", before_idat=(
                plte2, png_chunk(b"hIST", b"\x00\x01\x00\x00"))),
            # ... or that an fdAT frame uses.
            self.build(color_type=3, raw=b"\x00\x00", before_idat=(
                self.actl(2), self.fctl(0), plte2,
                png_chunk(b"hIST", b"\x00\x01\x00\x00")),
                after_idat=(self.fctl(1), self.fdat(
                    2, zlib.compress(b"\x00\x01")))),
            # iTXt language tags that are not well-formed BCP 47.
            *[self.build(before_idat=(itxt(tag),)) for tag in
              (b"123", b"e", b"abcdefghi", b"en-123456789",
               b"x", b"en-u", b"en--US", b"-en", b"en-")],
            # Compressed iTXt with a non-deflate method byte.
            self.build(before_idat=(itxt(b"en", flag=1, method=99),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(before_idat=(splt([100, 100, 1]),)),
            self.build(before_idat=(splt([100, 1]),)),
            # hIST zero only for an unused palette index.
            self.build(color_type=3, raw=b"\x00\x01", before_idat=(
                plte2, png_chunk(b"hIST", b"\x00\x00\x00\x01"))),
            self.build(color_type=3, raw=b"\x00\x00", before_idat=(
                plte2, png_chunk(b"hIST", b"\x00\x01\x00\x00"))),
            # Well-formed BCP 47 tags, incl. grandfathered/private.
            *[self.build(before_idat=(itxt(tag),)) for tag in
              (b"", b"en", b"en-US", b"zh-Hant-CN", b"de-CH-1901",
               b"x-private", b"i-klingon", b"sgn-BE-FR",
               b"en-US-u-ca-buddhist", b"zh-min-nan")],
            # Uncompressed iTXt: method byte is ignored by decoders.
            self.build(before_idat=(itxt(b"en", flag=0, method=99),)),
            self.build(before_idat=(itxt(b"en", flag=1, method=0),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])

class Round14EmulatorTest(unittest.TestCase):
    settings = Round7EmulatorTest.settings
    run_tester = Round7EmulatorTest.run_tester
    build = Round13EmulatorTest.build
    actl = staticmethod(Round13EmulatorTest.actl)
    fctl = staticmethod(Round13EmulatorTest.fctl)
    fdat = staticmethod(Round13EmulatorTest.fdat)
    def test_hdr_chunks_final_case_and_bounds(self):
        cicp = png_chunk(b"cICP", bytes([9, 16, 0, 1]))
        def mdcv(max_lum=10000000, min_lum=500):
            return png_chunk(b"mDCV", struct.pack(
                ">8HII", 15635, 16450, 32000, 16500, 15000, 30000,
                7500, 3000, max_lum, min_lum))
        def clli(cll, fall):
            return png_chunk(b"cLLI", struct.pack(">II", cll, fall))
        bad = (
            # mDCV without an accompanying cICP.
            self.build(before_idat=(mdcv(),)),
            self.build(before_idat=(mdcv(), clli(100, 50))),
            # Luminances past the PNG unsigned-int limit.
            self.build(before_idat=(cicp, mdcv(0x80000000, 0))),
            self.build(before_idat=(cicp, mdcv(100, 0x80000000))),
            self.build(before_idat=(clli(0x80000000, 0),)),
            self.build(before_idat=(clli(0, 0x80000000),)),
            # Both known and maxFALL over maxCLL.
            self.build(before_idat=(clli(100, 200),)),
            # cICP matrix coefficients must stay 0 (RGB only).
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([2, 2, 2, 1])),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            # cICP may precede or follow the mDCV it accompanies.
            self.build(before_idat=(cicp, mdcv(), clli(100, 50))),
            self.build(before_idat=(mdcv(), cicp)),
            # Luminance exactly at the limit.
            self.build(before_idat=(cicp, mdcv(0x7fffffff, 0),
                                    clli(0x7fffffff, 0))),
            # cLLI zero means unknown, either field independently.
            self.build(before_idat=(clli(0, 0),)),
            self.build(before_idat=(clli(0, 4000000),)),
            self.build(before_idat=(clli(10000000, 0),)),
            # cICP unspecified (2) primaries / transfer function.
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([2, 16, 0, 1])),)),
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([9, 2, 0, 1])),)),
            self.build(before_idat=(png_chunk(
                b"cICP", bytes([2, 2, 0, 0])),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_apng_actl_placement_and_zero_fdat(self):
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        stream = zlib.compress(b"\x00\x00\x00\x00")
        bad = (
            # fcTL with acTL only after IDAT: too late.
            self.build(before_idat=(self.fctl(0),),
                       after_idat=(self.actl(1),)),
            # A frame whose only fdAT carries zero frame data.
            self.build(before_idat=(self.actl(2), self.fctl(0)),
                       after_idat=(self.fctl(1), self.fdat(2, b""))),
            # acTL after IDAT even with no fcTL before it.
            self.build(after_idat=(self.actl(1), self.fctl(0),
                                   self.fdat(1, stream))),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            # acTL after PLTE (palette APNG, as PIL writes it).
            self.build(color_type=3, before_idat=(
                plte2, self.actl(1), self.fctl(0))),
            # fcTL before acTL, both before IDAT.
            self.build(before_idat=(self.fctl(0), self.actl(1))),
            self.build(color_type=3, before_idat=(
                self.fctl(0), plte2, self.actl(1))),
            self.build(color_type=3, before_idat=(
                plte2, self.fctl(0), self.actl(1))),
            # Zero-length fdAT alongside the frame's real data.
            self.build(before_idat=(self.actl(2), self.fctl(0)),
                       after_idat=(self.fctl(1), self.fdat(2, b""),
                                   self.fdat(3, stream))),
            self.build(before_idat=(self.actl(2), self.fctl(0)),
                       after_idat=(self.fctl(1), self.fdat(2, stream),
                                   self.fdat(3, b""))),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_splt_zero_entries(self):
        def splt(name, depth=8, entries=b""):
            return png_chunk(b"sPLT", name + b"\x00" + bytes([depth])
                             + entries)
        bad = (
            # Duplicate name, even with zero entries.
            self.build(before_idat=(splt(b"Pal"), splt(b"Pal"))),
            # Partial entry still rejects.
            self.build(before_idat=(splt(b"Pal", entries=b"\x00" * 5),)),
            self.build(before_idat=(splt(b"Pal", depth=16,
                                         entries=b"\x00" * 9),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(before_idat=(splt(b"Pal"),)),
            self.build(before_idat=(splt(b"Pal", depth=16),)),
            self.build(before_idat=(splt(b"Pal"), splt(b"Other"))),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_chrm_gama_phys_bounds_and_srgb_companions(self):
        srgb = png_chunk(b"sRGB", b"\x00")
        def gama(v):
            return png_chunk(b"gAMA", struct.pack(">I", v))
        def chrm(vals):
            return png_chunk(b"cHRM", struct.pack(">8I", *vals))
        def phys(x, y, unit=1):
            return png_chunk(b"pHYs", struct.pack(">IIB", x, y, unit))
        srgb_chrm = (31270, 32900, 64000, 33000,
                     30000, 60000, 15000, 6000)
        bad = (
            # cHRM coordinate past 1.0, and x+y past 1.0.
            self.build(before_idat=(chrm(
                (100001, 0, 0, 0, 0, 0, 0, 0)),)),
            self.build(before_idat=(chrm(
                (60000, 50000, 0, 0, 0, 0, 0, 0)),)),
            self.build(before_idat=(chrm(
                (0, 0, 0, 0, 0, 0, 0, 0x80000000)),)),
            # gAMA / pHYs past the PNG unsigned-int limit.
            self.build(before_idat=(gama(0x80000000),)),
            self.build(before_idat=(phys(0x80000000, 2835),)),
            self.build(before_idat=(phys(2835, 0xffffffff),)),
            # sRGB with non-sRGB companion gAMA / cHRM, either order.
            self.build(before_idat=(srgb, gama(50000))),
            self.build(before_idat=(gama(50000), srgb)),
            self.build(before_idat=(srgb, chrm(
                (31270, 32900, 64000, 33000,
                 30000, 60000, 15000, 6001)))),
            self.build(before_idat=(chrm(
                (31000, 32900, 64000, 33000,
                 30000, 60000, 15000, 6000)), srgb)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(before_idat=(chrm(srgb_chrm),)),
            self.build(before_idat=(chrm(
                (100000, 0, 0, 100000, 50000, 50000, 0, 0)),)),
            # Bounds are the PNG uint limit, not a plausibility cap.
            self.build(before_idat=(gama(0x7fffffff),)),
            self.build(before_idat=(phys(0x7fffffff, 0x7fffffff),)),
            # Non-sRGB gamma/chromaticity without sRGB is fine.
            self.build(before_idat=(gama(50000), chrm(
                (31000, 32900, 64000, 33000,
                 30000, 60000, 15000, 6000)))),
            # sRGB with exactly its companion values, either order.
            self.build(before_idat=(srgb, gama(45455),
                                    chrm(srgb_chrm))),
            self.build(before_idat=(chrm(srgb_chrm), gama(45455),
                                    srgb)),
            self.build(before_idat=(srgb,)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_iccp_colorspace_matches_color_type(self):
        def iccp(space):
            profile = struct.pack(">I", 128) + b"\x00" * 12 + space \
                + b"\x00" * 16 + b"acsp" + b"\x00" * 88
            return png_chunk(b"iCCP", b"P\x00\x00"
                             + zlib.compress(profile))
        plte2 = png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
        bad = (
            self.build(color_type=0, before_idat=(iccp(b"RGB "),)),
            self.build(color_type=4, before_idat=(iccp(b"RGB "),)),
            self.build(color_type=2, before_idat=(iccp(b"GRAY"),)),
            self.build(color_type=6, before_idat=(iccp(b"GRAY"),)),
            self.build(color_type=3, before_idat=(
                iccp(b"GRAY"), plte2)),
            self.build(color_type=2, before_idat=(iccp(b"CMYK"),)),
            self.build(color_type=2, before_idat=(iccp(b"\x00" * 4),)),
        )
        for payload in bad:
            self.assertFalse(emulator._valid_png(payload), payload[:40])
        good = (
            self.build(color_type=0, before_idat=(iccp(b"GRAY"),)),
            self.build(color_type=4, before_idat=(iccp(b"GRAY"),)),
            self.build(color_type=2, before_idat=(iccp(b"RGB "),)),
            self.build(color_type=6, before_idat=(iccp(b"RGB "),)),
            self.build(color_type=3, before_idat=(
                iccp(b"RGB "), plte2)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])
    def test_exif_ifd_walk(self):
        def entry(tag, etype, count, value):
            return struct.pack("<HHI", tag, etype, count) + value
        def ifd(entries, next_ifd=0):
            return struct.pack("<H", len(entries)) \
                + b"".join(entries) + struct.pack("<I", next_ifd)
        header = b"II*\x00" + struct.pack("<I", 8)
        # IFD0 at 8: one inline ASCII entry, then IFD1; an Exif
        # sub-IFD pointer entry is added in the good case below.
        plain = header + ifd([entry(270, 2, 4, b"abc\x00")], 26) \
            + ifd([])
        # External value: 8-byte ASCII at offset 26 (after IFD0).
        external = header + ifd([entry(
            270, 2, 8, struct.pack("<I", 26))]) + b"1234567\x00"
        # Exif sub-IFD at 26, GPS sub-IFD at 32, IFD1 at 38.
        sub = header + ifd([
            entry(34665, 4, 1, struct.pack("<I", 38)),
            entry(34853, 4, 1, struct.pack("<I", 44))], 50) \
            + ifd([]) + ifd([]) + ifd([])
        def exif(payload):
            return png_chunk(b"eXIf", payload)
        bad = (
            # Entry count overruns the payload.
            exif(header + struct.pack("<H", 5) + b"\x00" * 12),
            # No room for the next-IFD offset.
            exif(header + struct.pack("<H", 0) + b"\x00\x00"),
            # External value offset / extent outside the payload.
            exif(header + ifd([entry(
                270, 2, 8, struct.pack("<I", 999))])),
            exif(header + ifd([entry(
                270, 2, 100, struct.pack("<I", 26))]) + b"1234567\x00"),
            exif(header + ifd([entry(
                270, 2, 8, struct.pack("<I", 4))]) + b"1234567\x00"),
            # Unknown TIFF field type.
            exif(header + ifd([entry(270, 99, 1, b"\x00" * 4)])),
            # Next-IFD cycle back to IFD0, and a self-pointer sub-IFD.
            exif(header + ifd([], 8)),
            exif(header + ifd([entry(
                34665, 4, 1, struct.pack("<I", 8))])),
            # Sub-IFD pointer out of bounds / wrong type / odd offset.
            exif(header + ifd([entry(
                34665, 4, 1, struct.pack("<I", 999))])),
            exif(header + ifd([entry(34665, 3, 1, b"\x1a\x00\x00\x00")])),
            exif(header + ifd([], 9) + b"\x00" * 8),
            # First IFD offset zero / into the header.
            exif(b"II*\x00" + struct.pack("<I", 0) + ifd([])),
            exif(b"II*\x00" + struct.pack("<I", 4) + ifd([])),
            # Big-endian header with a little-endian IFD count.
            exif(b"MM\x00*" + struct.pack(">I", 8)
                 + struct.pack("<H", 1) + b"\x00" * 16),
        )
        for payload in bad:
            self.assertFalse(
                emulator._valid_png(self.build(before_idat=(payload,))),
                payload[:40])
        big = b"MM\x00*" + struct.pack(">I", 8) \
            + struct.pack(">H", 1) \
            + struct.pack(">HHI", 270, 2, 4) + b"abc\x00" \
            + struct.pack(">I", 0)
        good = (
            self.build(before_idat=(exif(plain),)),
            self.build(before_idat=(exif(external),)),
            self.build(before_idat=(exif(sub),)),
            self.build(before_idat=(exif(big),)),
            self.build(before_idat=(exif(header + ifd([])),)),
        )
        for payload in good:
            self.assertTrue(emulator._valid_png(payload), payload[:40])

if __name__ == "__main__": unittest.main()
