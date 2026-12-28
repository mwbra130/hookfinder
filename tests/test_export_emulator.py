import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hookfinder import emulator, export_patch
from hookfinder.profiles import Store

class ExportTest(unittest.TestCase):
    def cand(self, **kw):
        base = {"id": 'Lcom/x/Ads;->show()V', "class": "Lcom/x/Ads;", "name": "show",
                "return": "V", "params": [], "access_flags": 9, "action": "return-early",
                "strings": [{"value": 'ad"unit$\\x<script>', "count": 1}], "tier": 1, "score": 90}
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

class FakeAdb:
    adb = "fake-adb"
    def __init__(self, baseline_signals=True):
        self.calls = []; self.flip = "0"; self.baseline_signals = baseline_signals
    def run(self, args, timeout=None, binary=False):
        self.calls.append(list(args))
        if args == ["devices"]:
            return 0, "List of devices attached\nemulator-5554\tdevice\n", ""
        if args[:2] == ["exec-out", "screencap"]:
            return 0, b"\x89PNG" + b"x" * 200, ""
        return 0, "", ""
    def shell(self, *args, **kw):
        self.calls.append(["shell"] + list(args))
        if args[:4] == ("settings", "put", "global", "hookfinder_test"):
            self.flip = args[4]; return 0, "", ""
        if args[0] == "cat":
            # baseline (flip 0) shows ad; flip bit1 on hides it
            if self.flip == "0" and self.baseline_signals:
                return 0, '<node class="com.google.android.gms.ads.AdView" text="admob"/>', ""
            return 0, '<node text="home"/>', ""
        if args[0] == "logcat" and "-d" in args:
            return 0, "I Ads: admob loadAd" if (self.flip == "0" and self.baseline_signals) else "I App: home", ""
        return 0, "", ""

class EmulatorTest(unittest.TestCase):
    def settings(self):
        s = Store().load_settings(); s["emulator"]["wait_seconds"] = 1
        return s
    def test_verdict_logic(self):
        base = {"signals": {"admob": 2}, "crashed": False}
        self.assertEqual(emulator.verdict_for(base, {"signals": {}, "crashed": False}, "ads")[0], "worked")
        self.assertEqual(emulator.verdict_for(base, {"signals": {"admob": 2}, "crashed": False}, "ads")[0], "failed")
        self.assertEqual(emulator.verdict_for({"signals": {}}, {"signals": {}}, "ads")[0], "inconclusive")
        self.assertEqual(emulator.verdict_for(base, {"signals": {}, "crashed": True}, "ads")[0], "crashed")
    def test_fake_adb_waterfall_and_reset(self):
        import hookfinder.emulator as em
        orig_sleep = em.time.sleep; em.time.sleep = lambda s: None
        try:
            fake = FakeAdb()
            tester = em.EmulatorTester(self.settings(), "ads", adb_obj=fake)
            cands = [{"id": "A", "tier": 1}, {"id": "B", "tier": 2}]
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

if __name__ == "__main__": unittest.main()
