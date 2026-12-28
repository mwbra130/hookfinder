import json, shutil, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hookfinder.profiles import Store, validate_profile, validate_settings, PROFILE_IDS

ROOT = Path(__file__).resolve().parent.parent
class ProfilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / "profiles", self.root / "profiles")
        shutil.copy(ROOT / "settings.json", self.root / "settings.json")
        self.store = Store(self.root); self.store.ensure_defaults()
    def tearDown(self): self.tmp.cleanup()
    def test_all_profiles_valid(self):
        for pid in PROFILE_IDS:
            p = self.store.load_profile(pid)
            self.assertEqual(p["id"], pid)
    def test_atomic_save_and_reset(self):
        p = self.store.load_profile("custom"); p["keywords"] = ["hello"]
        self.store.save_profile(p)
        self.assertEqual(self.store.load_profile("custom")["keywords"], ["hello"])
        self.assertFalse(list((self.root / "profiles").glob("*.tmp")))
        self.store.reset_profile("custom")
        self.assertNotEqual(self.store.load_profile("custom")["keywords"], ["hello"])
    def test_invalid_rejected(self):
        with self.assertRaises(ValueError): validate_profile({"id": "ads"})
        with self.assertRaises(ValueError): validate_settings({"mode": "bogus"})
        with self.assertRaises(ValueError):
            validate_settings({"thresholds": {"tier1": 1, "tier2": 2, "tier3": 3, "tier4": 4}})
    def test_settings_default_results_only(self):
        self.assertEqual(self.store.load_settings()["mode"], "results")

if __name__ == "__main__": unittest.main()
