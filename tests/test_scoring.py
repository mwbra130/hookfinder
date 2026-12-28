import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hookfinder import scoring
from hookfinder.profiles import Store

class ScoringTest(unittest.TestCase):
    def setUp(self):
        self.settings = Store().load_settings()
        self.profile = Store().load_profile("ads")
    def cand(self, **kw):
        base = {"id": "Lcom/x/A;->show()V", "class": "Lcom/x/A;", "name": "show",
                "return": "V", "params": [], "known_hook": "", "sdk": "",
                "reachable": True, "sink_reachable": True, "strings": [],
                "callers": [], "evidence": [], "result_branched": False,
                "result_ignored": False, "callback_param": False, "fingerprint_matches": 1}
        base.update(kw); return base
    def test_void_action_return_early(self):
        action, _ = scoring.calculate_action(self.cand(), self.profile)
        self.assertEqual(action, "return-early")
    def test_boolean_polarity(self):
        a, _ = scoring.calculate_action(self.cand(name="canShowAd", return_="Z") if False else
                                       self.cand(name="canShowAd", **{"return": "Z"}), self.profile)
        self.assertEqual(a, "return-false")
        a, _ = scoring.calculate_action(self.cand(name="isAdFree", **{"return": "Z"}), self.profile)
        self.assertEqual(a, "return-true")
        a, _ = scoring.calculate_action(self.cand(name="mystery", **{"return": "Z"}), self.profile)
        self.assertEqual(a, "unknown")
    def test_tiers_and_unknown_not_tier1(self):
        ev = {"candidates": [self.cand(known_hook="AdMob show", sdk="AdMob",
                                       name="mystery", **{"return": "Z"})], "rejected": []}
        out = scoring.apply_scoring(ev, self.profile, self.settings)
        self.assertEqual(out["candidates"][0]["action"], "unknown")
        self.assertGreaterEqual(out["candidates"][0]["tier"], 2)
    def test_thresholds(self):
        self.assertEqual(scoring.tier_for(90, self.settings), 1)
        self.assertEqual(scoring.tier_for(0, self.settings), 5)

    def test_constructor_never_top_tier(self):
        ev = {"candidates": [self.cand(name="<init>", sdk="Adjust",
                                       evidence=["SDK_ACTION", "KEYWORD_MATCH"])],
              "rejected": []}
        out = scoring.apply_scoring(ev, self.profile, self.settings)
        c = out["candidates"][0]
        self.assertEqual(c["action"], "unknown")
        self.assertGreaterEqual(c["tier"], 4)
    def test_known_hook_action_from_profile(self):
        c = self.cand(**{"class": "Lcom/facebook/ads/InterstitialAd;", "name": "show",
                         "return": "Z", "known_hook": "Facebook Ads InterstitialAd.show",
                         "known_hook_action": None})
        action, _ = scoring.calculate_action(c, self.profile)
        self.assertEqual(action, "return-false")

if __name__ == "__main__": unittest.main()
