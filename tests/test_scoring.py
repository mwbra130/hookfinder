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

    def test_listener_never_tier1(self):
        c = self.cand(name="onAdFailedToLoad", sdk="AdMob",
                      evidence=["SDK_ACTION", "KEYWORD_NAME", "UNIQUE_ANCHOR"],
                      strings=[{"value": "x", "count": 1}],
                      callers=["a", "b", "c"])
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    self.profile, self.settings)
        self.assertGreaterEqual(out["candidates"][0]["tier"], 2)
        self.assertLess(out["candidates"][0]["score"], 60)
    def test_boolean_gate_not_tier5(self):
        c = self.cand(name="canShowAd", sink_reachable=False,
                      result_branched=True, evidence=["KEYWORD_CLASS"],
                      **{"class": "Lcom/example/Ads;", "return": "Z"})
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    self.profile, self.settings)
        self.assertLessEqual(out["candidates"][0]["tier"], 3)
    def test_census_no_flip_tier5(self):
        profile = dict(self.profile)
        profile["census_only_classes"] = ["Lcom/google/firebase/auth/"]
        c = self.cand(**{"class": "Lcom/google/firebase/auth/FirebaseAuth;",
                         "name": "signIn", "known_hook": "Firebase signIn",
                         "sdk": "Firebase", "evidence": ["KNOWN_HOOK"]})
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    profile, self.settings)
        self.assertEqual(out["candidates"][0]["tier"], 5)
        self.assertIsNone(out["candidates"][0]["flip_index"])
    def test_sink_distance_decay(self):
        near = self.cand(evidence=["IS_SINK"], sink_distance=0)
        far = self.cand(evidence=["IS_SINK"], sink_distance=12)
        self.assertGreater(
            scoring.score_candidate(near, self.profile, self.settings)[0],
            scoring.score_candidate(far, self.profile, self.settings)[0] + 15)

    def test_gate_matrix_not_tier5(self):
        store = Store()
        # Category-specific context required: keyword class/string,
        # SDK of the profile, known hook, or calls-known. Name alone
        # (BOOLEAN_GATE/KEYWORD_NAME evidence) is not context.
        cases = [("ads", "isAdReady", ["KEYWORD_CLASS"]),
                 ("ads", "isReady", ["KEYWORD_CLASS"]),
                 ("telemetry", "shouldTrack", ["KEYWORD_STRING"]),
                 ("ads", "hideAdsEnabled", ["KEYWORD_CLASS"]),
                 ("update", "hasUpdate", ["KEYWORD_CLASS"]),
                 ("ads", "canShowAd", ["KEYWORD_CLASS"])]
        for prof_name, name, ev in cases:
            profile = store.load_profile(prof_name)
            c = self.cand(name=name, sink_reachable=False, result_branched=True,
                          evidence=ev, **{"return": "Z"})
            out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                        profile, self.settings)
            want = 4 if name == "hideAdsEnabled" else 3
            self.assertLessEqual(out["candidates"][0]["tier"], want,
                                 (prof_name, name, out["candidates"][0]))
        # hide/no polarity reads return-true when unambiguous
        for name in ("hideAds", "noAds"):
            a, _ = scoring.calculate_action(
                self.cand(name=name, **{"return": "Z"}), self.profile)
            self.assertEqual(a, "return-true", name)

    def test_listener_no_double_penalty_and_setter_gate(self):
        listener = self.cand(name="onAdLoaded", sdk="AdMob",
                             evidence=["KEYWORD_NAME"])
        score, reasons = scoring.score_candidate(listener, self.profile, self.settings)
        self.assertFalse(any("SDK boundary without" in r for r in reasons), reasons)
        setter = self.cand(name="setAdUnitId", sdk="AdMob",
                           evidence=["KEYWORD_NAME"])
        s2, r2 = scoring.score_candidate(setter, self.profile, self.settings)
        self.assertTrue(any("setter gate" in r for r in r2), r2)
        self.assertFalse(any("SDK boundary without" in r for r in r2), r2)
        consent = self.cand(name="setConsent", sdk="AdMob", evidence=[])
        _s3, r3 = scoring.score_candidate(consent, self.profile, self.settings)
        self.assertTrue(any("setter gate" in r for r in r3), r3)

    def test_sink_distance1_app_no_penalty(self):
        c = self.cand(name="showInterstitial", sink_distance=1, evidence=[])
        _score, reasons = scoring.score_candidate(c, self.profile, self.settings)
        self.assertFalse(any("app method without" in r for r in reasons), reasons)

    def test_resurrect_census_stays_tier5_no_flip(self):
        result = {"candidates": [dict(self.cand(), flip_index=1)],
                  "rejected": [dict(self.cand(name="signIn"), action="census-only",
                                    id="Lcom/x/Auth;->signIn()V")]}
        c = scoring.resurrect_candidate(result, "Lcom/x/Auth;->signIn()V")
        self.assertEqual(c["tier"], 5)
        self.assertIsNone(c["flip_index"])

    def test_gate_flood_negatives(self):
        # Name token alone / BOOLEAN_GATE evidence / generic SDK label
        # are not category context.
        store = Store()
        telemetry = store.load_profile("telemetry")
        for name, cls, ev, sdk in [
                ("isPlayingAd", "Lcom/google/android/exoplayer2/source/ads/AdsMediaSource;",
                 ["BOOLEAN_GATE"], ""),
                ("isTrackSupported", "Lcom/google/android/exoplayer2/trackselection/TrackSelector;",
                 ["BOOLEAN_GATE", "KEYWORD_NAME"], ""),
                ("isAdAvailable", "Lcom/example/Media;", ["BOOLEAN_GATE"], "ExoPlayer"),
                ("isFeatureEnabled", "Lcom/example/App;", ["KEYWORD_NAME"], "")]:
            c = self.cand(name=name, sink_reachable=False, result_branched=True,
                          evidence=ev, sdk=sdk, **{"class": cls, "return": "Z"})
            self.assertFalse(scoring.is_boolean_gate(c, telemetry), name)
            out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                        telemetry, self.settings)
            self.assertGreaterEqual(out["candidates"][0]["tier"], 4, name)
        # Ads-class context does qualify in the ads profile.
        c = self.cand(name="isAdReady", sink_reachable=False,
                      result_branched=True, evidence=["BOOLEAN_GATE"],
                      **{"class": "Lcom/example/Ads;", "return": "Z"})
        self.assertTrue(scoring.is_boolean_gate(c, self.profile))

    def test_polarity_negation_and_available(self):
        cases = {"isLimitAdTrackingEnabled": "return-true",
                 "isAdTrackingLimited": "return-true",
                 "isOptedOut": "return-true",
                 "isNotAdFree": "return-false",
                 "isAdAvailable": "return-false",
                 "shouldDisplayAd": "return-false",
                 "isInterstitialReady": "return-false",
                 "hasAdType": "unknown", "hasAdBanner": "unknown",
                 "hasBanner": "unknown",
                 "shouldShowContentInfo": "unknown",
                 "canShowAd": "return-false", "hasAd": "return-false"}
        for name, want in cases.items():
            a, _ = scoring.calculate_action(
                self.cand(name=name, **{"return": "Z"}), self.profile)
            self.assertEqual(a, want, name)

    def test_setter_gate_requires_object_token(self):
        for name in ("setSizes", "setSurface", "setBounds", "setProgress",
                     "setNativeAd"):
            c = self.cand(name=name, sdk="AdMob", evidence=["KEYWORD_CLASS"])
            _score, reasons = scoring.score_candidate(c, self.profile,
                                                      self.settings)
            self.assertFalse(any("setter gate" in r for r in reasons),
                             (name, reasons))
        for name in ("setAdUnitId", "setConsent", "setHasUserConsent",
                     "setAnalyticsEnabled", "setTrackingEnabled",
                     "setPrivacyOptions"):
            c = self.cand(name=name, sdk="AdMob", evidence=[])
            _score, reasons = scoring.score_candidate(c, self.profile,
                                                      self.settings)
            self.assertTrue(any("setter gate" in r for r in reasons),
                            (name, reasons))

    def test_unknown_action_capped_tier4(self):
        c = self.cand(name="mystery", known_hook="AdMob mystery", sdk="AdMob",
                      evidence=["KNOWN_HOOK", "KEYWORD_CLASS", "UNIQUE_ANCHOR"],
                      strings=[{"value": "x", "count": 1}],
                      callers=["a", "b", "c"], **{"return": "Z"})
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    self.profile, self.settings)
        self.assertEqual(out["candidates"][0]["action"], "unknown")
        self.assertGreaterEqual(out["candidates"][0]["tier"], 4)

    def test_polarity_general_negation(self):
        cases = {"isNotAdsEnabled": "return-true",
                 "isNotTrackingDisabled": "return-false",
                 "shouldNotShowAd": "return-true",
                 "canNotShowAd": "return-true",
                 "cannotShowAd": "return-true",
                 "isNotAdAvailable": "return-true",
                 "isNotEnabled": "return-true",
                 "shouldNotTrack": "return-true",
                 "hasNoAd": "return-true",
                 "neverShowAds": "return-true",
                 "isNotLimitAdTrackingEnabled": "return-false"}
        for name, want in cases.items():
            a, _ = scoring.calculate_action(
                self.cand(name=name, **{"return": "Z"}), self.profile)
            self.assertEqual(a, want, name)
            from hookfinder import scanner_py
            self.assertEqual(scanner_py._polarity(name), want, name)
        # State negators are gate tokens, digit suffix included.
        from hookfinder import scanner_py
        self.assertTrue(scanner_py._gate_shape("isPaused2"))
        self.assertTrue(scanner_py._gate_shape("isSuspended"))
        self.assertTrue(scanner_py._gate_shape("isFrozen2"))
        self.assertTrue(scanner_py._gate_shape("isUnavailable"))
        gate = self.cand(name="isPaused2", result_branched=True,
                         evidence=["KEYWORD_CLASS"],
                         **{"class": "Lcom/example/Ads;", "return": "Z"})
        self.assertTrue(scoring.is_boolean_gate(gate, self.profile))

    def test_weak_generic_gate_capped_below_tier3(self):
        store = Store()
        telemetry = store.load_profile("telemetry")
        c = self.cand(name="isReady", sink_reachable=False,
                      result_branched=True, evidence=["KEYWORD_CLASS"],
                      **{"class": "Lcom/example/SegmentHelper;",
                         "return": "Z"})
        self.assertTrue(scoring.is_boolean_gate(c, telemetry))
        self.assertTrue(scoring.is_weak_boolean_gate(c, telemetry))
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    telemetry, self.settings)
        self.assertGreaterEqual(out["candidates"][0]["tier"], 4)
        # String context makes the same gate strong again.
        c2 = dict(c, evidence=["KEYWORD_CLASS", "KEYWORD_STRING"])
        self.assertFalse(scoring.is_weak_boolean_gate(c2, telemetry))

    def test_resurrect_empty_unknown_and_counts(self):
        result = {"candidates": [],
                  "rejected": [dict(self.cand(name="mystery"),
                                    action="unknown", score=50, tier=4,
                                    reject_reasons=["NO_SINK_PATH"])],
                  "tiers": {}, "funnel": {"candidates": 0, "rejected": 1},
                  "rejected_by_reason": {"NO_SINK_PATH": 1}}
        c = scoring.resurrect_candidate(result, result["rejected"][0]["id"])
        self.assertEqual(c["tier"], 4)  # unknown-action cap respected
        self.assertEqual(c["flip_index"], 1)
        self.assertEqual(result["funnel"], {"candidates": 1, "rejected": 0})
        self.assertEqual(result["rejected_by_reason"], {})
        self.assertEqual(result["tiers"], {"4": [c["id"]]})

    def test_known_action_params_must_match(self):
        profile = dict(self.profile)
        profile["known_hooks"] = [
            {"class": "Lcom/x/A;", "name": "mysteryGate", "return": "Z",
             "params": [], "action": "return-false"},
            {"class": "Lcom/x/A;", "name": "mysteryGate", "return": "Z",
             "params": ["Landroid/content/Context;"], "action": ""}]
        c = self.cand(name="mysteryGate", known_hook="X mysteryGate",
                      known_hook_action="",
                      params=["Landroid/content/Context;"],
                      **{"class": "Lcom/x/A;", "return": "Z"})
        action, _ = scoring.calculate_action(c, profile)
        self.assertNotEqual(action, "return-false")

    def test_polarity_trailing_disabled(self):
        cases = {"hideAdsDisabled": "return-false",
                 "isHideAdsDisabled": "return-false",
                 "isOptOutDisabled": "return-false",
                 "isDoNotTrackDisabled": "return-false",
                 "isAdFreeDisabled": "return-false",
                 "removeAdsDisabled": "return-false",
                 "blockAdsDisabled": "return-false",
                 "isAdsHiddenDisabled": "return-false",
                 "isOptedOutDisabled": "return-false",
                 "shouldTrackDisabled": "return-true",
                 "isAdReadyDisabled": "return-true",
                 "isEnabledDisabled": "return-true",
                 "showAdsDisabled": "return-true",
                 "canShowAdDisabled": "return-true",
                 "hideAdsEnabled": "unknown",
                 # Disabled separated by is/was/feature (Round 7).
                 "hideAdsIsDisabled": "return-false",
                 "hideAdsWasDisabled": "return-false",
                 "hideAdsFeatureIsDisabled": "return-false",
                 "hideAdsFeatureDisabled": "return-false",
                 "optOutIsDisabled": "return-false",
                 "adFreeIsDisabled": "return-false",
                 "removeAdsIsDisabled": "return-false",
                 "doNotTrackIsDisabled": "return-false",
                 "limitTrackingIsDisabled": "return-false",
                 "isAdFreeFeatureDisabled": "return-false",
                 "isOptOutFeatureDisabled": "return-false",
                 "shouldTrackIsDisabled": "return-true",
                 "showAdsIsDisabled": "return-true",
                 "canShowAdIsDisabled": "return-true",
                 # Wider grammar separation (Round 8).
                 "hideAdsHasBeenDisabled": "return-false",
                 "hideAdsIsNowDisabled": "return-false",
                 "hideAdsCurrentlyDisabled": "return-false",
                 "hideAdsIsCurrentlyDisabled": "return-false",
                 "hideAdsSettingIsDisabled": "return-false",
                 "hideAdsOptionDisabled": "return-false",
                 "hideAdsStateDisabled": "return-false",
                 "hideAdsModeIsDisabled": "return-false",
                 "hideAdsFeatureIsCurrentlyDisabled": "return-false",
                 "shouldTrackHasBeenDisabled": "return-true",
                 "shouldTrackCurrentlyDisabled": "return-true",
                 "optOutHasBeenDisabled": "return-false",
                 "adFreeHasBeenDisabled": "return-false",
                 # Subject + is/are + disabled.
                 "adsAreDisabled": "return-true",
                 "adsIsDisabled": "return-true",
                 "trackingIsDisabled": "return-true",
                 "telemetryIsDisabled": "return-true",
                 "analyticsAreDisabled": "return-true",
                 # Disabled modifying something else: ambiguous.
                 "isHideAdsButtonDisabled": "unknown",
                 "showAdsButtonDisabled": "unknown",
                 "isAdFreeButtonDisabled": "unknown",
                 # No distance cap (Round 9): disabled far past the
                 # proposition after unrecognized tokens is still
                 # ambiguous, never a confident unmodified vote.
                 "hideAdsButtonInSettingsIsDisabled": "unknown",
                 "hideAdsButtonInTheSettingsPageIsDisabled": "unknown",
                 "showAdsButtonInTheSettingsPageIsDisabled": "unknown",
                 "shouldTrackButtonInTheSettingsPageHeaderIsDisabled":
                     "unknown",
                 "limitTrackingButtonInTheSettingsPageIsDisabled":
                     "unknown",
                 "optOutButtonInTheSettingsPageIsDisabled": "unknown",
                 # Long grammar-only separation still inverts.
                 "hideAdsFeatureIsCurrentlyStateModeSettingOptionNowDisabled":
                     "return-false",
                 "shouldTrackFeatureIsCurrentlyStateModeSettingOptionNowDisabled":
                     "return-true",
                 # Disable-word before the proposition (Round 10):
                 # ambiguous, never a confident unmodified vote. The
                 # disable inside disable-ads itself is preserved.
                 "isDisabledHideAds": "unknown",
                 "isDisabledShowAds": "unknown",
                 "shouldDisableHideAds": "unknown",
                 "shouldDisableShowAds": "unknown",
                 "isDisabledAdFree": "unknown",
                 "isDisabledOptOut": "unknown",
                 "isDisabledLimitTracking": "unknown",
                 "shouldDisableOptOut": "unknown",
                 "isDisablingHideAds": "unknown",
                 "hideAdsDisabling": "unknown",
                 "isHideAdsDisable": "unknown",
                 "isDisableAds": "return-true",
                 "disableAdsDisabled": "return-false",
                 "isDisabledAds": "unknown",
                 "isDisabledTracking": "unknown",
                 # Digit-suffixed disabled is still disabled.
                 "hideAdsDisabled2": "return-false",
                 "isShowAdsDisabled2": "return-true",
                 "isOptOutDisabled2": "return-false",
                 "hideAdsIsDisabled2": "return-false",
                 "adsDisabled2": "return-true",
                 "trackingDisabled2": "return-true",
                 # Active voice: has disabled <object> is ambiguous;
                 # by/for conditions stay modified.
                 "hideAdsHasDisabledTracking": "unknown",
                 "showAdsHasDisabledTracking": "unknown",
                 "shouldTrackHasDisabledTracking": "unknown",
                 "hideAdsHasBeenDisabledByAdmin": "return-false",
                 "hideAdsIsDisabledForPremiumUsers": "return-false",
                 # UI subject before the proposition may own the
                 # trailing disabled; qualifiers do not.
                 "isButtonHideAdsDisabled": "unknown",
                 "isButtonShowAdsDisabled": "unknown",
                 "isButtonAdsDisabled": "unknown",
                 "isToggleAdFreeDisabled": "unknown",
                 "isPremiumHideAdsDisabled": "return-false",
                 "isFeatureHideAdsDisabled": "return-false",
                 # Off/inactive/deactivated/turned-off negate like
                 # disabled (Round 11); on/active stay correct.
                 "isHideAdsOff": "return-false",
                 "hideAdsOff": "return-false",
                 "hideAdsIsOff": "return-false",
                 "isShowAdsOff": "return-true",
                 "showAdsOff": "return-true",
                 "hideAdsInactive": "return-false",
                 "hideAdsDeactivated": "return-false",
                 "hideAdsTurnedOff": "return-false",
                 "hideAdsSwitchedOff": "return-false",
                 "showAdsInactive": "return-true",
                 "showAdsDeactivated": "return-true",
                 "showAdsTurnedOff": "return-true",
                 "isOffHideAds": "unknown",
                 "isInactiveHideAds": "unknown",
                 "hideAdsOn": "return-true",
                 "hideAdsActive": "return-true",
                 "showAdsOn": "return-false",
                 "showAdsActive": "return-false",
                 "isAdsOff": "return-true",
                 "adsTurnedOff": "return-true",
                 "trackingInactive": "return-true",
                 "disableAdsOff": "return-false",
                 "hideAdsHasTurnedOff": "return-false",
                 "hideAdsHasDeactivated": "unknown",
                 "hideAdsHasBeenDeactivated": "return-false",
                 # Digit suffix on the whole disable family.
                 "isDisable2HideAds": "unknown",
                 "hideAdsDisable2": "unknown",
                 "hideAdsDisabling2": "unknown",
                 "hideAdsDisables2": "unknown",
                 "disable2Ads": "return-true",
                 # Disabled + object is active voice even without
                 # has; has/have/had disabled with no object too.
                 "hideAdsDisabledTracking": "unknown",
                 "isShowAdsDisabledTracking": "unknown",
                 "hideAdsHasDisabled": "unknown",
                 "hideAdsHaveDisabled": "unknown",
                 "hideAdsHadDisabled": "unknown",
                 "isOptOutHasDisabled": "unknown",
                 "hideAdsDisabledByAdmin": "return-false",
                 "hideAdsDisabledForPremium": "return-false",
                 # Wider UI-subject nouns before the proposition.
                 "isSwitchHideAdsDisabled": "unknown",
                 "isCheckboxShowAdsDisabled": "unknown",
                 "isSliderHideAdsDisabled": "unknown",
                 "isMenuHideAdsDisabled": "unknown",
                 "isRowHideAdsDisabled": "unknown",
                 "isCardHideAdsDisabled": "unknown",
                 "isDialogHideAdsDisabled": "unknown",
                 "isScreenHideAdsDisabled": "unknown",
                 "isImageHideAdsDisabled": "unknown",
                 "isRadioHideAdsDisabled": "unknown",
                 "isTabHideAdsDisabled": "unknown",
                 "isChipHideAdsDisabled": "unknown",
                 "isDropdownHideAdsDisabled": "unknown",
                 "isPickerHideAdsDisabled": "unknown",
                 "isSwitchAdsDisabled": "unknown",
                 "isCheckboxAdsOff": "unknown",
                 "blockAdsDisabled": "return-false",
                 # Paused/suspended/stopped/blocked/suppressed/
                 # muted/down negate like disabled (Round 12),
                 # incl. subject patterns, before-proposition
                 # ambiguity, active voice, and digit suffixes.
                 "isHideAdsPaused": "return-false",
                 "isShowAdsSuspended": "return-true",
                 "isHideAdsStopped": "return-false",
                 "hideAdsBlocked": "return-false",
                 "hideAdsSuppressed": "return-false",
                 "hideAdsMuted": "return-false",
                 "hideAdsDown": "return-false",
                 "showAdsBlocked": "return-true",
                 "showAdsSuppressed": "return-true",
                 "showAdsDown": "return-true",
                 "isPausedHideAds": "unknown",
                 "isSuspendedShowAds": "unknown",
                 "adsPaused": "return-true",
                 "trackingSuspended": "return-true",
                 "telemetryStopped": "return-true",
                 "analyticsBlocked": "return-true",
                 "adsAreMuted": "return-true",
                 "trackingIsDown": "return-true",
                 "hideAdsPausedTracking": "unknown",
                 "hideAdsPaused2": "return-false",
                 "adsSuspended2": "return-true",
                 "trackingStopped2a": "return-true",
                 # Digit/plural UI subjects and fab/link/
                 # navigation/scaffold/surface own the negator.
                 "isButton2HideAdsDisabled": "unknown",
                 "isButtonsHideAdsDisabled": "unknown",
                 "isFabHideAdsDisabled": "unknown",
                 "isSwitch2HideAdsDisabled": "unknown",
                 "isCheckbox2ShowAdsDisabled": "unknown",
                 "isCheckboxesShowAdsDisabled": "unknown",
                 "isTabsHideAdsOff": "unknown",
                 "isFabAdsDisabled": "unknown",
                 "isButton2AdsDisabled": "unknown",
                 "isLinkHideAdsDisabled": "unknown",
                 "isNavigationHideAdsDisabled": "unknown",
                 "isScaffoldShowAdsDisabled": "unknown",
                 "isSurfaceHideAdsDisabled": "unknown",
                 # Enabled digit suffix keeps the hideAdsEnabled
                 # conflict; negator digit+letter suffixes count.
                 "hideAdsEnabled2": "unknown",
                 "adsEnabled2": "return-false",
                 "trackingEnabled2": "return-false",
                 "hideAdsEnabled2a": "unknown",
                 "hideAdsDisabled2a": "return-false",
                 "hideAdsOff2a": "return-false",
                 "isShowAdsDisabled2a": "return-true",
                 # Round 13: verb/gerund forms of the pause/
                 # suspend/stop/block/suppress/mute families are
                 # ambiguous like disabling, incl. digit suffixes;
                 # block/suppress inside the proposition stays.
                 "isHideAdsPausing": "unknown",
                 "isShowAdsPausing": "unknown",
                 "hideAdsSuspending": "unknown",
                 "showAdsBlocking": "unknown",
                 "hideAdsSuppressing": "unknown",
                 "showAdsMuting": "unknown",
                 "hideAdsPause": "unknown",
                 "isPauseHideAds": "unknown",
                 "hideAdsSuspend": "unknown",
                 "isStopHideAds": "unknown",
                 "hideAdsMute": "unknown",
                 "showAdsSuppress": "unknown",
                 "hideAdsPausing2": "unknown",
                 "hideAdsStopping2a3": "unknown",
                 "blockAdsPaused": "return-false",
                 "suppressAdsPaused": "return-false",
                 "blockAdsFrozen": "return-false",
                 "suppressAdsUnavailable": "return-false",
                 # Frozen/unavailable/offline/halted/inactivated/
                 # locked/restricted/denied/expired/revoked/
                 # terminated/killed negate like disabled, incl.
                 # subject patterns; resumed/unpaused/unblocked
                 # positives preserved.
                 "isHideAdsFrozen": "return-false",
                 "isShowAdsFrozen": "return-true",
                 "hideAdsUnavailable": "return-false",
                 "showAdsUnavailable": "return-true",
                 "hideAdsHalted": "return-false",
                 "hideAdsKilled": "return-false",
                 "hideAdsLocked": "return-false",
                 "hideAdsDenied": "return-false",
                 "hideAdsOffline": "return-false",
                 "hideAdsInactivated": "return-false",
                 "showAdsTerminated": "return-true",
                 "showAdsRestricted": "return-true",
                 "hideAdsExpired": "return-false",
                 "hideAdsRevoked": "return-false",
                 "isFrozenHideAds": "unknown",
                 "isUnavailableHideAds": "unknown",
                 "adsFrozen": "return-true",
                 "trackingUnavailable": "return-true",
                 "telemetryOffline": "return-true",
                 "analyticsHalted": "return-true",
                 "adsAreLocked": "return-true",
                 "trackingIsDenied": "return-true",
                 "trackingAreExpired": "return-true",
                 "hideAdsFrozenTracking": "unknown",
                 "hideAdsHasFrozen": "unknown",
                 "isButtonHideAdsFrozen": "unknown",
                 "hideAdsResumed": "return-true",
                 "hideAdsUnpaused": "return-true",
                 "showAdsResumed": "return-false",
                 "showAdsUnblocked": "return-false",
                 # UI abbreviations and digit+letter subjects.
                 "isBtnHideAdsDisabled": "unknown",
                 "isButton2aHideAdsDisabled": "unknown",
                 "isButtons2aHideAdsDisabled": "unknown",
                 "isFab2aHideAdsDisabled": "unknown",
                 "isCheckbox2aShowAdsDisabled": "unknown",
                 "isCtaHideAdsDisabled": "unknown",
                 "isImgHideAdsDisabled": "unknown",
                 "isNavHideAdsDisabled": "unknown",
                 # Repeated digit/letter version suffix groups.
                 "hideAdsDisabled2a3": "return-false",
                 "hideAdsEnabled2a3": "unknown",
                 "hideAdsPaused2a3": "return-false",
                 "hideAdsOff2a3": "return-false",
                 "hideAdsFrozen2a3": "return-false",
                 "adsFrozen2": "return-true",
                 # Round 14: verb/gerund forms of the frozen/
                 # locked/restricted/denied/expired/revoked/
                 # terminated/killed/halted families are ambiguous
                 # like disabling, incl. digit suffixes; a verb
                 # proposition plus its state inverts.
                 "isHideAdsFreezing": "unknown",
                 "isShowAdsFreezing": "unknown",
                 "hideAdsLocking": "unknown",
                 "hideAdsInactivating": "unknown",
                 "hideAdsRestricting": "unknown",
                 "hideAdsDenying": "unknown",
                 "hideAdsExpiring": "unknown",
                 "hideAdsRevoking": "unknown",
                 "hideAdsTerminating": "unknown",
                 "hideAdsKilling": "unknown",
                 "hideAdsHalting": "unknown",
                 "hideAdsFreeze": "unknown",
                 "isFreezeHideAds": "unknown",
                 "showAdsFreeze": "unknown",
                 "hideAdsFreezes": "unknown",
                 "hideAdsLocks": "unknown",
                 "hideAdsDenies": "unknown",
                 "hideAdsExpires": "unknown",
                 "hideAdsFreezing2": "unknown",
                 "isHideAdsFreeze2": "unknown",
                 "freezeAdsFrozen": "return-false",
                 "lockAdsLocked": "return-false",
                 "denyAdsDenied": "return-false",
                 "terminateAdsTerminated": "return-false",
                 # Removed/deleted/cleared/deprecated/sunset/
                 # retired/archived/gone/erased/wiped/purged/
                 # obsolete/hidden negate like disabled; the
                 # subject patterns themselves stay return-true.
                 "hideAdsRemoved": "return-false",
                 "hideAdsHidden": "return-false",
                 "removeAdsRemoved": "return-false",
                 "optOutRemoved": "return-false",
                 "adFreeRemoved": "return-false",
                 "limitTrackingRemoved": "return-false",
                 "hideAdsDeleted": "return-false",
                 "hideAdsCleared": "return-false",
                 "showAdsDeleted": "return-true",
                 "hideAdsDeprecated": "return-false",
                 "hideAdsSunset": "return-false",
                 "hideAdsRetired": "return-false",
                 "hideAdsArchived": "return-false",
                 "hideAdsGone": "return-false",
                 "hideAdsErased": "return-false",
                 "hideAdsWiped": "return-false",
                 "hideAdsPurged": "return-false",
                 "hideAdsObsolete": "return-false",
                 "adsRemoved": "return-true",
                 "adsHidden": "return-true",
                 "adsDeleted": "return-true",
                 "trackingRemoved": "return-true",
                 "telemetryHidden": "return-true",
                 "adsAreArchived": "return-true",
                 "trackingIsObsolete": "return-true",
                 "hideAdsRemoved2": "return-false",
                 "adsRemoved2": "return-true",
                 "adsHidden2": "return-true",
                 "deleteAdsDeleted": "return-false",
                 "displayAdsRemoved": "return-true",
                 # Delete/remove/hide/show/display gerund or verb
                 # trailing the proposition is ambiguous.
                 "hideAdsDeleting": "unknown",
                 "hideAdsRemoving": "unknown",
                 "hideAdsHiding": "unknown",
                 "hideAdsShowing": "unknown",
                 "hideAdsDisplaying": "unknown",
                 "optOutDeleting": "unknown",
                 "showAdsRemoving": "unknown",
                 "showAdsHiding": "unknown",
                 "showAdsDisplaying": "unknown",
                 "hideAdsDeleting2": "unknown",
                 # Dormant/banned/forbidden/prohibited/disallowed/
                 # dead/broken/closed/disconnected/unreachable/
                 # idle/asleep/inert/defunct/shut negate like
                 # disabled; unfrozen/resumed positives preserved.
                 "hideAdsDormant": "return-false",
                 "showAdsDormant": "return-true",
                 "hideAdsBanned": "return-false",
                 "hideAdsIdle": "return-false",
                 "hideAdsDead": "return-false",
                 "hideAdsBroken": "return-false",
                 "hideAdsForbidden": "return-false",
                 "hideAdsProhibited": "return-false",
                 "hideAdsDisallowed": "return-false",
                 "hideAdsUnreachable": "return-false",
                 "hideAdsDisconnected": "return-false",
                 "hideAdsClosed": "return-false",
                 "hideAdsShut": "return-false",
                 "hideAdsAsleep": "return-false",
                 "hideAdsInert": "return-false",
                 "hideAdsDefunct": "return-false",
                 "showAdsDead": "return-true",
                 "showAdsBanned": "return-true",
                 "adsDormant": "return-true",
                 "trackingForbidden": "return-true",
                 "telemetryDisconnected": "return-true",
                 "adsAreBanned": "return-true",
                 "trackingIsShut": "return-true",
                 "hideAdsDormant2": "return-false",
                 "isDormantHideAds": "unknown",
                 "hideAdsUnfrozen": "return-true",
                 "showAdsUnfrozen": "return-false",
                 "hideAdsResumed": "return-true",
                 # Android widget abbreviations own the negator.
                 "isTxtHideAdsDisabled": "unknown",
                 "isRvHideAdsDisabled": "unknown",
                 "isLblHideAdsDisabled": "unknown",
                 "isIvHideAdsDisabled": "unknown",
                 "isTvHideAdsDisabled": "unknown",
                 "isSvHideAdsDisabled": "unknown",
                 "isPbHideAdsDisabled": "unknown",
                 "isCbHideAdsDisabled": "unknown",
                 "isRbHideAdsDisabled": "unknown",
                 "isEtHideAdsDisabled": "unknown",
                 "isBgHideAdsDisabled": "unknown",
                 "isHdrHideAdsDisabled": "unknown",
                 "isDlgHideAdsDisabled": "unknown"}
        for name, want in cases.items():
            a, _ = scoring.calculate_action(
                self.cand(name=name, **{"return": "Z"}), self.profile)
            self.assertEqual(a, want, name)
            from hookfinder import scanner_py
            self.assertEqual(scanner_py._polarity(name), want, name)

    def test_round14_gate_tokens(self):
        from hookfinder import scanner_py
        for name in ("isRemoved2", "isDeleted", "isHidden2",
                     "isDormant2", "isBanned", "isDisconnected2",
                     "isShut"):
            self.assertTrue(scanner_py._gate_shape(name), name)
            c = self.cand(name=name, sink_reachable=False,
                          result_branched=True,
                          evidence=["KEYWORD_CLASS"],
                          **{"class": "Lcom/example/Ads;",
                             "return": "Z"})
            self.assertTrue(scoring.is_boolean_gate(c, self.profile),
                            name)

    def test_never_gate_lead(self):
        c = self.cand(name="neverShowAd", sink_reachable=False,
                      result_branched=True, evidence=["KEYWORD_CLASS"],
                      **{"class": "Lcom/example/Ads;", "return": "Z"})
        self.assertTrue(scoring.is_boolean_gate(c, self.profile))
        out = scoring.apply_scoring({"candidates": [c], "rejected": []},
                                    self.profile, self.settings)
        self.assertEqual(out["candidates"][0]["action"], "return-true")
        self.assertLessEqual(out["candidates"][0]["tier"], 3)


if __name__ == "__main__": unittest.main()
