# HookFinder plan

Separate Windows app. Hybrid Rust core (speed, facts) + Python app (changeability, judgment).
Results-only is the default mode. Emulator testing is an opt-in toggle.
No AI at runtime. Deterministic rules, auditable eliminations.

## Layout

```text
hookfinder/
  start.bat                 Windows double-click launcher (CRLF, py/python fallback)
  build-core.bat            Optional Rust core rebuild on Windows
  app.py                    Entry point: local server on 127.0.0.1, opens browser
  hookfinder/
    server.py               HTTP API + static UI serving (stdlib only)
    ui.html                 Single-page selection/results/settings UI (no CDN)
    scanner_py.py           Pure-Python fallback scanner, same evidence JSON
    profiles.py             Profile load/save/validate, atomic writes
    scoring.py              Score, tiers, polarity/action, proof labels
    emulator.py             adb flip-test runner, UI dump, screenshot, logcat verdicts
    export_patch.py         Morphe patch Kotlin + flip extension export, report export
    container.py            APK/XAPK/APKM/jadx-folder unpacking, cache by SHA-256
  profiles/
    ads.json  telemetry.json  custom.json  update.json  signin.json
  settings.json             Mode default results-only, depth, emulator options, thresholds
  core/
    Cargo.toml
    src/main.rs             Rust scanner: dex parse, call graph, reachability, evidence JSON
    core.exe                Prebuilt Windows x86_64 core when cross-build succeeds
  tests/
    test_scanner.py  test_scoring.py  test_server.py  test_profiles.py
  output/  cache/
  README.md
```

## Boundary

Python unpacks the container (zip entries, nested split APKs, jadx folder) into a temp
extract dir: `classes*.dex`, `meta.json` (package/version if known, entry list,
manifest/resource/asset/native string hits). Rust core reads extract dir + profile JSON,
writes evidence JSON. Python fallback reads the same extract dir and writes the same
evidence JSON. Python scoring turns evidence into tiers. Cache key: APK SHA-256 +
profile hash + core/schema version. Settings changes re-score from cache, no rescan.

Evidence JSON schema v1:

```json
{
  "schema": 1,
  "engine": "rust-core | python-fallback",
  "app": {"package": "", "version": "", "sha256": "", "dex_count": 0,
          "class_count": 0, "method_count": 0, "string_count": 0},
  "funnel": {"raw_hits": 0, "unique_methods": 0, "reachable": 0,
             "sink_path": 0, "candidates": 0, "rejected": 0},
  "sdks_found": ["AdMob"],
  "candidates": [{
    "id": "Lcom/example/Ads;->show()V",
    "class": "Lcom/example/Ads;", "name": "show", "return": "V", "params": [],
    "access_flags": 9, "has_body": true,
    "known_hook": "AdMob InterstitialAd.show", "sdk": "AdMob",
    "reachable": true, "sink_reachable": true,
    "callers": ["..."], "callees": ["..."],
    "chain_entry": ["..."], "chain_sink": ["..."],
    "strings": [{"value": "ad_unit_id", "count": 1}],
    "result_branched": false, "result_ignored": false,
    "callback_param": false, "fingerprint_matches": 1,
    "merged_hits": 4, "evidence": ["KNOWN_SDK", "REACHABLE", "SINK_PATH"],
    "reject_reasons": [], "proof": "strong"
  }],
  "rejected": [ "same shape, capped, with reject_reasons" ],
  "rejected_by_reason": {"UNREACHABLE": 1200},
  "location_hits": {"manifest": [], "resources": [], "assets": [], "native": []},
  "warnings": []
}
```

Proof labels: `proven-reject` (fingerprint 0/ambiguous, no body, exact duplicate),
`dex-proven` (unreachable / no sink path, reflection caveat), `strong`, `likely`,
`maybe`, `weak`, `unknown`. UI never labels dex-proven as absolute 100%.

Tiers from Python scoring: 1 Most likely, 2 Likely, 3 Maybe, 4 Less likely,
5 Long shots, Rejected hidden. Default depth Tier 1 only, Show more reveals next tier.
Auto-advance: emulator tests Tier 1 singles, then Tier 1 combined, then drops tiers;
failed and inconclusive are different verdicts.

## UI

Home: drop zone + path input, category buttons (Remove ads, Remove telemetry,
Custom search, Update check, Sign-in census, All), mode toggle
Results only (default) / Results + emulator test, depth toggle, Scan.
Results: funnel counts, tier sections with Show more, candidate rows with method,
calculated action, anchor strings, evidence expand, checkboxes, rejected audit
toggle with resurrect, Export report, Export Morphe patch, Test in emulator.
Settings: edit every profile (keywords, SDK prefixes, known hooks, sinks, excludes,
scan locations), thresholds, emulator options, import/export/reset profiles.
Dark UI, responsive, all APK strings HTML-escaped, no external assets.

## Emulator mode

Find adb (PATH, ANDROID_HOME/ANDROID_SDK_ROOT, common Windows SDK paths).
Optional headless emulator start by AVD name. Baseline run first: launch, wait,
UI hierarchy dump, screenshot, logcat. Per candidate: write flip value
(`adb shell settings put global hookfinder_test N`), force-stop, relaunch, wait,
capture, compare ad/telemetry signals vs baseline, verdict
worked/failed/inconclusive/crashed. Auto-advance tiers when enabled.
Export includes flip extension Java reading Settings.Global hookfinder_test and
guarded candidate hooks, so the patched test build can be flipped externally.
No device/adb/package = results still delivered, testing marked not run.
Device behavior is unproven until Matsen runs it on his Dell/phone.

## Common build mistakes checklist (checked before delivery)

- Windows: .bat CRLF line endings, paths with spaces quoted, py launcher then
  python then python3 fallback, port already in use picks next free port,
  browser open failure still prints URL, no admin rights needed.
- Upload/container: large files streamed to disk not RAM, zip-slip blocked,
  XAPK/APKM nested split APKs read, duplicate dex across splits deduped,
  jadx folder input, corrupt zip gives clean error not traceback page.
- Dex: MUTF-8 strings, opcode length table incl. invoke-custom/polymorphic,
  packed/sparse switch and fill-array payload skipping, method index diffs,
  access flags exact, abstract/native no-body, overloads kept separate,
  fingerprint match count simulated, obfuscated names never pinned alone.
- Funnel: SDK-internal flood collapsed to boundary, wrapper chains to root,
  duplicates merged with merged_hits, UI-text-only rejected, result-ignored
  rejected, callback-param hooks flagged, polarity from branch direction or
  unknown, reflection/native/dynamic caveat on dex-proven labels.
- Settings/profiles: invalid JSON rejected with message, atomic save
  (temp + rename), reset defaults, import/export, thresholds editable,
  cache invalidated by profile hash.
- UI: APK strings escaped (XSS), Show more state per tier, stale results
  cleared on new scan, concurrent scan blocked, progress/errors visible,
  keyboard focus, mobile width, no CDN/offline.
- Export: Kotlin string escaping, addInstructions import present,
  plain patch names, no unproven behavior promised in descriptions,
  selected candidates only, report HTML self-contained.
- Emulator: adb paths, device offline/unauthorized states, screenshot binary
  stdout not text-decoded, logcat capped, timeouts on every adb call,
  force-stop before relaunch, flip reset to off at end, crash recovery
  flips off externally, baseline-no-ad = inconclusive not failed.
- Packaging: zip contains start.bat at top level, profiles/settings included,
  core.exe present or fallback clearly used, README with exact Windows steps,
  no absolute Linux paths, no secrets, tests pass from a clean unzip.

## Acceptance tests

1. Unit tests: profiles, scoring tiers/polarity, scanner on synthetic dex,
   server API, export escaping.
2. Real APKs on disk (Hermit, Echo, Nonogram XAPK): scan ads+telemetry,
   funnel counts sane, known SDKs found, runtime measured, Rust vs Python
   evidence candidate IDs compared when core builds.
3. UI: serve locally, fetch page/API, screenshot check if browser available.
4. Clean-unzip test in a temp folder simulating Windows layout (bat inspected,
   CRLF verified), Python app starts and scans from there.
5. Emulator code path tested with fake adb script (verdict logic, timeouts,
   inconclusive handling). Real device verdict remains Matsen's test.
