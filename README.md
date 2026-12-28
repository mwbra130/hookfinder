# HookFinder

Separate Windows app that finds ad / telemetry / update / sign-in hook
candidates in an APK, ranks them into tiers with auditable evidence, and can
optionally flip-test them in a headless emulator. Hybrid design: a Rust core
scanner (`core/core.exe`, speed) plus a Python app (changeability). If the
Rust core is missing or fails, a pure-Python fallback scanner produces the
same evidence format, just slower. No AI at runtime; deterministic rules.

**Results only is the default mode.** Emulator testing is an opt-in toggle.

## Run on Windows (exact steps)

1. Install Python 3.10 or newer from https://www.python.org/downloads/
   During install, tick **"Add python.exe to PATH"**.
2. Unzip HookFinder anywhere, e.g. `C:\HookFinder`.
3. Double-click **`start.bat`**.
4. Your browser opens `http://127.0.0.1:8765/` (if that port is busy it picks
   the next free one; the exact URL is printed in the black window).
5. Drop an APK / XAPK / APKM file onto the page, or paste a Windows path to
   an APK or a jadx export folder.
6. Click a category: **Remove ads**, **Remove telemetry**, **Custom search**,
   **Update check**, **Sign-in census**, or **All**.
7. Leave mode on **Results only** (default), or switch to
   **Results + emulator test**.
8. Click **Scan**. Tier 1 (Most likely) shows first; **Show more** reveals
   Tier 2, then 3, 4, 5. Tick/untick candidates, expand Evidence, audit the
   rejected list, then **Export report**, **Export JSON**, or
   **Export Morphe patch**.
9. Stop it with Ctrl+C in the black window, or just close that window.

No admin rights needed. No internet needed. Nothing leaves your computer;
the server only listens on 127.0.0.1.

## How results work

- It scans everything: all dex files (including nested split APKs in
  XAPK/APKM), manifest, resources, assets, and native library strings.
- Hits are funneled: duplicates merged, SDK-internal methods collapsed to
  the boundary/known hook/sink, wrapper chains collapsed to their root,
  unreachable and no-sink-path methods rejected with reason codes.
- Every candidate shows its calculated action (return early / return false /
  return true / unknown), anchor strings, score reasons, callers, and the
  entry-point and sink chains. Unknown boolean polarity stays unknown.
- Proof labels are honest: `proven-reject` is a proof (no body, ambiguous
  fingerprint, duplicate); `dex-proven` means proven in the dex call graph
  but reflection/dynamic code could still reach it. It is never labeled
  absolute 100%.
- Rejected candidates stay visible under **Show rejected audit** and can be
  resurrected to Maybe with one click.
- Scans are cached by file hash + profile, so changing settings re-scores
  instantly without rescanning.

## Settings and profiles

Open **Settings** in the top right.

- Default mode, default depth, tier thresholds, scoring weights (JSON),
  emulator options.
- Every search profile is editable: keywords (one per line), excludes,
  SDK prefixes (`Name = Lprefix/` per line), sink method names, known hooks
  (JSON), scan locations, plus the full raw profile JSON.
- **Save profile** validates and writes atomically. **Reset to default**,
  **Export profile**, and **Import** are there too.
- Custom search starts with a placeholder keyword; put your own words in
  Settings, save, then scan with Custom search.

## Emulator testing (opt-in)

Prerequisites: Android SDK platform-tools (`adb`) and either a connected
phone with USB debugging or an AVD. HookFinder auto-finds adb from PATH,
`ANDROID_HOME` / `ANDROID_SDK_ROOT`, or the usual Windows SDK folder; you can
also set the adb path and AVD name in Settings.

How it works: it records a baseline (all flips off: UI hierarchy dump,
screenshot, logcat), then flips candidates on one at a time by tier
(`adb shell settings put global hookfinder_test <bitmask>`), force-stops and
relaunches the app, captures again, and compares ad/telemetry signals.
Tier singles run first, then the tier combined, then it drops to the next
tier if auto-advance is on. Verdicts: worked / failed / inconclusive /
crashed. If the baseline shows no ad/telemetry signal, the verdict is
inconclusive, not failed. The flip is always reset to 0 at the end.

Important: flip testing only works on a build that includes the exported
flip extension (`Flip.java` in the patch export) with guarded hooks. A stock
app will not respond to flips, and results will read as failed/inconclusive.
No adb/device/package = results are still delivered, testing marked not run.

## Export Morphe patch

Downloads a zip with `HookFinderPatch.kt` (fingerprints with string anchors,
no obfuscated class pins alone, `addInstructions` import included, guarded
hooks), `Flip.java`, `candidates.json`, and `README.txt` with steps.
Adjust package/imports to your Morphe repo layout, check the target method
has a local register `v0`, and device-test before shipping. Sign-in census
exports no fake sign-in hook.

## Rust core (optional speed)

If `core/core.exe` is present it is used automatically. To rebuild it on
Windows: install Rust from https://rustup.rs, then double-click
**`build-core.bat`**. Without it, the Python fallback scanner runs; results
are the same format, scans of huge apps just take longer.

## Honest limits

- Evidence-ranked, not device-proven. A Tier 1 candidate can still be wrong;
  a rejected candidate can still be reachable via reflection, dynamic code,
  native code, or server config.
- Flutter / React Native / Unity / WebView internals are mostly opaque to dex
  scanning; candidates there will be weak or missing.
- Boolean polarity is calculated from name semantics and branch evidence;
  when it cannot be determined it stays `unknown` on purpose.
- Callback-parameter hooks are flagged because returning early without
  calling the callback can hang the app (rewarded ads especially).
- Emulator verdicts depend on ads actually filling and telemetry actually
  sending during the capture window. Inconclusive means exactly that.
- Sign-in census finds sign-in surfaces; it does not create sign-in.

## Tests

```text
python -m unittest discover -s tests -v
```
