import os, re, shutil, subprocess, time
from pathlib import Path

AD_SIGNALS = ("adview", "interstitialad", "admob", "applovin", "unityads", "ironsource",
              "chartboost", "vungle", "pangle", "mintegral", "adrequest", "loadad", "showad")
TELEMETRY_SIGNALS = ("firebaseanalytics", "logevent", "crashlytics", "sentry", "amplitude",
                     "mixpanel", "appsflyer", "adjust", "segment", "posthog", "telemetry", "analytics")

def find_adb(settings=None):
    settings = settings or {}
    emu = settings.get("emulator", {})
    if emu.get("adb_path") and Path(emu["adb_path"]).exists():
        return emu["adb_path"]
    found = shutil.which("adb")
    if found: return found
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    home = Path.home()
    roots += [str(home / "AppData/Local/Android/Sdk"), str(home / "Android/Sdk"),
              "C:/Android/Sdk", "/opt/android-sdk", "/usr/lib/android-sdk"]
    for r in roots:
        if not r: continue
        for cand in (Path(r) / "platform-tools" / "adb.exe", Path(r) / "platform-tools" / "adb"):
            if cand.exists(): return str(cand)
    return None

def find_emulator_bin(adb_path):
    if not adb_path: return None
    sdk = Path(adb_path).resolve().parent.parent
    for cand in (sdk / "emulator" / "emulator.exe", sdk / "emulator" / "emulator"):
        if cand.exists(): return str(cand)
    return shutil.which("emulator")

class Adb:
    def __init__(self, adb_path, timeout=30):
        self.adb = adb_path; self.timeout = timeout; self.calls = []
    def run(self, args, timeout=None, binary=False):
        self.calls.append(list(args))
        try:
            proc = subprocess.run([self.adb] + list(args), capture_output=True,
                                  timeout=timeout or self.timeout)
            out = proc.stdout if binary else proc.stdout.decode("utf-8", "replace")
            err = proc.stderr.decode("utf-8", "replace")
            return proc.returncode, out, err
        except subprocess.TimeoutExpired:
            return -1, b"" if binary else "", "timeout"
        except OSError as e:
            return -1, b"" if binary else "", str(e)
    def shell(self, *args, **kw):
        return self.run(["shell"] + list(args), **kw)

def signal_counts(text, category):
    low = (text or "").lower()
    words = TELEMETRY_SIGNALS if category == "telemetry" else AD_SIGNALS
    return {w: low.count(w) for w in words if low.count(w)}

def verdict_for(baseline, run, category):
    """baseline/run: dicts with crashed, signals(dict), ui_text, logcat."""
    if run.get("crashed"):
        return "crashed", "app crashed with this flip on"
    base_total = sum(baseline.get("signals", {}).values())
    run_total = sum(run.get("signals", {}).values())
    if base_total == 0:
        return "inconclusive", "baseline showed no ad/telemetry signal to compare"
    if run_total == 0:
        return "worked", f"signals {base_total} -> 0"
    if run_total < base_total:
        return "worked", f"signals reduced {base_total} -> {run_total}"
    return "failed", f"signals unchanged {base_total} -> {run_total}"

class EmulatorTester:
    def __init__(self, settings, category="ads", progress=None, adb_obj=None):
        self.settings = settings; self.category = category
        self.progress = progress or (lambda stage, msg: None)
        self.emu = settings.get("emulator", {})
        self.adb = adb_obj
        self.adb_path = getattr(adb_obj, "adb", None) if adb_obj else find_adb(settings)
        if self.adb is None and self.adb_path:
            self.adb = Adb(self.adb_path)
        self.wait = max(1, int(self.emu.get("wait_seconds", 6)))
        self.screenshots = bool(self.emu.get("screenshots", True))

    def _capture(self, package, label):
        adb = self.adb
        adb.shell("logcat", "-c", timeout=10)
        adb.shell("monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1", timeout=30)
        time.sleep(self.wait)
        _rc, ui, _e = adb.shell("uiautomator", "dump", "/sdcard/hookfinder_ui.xml", timeout=30)
        _rc, ui_text, _e = adb.shell("cat", "/sdcard/hookfinder_ui.xml", timeout=15)
        _rc, logcat, _e = adb.shell("logcat", "-d", "-t", "800", timeout=20)
        shot = None
        if self.screenshots:
            _rc, png, _e = adb.run(["exec-out", "screencap", "-p"], timeout=20, binary=True)
            if png and len(png) > 100:
                shot = png
        crashed = ("FATAL EXCEPTION" in logcat and package in logcat) or "Process " + package + " has died" in logcat
        signals = signal_counts((ui_text or "") + "\n" + (logcat or ""), self.category)
        return {"label": label, "ui_text": (ui_text or "")[:20000], "logcat": (logcat or "")[-20000:],
                "signals": signals, "crashed": crashed,
                "screenshot_bytes": len(shot) if shot else 0, "_screenshot": shot}

    def _flip_and_capture(self, package, value, label):
        self.adb.shell("settings", "put", "global", "hookfinder_test", str(value), timeout=15)
        self.adb.shell("am", "force-stop", package, timeout=15)
        return self._capture(package, label)

    def test(self, candidates, package):
        """candidates: scored list with tier/id. Returns result dict; never raises
        for missing device (testing marked not run, results kept by caller)."""
        if not package:
            return {"status": "not-run", "reason": "no package name known", "results": []}
        if not self.adb_path or self.adb is None:
            return {"status": "not-run", "reason": "adb not found (install Android SDK platform-tools or set adb_path in Settings)", "results": []}
        # optional headless AVD start
        avd = self.emu.get("avd_name", "")
        rc, devices, _e = self.adb.run(["devices"], timeout=15)
        online = [l for l in devices.splitlines() if l.strip().endswith("\tdevice")]
        if not online and avd:
            emu_bin = find_emulator_bin(self.adb_path)
            if emu_bin:
                args = [emu_bin, "-avd", avd, "-no-snapshot-save"]
                if self.emu.get("headless", True): args += ["-no-window", "-no-audio"]
                try:
                    subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    self.adb.run(["wait-for-device"], timeout=180)
                except OSError:
                    pass
            rc, devices, _e = self.adb.run(["devices"], timeout=15)
            online = [l for l in devices.splitlines() if l.strip().endswith("\tdevice")]
        if not online:
            state = "unauthorized" if "unauthorized" in devices else "offline/none"
            return {"status": "not-run", "reason": f"no online device/emulator ({state})", "results": []}
        max_tier = int(self.emu.get("max_tier", 3))
        auto = bool(self.emu.get("auto_advance", True))
        results = []
        try:
            self.progress("emulator", "baseline run (all flips off)")
            baseline = self._flip_and_capture(package, 0, "baseline")
            base_pub = {k: v for k, v in baseline.items() if not k.startswith("_")}
            flip_index = {c['id']: i + 1 for i, c in enumerate(candidates)}
            tiers = sorted({c.get("tier", 5) for c in candidates if c.get("tier", 5) <= max_tier})
            winner = None
            for tier in tiers:
                tier_cands = [c for c in candidates if c.get("tier") == tier]
                tier_results = []
                for idx, c in enumerate(tier_cands, 1):
                    # flip index = position in full candidate list +1
                    flip_n = flip_index[c['id']]
                    self.progress("emulator", f"tier {tier} candidate {flip_n}: {c.get('id','')}")
                    run = self._flip_and_capture(package, 1 << (flip_n - 1), f"flip-{flip_n}")
                    verdict, why = verdict_for(baseline, run, self.category)
                    rec = {"id": c.get("id"), "tier": tier, "flip": flip_n,
                           "verdict": verdict, "why": why, "signals": run["signals"],
                           "crashed": run["crashed"], "screenshot_bytes": run["screenshot_bytes"]}
                    results.append(rec); tier_results.append(rec)
                    if verdict == "worked" and winner is None:
                        winner = rec
                if winner and not auto:
                    break
                if winner:
                    break
                # combined tier test before dropping
                if len(tier_cands) > 1:
                    self.progress("emulator", f"tier {tier} combined (all on)")
                    mask = 0
                    for c in tier_cands: mask |= 1 << (flip_index[c['id']] - 1)
                    run = self._flip_and_capture(package, mask, f"tier{tier}-combined")
                    verdict, why = verdict_for(baseline, run, self.category)
                    rec = {"id": f"tier{tier}-combined", "tier": tier, "flip": mask,
                           "verdict": verdict, "why": why, "signals": run["signals"],
                           "crashed": run["crashed"], "screenshot_bytes": run["screenshot_bytes"]}
                    results.append(rec)
                    if verdict == "worked":
                        winner = rec; break
                if not auto:
                    break
            return {"status": "done", "baseline": base_pub, "results": results,
                    "winner": winner}
        finally:
            try:
                self.adb.shell("settings", "put", "global", "hookfinder_test", "0", timeout=15)
                self.adb.shell("am", "force-stop", package, timeout=15)
            except Exception:
                pass
