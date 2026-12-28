import copy, hashlib, json, os, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE_IDS = ["ads", "telemetry", "custom", "update", "signin"]
DEFAULT_SETTINGS = {
    "mode": "results", "depth": 1, "auto_advance": True,
    "thresholds": {"tier1": 80, "tier2": 60, "tier3": 40, "tier4": 20},
    "weights": {"known_hook": 45, "sdk_class": 12, "reachable": 15, "sink_path": 20,
                "unique_string": 10, "keyword_name": 10, "keyword_string": 6,
                "result_branched": 8, "many_callers": 6, "action_name": 10,
                "unreachable": -35, "no_sink": -25, "result_ignored": -15,
                "callback_param": -8, "ambiguous_fingerprint": -20,
                "ui_text_only": -25, "generic_name": -6},
    "emulator": {"adb_path": "", "avd_name": "", "headless": True, "wait_seconds": 6,
                 "max_tier": 3, "screenshots": True, "auto_advance": True, "package": ""},
    "scan": {"rejected_cap": 500, "max_upload_mb": 1024},
}

def _atomic_write(path, text):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise

def validate_profile(p):
    if not isinstance(p, dict): raise ValueError("profile must be a JSON object")
    for k in ("id", "label", "keywords", "sdk_prefixes", "known_hooks", "sinks", "excludes", "locations"):
        if k not in p: raise ValueError(f"profile missing field: {k}")
    if p["id"] not in PROFILE_IDS: raise ValueError(f"unknown profile id: {p['id']!r}")
    if not isinstance(p["label"], str) or not p["label"].strip(): raise ValueError("label must be non-empty text")
    for k in ("keywords", "excludes"):
        if not isinstance(p[k], list) or not all(isinstance(x, str) for x in p[k]):
            raise ValueError(f"{k} must be a list of strings")
    if not isinstance(p["sdk_prefixes"], dict) or not all(
            isinstance(a, str) and isinstance(b, str) for a, b in p["sdk_prefixes"].items()):
        raise ValueError("sdk_prefixes must be an object of name -> class prefix")
    if not isinstance(p["known_hooks"], list): raise ValueError("known_hooks must be a list")
    for h in p["known_hooks"]:
        if not isinstance(h, dict) or not all(k in h for k in ("class", "name", "return", "params")):
            raise ValueError("each known_hook needs class, name, return, params")
        if not isinstance(h["params"], list): raise ValueError("known_hook params must be a list")
    if not isinstance(p["sinks"], list) or not all(isinstance(s, dict) for s in p["sinks"]):
        raise ValueError("sinks must be a list of objects")
    if not isinstance(p["locations"], dict): raise ValueError("locations must be an object")
    return p

def validate_settings(s):
    if not isinstance(s, dict): raise ValueError("settings must be a JSON object")
    out = copy.deepcopy(DEFAULT_SETTINGS)
    def merge(dst, src):
        for k, v in src.items():
            if isinstance(v, dict) and isinstance(dst.get(k), dict): merge(dst[k], v)
            else: dst[k] = v
    merge(out, s)
    if out["mode"] not in ("results", "emulator"): raise ValueError("mode must be results or emulator")
    if not (1 <= int(out["depth"]) <= 5): raise ValueError("depth must be 1..5")
    th = out["thresholds"]
    vals = [float(th[k]) for k in ("tier1", "tier2", "tier3", "tier4")]
    if vals != sorted(vals, reverse=True): raise ValueError("thresholds must descend tier1>tier2>tier3>tier4")
    for k, v in out["weights"].items():
        if not isinstance(v, (int, float)): raise ValueError(f"weight {k} must be a number")
    return out

class Store:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.profiles_dir = self.root / "profiles"
        self.defaults_dir = self.root / "profiles" / "defaults"
        self.settings_path = self.root / "settings.json"
    def load_profile(self, pid):
        if pid not in PROFILE_IDS: raise ValueError(f"unknown profile: {pid}")
        p = json.loads((self.profiles_dir / f"{pid}.json").read_text(encoding="utf-8"))
        return validate_profile(p)
    def load_all_profiles(self):
        return {pid: self.load_profile(pid) for pid in PROFILE_IDS}
    def save_profile(self, profile):
        validate_profile(profile)
        _atomic_write(self.profiles_dir / f"{profile['id']}.json",
                      json.dumps(profile, indent=2) + "\n")
        return profile
    def reset_profile(self, pid):
        # defaults snapshot is created on first run from shipped profiles
        src = self.defaults_dir / f"{pid}.json"
        if not src.exists(): raise ValueError("no default snapshot for " + pid)
        p = validate_profile(json.loads(src.read_text(encoding="utf-8")))
        return self.save_profile(p)
    def ensure_defaults(self):
        self.defaults_dir.mkdir(parents=True, exist_ok=True)
        for pid in PROFILE_IDS:
            dst = self.defaults_dir / f"{pid}.json"
            src = self.profiles_dir / f"{pid}.json"
            if src.exists() and not dst.exists():
                _atomic_write(dst, src.read_text(encoding="utf-8"))
    def load_settings(self):
        if self.settings_path.exists():
            return validate_settings(json.loads(self.settings_path.read_text(encoding="utf-8")))
        return copy.deepcopy(DEFAULT_SETTINGS)
    def save_settings(self, settings):
        s = validate_settings(settings)
        _atomic_write(self.settings_path, json.dumps(s, indent=2) + "\n")
        return s

def profile_hash(profile):
    return hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:16]

def merge_profiles(profiles):
    """Merge selected profiles for 'All' into one scan profile."""
    if len(profiles) == 1: return profiles[0]
    out = {"id": "custom", "label": "All categories", "description": "Merged profiles",
           "keywords": [], "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
           "excludes": [], "locations": {}, "action_hint": "mixed"}
    for p in profiles:
        out["keywords"] += [k for k in p["keywords"] if k not in out["keywords"]]
        out["sdk_prefixes"].update(p["sdk_prefixes"])
        out["known_hooks"] += p["known_hooks"]
        out["sinks"] += p["sinks"]
        out["excludes"] += [k for k in p["excludes"] if k not in out["excludes"]]
        for k, v in p["locations"].items():
            out["locations"][k] = bool(out["locations"].get(k) or v)
    return out
