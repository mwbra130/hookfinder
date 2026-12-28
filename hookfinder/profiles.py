import copy, hashlib, json, math, os, re, stat as stat_module, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE_IDS = ["ads", "telemetry", "custom", "update", "signin"]
LOCATION_KEYS = {"dex", "manifest", "resources", "assets", "native"}
HOOK_ACTIONS = {"return-void", "return-early", "return-false", "return-true",
                "return-null", "census-only", "unknown"}
MAX_PROFILE_LIST = 5000          # keywords/excludes/hooks/sinks per profile
MAX_PROFILE_STRING = 1000        # per-string cap (keywords/labels/prefixes)
MAX_PROFILE_LIST_CHARS = 100_000 # total keyword (or exclude) chars per profile:
                                 # 5,000 x 1,000-char keywords is 5M chars of
                                 # matcher automaton per scan (20M merged for
                                 # All); shipped profiles use <500 chars
MAX_PROFILE_TEXT = 5000          # description cap
MAX_HOOK_PARAMS = 255            # dex method param limit
MAX_SINK_NAMES = 5000            # names per sink rule
MAX_HOOK_TOTAL_PARAMS = 20_000   # params across all known_hooks: per-hook
                                 # caps alone allowed 5,000 hooks x 255
                                 # params x 1,000 chars per profile
MAX_HOOK_TOTAL_PARAM_CHARS = 200_000
MAX_SINK_TOTAL_NAMES = 20_000    # names across all sink rules (3 lists
                                 # x 5,000 names x 5,000 rules before)
MAX_SINK_TOTAL_NAME_CHARS = 200_000
MAX_NESTING_DEPTH = 100          # recursive validation walk limit
MAX_PROFILE_JSON_BYTES = 64 * 1024**2   # profile file read cap
MAX_SETTINGS_JSON_BYTES = 4 * 1024**2   # settings file read cap
# Generic excludes that must not leak across categories in an All merge:
# e.g. sign-in's "signal" must not hide ads candidates and ads' "adapter"
# must not hide mediation adapters (round 2 finding 16).
MERGE_DROPPED_EXCLUDES = {"adapter", "thread", "head", "download", "loading",
                          "signal", "design", "assign", "signature"}
PROFILE_KEYS = {"id", "label", "description", "keywords", "sdk_prefixes",
                "known_hooks", "sinks", "excludes", "locations",
                "action_hint", "census_only_classes"}
HOOK_KEYS = {"class", "name", "return", "params", "sdk", "action"}
SINK_KEYS = {"name_in", "names", "sink_names", "name", "class", "class_prefix"}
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
                 "max_tier": 3, "screenshots": True, "auto_advance": True, "package": "",
                 "serial": "", "output_dir": ""},
    "scan": {"rejected_cap": 500, "max_upload_mb": 1024},
}

def _rename_aside(path):
    path = Path(path)
    aside = path.parent / f".{path.name}.blocked-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    os.rename(path, aside)
    return aside

def _ensure_dir(path):
    """mkdir -p recovering from a non-directory at path/an ancestor
    (renamed aside, preserved). See container._ensure_dir."""
    path = Path(path)
    parts = []
    cur = path
    while True:
        parts.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for part in reversed(parts):
        if part.is_dir():
            continue
        if os.path.lexists(part):
            _rename_aside(part)
        part.mkdir()

def _atomic_write_bytes(path, data):
    path = Path(path); _ensure_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    aside = None
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        if path.is_dir() and not path.is_symlink():
            aside = _rename_aside(path)   # empty or non-empty planted dir
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        if aside is not None and not os.path.lexists(path):
            try: os.rename(aside, path)
            except OSError: pass
        raise

def _atomic_write(path, text):
    _atomic_write_bytes(path, text.encode("utf-8"))

def _read_regular_capped(path, cap):
    """Whole file as bytes, regular files only, at most cap bytes.
    O_NONBLOCK + fstat: open() on a FIFO profile/settings file
    blocked forever at startup/load, and a planted huge file was
    read whole before validation rejected it."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat_module.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        if st.st_size > cap:
            raise OSError(f"{path} exceeds {cap}-byte read cap")
        with os.fdopen(fd, "rb") as f:
            fd = None
            raw = f.read(cap + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(raw) > cap:
        raise OSError(f"{path} exceeds {cap}-byte read cap")
    return raw

def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)

def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)

def _reject_lone_surrogates(obj, where="value", _depth=0):
    """Lone surrogates (\ud800-\udfff unpaired) round-trip through Python
    json but serde_json in the Rust core rejects them, silently forcing
    the slow Python fallback on every scan. Reject at validation time,
    recursively, including dict keys (stripped keys are echoed back)."""
    if _depth > MAX_NESTING_DEPTH:
        raise ValueError(f"{where} is nested too deeply")
    if isinstance(obj, str):
        i = 0
        while i < len(obj):
            o = ord(obj[i])
            if 0xD800 <= o <= 0xDBFF:
                if i + 1 < len(obj) and 0xDC00 <= ord(obj[i + 1]) <= 0xDFFF:
                    i += 2; continue
                raise ValueError(f"{where} contains a lone surrogate character")
            if 0xDC00 <= o <= 0xDFFF:
                raise ValueError(f"{where} contains a lone surrogate character")
            i += 1
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _reject_lone_surrogates(k, where, _depth + 1)
            _reject_lone_surrogates(v, where, _depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _reject_lone_surrogates(v, where, _depth + 1)

def _class_prefix_ok(v):
    # A class prefix like "L" or "Lcom/" matches (nearly) everything; require
    # a real package-ish prefix: contains "/" and at least 4 chars.
    return isinstance(v, str) and 4 <= len(v.strip()) <= MAX_PROFILE_STRING and "/" in v

def validate_profile(p, merged_count=1):
    """Validate one profile. merged_count > 1 validates an All-merge
    snapshot: list/count caps scale by the number of profiles merged
    (a legitimate 4-profile merge holds up to 4x the per-profile
    keywords/chars/hooks/sinks), while per-entry caps (string length,
    hook params, sink names) stay unscaled because each entry still
    originates from a single profile."""
    if not _is_int(merged_count) or not (1 <= merged_count <= 16):
        raise ValueError("merged_count must be an integer 1..16")
    list_cap = MAX_PROFILE_LIST * merged_count
    list_chars_cap = MAX_PROFILE_LIST_CHARS * merged_count
    # Census is the one merged field that can exceed even the scaled
    # cap: merge_profiles sums every profile's census_only_classes
    # (list_cap) AND appends sdk_prefixes values for EVERY profile
    # with action_hint "census" (sign-in by default, but any profile
    # can carry that hint via raw JSON) -- up to one more per-profile
    # list per merged profile. At caps that is 40,000 for a 4-profile
    # merge, and validating it against a smaller cap silently
    # discarded the scan-time snapshot at export.
    census_cap = list_cap + (merged_count * MAX_PROFILE_LIST
                             if merged_count > 1 else 0)
    if not isinstance(p, dict): raise ValueError("profile must be a JSON object")
    _reject_lone_surrogates(p, "profile")
    # Unknown top-level keys are stripped, not persisted (documented behavior).
    p = {k: v for k, v in p.items() if k in PROFILE_KEYS}
    for k in ("id", "label", "keywords", "sdk_prefixes", "known_hooks", "sinks", "excludes", "locations"):
        if k not in p: raise ValueError(f"profile missing field: {k}")
    if p["id"] not in PROFILE_IDS: raise ValueError(f"unknown profile id: {p['id']!r}")
    if not isinstance(p["label"], str) or not p["label"].strip() \
            or len(p["label"]) > MAX_PROFILE_STRING:
        raise ValueError("label must be non-empty text")
    if "description" in p and (not isinstance(p["description"], str)
            or len(p["description"]) > MAX_PROFILE_TEXT):
        raise ValueError("description must be text")
    if "action_hint" in p and (not isinstance(p["action_hint"], str)
            or len(p["action_hint"]) > MAX_PROFILE_STRING):
        raise ValueError("action_hint must be text")
    for k in ("keywords", "excludes"):
        if not isinstance(p[k], list) or len(p[k]) > list_cap or not all(
                isinstance(x, str) and x.strip() and len(x) <= MAX_PROFILE_STRING for x in p[k]):
            raise ValueError(f"{k} must be a list of at most {list_cap} non-empty strings")
        if sum(len(x) for x in p[k]) > list_chars_cap:
            raise ValueError(f"{k} total length must be at most "
                             f"{list_chars_cap} characters")
    if not isinstance(p["sdk_prefixes"], dict) or len(p["sdk_prefixes"]) > list_cap or not all(
            isinstance(a, str) and a.strip() and len(a) <= MAX_PROFILE_STRING and _class_prefix_ok(b)
            for a, b in p["sdk_prefixes"].items()):
        raise ValueError("sdk_prefixes must be an object of name -> class prefix "
                         "containing '/' (e.g. Lcom/example/ads/); bare 'L' matches everything")
    if not isinstance(p["known_hooks"], list) or len(p["known_hooks"]) > list_cap:
        raise ValueError(f"known_hooks must be a list of at most {list_cap}")
    p["known_hooks"] = [{k: v for k, v in h.items() if k in HOOK_KEYS}
                        if isinstance(h, dict) else h for h in p["known_hooks"]]
    hook_param_count = hook_param_chars = 0
    for h in p["known_hooks"]:
        if not isinstance(h, dict) or not all(k in h for k in ("class", "name", "return", "params")):
            raise ValueError("each known_hook needs class, name, return, params")
        for k in ("class", "name", "return"):
            if not isinstance(h[k], str) or not h[k].strip() \
                    or len(h[k]) > MAX_PROFILE_STRING:
                raise ValueError(f"known_hook {k} must be non-empty text")
        if not isinstance(h["params"], list) or len(h["params"]) > MAX_HOOK_PARAMS or not all(
                isinstance(x, str) and x.strip() and len(x) <= MAX_PROFILE_STRING
                for x in h["params"]):
            raise ValueError(f"known_hook params must be a list of at most "
                             f"{MAX_HOOK_PARAMS} type strings")
        hook_param_count += len(h["params"])
        hook_param_chars += sum(len(x) for x in h["params"])
        if hook_param_count > MAX_HOOK_TOTAL_PARAMS * merged_count \
                or hook_param_chars > MAX_HOOK_TOTAL_PARAM_CHARS * merged_count:
            raise ValueError(
                f"known_hook params total must be at most "
                f"{MAX_HOOK_TOTAL_PARAMS * merged_count} params / "
                f"{MAX_HOOK_TOTAL_PARAM_CHARS * merged_count} characters")
        if "sdk" in h and (not isinstance(h["sdk"], str)
                or len(h["sdk"]) > MAX_PROFILE_STRING):
            raise ValueError("known_hook sdk must be text")
        if "action" in h and h["action"] not in HOOK_ACTIONS:
            raise ValueError(f"known_hook action must be one of {sorted(HOOK_ACTIONS)}")
    if not isinstance(p["sinks"], list) or len(p["sinks"]) > list_cap:
        raise ValueError(f"sinks must be a list of at most {list_cap} objects")
    p["sinks"] = [{k: v for k, v in x.items() if k in SINK_KEYS}
                  if isinstance(x, dict) else x for x in p["sinks"]]
    sink_name_count = sink_name_chars = 0
    for s in p["sinks"]:
        if not isinstance(s, dict):
            raise ValueError("sinks must be a list of objects")
        if "name_in" in s and (not isinstance(s["name_in"], list)
                or len(s["name_in"]) > MAX_SINK_NAMES or not all(
                isinstance(x, str) and x.strip() and len(x) <= MAX_PROFILE_STRING
                for x in s["name_in"])):
            raise ValueError("sink name_in must be a list of non-empty strings")
        if "names" in s and (not isinstance(s["names"], list)
                or len(s["names"]) > MAX_SINK_NAMES or not all(
                isinstance(x, str) and x.strip() and len(x) <= MAX_PROFILE_STRING
                for x in s["names"])):
            raise ValueError("sink names must be a list of non-empty strings")
        if "sink_names" in s and (not isinstance(s["sink_names"], list)
                or len(s["sink_names"]) > MAX_SINK_NAMES or not all(
                isinstance(x, str) and x.strip() and len(x) <= MAX_PROFILE_STRING
                for x in s["sink_names"])):
            raise ValueError("sink sink_names must be a list of non-empty strings")
        for k in ("name_in", "names", "sink_names"):
            if k in s:
                sink_name_count += len(s[k])
                sink_name_chars += sum(len(x) for x in s[k])
        for k in ("name", "class", "class_prefix"):
            if k in s and isinstance(s[k], str):
                sink_name_count += 1
                sink_name_chars += len(s[k])
        if sink_name_count > MAX_SINK_TOTAL_NAMES * merged_count \
                or sink_name_chars > MAX_SINK_TOTAL_NAME_CHARS * merged_count:
            raise ValueError(
                f"sink names total must be at most "
                f"{MAX_SINK_TOTAL_NAMES * merged_count} names / "
                f"{MAX_SINK_TOTAL_NAME_CHARS * merged_count} characters")
        for k in ("name", "class"):
            if k in s and (not isinstance(s[k], str) or not s[k].strip()
                    or len(s[k]) > MAX_PROFILE_STRING):
                raise ValueError(f"sink {k} must be non-empty text")
        if "class_prefix" in s and not _class_prefix_ok(s["class_prefix"]):
            raise ValueError("sink class_prefix must contain '/' (e.g. Lcom/example/ads/); "
                             "bare 'L' matches everything")
        if not any(k in s for k in ("name_in", "names", "sink_names", "name", "class", "class_prefix")):
            raise ValueError("each sink needs name_in, name, class, or class_prefix")
    if not isinstance(p["locations"], dict):
        raise ValueError("locations must be an object")
    for k, v in p["locations"].items():
        if k not in LOCATION_KEYS:
            raise ValueError(f"unknown scan location: {k!r} (allowed: {sorted(LOCATION_KEYS)})")
        if not isinstance(v, bool):
            raise ValueError(f"location {k} must be true or false")
    if "census_only_classes" in p and (not isinstance(p["census_only_classes"], list)
            or len(p["census_only_classes"]) > census_cap
            or not all(_class_prefix_ok(x) for x in p["census_only_classes"])):
        raise ValueError("census_only_classes must be a list of class prefixes containing '/'")
    return p

def validate_settings(s):
    if not isinstance(s, dict): raise ValueError("settings must be a JSON object")
    _reject_lone_surrogates(s, "settings")
    out = copy.deepcopy(DEFAULT_SETTINGS)
    def merge(dst, src):
        # Unknown keys (top-level, weight names, nested) are stripped, not
        # persisted: only keys present in DEFAULT_SETTINGS survive.
        for k, v in src.items():
            if k not in dst:
                continue
            if isinstance(v, dict) and isinstance(dst.get(k), dict): merge(dst[k], v)
            else: dst[k] = v
    merge(out, s)
    if out["mode"] not in ("results", "emulator"):
        raise ValueError("mode must be results or emulator")
    if not _is_int(out["depth"]) or not (1 <= out["depth"] <= 5):
        raise ValueError("depth must be an integer 1..5")
    if not isinstance(out.get("auto_advance", True), bool):
        raise ValueError("auto_advance must be true or false")
    th = out["thresholds"]
    if not isinstance(th, dict):
        raise ValueError("thresholds must be an object")
    vals = []
    for k in ("tier1", "tier2", "tier3", "tier4"):
        if k not in th or not _is_num(th[k]) or abs(th[k]) > 1000:
            raise ValueError(f"threshold {k} must be a finite number within +/-1000")
        vals.append(float(th[k]))
    if not all(vals[i] > vals[i + 1] for i in range(3)):
        raise ValueError("thresholds must strictly descend tier1>tier2>tier3>tier4")
    if not isinstance(out["weights"], dict):
        raise ValueError("weights must be an object")
    for k, v in out["weights"].items():
        if not isinstance(k, str) or not _is_num(v) or abs(v) > 1000:
            raise ValueError(f"weight {k} must be a finite number within +/-1000")
    scan = out["scan"]
    if not isinstance(scan, dict):
        raise ValueError("scan settings must be an object")
    if not _is_int(scan.get("rejected_cap")) or not (0 <= scan["rejected_cap"] <= 100000):
        raise ValueError("scan.rejected_cap must be an integer 0..100000")
    if not _is_int(scan.get("max_upload_mb")) or not (1 <= scan["max_upload_mb"] <= 16384):
        raise ValueError("scan.max_upload_mb must be an integer 1..16384")
    emu = out["emulator"]
    if not isinstance(emu, dict):
        raise ValueError("emulator settings must be an object")
    for k in ("adb_path", "avd_name", "package", "serial", "output_dir"):
        if not isinstance(emu.get(k, ""), str) or len(emu.get(k, "")) > 4096:
            raise ValueError(f"emulator.{k} must be text")
    for k in ("headless", "screenshots", "auto_advance"):
        if not isinstance(emu.get(k, True), bool):
            raise ValueError(f"emulator.{k} must be true or false")
    if not _is_num(emu.get("wait_seconds")) or not (0 <= emu["wait_seconds"] <= 300):
        raise ValueError("emulator.wait_seconds must be a number 0..300")
    if not _is_int(emu.get("max_tier")) or not (1 <= emu["max_tier"] <= 5):
        raise ValueError("emulator.max_tier must be an integer 1..5")
    return out

def stripped_profile_keys(p):
    """Profile keys validate_profile will strip, top-level and nested
    known_hook/sink keys (surfaced in save responses instead of silently
    dropping user data)."""
    if not isinstance(p, dict):
        return []
    out = [k for k in p if k not in PROFILE_KEYS]
    for i, h in enumerate(p.get("known_hooks") or []):
        if isinstance(h, dict):
            out += [f"known_hooks[{i}].{k}" for k in h if k not in HOOK_KEYS]
    for i, x in enumerate(p.get("sinks") or []):
        if isinstance(x, dict):
            out += [f"sinks[{i}].{k}" for k in x if k not in SINK_KEYS]
    return sorted(out)

def stripped_settings_keys(s):
    """Dotted settings key paths validate_settings will strip."""
    if not isinstance(s, dict):
        return []
    out = []
    def walk(dst, src, prefix):
        for k, v in src.items():
            if k not in dst:
                out.append(prefix + str(k))
            elif isinstance(v, dict) and isinstance(dst.get(k), dict):
                walk(dst[k], v, prefix + str(k) + ".")
    walk(DEFAULT_SETTINGS, s, "")
    return sorted(out)

def _read_json(path, cap=MAX_PROFILE_JSON_BYTES):
    return json.loads(_read_regular_capped(path, cap).decode("utf-8-sig"))

class Store:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.profiles_dir = self.root / "profiles"
        self.defaults_dir = self.root / "profiles" / "defaults"
        self.settings_path = self.root / "settings.json"
        self.warnings = []      # corrupt-file fallbacks, surfaced in /api/state
    def _warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)
    def _clear_corrupt_warning(self, marker):
        # Clear both the corrupt warning and its ".bak" companion for
        # this file (backup warnings name only the basename).
        base = Path(marker).name
        self.warnings = [w for w in self.warnings
                         if not (base in w and "corrupt" in w)]
    def _backup_corrupt(self, path, validator=None,
                        cap=MAX_PROFILE_JSON_BYTES):
        """Copy a corrupt file to <name>.bak before overwriting, so a
        hand-fixable user file is never silently destroyed. Covers both
        unparseable JSON and schema-invalid JSON (e.g. {"depth": 99}).
        Non-regular/oversized files are not read at all (FIFO hung
        save, huge file ballooned); there is nothing hand-fixable to
        preserve in them, and the atomic save replaces the name."""
        path = Path(path)
        try:
            raw = _read_regular_capped(path, cap)
        except FileNotFoundError:
            return
        except OSError:
            self._warn(f"{path.name} was corrupt or not a regular file; "
                       "no backup made")
            return
        try:
            data = json.loads(raw.decode("utf-8-sig"))
            if validator is not None:
                validator(data)
            return                      # valid, nothing to preserve
        except Exception:
            pass
        try:
            bak = path.with_name(path.name + ".bak")
            _atomic_write_bytes(bak, raw)
            self._warn(f"{path.name} was corrupt; original backed up to {bak.name}")
        except OSError:
            pass
    def load_profile(self, pid):
        if pid not in PROFILE_IDS: raise ValueError(f"unknown profile: {pid}")
        try:
            profile = validate_profile(_read_json(self.profiles_dir / f"{pid}.json"))
            self._clear_corrupt_warning(f"profiles/{pid}.json")
            return profile
        except Exception as e:
            # Corrupt/invalid profile must not brick the app: fall back to the
            # shipped default snapshot when one exists.
            src = self.defaults_dir / f"{pid}.json"
            if os.path.lexists(src):
                try:
                    profile = validate_profile(_read_json(src))
                    self._warn(f"profiles/{pid}.json is corrupt or invalid "
                               f"({e}); using shipped defaults until you save")
                    return profile
                except Exception:
                    pass
            raise ValueError(f"profile {pid} is corrupt and no valid default exists: {e}") from e
    def load_all_profiles(self):
        return {pid: self.load_profile(pid) for pid in PROFILE_IDS}
    def save_profile(self, profile):
        profile = validate_profile(profile)
        self._backup_corrupt(self.profiles_dir / f"{profile['id']}.json",
                             validate_profile)
        _atomic_write(self.profiles_dir / f"{profile['id']}.json",
                      json.dumps(profile, indent=2) + "\n")
        self._clear_corrupt_warning(f"profiles/{profile['id']}.json")
        return profile
    def reset_profile(self, pid):
        if pid not in PROFILE_IDS: raise ValueError(f"unknown profile: {pid}")
        src = self.defaults_dir / f"{pid}.json"
        if not os.path.lexists(src): raise ValueError("no default snapshot for " + pid)
        p = validate_profile(_read_json(src))
        return self.save_profile(p)
    def ensure_defaults(self):
        _ensure_dir(self.defaults_dir)
        for pid in PROFILE_IDS:
            dst = self.defaults_dir / f"{pid}.json"
            src = self.profiles_dir / f"{pid}.json"
            if os.path.lexists(dst) and not dst.is_file():
                # FIFO/dir/dangling-link snapshot blocks fallback and
                # reset forever; clear it so a valid live profile can
                # become the snapshot. (is_file follows links: a link
                # to a regular file is left alone.)
                try:
                    if dst.is_dir() and not dst.is_symlink():
                        dst.rmdir()
                    else:
                        dst.unlink()
                except OSError:
                    pass
            if os.path.lexists(src) and not os.path.lexists(dst):
                # Only a profile that passes validation may become the
                # shipped-default snapshot; snapshotting a corrupt or
                # customized live file would poison fallback and reset.
                try:
                    profile = validate_profile(_read_json(src))
                    _atomic_write(dst, json.dumps(profile, indent=2) + "\n")
                except Exception:
                    self._warn(f"profiles/{pid}.json is corrupt or invalid; "
                               "no default snapshot created from it")
    def load_settings(self):
        if os.path.lexists(self.settings_path):
            try:
                settings = validate_settings(_read_json(
                    self.settings_path, MAX_SETTINGS_JSON_BYTES))
                self._clear_corrupt_warning("settings.json")
                return settings
            except Exception as e:
                # Corrupt settings fall back to defaults instead of bricking,
                # but visibly: /api/state carries the warning.
                self._warn(f"settings.json is corrupt or invalid ({e}); "
                           "using defaults until you save")
                return copy.deepcopy(DEFAULT_SETTINGS)
        return copy.deepcopy(DEFAULT_SETTINGS)
    def save_settings(self, settings):
        # Partial saves merge over the current on-disk settings, not
        # defaults: save_settings({"depth": 2}) must not wipe mode/serial.
        if not isinstance(settings, dict):
            raise ValueError("settings must be a JSON object")
        _reject_lone_surrogates(settings, "settings")
        merged = self.load_settings()
        def merge(dst, src):
            for k, v in src.items():
                if isinstance(v, dict) and isinstance(dst.get(k), dict):
                    merge(dst[k], v)
                else:
                    dst[k] = v
        merge(merged, settings)
        s = validate_settings(merged)
        self._backup_corrupt(self.settings_path, validate_settings,
                             MAX_SETTINGS_JSON_BYTES)
        _atomic_write(self.settings_path, json.dumps(s, indent=2) + "\n")
        self._clear_corrupt_warning("settings.json")
        return s

def profile_hash(profile):
    return hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:16]

def merge_profiles(profiles):
    """Merge selected profiles for 'All' into one scan profile.

    Sign-in census must stay census-only inside All: the merged profile
    carries census_only_classes (the sign-in SDK prefixes) so scoring can
    force action=census-only for candidates under those classes, and the
    sign-in known hooks keep their census-only action. action_hint stays
    "mixed" so non-sign-in categories remain actionable.
    """
    if len(profiles) == 1: return profiles[0]
    out = {"id": "custom", "label": "All categories", "description": "Merged profiles",
           "keywords": [], "sdk_prefixes": {}, "known_hooks": [], "sinks": [],
           "excludes": [], "locations": {}, "action_hint": "mixed",
           "census_only_classes": []}
    # Excludes are scoped per category: an exclude that is another
    # category's keyword token, or a known generic word (adapter, signal,
    # ...), must not hide other categories' candidates in an All scan.
    keyword_tokens = set()
    for p in profiles:
        for k in p["keywords"]:
            keyword_tokens.update(t for t in
                re.split(r"[^a-z0-9]+", k.lower()) if t)
            keyword_tokens.add(k.lower().replace(" ", ""))
    # Set-based dedupe preserving first-seen order: list membership
    # was O(n^2) and merging 4 profiles at the validation caps
    # (5,000 keywords + 2,000 excludes each) took 3.4s on every
    # All scan. It also missed duplicates within one profile,
    # because the list comprehension checked the pre-extend list.
    seen_hooks = set()
    seen_keywords = set()
    seen_excludes = set()
    seen_census = set()
    for p in profiles:
        for k in p["keywords"]:
            if k not in seen_keywords:
                seen_keywords.add(k)
                out["keywords"].append(k)
        out["sdk_prefixes"].update(p["sdk_prefixes"])
        for h in p["known_hooks"]:
            key = (h.get("class"), h.get("name"), tuple(h.get("params") or []),
                   h.get("return"))
            if key not in seen_hooks:
                seen_hooks.add(key)
                out["known_hooks"].append(copy.deepcopy(h))
        out["sinks"] += copy.deepcopy(p["sinks"])
        for k in p["excludes"]:
            if k not in seen_excludes \
                    and k.lower() not in MERGE_DROPPED_EXCLUDES \
                    and k.lower() not in keyword_tokens:
                seen_excludes.add(k)
                out["excludes"].append(k)
        for k, v in p["locations"].items():
            out["locations"][k] = bool(out["locations"].get(k) or v)
        census = list(p.get("census_only_classes") or [])
        if p.get("id") == "signin" or p.get("action_hint") == "census":
            census += list(p.get("sdk_prefixes", {}).values())
        for c in census:
            if c not in seen_census:
                seen_census.add(c)
                out["census_only_classes"].append(c)
    return out
