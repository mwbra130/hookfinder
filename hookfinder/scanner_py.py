import json, re, struct
from collections import defaultdict, deque
from pathlib import Path

# --- dex parsing (adapted from patchtool dex.py logic, standalone) ---
def _uleb(data, off):
    result = shift = 0
    while True:
        byte = data[off]; off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80: return result, off
        shift += 7

def _opcode_lengths():
    lengths = [1] * 256
    for op in (0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1A,0x1C,0x1F,0x20,0x22,0x23,0x29): lengths[op]=2
    for op in (0x03,0x06,0x09,0x14,0x17,0x1B,0x24,0x25,0x26,0x2A,0x2B,0x2C): lengths[op]=3
    lengths[0x18]=5
    for s,e,l in [(0x2D,0x3D,2),(0x44,0x6D,2),(0x6E,0x72,3),(0x74,0x78,3),(0x90,0xAF,2),(0xD0,0xE2,2)]:
        for op in range(s,e+1): lengths[op]=l
    lengths[0xFA]=lengths[0xFB]=4; lengths[0xFC]=lengths[0xFD]=3; lengths[0xFE]=lengths[0xFF]=2
    return lengths
OPLEN = _opcode_lengths()
INVOKE_OPS = set(range(0x6E,0x73)) | set(range(0x74,0x79)) | {0xFA,0xFB,0xFC,0xFD}
FIELD_OPS = set(range(0x52,0x6E))

def scan_units(units):
    invokes, strings, fields, details = [], [], [], []
    i = 0
    while i < len(units):
        unit = units[i]
        if unit == 0x0100 and i+1 < len(units): i += 4 + units[i+1]*2; continue
        if unit == 0x0200 and i+1 < len(units): i += 2 + units[i+1]*4; continue
        if unit == 0x0300 and i+3 < len(units):
            width, size = units[i+1], units[i+2] | (units[i+3] << 16)
            i += 4 + (size*width + 1)//2; continue
        op = unit & 0xFF
        if op in INVOKE_OPS and i+1 < len(units):
            invokes.append(units[i+1])
            after = i + OPLEN[op]; used = branched = False
            if after < len(units) and (units[after] & 0xFF) in (0x0A,0x0B,0x0C):
                used = True
                window = units[after:after+12]
                branched = any(0x32 <= (u & 0xFF) <= 0x3D for u in window)
            details.append({"index": units[i+1], "result_used": used, "result_branched": branched})
        elif op == 0x1A and i+1 < len(units): strings.append(units[i+1])
        elif op == 0x1B and i+2 < len(units): strings.append(units[i+1] | (units[i+2] << 16))
        elif op in FIELD_OPS and i+1 < len(units): fields.append(units[i+1])
        i += OPLEN[op]
    return invokes, strings, fields, details

class Dex:
    def __init__(self, data):
        if data[:3] != b"dex": raise ValueError("not a dex file")
        self.data = data
        u32 = lambda o: struct.unpack_from("<I", data, o)[0]
        self.sids = (u32(0x38), u32(0x3C)); self.tids = (u32(0x40), u32(0x44))
        self.pids = (u32(0x48), u32(0x4C)); self.fids = (u32(0x50), u32(0x54))
        self.mids = (u32(0x58), u32(0x5C)); self.cdefs = (u32(0x60), u32(0x64))
        self._strings = self._types = None
    def strings(self):
        if self._strings is None:
            out = []
            for i in range(self.sids[0]):
                off = struct.unpack_from("<I", self.data, self.sids[1] + i*4)[0]
                _ln, pos = _uleb(self.data, off)
                end = self.data.find(b"\x00", pos)
                raw = self.data[pos:end if end != -1 else pos]
                out.append(raw.decode("utf-8", "replace"))
            self._strings = out
        return self._strings
    def types(self):
        if self._types is None:
            s = self.strings()
            self._types = [s[struct.unpack_from("<I", self.data, self.tids[1]+i*4)[0]]
                           if struct.unpack_from("<I", self.data, self.tids[1]+i*4)[0] < len(s) else "?"
                           for i in range(self.tids[0])]
        return self._types
    def _proto(self, idx):
        types = self.types(); base = self.pids[1] + idx*12
        ret = struct.unpack_from("<I", self.data, base+4)[0]
        poff = struct.unpack_from("<I", self.data, base+8)[0]
        params = []
        if poff:
            size = struct.unpack_from("<I", self.data, poff)[0]
            for i in range(size):
                ti = struct.unpack_from("<H", self.data, poff+4+i*2)[0]
                params.append(types[ti] if ti < len(types) else "?")
        return (types[ret] if ret < len(types) else "?"), params
    def methods(self):
        s, t = self.strings(), self.types(); out = []
        for i in range(self.mids[0]):
            ci, pi, ni = struct.unpack_from("<HHI", self.data, self.mids[1] + i*8)
            ret, params = self._proto(pi)
            out.append({"class": t[ci] if ci < len(t) else "?",
                        "name": s[ni] if ni < len(s) else "?", "return": ret, "params": params})
        return out
    def fields(self):
        s, t = self.strings(), self.types(); out = []
        for i in range(self.fids[0]):
            ci, ti, ni = struct.unpack_from("<HHI", self.data, self.fids[1] + i*8)
            out.append({"class": t[ci] if ci < len(t) else "?",
                        "type": t[ti] if ti < len(t) else "?",
                        "name": s[ni] if ni < len(s) else "?"})
        return out
    def classes(self):
        """class name -> {super, access_flags, defined_methods:[(method_idx,access,code_off)]}"""
        t = self.types(); out = {}
        for i in range(self.cdefs[0]):
            base = self.cdefs[1] + i*32
            ci, access, si = struct.unpack_from("<III", self.data, base)
            cdata = struct.unpack_from("<I", self.data, base+24)[0]
            name = t[ci] if ci < len(t) else "?"
            defined = []
            if cdata:
                try:
                    pos = cdata; counts = []
                    for _ in range(4):
                        v, pos = _uleb(self.data, pos); counts.append(v)
                    for _ in range(counts[0] + counts[1]):
                        _d, pos = _uleb(self.data, pos); _a, pos = _uleb(self.data, pos)
                    for group in range(2):
                        midx = 0
                        for _ in range(counts[2+group]):
                            diff, pos = _uleb(self.data, pos); midx += diff
                            acc, pos = _uleb(self.data, pos)
                            code, pos = _uleb(self.data, pos)
                            defined.append((midx, acc, code))
                except Exception:
                    pass
            out[name] = {"super": t[si] if si < len(t) and si != 0xFFFFFFFF else None,
                         "access_flags": access, "defined": defined}
        return out
    def code(self, code_off):
        if not code_off: return [], [], [], []
        size = struct.unpack_from("<I", self.data, code_off+12)[0]
        units = struct.unpack_from(f"<{size}H", self.data, code_off+16)
        return scan_units(units)

def mid(m): return f"{m['class']}->{m['name']}({''.join(m['params'])}){m['return']}"

LIFECYCLE = {"onCreate","onStart","onResume","onPause","onStop","onDestroy","onReceive",
             "onHandleIntent","onBind","<clinit>","attachBaseContext","onActivityResult",
             "onNewIntent","onViewCreated","onCreateView","onAttach","main"}
ENTRY_SUPERS = ("Landroid/app/Activity;","Landroid/app/Application;","Landroid/app/Service;",
                "Landroid/content/BroadcastReceiver;","Landroid/content/ContentProvider;",
                "Landroidx/fragment/app/Fragment;","Landroid/app/Fragment;")
CALLBACK_WORDS = ("callback","listener","observer","handler")

_KW_CACHE = {}
def _kw_regex(words):
    key = tuple(words)
    if key not in _KW_CACHE:
        parts = [re.escape(w) for w in words if w]
        _KW_CACHE[key] = re.compile("|".join(parts)) if parts else None
    return _KW_CACHE[key]
def _kw_match(text, keywords, excludes):
    low = text.lower()
    ex = _kw_regex(excludes)
    if ex and ex.search(low): return False
    kw = _kw_regex(keywords)
    return bool(kw and kw.search(low))

def scan_extract(extract_dir, profile, meta, rejected_cap=500, progress=None):
    extract_dir = Path(extract_dir)
    keywords = [k.lower() for k in profile.get("keywords", []) if k]
    excludes = [e.lower() for e in profile.get("excludes", []) if e]
    sdk_prefixes = profile.get("sdk_prefixes", {})
    known = {}
    for h in profile.get("known_hooks", []):
        known[(h["class"], h["name"], h["return"], tuple(h["params"]))] = h
    sinks_spec = profile.get("sinks", [])
    def sdk_of(cls):
        for name, prefix in sdk_prefixes.items():
            if cls.startswith(prefix): return name
        return ""
    STRONG_SINKS = {"logevent","showad","loadad","showinterstitial","loadinterstitial",
                    "showbanner","loadbanner","showrewarded","loadrewarded","capturemessage",
                    "captureexception","startupdateflow","getsigninintent","getcredential"}
    def is_sink(m):
        if (m["class"], m["name"], m["return"], tuple(m["params"])) in known: return True
        lname = m["name"].lower()
        if lname not in STRONG_SINKS and not sdk_of(m["class"]) and not _kw_match(m["class"], keywords, excludes):
            if not any(s.get("class") == m["class"] or (s.get("class_prefix") and m["class"].startswith(s["class_prefix"])) for s in sinks_spec):
                return False
        for s in sinks_spec:
            if s.get("class") and m["class"] != s["class"]: continue
            if s.get("class_prefix") and not m["class"].startswith(s["class_prefix"]): continue
            if s.get("name") and lname != s["name"].lower(): continue
            if s.get("name_in") and lname not in [x.lower() for x in s["name_in"]]: continue
            return True
        return False

    dex_files = sorted(extract_dir.glob("*.dex"))
    jadx_file = extract_dir / "jadx_methods.json"
    methods = []            # list of method dicts, index = int id
    method_index = {}       # (class,name,return,params tuple) -> int
    defined = {}            # int -> [access, has_body, strings tuple, callees list, details tuple]
    supers = {}
    string_counts = defaultdict(int)
    string_methods = defaultdict(set)
    class_count = string_count = 0
    warnings = list(meta.get("warnings", []))
    def intern(m):
        key = (m["class"], m["name"], m["return"], tuple(m["params"]))
        idx = method_index.get(key)
        if idx is None:
            idx = len(methods); method_index[key] = idx; methods.append(m)
        return idx

    if dex_files:
        for df in dex_files:
            if progress: progress("scan", f"scanning {df.name}")
            try: dex = Dex(df.read_bytes())
            except Exception as e:
                warnings.append(f"{df.name}: {e}"); continue
            dmethods, dstrings, dfields = dex.methods(), dex.strings(), dex.fields()
            string_count += len(dstrings)
            for s in dstrings: string_counts[s] += 1
            local_ids = [intern(m) for m in dmethods]
            classes = dex.classes(); class_count += len(classes)
            for cname, info in classes.items():
                supers[cname] = info["super"]
                for midx, access, code_off in info["defined"]:
                    if midx >= len(dmethods): continue
                    key = local_ids[midx]
                    inv, strs, flds, details = dex.code(code_off) if code_off else ([], [], [], [])
                    callees, det = [], []
                    seen_c = set()
                    for d in details:
                        if d["index"] < len(dmethods):
                            ck = local_ids[d["index"]]
                            if ck not in seen_c:
                                seen_c.add(ck); callees.append(ck)
                            det.append((ck, d["result_used"], d["result_branched"]))
                    mstrings = tuple(dstrings[i] for i in strs if i < len(dstrings))
                    for s in set(mstrings): string_methods[s].add(key)
                    prev = defined.get(key)
                    entry = [access, bool(code_off), mstrings, callees, tuple(det)]
                    if prev is None or (entry[1] and not prev[1]):
                        defined[key] = entry
            del dex, dmethods, dstrings, dfields, classes
    elif jadx_file.exists():
        for jm in json.loads(jadx_file.read_text(encoding="utf-8")):
            m = {"class": jm["class"], "name": jm["name"], "return": jm["return"], "params": jm["params"]}
            key = intern(m)
            for s in jm.get("strings", []): string_counts[s] += 1; string_methods[s].add(key)
            defined[key] = [1, True, tuple(jm.get("strings", [])), [], ()]
        class_count = len({m["class"] for m in methods})
        string_count = len(string_counts)

    n = len(methods)
    callees_map = [[] for _ in range(n)]
    callers = [set() for _ in range(n)]
    for key, info in defined.items():
        callees_map[key] = info[3]
        for c in info[3]: callers[c].add(key)
    # virtual dispatch (capped fan-out to bound memory)
    by_sig = defaultdict(list)
    for key in defined:
        m = methods[key]
        by_sig[(m["name"], tuple(m["params"]), m["return"])].append(key)
    ancestors_cache = {}
    def ancestors(cls):
        if cls in ancestors_cache: return ancestors_cache[cls]
        out, cur, seen = [], supers.get(cls), set()
        while cur and cur not in seen:
            seen.add(cur); out.append(cur); cur = supers.get(cur)
        ancestors_cache[cls] = out; return out
    override_cache, group_index = {}, {}
    def overrides_of(callee):
        if callee in override_cache: return override_cache[callee]
        cm = methods[callee]; out = []
        if cm["name"] not in ("<init>", "<clinit>"):
            sig = (cm["name"], tuple(cm["params"]), cm["return"])
            if sig not in group_index:
                idx = defaultdict(list)
                for override in by_sig.get(sig, ()):
                    for anc in ancestors(methods[override]["class"]):
                        idx[anc].append(override)
                group_index[sig] = idx
            out = [o for o in group_index[sig].get(cm["class"], ()) if o != callee]
            if len(out) > 64: out = []  # too generic to be precise; skip
        override_cache[callee] = out
        return out
    for key in list(defined.keys()):
        seen = set(callees_map[key])
        for callee in list(callees_map[key]):
            for e in overrides_of(callee):
                if e not in seen:
                    seen.add(e); callees_map[key].append(e); callers[e].add(key)
    del by_sig, group_index, override_cache
    # entry reachability
    manifest_classes = set()
    for s in meta.get("manifest_strings", []):
        if re.fullmatch(r"[a-z][\w]*(\.[a-zA-Z][\w]*){2,}", s or ""):
            manifest_classes.add("L" + s.replace(".", "/") + ";")
    def is_entry(key):
        m = methods[key]
        if m["name"] in LIFECYCLE: return True
        if m["class"] in manifest_classes and (defined.get(key, [0])[0] & 1): return True
        sup = supers.get(m["class"]) or ""
        if sup in ENTRY_SUPERS: return True
        return any(a in ENTRY_SUPERS for a in ancestors(m["class"]))
    reachable, parent = set(), {}
    dq = deque()
    for key in defined:
        if is_entry(key): reachable.add(key); dq.append(key)
    while dq:
        cur = dq.popleft()
        for c in callees_map[cur]:
            if c not in reachable:
                reachable.add(c); parent[c] = cur; dq.append(c)
    sink_keys = {k for k in range(n) if is_sink(methods[k])}
    sink_reach, sink_child = set(sink_keys), {}
    dq = deque(sink_keys)
    while dq:
        cur = dq.popleft()
        for caller in callers[cur]:
            if caller not in sink_reach:
                sink_reach.add(caller); sink_child[caller] = cur; dq.append(caller)
    def id_str(i): return mid(methods[i])
    def chain_to_entry(key):
        chain, seen = [key], {key}
        while key in parent and parent[key] not in seen:
            key = parent[key]; seen.add(key); chain.append(key)
            if len(chain) > 8: break
        return [id_str(i) for i in reversed(chain)]
    def chain_to_sink(key):
        chain, seen = [key], {key}
        while key in sink_child and sink_child[key] not in seen:
            key = sink_child[key]; seen.add(key); chain.append(key)
            if len(chain) > 8: break
        return [id_str(i) for i in chain]
    sdks_found = sorted({sdk_of(c) for c in supers if sdk_of(c)} |
                        {sdk_of(m["class"]) for m in methods if sdk_of(m["class"])})
    raw_hits = 0
    for s, cnt in string_counts.items():
        if _kw_match(s, keywords, excludes): raw_hits += cnt
    for loc in meta.get("location_hits", {}).values(): raw_hits += len(loc)

    candidates, rejected = [], []
    rejected_by_reason = defaultdict(int)
    unique_methods = 0
    for key in range(n):
        m = methods[key]
        info = defined.get(key)
        kh = known.get((m["class"], m["name"], m["return"], tuple(m["params"])))
        sdk = sdk_of(m["class"])
        name_hit = _kw_match(m["class"] + " " + m["name"], keywords, excludes)
        mstrings = info[2] if info else ()
        kw_strings = [s for s in mstrings if _kw_match(s, keywords, excludes)]
        if not (kh or name_hit or kw_strings or (sdk and key in sink_keys)):
            continue
        unique_methods += 1; raw_hits += 1
        evidence, reject = [], []
        if kh: evidence.append("KNOWN_SDK")
        if sdk: evidence.append("SDK_CLASS")
        if name_hit: evidence.append("KEYWORD_NAME")
        if kw_strings: evidence.append("KEYWORD_STRING")
        caller_list = sorted(callers[key])
        reach = key in reachable or not dex_files or bool(kh and caller_list)
        sinkr = key in sink_reach or bool(kh)
        if reach: evidence.append("REACHABLE")
        if sinkr: evidence.append("SINK_PATH")
        has_body = bool(info and info[1])
        access = info[0] if info else 0
        r_used = r_branched = False
        for caller in caller_list:
            for callee, used, branched in defined.get(caller, [0,0,(),[],()])[4]:
                if callee == key:
                    r_used = r_used or used; r_branched = r_branched or branched
        result_ignored = m["return"] != "V" and bool(caller_list) and not r_used
        callback = any(any(w in p.lower() for w in CALLBACK_WORDS) for p in m["params"])
        anchors = sorted(set(mstrings), key=lambda s: (len(string_methods.get(s, ())), -len(s)))[:4]
        anchors = [s for s in anchors if len(s) >= 3][:3]
        if anchors:
            sets = [string_methods.get(s, set()) for s in anchors]
            common = set.intersection(*sets) if sets else set()
            fp = sum(1 for k in common if methods[k]["return"] == m["return"]
                     and methods[k]["params"] == m["params"]) or 1
        else:
            fp = 1
        proof = "maybe"
        if info is None and not kh:
            reject.append("NOT_DEFINED"); proof = "dex-proven"
        if info is not None and not has_body and not kh:
            reject.append("NO_BODY"); proof = "proven-reject"
        if access & 0x0400 and not kh:
            reject.append("ABSTRACT"); proof = "proven-reject"
        if access & 0x0100 and not kh:
            reject.append("NATIVE"); proof = "dex-proven"
        if fp != 1 and not kh:
            reject.append("AMBIGUOUS_FINGERPRINT"); proof = "proven-reject"
        if sdk and not kh and not is_sink(m):
            reject.append("SDK_INTERNAL"); proof = "dex-proven"
        if dex_files and not reach and not kh:
            reject.append("UNREACHABLE"); proof = "dex-proven"
        boolean_gate = m["return"] == "Z" and r_branched and name_hit
        if dex_files and not sinkr and not kh and not boolean_gate:
            reject.append("NO_SINK_PATH"); proof = "dex-proven"
        if kw_strings and not name_hit and not sinkr and not kh and not sdk:
            reject.append("UI_TEXT_ONLY"); evidence.append("UI_TEXT_ONLY")
            if proof == "maybe": proof = "weak"
        if result_ignored and m["return"] == "Z" and not kh:
            reject.append("RESULT_IGNORED")
            if proof == "maybe": proof = "weak"
        cand = {
            "id": id_str(key), "class": m["class"], "name": m["name"], "return": m["return"],
            "params": m["params"], "access_flags": access, "has_body": has_body,
            "known_hook": (f"{kh.get('sdk','')} {m['class'].split('/')[-1].rstrip(';')}.{m['name']}".strip() if kh else ""),
            "known_hook_action": kh.get("action", "") if kh else "",
            "sdk": sdk, "reachable": reach, "sink_reachable": sinkr,
            "callers": [id_str(i) for i in caller_list[:20]],
            "callees": [id_str(i) for i in callees_map[key][:20]],
            "chain_entry": chain_to_entry(key), "chain_sink": chain_to_sink(key),
            "strings": [{"value": s, "count": len(string_methods.get(s, ()))} for s in anchors],
            "keyword_strings": kw_strings[:10],
            "result_branched": r_branched, "result_ignored": result_ignored,
            "callback_param": callback, "fingerprint_matches": fp,
            "merged_hits": 1 + len(kw_strings), "evidence": evidence,
            "reject_reasons": reject, "proof": proof,
            "_key": key,
        }
        if reject:
            for r in reject: rejected_by_reason[r] += 1
            rejected.append(cand)
        else:
            cand["proof"] = "strong" if (kh and reach and sinkr) else ("likely" if sinkr and reach else "maybe")
            candidates.append(cand)
    cand_keys = {c["_key"] for c in candidates}
    kept = []
    for c in candidates:
        callee_cands = [x for x in callees_map[c["_key"]] if x in cand_keys and x != c["_key"]]
        if callee_cands and len(c["callers"]) <= 1 and not c["known_hook"] and len(c["name"]) <= 2:
            c["reject_reasons"] = ["WRAPPER_CHAIN"]; c["proof"] = "dex-proven"
            rejected_by_reason["WRAPPER_CHAIN"] += 1
            rejected.append(c)
            for other in candidates:
                if other["_key"] == callee_cands[0]:
                    other["merged_hits"] += c["merged_hits"]
        else:
            kept.append(c)
    candidates = kept
    for c in candidates + rejected: c.pop("_key", None)
    rejected.sort(key=lambda c: c["id"])
    return {
        "schema": 1, "engine": "python-fallback",
        "app": {"package": meta.get("package", ""), "version": meta.get("version", ""),
                "sha256": meta.get("sha256", ""), "dex_count": len(dex_files),
                "class_count": class_count, "method_count": n,
                "string_count": string_count},
        "funnel": {"raw_hits": raw_hits, "unique_methods": unique_methods,
                   "reachable": sum(1 for c in candidates + rejected if c["reachable"]),
                   "sink_path": sum(1 for c in candidates + rejected if c["sink_reachable"]),
                   "candidates": len(candidates), "rejected": len(rejected)},
        "sdks_found": sdks_found, "candidates": candidates,
        "rejected": rejected[:rejected_cap],
        "rejected_by_reason": dict(sorted(rejected_by_reason.items())),
        "location_hits": meta.get("location_hits", {}), "warnings": warnings,
    }

def scan_with_core_or_fallback(extract_dir, profile, meta, root, rejected_cap=500, progress=None):
    """Try Rust core subprocess; fall back to Python on any failure."""
    import os, subprocess, sys, tempfile
    root = Path(root)
    # only run core.exe on Windows, core on non-Windows
    core = root / "core" / ("core.exe" if os.name == "nt" else "core")
    if not core.exists(): core = None
    if core is not None:
        try:
            with tempfile.TemporaryDirectory() as td:
                prof_path = Path(td) / "profile.json"; out_path = Path(td) / "evidence.json"
                prof_path.write_text(json.dumps(profile), encoding="utf-8")
                if progress: progress("scan", "running Rust core")
                proc = subprocess.run([str(core), "--input-dir", str(extract_dir),
                                       "--profile", str(prof_path), "--output", str(out_path)],
                                      capture_output=True, text=True, timeout=600)
                if proc.returncode == 0 and out_path.exists():
                    ev = json.loads(out_path.read_text(encoding="utf-8"))
                    if ev.get("schema") == 1 and "candidates" in ev:
                        ev["engine"] = ev.get("engine") or "rust-core"
                        return ev
                if progress: progress("scan", "Rust core failed, using Python fallback")
        except Exception:
            if progress: progress("scan", "Rust core unavailable, using Python fallback")
    return scan_extract(extract_dir, profile, meta, rejected_cap, progress)
