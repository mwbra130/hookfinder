import json, re, struct
from collections import defaultdict, deque
from pathlib import Path

# --- dex parsing (adapted from patchtool dex.py logic, standalone) ---
class DexError(ValueError):
    pass

def _uleb(data, off):
    if off < 0 or off >= len(data):
        raise DexError(f"uleb128 offset out of bounds: {off}")
    result = shift = 0
    for _ in range(5):
        if off >= len(data):
            raise DexError("truncated uleb128")
        byte = data[off]; off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if result > 0xFFFFFFFF:
                raise DexError("uleb128 overflow")
            return result, off
        shift += 7
    raise DexError("uleb128 too long")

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
# invoke-custom (0xfc/0xfd) references a call site, not a method: excluded.
INVOKE_OPS = set(range(0x6E,0x73)) | set(range(0x74,0x79)) | {0xFA,0xFB}
INVOKE_KIND = {0x6E: "virtual", 0x6F: "super", 0x70: "direct", 0x71: "static",
               0x72: "interface", 0x74: "virtual", 0x75: "super", 0x76: "direct",
               0x77: "static", 0x78: "interface", 0xFA: "virtual", 0xFB: "virtual"}
FIELD_OPS = set(range(0x52,0x6E))

def _decode(units):
    """Decode to [(offset, opcode)] at real instruction boundaries."""
    out = []
    i = 0
    while i < len(units):
        unit = units[i]
        if unit == 0x0100:  # packed-switch payload
            if i + 1 >= len(units): break
            i += 4 + units[i+1]*2; continue
        if unit == 0x0200:  # sparse-switch payload
            if i + 1 >= len(units): break
            i += 2 + units[i+1]*4; continue
        if unit == 0x0300:  # fill-array-data payload
            if i + 3 >= len(units): break
            width, size = units[i+1], units[i+2] | (units[i+3] << 16)
            i += 4 + (size*width + 1)//2; continue
        op = unit & 0xFF
        out.append((i, op))
        i += OPLEN[op]
    return out

def _dest_reg(op, unit, units, i):
    """Destination register of an instruction, or None if it writes none.
    Formats: 12x dest is low nibble, 11x/11n/21c/22t dest is high byte,
    23x dest is high byte, 22c/22s/22b dest is low nibble, 31i/32x dest
    is the following unit."""
    hi = unit >> 8
    if op in (0x01, 0x04, 0x07):  # move* 12x (handled by caller too)
        return hi & 0xF
    if op in (0x02, 0x05, 0x08):  # move*/from16 22x
        return hi
    if op in (0x03, 0x06, 0x09):  # move*/16 32x
        return units[i + 1] if i + 1 < len(units) else None
    if op in (0x0A, 0x0B, 0x0C, 0x0D):  # move-result*/exception 11x
        return hi
    if op == 0x12:  # const/4 11n: dest low nibble
        return hi & 0xF
    if op in (0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
              0x22, 0xFE, 0xFF):  # const*/string/class/new-instance/method-handle/type 21c/31i
        return hi
    if op == 0x20:  # instance-of 22c: dest low nibble
        return hi & 0xF
    if op == 0x21 or 0x7B <= op <= 0x8F or 0xB0 <= op <= 0xCF:
        return hi & 0xF  # array-length/unary/binary-2addr 12x
    # Only the get halves write a register: aput*/iput*/sput* read
    # their value register, so storing a result keeps its alias.
    if 0x2D <= op <= 0x31 or 0x44 <= op <= 0x4A or 0x90 <= op <= 0xAF:
        return hi  # cmp/aget/binary 23x
    if op == 0x23 or 0x52 <= op <= 0x58 or 0xD0 <= op <= 0xE2:
        return hi & 0xF  # new-array/iget/lit 22c/22s/22b
    if 0x60 <= op <= 0x66:
        return hi  # sget 21c
    return None

# Instructions writing a wide (register-pair) destination: move-wide*,
# move-result-wide, const-wide*, aget/iget/sget-wide, wide unary
# conversions, wide binary and binary/2addr forms.
_WIDE_DEST_OPS = ({0x04, 0x05, 0x06, 0x0B, 0x16, 0x17, 0x18, 0x19,
                   0x45, 0x53, 0x61, 0x7D, 0x7E, 0x80, 0x81, 0x83,
                   0x86, 0x88, 0x89, 0x8B}
                  | set(range(0x9B, 0xA6)) | set(range(0xAB, 0xB0))
                  | set(range(0xBB, 0xC6)) | set(range(0xCB, 0xD0)))
def _dest_regs(op, unit, units, i):
    """All registers written by an instruction (pair for wide dests)."""
    dest = _dest_reg(op, unit, units, i)
    if dest is None:
        return ()
    if op in _WIDE_DEST_OPS:
        return (dest, dest + 1)
    return (dest,)

def _move_src(op, unit, units, i):
    if op in (0x01, 0x04, 0x07):
        return (unit >> 12) & 0xF
    if op in (0x02, 0x05, 0x08):
        return units[i + 1] if i + 1 < len(units) else None
    if op in (0x03, 0x06, 0x09):
        return units[i + 2] if i + 2 < len(units) else None
    return None

def scan_units(units):
    invokes, strings, fields, details = [], [], [], []
    decoded = _decode(units)
    for pos, (i, op) in enumerate(decoded):
        if op in INVOKE_OPS and i+1 < len(units):
            invokes.append(units[i+1])
            used = branched = False
            if pos + 1 < len(decoded):
                ni, nop = decoded[pos+1]
                if nop in (0x0A, 0x0B, 0x0C):  # move-result*
                    used = True
                    # Registers currently holding the invoke result.
                    aliases = {units[ni] >> 8}
                    if nop == 0x0B:  # move-result-wide: pair
                        aliases.add((units[ni] >> 8) + 1)
                    for bi, bop in decoded[pos+2:pos+14]:
                        if 0x32 <= bop <= 0x37:
                            regs = (units[bi] >> 8) & 0xF, (units[bi] >> 12) & 0xF
                            if aliases.intersection(regs):
                                branched = True; break
                        elif 0x38 <= bop <= 0x3D and (units[bi] >> 8) in aliases:
                            branched = True; break
                        elif bop in (0x2B, 0x2C) and (units[bi] >> 8) in aliases:
                            branched = True; break  # switch on the result
                        if bop in (0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A):
                            break  # return/throw/goto leave the window;
                            # switch falls through when no case matches
                        dests = _dest_regs(bop, units[bi], units, bi)
                        if not dests:
                            continue
                        src = _move_src(bop, units[bi], units, bi)
                        mapped = set()
                        if src is not None:
                            # Copy of the result; a wide copy aliases
                            # both halves at the same pair offset.
                            if src in aliases:
                                mapped.add(dests[0])
                            if bop in (0x04, 0x05, 0x06) \
                                    and src + 1 in aliases:
                                mapped.add(dests[0] + 1)
                        aliases.difference_update(dests)  # overwritten
                        aliases.update(mapped)
                        if not aliases:
                            break
            details.append({"index": units[i+1], "kind": INVOKE_KIND.get(op, "direct"),
                            "result_used": used, "result_branched": branched})
        elif op == 0x1A and i+1 < len(units): strings.append(units[i+1])
        elif op == 0x1B and i+2 < len(units): strings.append(units[i+1] | (units[i+2] << 16))
        elif op in FIELD_OPS and i+1 < len(units): fields.append(units[i+1])
    return invokes, strings, fields, details

class Dex:
    def __init__(self, data):
        if len(data) < 0x70 or data[:3] != b"dex" or data[3:4] != b"\n":
            raise DexError("not a dex file")
        self.data = data
        def u32(o):
            if o + 4 > len(data): raise DexError("truncated dex header")
            return struct.unpack_from("<I", data, o)[0]
        file_size, header_size = u32(0x20), u32(0x24)
        if header_size < 0x70 or header_size > len(data):
            raise DexError("implausible dex header size")
        if file_size > len(data):
            raise DexError("truncated dex file (header size beyond data)")
        def section(name, count_off, item_size):
            count, off = u32(count_off), u32(count_off + 4)
            if count:
                if off == 0 or off > len(data) or count > (len(data) - off) // item_size:
                    raise DexError(f"dex {name} section out of bounds")
            return count, off
        self.sids = section("string_ids", 0x38, 4)
        self.tids = section("type_ids", 0x40, 4)
        self.pids = section("proto_ids", 0x48, 12)
        self.fids = section("field_ids", 0x50, 8)
        self.mids = section("method_ids", 0x58, 8)
        self.cdefs = section("class_defs", 0x60, 32)
        self._strings = self._types = None
    def _u32(self, off):
        if off < 0 or off + 4 > len(self.data):
            raise DexError(f"dex read out of bounds: {off}")
        return struct.unpack_from("<I", self.data, off)[0]
    def _u16(self, off):
        if off < 0 or off + 2 > len(self.data):
            raise DexError(f"dex read out of bounds: {off}")
        return struct.unpack_from("<H", self.data, off)[0]
    def strings(self):
        if self._strings is None:
            out = []
            for i in range(self.sids[0]):
                off = self._u32(self.sids[1] + i*4)
                if off >= len(self.data):
                    raise DexError("string offset out of bounds")
                _ln, pos = _uleb(self.data, off)
                end = self.data.find(b"\x00", pos)
                if end == -1:
                    raise DexError("unterminated dex string")
                out.append(self.data[pos:end].decode("utf-8", "replace"))
            self._strings = out
        return self._strings
    def types(self):
        if self._types is None:
            s = self.strings(); out = []
            for i in range(self.tids[0]):
                idx = self._u32(self.tids[1] + i*4)
                if idx >= len(s):
                    raise DexError("type string index out of bounds")
                out.append(s[idx])
            self._types = out
        return self._types
    def _type(self, idx):
        t = self.types()
        if idx >= len(t):
            raise DexError("type index out of bounds")
        return t[idx]
    def _proto(self, idx):
        if idx >= self.pids[0]:
            raise DexError("proto index out of bounds")
        base = self.pids[1] + idx*12
        ret = self._type(self._u32(base+4))
        poff = self._u32(base+8)
        params = []
        if poff:
            if poff + 4 > len(self.data):
                raise DexError("proto params out of bounds")
            size = self._u32(poff)
            if size > 255:
                raise DexError("proto params count implausible (>255)")
            if poff + 4 + size*2 > len(self.data):
                raise DexError("proto params truncated")
            for i in range(size):
                params.append(self._type(self._u16(poff+4+i*2)))
        return ret, params
    def methods(self):
        s = self.strings(); out = []
        for i in range(self.mids[0]):
            ci, pi, ni = struct.unpack_from("<HHI", self.data, self.mids[1] + i*8)
            if ni >= len(s):
                raise DexError("method name index out of bounds")
            ret, params = self._proto(pi)
            out.append({"class": self._type(ci), "name": s[ni],
                        "return": ret, "params": params})
        return out
    def fields(self):
        s = self.strings(); out = []
        for i in range(self.fids[0]):
            ci, ti, ni = struct.unpack_from("<HHI", self.data, self.fids[1] + i*8)
            if ni >= len(s):
                raise DexError("field name index out of bounds")
            out.append({"class": self._type(ci), "type": self._type(ti), "name": s[ni]})
        return out
    def classes(self):
        """class name -> {super, interfaces, access_flags, defined:[(method_idx,access,code_off)]}"""
        out = {}
        for i in range(self.cdefs[0]):
            base = self.cdefs[1] + i*32
            ci, access, si = struct.unpack_from("<III", self.data, base)
            interfaces_off = self._u32(base+12)
            cdata = self._u32(base+24)
            name = self._type(ci)
            interfaces = []
            if interfaces_off:
                if interfaces_off + 4 > len(self.data):
                    raise DexError("interfaces list out of bounds")
                size = self._u32(interfaces_off)
                if size > 1024 or interfaces_off + 4 + size*2 > len(self.data):
                    raise DexError("interfaces list truncated/implausible")
                interfaces = [self._type(self._u16(interfaces_off+4+j*2)) for j in range(size)]
            defined = []
            if cdata:
                if cdata >= len(self.data):
                    raise DexError("class_data offset out of bounds")
                pos = cdata; counts = []
                for _ in range(4):
                    v, pos = _uleb(self.data, pos); counts.append(v)
                if any(c > 100000 for c in counts) or sum(counts) > len(self.data):
                    raise DexError("class_data counts implausible")
                for _ in range(counts[0] + counts[1]):
                    _d, pos = _uleb(self.data, pos); _a, pos = _uleb(self.data, pos)
                for group in range(2):
                    midx = 0
                    for _ in range(counts[2+group]):
                        diff, pos = _uleb(self.data, pos); midx += diff
                        acc, pos = _uleb(self.data, pos)
                        code, pos = _uleb(self.data, pos)
                        if midx >= self.mids[0]:
                            raise DexError("defined method index out of bounds")
                        defined.append((midx, acc, code))
            out[name] = {"super": self._type(si) if si != 0xFFFFFFFF else None,
                         "interfaces": interfaces,
                         "access_flags": access, "defined": defined}
        return out
    def code(self, code_off):
        """-> (invokes, strings, fields, details, register_count, ins_size)"""
        if not code_off:
            return [], [], [], [], 0, 0
        if code_off + 16 > len(self.data):
            raise DexError("code_item out of bounds")
        registers, ins = struct.unpack_from("<HH", self.data, code_off)
        size = self._u32(code_off+12)
        if size > (len(self.data) - (code_off+16)) // 2:
            raise DexError("code insns truncated")
        units = struct.unpack_from(f"<{size}H", self.data, code_off+16)
        inv, strs, flds, details = scan_units(units)
        return inv, strs, flds, details, registers, ins

def mid(m): return f"{m['class']}->{m['name']}({''.join(m['params'])}){m['return']}"

LIFECYCLE = {"onCreate","onStart","onRestart","onResume","onPause","onStop","onDestroy",
             "onReceive","onHandleIntent","onBind","onUnbind","onStartCommand",
             "attachBaseContext","onActivityResult","onNewIntent","onViewCreated",
             "onCreateView","onDestroyView","onAttach","onDetach","onSaveInstanceState",
             "onConfigurationChanged","query","insert","update","delete","getType","main"}
ENTRY_SUPERS = ("Landroid/app/Activity;","Landroid/app/Application;","Landroid/app/Service;",
                "Landroid/content/BroadcastReceiver;","Landroid/content/ContentProvider;",
                "Landroidx/fragment/app/Fragment;","Landroid/app/Fragment;",
                "Landroidx/appcompat/app/AppCompatActivity;",
                "Landroidx/activity/ComponentActivity;")
CALLBACK_WORDS = ("callback","listener","observer","handler","continuation",
                  "function","consumer","runnable")
ACTION_TOKENS = {"show","load","init","initialize","start","track","log","capture",
                 "request","display","preload","fetch","register","enable",
                 "identify","screen","flush","send","report","open","present","play"}

# --- token matching (shared semantics with Rust core) ---
def _tokens(text):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text or "")
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t.lower() for t in re.split(r"[^A-Za-z0-9]+", s) if t]

def _phrase(text):
    toks = _tokens(text)
    return toks, "".join(toks)

class Matcher:
    """Keyword/exclude matching on tokens of the full text (class descriptor
    included). Excludes are token-boundary only: read does not block
    alreadyShown/Thread, head does not block Header. Keywords match a token,
    a token sequence (multiword), or a >=4-char substring of the joined
    tokens (admob inside AdMobManager, bannerad inside showBannerAd)."""
    def __init__(self, keywords, excludes):
        self.kw = [_phrase(k) for k in keywords if isinstance(k, str) and k.strip()]
        self.ex = [_phrase(e) for e in excludes if isinstance(e, str) and e.strip()]
        self._single = {seq[0] for seq, _j in self.kw if len(seq) == 1}
        self._multi = [seq for seq, _j in self.kw if len(seq) > 1]
        self._ex_single = {seq[0] for seq, _j in self.ex if len(seq) == 1}
        self._ex_multi = [seq for seq, _j in self.ex if len(seq) > 1]
        joined_kws = sorted({j for _seq, j in self.kw if len(j) >= 4}, key=len, reverse=True)
        self._joined_re = re.compile("|".join(re.escape(j) for j in joined_kws)) if joined_kws else None
        self._cache = {}
    @staticmethod
    def _seq_in(toks, seq):
        n = len(seq)
        return n and any(toks[i:i+n] == seq for i in range(len(toks)-n+1))
    def excluded(self, toks, joined):
        return bool(self._ex_single.intersection(toks)
                    or any(self._seq_in(toks, seq) for seq in self._ex_multi))
    def match(self, text):
        hit = self._cache.get(text)
        if hit is not None:
            return hit
        toks, joined = _phrase(text)
        token_hit = bool(self._single.intersection(toks)
                         or any(self._seq_in(toks, seq) for seq in self._multi))
        if self.excluded(toks, joined) and not token_hit:
            hit = False
        else:
            hit = bool(token_hit
                       or (self._joined_re and self._joined_re.search(joined)))
        if len(self._cache) < 200000:
            self._cache[text] = hit
        return hit

def _as_str_list(v):
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)):
        return [x for x in v if isinstance(x, str)]
    return []

def normalize_profile(profile):
    """Tolerate profile shape variations the same way the Rust core does."""
    p = dict(profile or {})
    if isinstance(p.get("profile"), dict):
        p = dict(p["profile"])
    p["keywords"] = _as_str_list(p.get("keywords"))
    excludes = []
    for k in ("excludes", "exclude_keywords", "exclude"):
        excludes += _as_str_list(p.get(k))
    p["excludes"] = excludes
    sdk = p.get("sdk_prefixes", p.get("sdks", {}))
    sdk_map = {}
    if isinstance(sdk, dict):
        for name, prefix in sdk.items():
            if isinstance(name, str) and isinstance(prefix, str) and prefix:
                sdk_map[name] = prefix
    elif isinstance(sdk, list):
        for item in sdk:
            if isinstance(item, str) and item:
                sdk_map[item] = item
            elif isinstance(item, dict):
                name = item.get("name") if isinstance(item.get("name"), str) else ""
                prefix = item.get("prefix") or item.get("class_prefix")
                if isinstance(prefix, str) and prefix:
                    sdk_map[name or prefix] = prefix
    # longest prefix first so specific SDKs win
    p["sdk_prefixes"] = dict(sorted(sdk_map.items(), key=lambda kv: -len(kv[1])))
    hooks = []
    for h in p.get("known_hooks", []) or []:
        if not isinstance(h, dict):
            continue
        cls = h.get("class") if isinstance(h.get("class"), str) else ""
        name = h.get("name") if isinstance(h.get("name"), str) else ""
        if not cls or not name:
            continue
        hooks.append({"sdk": h.get("sdk") if isinstance(h.get("sdk"), str) else "",
                      "class": cls, "name": name,
                      "return": h.get("return") if isinstance(h.get("return"), str) and h.get("return") else "V",
                      "params": _as_str_list(h.get("params")),
                      "action": h.get("action") if isinstance(h.get("action"), str) else ""})
    p["known_hooks"] = hooks
    sinks = []
    for s in p.get("sinks", []) or []:
        if isinstance(s, str):
            sinks.append({"name_in": [s]})
        elif isinstance(s, dict):
            names = []
            for k in ("name_in", "names", "name", "sink_names"):
                names += _as_str_list(s.get(k))
            prefix = s.get("class_prefix") or s.get("class")
            sinks.append({"class_prefix": prefix if isinstance(prefix, str) else None,
                          "name_in": names})
    if _as_str_list(p.get("sink_names")):
        sinks.append({"name_in": _as_str_list(p.get("sink_names"))})
    for c in _as_str_list(p.get("sink_classes")):
        sinks.append({"class_prefix": c, "name_in": []})
    p["sinks"] = sinks
    if not isinstance(p.get("locations"), dict):
        p["locations"] = {}
    p["census_only_classes"] = _as_str_list(p.get("census_only_classes"))
    p["network_sinks"] = bool(p.get("network_sinks"))
    return p

_MEANINGFUL_SHORT = {"show", "load", "init", "track", "send", "open", "play",
                     "hide", "stop", "log", "start", "flush", "screen",
                     "fetch", "close"}
def _simple_class_name(cls):
    # Shared spec with export/Rust: strip descriptor L...; wrapper first,
    # then take last path segment. Load/Login/Label stay intact; Lads;/Lfoo;
    # reduce to ads/foo.
    cls = str(cls or "")
    if cls.startswith("L") and cls.endswith(";") and len(cls) >= 2:
        cls = cls[1:-1]
    else:
        cls = cls.rstrip(";")
    return cls.split("/")[-1]
def _class_obfuscated(cls):
    simple = _simple_class_name(cls)
    return (len(simple) <= 2 or bool(re.fullmatch(r"[a-z][0-9]*", simple))
            or (len(simple) <= 4 and simple.isascii() and simple.islower()
                and simple.isalpha()))
def _name_obfuscated(name):
    return (len(name) <= 2
            or (len(name) <= 4 and name.isascii() and name.islower()
                and name.isalpha() and name not in _MEANINGFUL_SHORT))
def _is_obfuscated(cls, name):
    return _class_obfuscated(cls) or _name_obfuscated(name)

GATE_LEAD = {"can", "cannot", "is", "should", "has", "hide", "no", "opt", "never"}
GATE_TOKENS = {"ad", "ads", "telemetry", "analytics", "tracking", "track",
               "update", "consent", "rewarded", "ready", "loaded", "enabled",
               "free", "show", "display", "banner", "interstitial", "signin",
               "sign", "signed", "login", "auth", "credential", "purchase",
               "premium", "subscription", "version", "available", "limited",
               "limit", "disabled", "off", "inactive",
                "deactivated", "paused", "suspended",
              "stopped", "blocked", "suppressed", "muted", "down",
                          "frozen", "unavailable", "offline", "halted", "inactivated", "locked",
                          "restricted", "denied", "expired", "revoked", "terminated", "killed",
                          "removed", "deleted", "cleared", "deprecated",
                          "sunset", "retired", "archived", "gone",
                          "erased", "wiped", "purged", "obsolete",
                          "hidden", "dormant", "banned", "forbidden",
                          "prohibited", "disallowed", "dead", "broken",
                          "closed", "disconnected", "unreachable", "idle",
                          "asleep", "inert", "defunct", "shut"}

_STATE_SUFFIX_RE = re.compile(
    r"(deactivating|disconnected|inactivating|deactivated|deactivates|"
    r"inactivated|inactivates|restricting|suppressing|terminating|"
    r"unavailable|unreachable|deactivate|deprecated|disallowed|displaying|"
    r"inactivate|prohibited|restricted|suppressed|suppresses|suspending|"
    r"terminated|terminates|disabling|forbidden|restricts|suspended|"
    r"terminate|archived|blocking|deleting|disabled|disables|displays|"
    r"expiring|freezing|inactive|obsolete|removing|restrict|revoking|"
    r"stopping|suppress|suspends|blocked|cleared|defunct|deleted|deletes|"
    r"denying|disable|display|dormant|enabled|expired|expires|freezes|"
    r"halting|killing|locking|offline|pausing|removed|removes|retired|"
    r"revoked|revokes|showing|stopped|suspend|asleep|banned|blocks|broken|"
    r"closed|delete|denied|denies|erased|expire|freeze|frozen|halted|"
    r"hidden|hiding|killed|locked|muting|paused|pauses|purged|remove|"
    r"revoke|sunset|block|halts|hides|inert|kills|locks|muted|mutes|pause|"
    r"shows|stops|wiped|dead|deny|down|gone|halt|hide|idle|kill|lock|mute|"
    r"show|shut|stop|off)[0-9]+[a-z0-9]*")
def _norm_state_token(t):
    # Versioned flag names: disabled2/disabled2a/enabled2/paused2
    # are still disabled/enabled/paused.
    m = _STATE_SUFFIX_RE.fullmatch(t)
    return m.group(1) if m else t
def _gate_shape(name):
    """Boolean-gate name shape only. Context (keyword class/string, SDK
    of this profile, known hook, calls-known) is checked by the caller;
    the name token alone is never context."""
    toks = _tokens(name)
    return bool(toks and toks[0] in GATE_LEAD
                and {_norm_state_token(t) for t in toks[1:]} & GATE_TOKENS)

# Polarity patterns mirrored from scoring._polarity for proof labels.
_FALSE_HIDES = [("show", "ads"), ("show", "ad"), ("show", "interstitial"),
                ("show", "banner"), ("show", "rewarded"), ("ads", "enabled"),
                ("is", "enabled"), ("telemetry", "enabled"),
                ("analytics", "enabled"), ("tracking", "enabled"),
                ("is", "loaded"), ("ad", "loaded"), ("has", "ad"),
                ("should", "track"), ("update", "available"),
                ("has", "update"), ("should", "update"),
                ("is", "ad", "ready"), ("ad", "ready"), ("is", "ready"),
                ("is", "rewarded"), ("is", "signed", "in"),
                ("can", "show", "ad"), ("should", "show", "ad"),
                ("ad", "available"), ("ads", "available"),
                ("interstitial", "available"), ("interstitial", "ready"),
                ("rewarded", "available"), ("rewarded", "ready"),
                ("banner", "available"), ("banner", "ready"),
                ("should", "display"), ("can", "display"),
                ("display", "ad"), ("display", "ads"),
                ("display", "interstitial"), ("display", "banner"),
                ("display", "rewarded"), ("is", "available")]
_TRUE_HIDES = [("hide", "ads"), ("ad", "free"), ("is", "ad", "free"),
               ("no", "ads"), ("remove", "ads"), ("ads", "removed"),
               ("opt", "out"), ("opted", "out"), ("telemetry", "disabled"),
               ("analytics", "disabled"), ("tracking", "disabled"),
               ("ads", "disabled"), ("ad", "disabled"),
               ("ads", "are", "disabled"), ("ads", "is", "disabled"),
               ("ad", "is", "disabled"), ("telemetry", "is", "disabled"),
               ("analytics", "is", "disabled"), ("tracking", "is", "disabled"),
               ("telemetry", "are", "disabled"), ("analytics", "are", "disabled"),
               ("tracking", "are", "disabled"),
               ("ads", "off"), ("ad", "off"), ("telemetry", "off"),
               ("analytics", "off"), ("tracking", "off"),
               ("ads", "are", "off"), ("ads", "is", "off"),
               ("ad", "is", "off"), ("telemetry", "is", "off"),
               ("analytics", "is", "off"), ("tracking", "is", "off"),
               ("telemetry", "are", "off"), ("analytics", "are", "off"),
               ("tracking", "are", "off"),
               ("ads", "inactive"), ("ad", "inactive"), ("telemetry", "inactive"),
               ("analytics", "inactive"), ("tracking", "inactive"),
               ("ads", "are", "inactive"), ("ads", "is", "inactive"),
               ("ad", "is", "inactive"), ("telemetry", "is", "inactive"),
               ("analytics", "is", "inactive"), ("tracking", "is", "inactive"),
               ("telemetry", "are", "inactive"), ("analytics", "are", "inactive"),
               ("tracking", "are", "inactive"),
               ("ads", "deactivated"), ("ad", "deactivated"), ("telemetry", "deactivated"),
               ("analytics", "deactivated"), ("tracking", "deactivated"),
               ("ads", "are", "deactivated"), ("ads", "is", "deactivated"),
               ("ad", "is", "deactivated"), ("telemetry", "is", "deactivated"),
               ("analytics", "is", "deactivated"), ("tracking", "is", "deactivated"),
               ("telemetry", "are", "deactivated"), ("analytics", "are", "deactivated"),
               ("tracking", "are", "deactivated"),
               ("ads", "paused"), ("ad", "paused"), ("telemetry", "paused"),
               ("analytics", "paused"), ("tracking", "paused"),
               ("ads", "are", "paused"), ("ads", "is", "paused"),
               ("ad", "is", "paused"), ("telemetry", "is", "paused"), ("analytics", "is", "paused"),
               ("tracking", "is", "paused"), ("telemetry", "are", "paused"), ("analytics", "are", "paused"),
               ("ads", "suspended"), ("ad", "suspended"), ("telemetry", "suspended"),
               ("analytics", "suspended"), ("tracking", "suspended"),
               ("ads", "are", "suspended"), ("ads", "is", "suspended"),
               ("ad", "is", "suspended"), ("telemetry", "is", "suspended"), ("analytics", "is", "suspended"),
               ("tracking", "is", "suspended"), ("telemetry", "are", "suspended"), ("analytics", "are", "suspended"),
               ("ads", "stopped"), ("ad", "stopped"), ("telemetry", "stopped"),
               ("analytics", "stopped"), ("tracking", "stopped"),
               ("ads", "are", "stopped"), ("ads", "is", "stopped"),
               ("ad", "is", "stopped"), ("telemetry", "is", "stopped"), ("analytics", "is", "stopped"),
               ("tracking", "is", "stopped"), ("telemetry", "are", "stopped"), ("analytics", "are", "stopped"),
               ("ads", "blocked"), ("ad", "blocked"), ("telemetry", "blocked"),
               ("analytics", "blocked"), ("tracking", "blocked"),
               ("ads", "are", "blocked"), ("ads", "is", "blocked"),
               ("ad", "is", "blocked"), ("telemetry", "is", "blocked"), ("analytics", "is", "blocked"),
               ("tracking", "is", "blocked"), ("telemetry", "are", "blocked"), ("analytics", "are", "blocked"),
               ("ads", "suppressed"), ("ad", "suppressed"), ("telemetry", "suppressed"),
               ("analytics", "suppressed"), ("tracking", "suppressed"),
               ("ads", "are", "suppressed"), ("ads", "is", "suppressed"),
               ("ad", "is", "suppressed"), ("telemetry", "is", "suppressed"), ("analytics", "is", "suppressed"),
               ("tracking", "is", "suppressed"), ("telemetry", "are", "suppressed"), ("analytics", "are", "suppressed"),
               ("ads", "muted"), ("ad", "muted"), ("telemetry", "muted"),
               ("analytics", "muted"), ("tracking", "muted"),
               ("ads", "are", "muted"), ("ads", "is", "muted"),
               ("ad", "is", "muted"), ("telemetry", "is", "muted"), ("analytics", "is", "muted"),
               ("tracking", "is", "muted"), ("telemetry", "are", "muted"), ("analytics", "are", "muted"),
               ("ads", "down"), ("ad", "down"), ("telemetry", "down"),
               ("analytics", "down"), ("tracking", "down"),
               ("ads", "are", "down"), ("ads", "is", "down"),
               ("ad", "is", "down"), ("telemetry", "is", "down"), ("analytics", "is", "down"),
               ("tracking", "is", "down"), ("telemetry", "are", "down"), ("analytics", "are", "down"),
               ("ads", "frozen"), ("ad", "frozen"), ("telemetry", "frozen"),
               ("analytics", "frozen"), ("tracking", "frozen"), ("ads", "are", "frozen"),
               ("ads", "is", "frozen"), ("ad", "is", "frozen"), ("telemetry", "is", "frozen"),
               ("analytics", "is", "frozen"), ("tracking", "is", "frozen"), ("telemetry", "are", "frozen"),
               ("analytics", "are", "frozen"), ("tracking", "are", "frozen"),
               ("ads", "unavailable"), ("ad", "unavailable"), ("telemetry", "unavailable"),
               ("analytics", "unavailable"), ("tracking", "unavailable"), ("ads", "are", "unavailable"),
               ("ads", "is", "unavailable"), ("ad", "is", "unavailable"), ("telemetry", "is", "unavailable"),
               ("analytics", "is", "unavailable"), ("tracking", "is", "unavailable"), ("telemetry", "are", "unavailable"),
               ("analytics", "are", "unavailable"), ("tracking", "are", "unavailable"),
               ("ads", "offline"), ("ad", "offline"), ("telemetry", "offline"),
               ("analytics", "offline"), ("tracking", "offline"), ("ads", "are", "offline"),
               ("ads", "is", "offline"), ("ad", "is", "offline"), ("telemetry", "is", "offline"),
               ("analytics", "is", "offline"), ("tracking", "is", "offline"), ("telemetry", "are", "offline"),
               ("analytics", "are", "offline"), ("tracking", "are", "offline"),
               ("ads", "halted"), ("ad", "halted"), ("telemetry", "halted"),
               ("analytics", "halted"), ("tracking", "halted"), ("ads", "are", "halted"),
               ("ads", "is", "halted"), ("ad", "is", "halted"), ("telemetry", "is", "halted"),
               ("analytics", "is", "halted"), ("tracking", "is", "halted"), ("telemetry", "are", "halted"),
               ("analytics", "are", "halted"), ("tracking", "are", "halted"),
               ("ads", "inactivated"), ("ad", "inactivated"), ("telemetry", "inactivated"),
               ("analytics", "inactivated"), ("tracking", "inactivated"), ("ads", "are", "inactivated"),
               ("ads", "is", "inactivated"), ("ad", "is", "inactivated"), ("telemetry", "is", "inactivated"),
               ("analytics", "is", "inactivated"), ("tracking", "is", "inactivated"), ("telemetry", "are", "inactivated"),
               ("analytics", "are", "inactivated"), ("tracking", "are", "inactivated"),
               ("ads", "locked"), ("ad", "locked"), ("telemetry", "locked"),
               ("analytics", "locked"), ("tracking", "locked"), ("ads", "are", "locked"),
               ("ads", "is", "locked"), ("ad", "is", "locked"), ("telemetry", "is", "locked"),
               ("analytics", "is", "locked"), ("tracking", "is", "locked"), ("telemetry", "are", "locked"),
               ("analytics", "are", "locked"), ("tracking", "are", "locked"),
               ("ads", "restricted"), ("ad", "restricted"), ("telemetry", "restricted"),
               ("analytics", "restricted"), ("tracking", "restricted"), ("ads", "are", "restricted"),
               ("ads", "is", "restricted"), ("ad", "is", "restricted"), ("telemetry", "is", "restricted"),
               ("analytics", "is", "restricted"), ("tracking", "is", "restricted"), ("telemetry", "are", "restricted"),
               ("analytics", "are", "restricted"), ("tracking", "are", "restricted"),
               ("ads", "denied"), ("ad", "denied"), ("telemetry", "denied"),
               ("analytics", "denied"), ("tracking", "denied"), ("ads", "are", "denied"),
               ("ads", "is", "denied"), ("ad", "is", "denied"), ("telemetry", "is", "denied"),
               ("analytics", "is", "denied"), ("tracking", "is", "denied"), ("telemetry", "are", "denied"),
               ("analytics", "are", "denied"), ("tracking", "are", "denied"),
               ("ads", "expired"), ("ad", "expired"), ("telemetry", "expired"),
               ("analytics", "expired"), ("tracking", "expired"), ("ads", "are", "expired"),
               ("ads", "is", "expired"), ("ad", "is", "expired"), ("telemetry", "is", "expired"),
               ("analytics", "is", "expired"), ("tracking", "is", "expired"), ("telemetry", "are", "expired"),
               ("analytics", "are", "expired"), ("tracking", "are", "expired"),
               ("ads", "revoked"), ("ad", "revoked"), ("telemetry", "revoked"),
               ("analytics", "revoked"), ("tracking", "revoked"), ("ads", "are", "revoked"),
               ("ads", "is", "revoked"), ("ad", "is", "revoked"), ("telemetry", "is", "revoked"),
               ("analytics", "is", "revoked"), ("tracking", "is", "revoked"), ("telemetry", "are", "revoked"),
               ("analytics", "are", "revoked"), ("tracking", "are", "revoked"),
               ("ads", "terminated"), ("ad", "terminated"), ("telemetry", "terminated"),
               ("analytics", "terminated"), ("tracking", "terminated"), ("ads", "are", "terminated"),
               ("ads", "is", "terminated"), ("ad", "is", "terminated"), ("telemetry", "is", "terminated"),
               ("analytics", "is", "terminated"), ("tracking", "is", "terminated"), ("telemetry", "are", "terminated"),
               ("analytics", "are", "terminated"), ("tracking", "are", "terminated"),
               ("ads", "killed"), ("ad", "killed"), ("telemetry", "killed"),
               ("analytics", "killed"), ("tracking", "killed"), ("ads", "are", "killed"),
               ("ads", "is", "killed"), ("ad", "is", "killed"), ("telemetry", "is", "killed"),
               ("analytics", "is", "killed"), ("tracking", "is", "killed"), ("telemetry", "are", "killed"),
               ("analytics", "are", "killed"), ("tracking", "are", "killed"),
               ('ad', 'removed'), ('telemetry', 'removed'), ('analytics', 'removed'), ('tracking', 'removed'),
               ('ads', 'are', 'removed'), ('ads', 'is', 'removed'), ('ad', 'is', 'removed'), ('telemetry', 'is', 'removed'),
               ('analytics', 'is', 'removed'), ('tracking', 'is', 'removed'), ('telemetry', 'are', 'removed'), ('analytics', 'are', 'removed'),
               ('tracking', 'are', 'removed'), ('ads', 'deleted'), ('ad', 'deleted'), ('telemetry', 'deleted'),
               ('analytics', 'deleted'), ('tracking', 'deleted'), ('ads', 'are', 'deleted'), ('ads', 'is', 'deleted'),
               ('ad', 'is', 'deleted'), ('telemetry', 'is', 'deleted'), ('analytics', 'is', 'deleted'), ('tracking', 'is', 'deleted'),
               ('telemetry', 'are', 'deleted'), ('analytics', 'are', 'deleted'), ('tracking', 'are', 'deleted'), ('ads', 'cleared'),
               ('ad', 'cleared'), ('telemetry', 'cleared'), ('analytics', 'cleared'), ('tracking', 'cleared'),
               ('ads', 'are', 'cleared'), ('ads', 'is', 'cleared'), ('ad', 'is', 'cleared'), ('telemetry', 'is', 'cleared'),
               ('analytics', 'is', 'cleared'), ('tracking', 'is', 'cleared'), ('telemetry', 'are', 'cleared'), ('analytics', 'are', 'cleared'),
               ('tracking', 'are', 'cleared'), ('ads', 'deprecated'), ('ad', 'deprecated'), ('telemetry', 'deprecated'),
               ('analytics', 'deprecated'), ('tracking', 'deprecated'), ('ads', 'are', 'deprecated'), ('ads', 'is', 'deprecated'),
               ('ad', 'is', 'deprecated'), ('telemetry', 'is', 'deprecated'), ('analytics', 'is', 'deprecated'), ('tracking', 'is', 'deprecated'),
               ('telemetry', 'are', 'deprecated'), ('analytics', 'are', 'deprecated'), ('tracking', 'are', 'deprecated'), ('ads', 'sunset'),
               ('ad', 'sunset'), ('telemetry', 'sunset'), ('analytics', 'sunset'), ('tracking', 'sunset'),
               ('ads', 'are', 'sunset'), ('ads', 'is', 'sunset'), ('ad', 'is', 'sunset'), ('telemetry', 'is', 'sunset'),
               ('analytics', 'is', 'sunset'), ('tracking', 'is', 'sunset'), ('telemetry', 'are', 'sunset'), ('analytics', 'are', 'sunset'),
               ('tracking', 'are', 'sunset'), ('ads', 'retired'), ('ad', 'retired'), ('telemetry', 'retired'),
               ('analytics', 'retired'), ('tracking', 'retired'), ('ads', 'are', 'retired'), ('ads', 'is', 'retired'),
               ('ad', 'is', 'retired'), ('telemetry', 'is', 'retired'), ('analytics', 'is', 'retired'), ('tracking', 'is', 'retired'),
               ('telemetry', 'are', 'retired'), ('analytics', 'are', 'retired'), ('tracking', 'are', 'retired'), ('ads', 'archived'),
               ('ad', 'archived'), ('telemetry', 'archived'), ('analytics', 'archived'), ('tracking', 'archived'),
               ('ads', 'are', 'archived'), ('ads', 'is', 'archived'), ('ad', 'is', 'archived'), ('telemetry', 'is', 'archived'),
               ('analytics', 'is', 'archived'), ('tracking', 'is', 'archived'), ('telemetry', 'are', 'archived'), ('analytics', 'are', 'archived'),
               ('tracking', 'are', 'archived'), ('ads', 'gone'), ('ad', 'gone'), ('telemetry', 'gone'),
               ('analytics', 'gone'), ('tracking', 'gone'), ('ads', 'are', 'gone'), ('ads', 'is', 'gone'),
               ('ad', 'is', 'gone'), ('telemetry', 'is', 'gone'), ('analytics', 'is', 'gone'), ('tracking', 'is', 'gone'),
               ('telemetry', 'are', 'gone'), ('analytics', 'are', 'gone'), ('tracking', 'are', 'gone'), ('ads', 'erased'),
               ('ad', 'erased'), ('telemetry', 'erased'), ('analytics', 'erased'), ('tracking', 'erased'),
               ('ads', 'are', 'erased'), ('ads', 'is', 'erased'), ('ad', 'is', 'erased'), ('telemetry', 'is', 'erased'),
               ('analytics', 'is', 'erased'), ('tracking', 'is', 'erased'), ('telemetry', 'are', 'erased'), ('analytics', 'are', 'erased'),
               ('tracking', 'are', 'erased'), ('ads', 'wiped'), ('ad', 'wiped'), ('telemetry', 'wiped'),
               ('analytics', 'wiped'), ('tracking', 'wiped'), ('ads', 'are', 'wiped'), ('ads', 'is', 'wiped'),
               ('ad', 'is', 'wiped'), ('telemetry', 'is', 'wiped'), ('analytics', 'is', 'wiped'), ('tracking', 'is', 'wiped'),
               ('telemetry', 'are', 'wiped'), ('analytics', 'are', 'wiped'), ('tracking', 'are', 'wiped'), ('ads', 'purged'),
               ('ad', 'purged'), ('telemetry', 'purged'), ('analytics', 'purged'), ('tracking', 'purged'),
               ('ads', 'are', 'purged'), ('ads', 'is', 'purged'), ('ad', 'is', 'purged'), ('telemetry', 'is', 'purged'),
               ('analytics', 'is', 'purged'), ('tracking', 'is', 'purged'), ('telemetry', 'are', 'purged'), ('analytics', 'are', 'purged'),
               ('tracking', 'are', 'purged'), ('ads', 'obsolete'), ('ad', 'obsolete'), ('telemetry', 'obsolete'),
               ('analytics', 'obsolete'), ('tracking', 'obsolete'), ('ads', 'are', 'obsolete'), ('ads', 'is', 'obsolete'),
               ('ad', 'is', 'obsolete'), ('telemetry', 'is', 'obsolete'), ('analytics', 'is', 'obsolete'), ('tracking', 'is', 'obsolete'),
               ('telemetry', 'are', 'obsolete'), ('analytics', 'are', 'obsolete'), ('tracking', 'are', 'obsolete'), ('ad', 'hidden'),
               ('telemetry', 'hidden'), ('analytics', 'hidden'), ('tracking', 'hidden'), ('ads', 'are', 'hidden'),
               ('ads', 'is', 'hidden'), ('ad', 'is', 'hidden'), ('telemetry', 'is', 'hidden'), ('analytics', 'is', 'hidden'),
               ('tracking', 'is', 'hidden'), ('telemetry', 'are', 'hidden'), ('analytics', 'are', 'hidden'), ('tracking', 'are', 'hidden'),
               ('ads', 'dormant'), ('ad', 'dormant'), ('telemetry', 'dormant'), ('analytics', 'dormant'),
               ('tracking', 'dormant'), ('ads', 'are', 'dormant'), ('ads', 'is', 'dormant'), ('ad', 'is', 'dormant'),
               ('telemetry', 'is', 'dormant'), ('analytics', 'is', 'dormant'), ('tracking', 'is', 'dormant'), ('telemetry', 'are', 'dormant'),
               ('analytics', 'are', 'dormant'), ('tracking', 'are', 'dormant'), ('ads', 'banned'), ('ad', 'banned'),
               ('telemetry', 'banned'), ('analytics', 'banned'), ('tracking', 'banned'), ('ads', 'are', 'banned'),
               ('ads', 'is', 'banned'), ('ad', 'is', 'banned'), ('telemetry', 'is', 'banned'), ('analytics', 'is', 'banned'),
               ('tracking', 'is', 'banned'), ('telemetry', 'are', 'banned'), ('analytics', 'are', 'banned'), ('tracking', 'are', 'banned'),
               ('ads', 'forbidden'), ('ad', 'forbidden'), ('telemetry', 'forbidden'), ('analytics', 'forbidden'),
               ('tracking', 'forbidden'), ('ads', 'are', 'forbidden'), ('ads', 'is', 'forbidden'), ('ad', 'is', 'forbidden'),
               ('telemetry', 'is', 'forbidden'), ('analytics', 'is', 'forbidden'), ('tracking', 'is', 'forbidden'), ('telemetry', 'are', 'forbidden'),
               ('analytics', 'are', 'forbidden'), ('tracking', 'are', 'forbidden'), ('ads', 'prohibited'), ('ad', 'prohibited'),
               ('telemetry', 'prohibited'), ('analytics', 'prohibited'), ('tracking', 'prohibited'), ('ads', 'are', 'prohibited'),
               ('ads', 'is', 'prohibited'), ('ad', 'is', 'prohibited'), ('telemetry', 'is', 'prohibited'), ('analytics', 'is', 'prohibited'),
               ('tracking', 'is', 'prohibited'), ('telemetry', 'are', 'prohibited'), ('analytics', 'are', 'prohibited'), ('tracking', 'are', 'prohibited'),
               ('ads', 'disallowed'), ('ad', 'disallowed'), ('telemetry', 'disallowed'), ('analytics', 'disallowed'),
               ('tracking', 'disallowed'), ('ads', 'are', 'disallowed'), ('ads', 'is', 'disallowed'), ('ad', 'is', 'disallowed'),
               ('telemetry', 'is', 'disallowed'), ('analytics', 'is', 'disallowed'), ('tracking', 'is', 'disallowed'), ('telemetry', 'are', 'disallowed'),
               ('analytics', 'are', 'disallowed'), ('tracking', 'are', 'disallowed'), ('ads', 'dead'), ('ad', 'dead'),
               ('telemetry', 'dead'), ('analytics', 'dead'), ('tracking', 'dead'), ('ads', 'are', 'dead'),
               ('ads', 'is', 'dead'), ('ad', 'is', 'dead'), ('telemetry', 'is', 'dead'), ('analytics', 'is', 'dead'),
               ('tracking', 'is', 'dead'), ('telemetry', 'are', 'dead'), ('analytics', 'are', 'dead'), ('tracking', 'are', 'dead'),
               ('ads', 'broken'), ('ad', 'broken'), ('telemetry', 'broken'), ('analytics', 'broken'),
               ('tracking', 'broken'), ('ads', 'are', 'broken'), ('ads', 'is', 'broken'), ('ad', 'is', 'broken'),
               ('telemetry', 'is', 'broken'), ('analytics', 'is', 'broken'), ('tracking', 'is', 'broken'), ('telemetry', 'are', 'broken'),
               ('analytics', 'are', 'broken'), ('tracking', 'are', 'broken'), ('ads', 'closed'), ('ad', 'closed'),
               ('telemetry', 'closed'), ('analytics', 'closed'), ('tracking', 'closed'), ('ads', 'are', 'closed'),
               ('ads', 'is', 'closed'), ('ad', 'is', 'closed'), ('telemetry', 'is', 'closed'), ('analytics', 'is', 'closed'),
               ('tracking', 'is', 'closed'), ('telemetry', 'are', 'closed'), ('analytics', 'are', 'closed'), ('tracking', 'are', 'closed'),
               ('ads', 'disconnected'), ('ad', 'disconnected'), ('telemetry', 'disconnected'), ('analytics', 'disconnected'),
               ('tracking', 'disconnected'), ('ads', 'are', 'disconnected'), ('ads', 'is', 'disconnected'), ('ad', 'is', 'disconnected'),
               ('telemetry', 'is', 'disconnected'), ('analytics', 'is', 'disconnected'), ('tracking', 'is', 'disconnected'), ('telemetry', 'are', 'disconnected'),
               ('analytics', 'are', 'disconnected'), ('tracking', 'are', 'disconnected'), ('ads', 'unreachable'), ('ad', 'unreachable'),
               ('telemetry', 'unreachable'), ('analytics', 'unreachable'), ('tracking', 'unreachable'), ('ads', 'are', 'unreachable'),
               ('ads', 'is', 'unreachable'), ('ad', 'is', 'unreachable'), ('telemetry', 'is', 'unreachable'), ('analytics', 'is', 'unreachable'),
               ('tracking', 'is', 'unreachable'), ('telemetry', 'are', 'unreachable'), ('analytics', 'are', 'unreachable'), ('tracking', 'are', 'unreachable'),
               ('ads', 'idle'), ('ad', 'idle'), ('telemetry', 'idle'), ('analytics', 'idle'),
               ('tracking', 'idle'), ('ads', 'are', 'idle'), ('ads', 'is', 'idle'), ('ad', 'is', 'idle'),
               ('telemetry', 'is', 'idle'), ('analytics', 'is', 'idle'), ('tracking', 'is', 'idle'), ('telemetry', 'are', 'idle'),
               ('analytics', 'are', 'idle'), ('tracking', 'are', 'idle'), ('ads', 'asleep'), ('ad', 'asleep'),
               ('telemetry', 'asleep'), ('analytics', 'asleep'), ('tracking', 'asleep'), ('ads', 'are', 'asleep'),
               ('ads', 'is', 'asleep'), ('ad', 'is', 'asleep'), ('telemetry', 'is', 'asleep'), ('analytics', 'is', 'asleep'),
               ('tracking', 'is', 'asleep'), ('telemetry', 'are', 'asleep'), ('analytics', 'are', 'asleep'), ('tracking', 'are', 'asleep'),
               ('ads', 'inert'), ('ad', 'inert'), ('telemetry', 'inert'), ('analytics', 'inert'),
               ('tracking', 'inert'), ('ads', 'are', 'inert'), ('ads', 'is', 'inert'), ('ad', 'is', 'inert'),
               ('telemetry', 'is', 'inert'), ('analytics', 'is', 'inert'), ('tracking', 'is', 'inert'), ('telemetry', 'are', 'inert'),
               ('analytics', 'are', 'inert'), ('tracking', 'are', 'inert'), ('ads', 'defunct'), ('ad', 'defunct'),
               ('telemetry', 'defunct'), ('analytics', 'defunct'), ('tracking', 'defunct'), ('ads', 'are', 'defunct'),
               ('ads', 'is', 'defunct'), ('ad', 'is', 'defunct'), ('telemetry', 'is', 'defunct'), ('analytics', 'is', 'defunct'),
               ('tracking', 'is', 'defunct'), ('telemetry', 'are', 'defunct'), ('analytics', 'are', 'defunct'), ('tracking', 'are', 'defunct'),
               ('ads', 'shut'), ('ad', 'shut'), ('telemetry', 'shut'), ('analytics', 'shut'),
               ('tracking', 'shut'), ('ads', 'are', 'shut'), ('ads', 'is', 'shut'), ('ad', 'is', 'shut'),
               ('telemetry', 'is', 'shut'), ('analytics', 'is', 'shut'), ('tracking', 'is', 'shut'), ('telemetry', 'are', 'shut'),
               ('analytics', 'are', 'shut'), ('tracking', 'are', 'shut'), ('freeze', 'ads'), ('freeze', 'ad'),
               ('inactivate', 'ads'), ('inactivate', 'ad'), ('lock', 'ads'), ('lock', 'ad'),
               ('restrict', 'ads'), ('restrict', 'ad'), ('deny', 'ads'), ('deny', 'ad'),
               ('expire', 'ads'), ('expire', 'ad'), ('revoke', 'ads'), ('revoke', 'ad'),
               ('terminate', 'ads'), ('terminate', 'ad'), ('kill', 'ads'), ('kill', 'ad'),
               ('halt', 'ads'), ('halt', 'ad'), ('delete', 'ads'), ('delete', 'ad'),
               ('remove', 'ad'),
               ("ads", "turned", "off"), ("ad", "turned", "off"),
               ("telemetry", "turned", "off"), ("analytics", "turned", "off"),
               ("tracking", "turned", "off"),
               ("ads", "switched", "off"), ("ad", "switched", "off"),
               ("telemetry", "switched", "off"), ("analytics", "switched", "off"),
               ("tracking", "switched", "off"),
               ("do", "not", "track"), ("no", "tracking"),
               ("skip", "ads"), ("suppress", "ads"), ("block", "ads"),
               ("hide", "ad"), ("ads", "hidden"), ("disable", "ads")]
_LIMIT_HIDES = [("limit", "ad", "tracking"), ("limit", "tracking"),
                ("ad", "tracking", "limited"), ("tracking", "limited"),
                ("limit", "ads"), ("ads", "limited"), ("opt", "out"),
                ("opted", "out"), ("do", "not", "track"),
                ("do", "not", "show"), ("do", "not", "display")]
def _seq_in(toks, seq):
    n = len(seq)
    return any(tuple(toks[i:i + n]) == seq for i in range(len(toks) - n + 1))
def _polarity(name):
    # Mirrors scoring._polarity incl. general negation inversion.
    toks = _tokens(name)
    if toks[:1] == ["has"] and not ({"show", "load", "display"} & set(toks)):
        if _seq_in(toks, ("has", "banner")) or (
                _seq_in(toks, ("has", "ad"))
                and set(toks) & {"type", "banner", "format", "unit", "size"}):
            return "unknown"
    if len(toks) >= 2 and toks[0] in ("can", "should") \
            and toks[1] in ("show", "display") \
            and not ({"ad", "ads", "interstitial", "banner", "rewarded",
                      "video", "splash"} & set(toks)):
        return "unknown"
    toks = [_norm_state_token(t) for t in toks]
    neg = {"not", "cannot", "never", "no", "non"}
    def occurrences(patterns):
        for pat in patterns:
            n = len(pat)
            for i in range(len(toks) - n + 1):
                if tuple(toks[i:i + n]) == pat:
                    yield i, pat, i + n
            if pat and pat[0] in ("is", "can", "should", "has"):
                for i in range(len(toks) - n):
                    if toks[i] == pat[0] and toks[i + 1] in neg \
                            and tuple(toks[i + 2:i + n + 1]) == pat[1:]:
                        yield i, pat, i + n + 1
    def negated(i, pat):
        count = 0
        j = i - 1
        while j >= 0 and toks[j] in neg:
            count += 1; j -= 1
        if pat and pat[0] in ("is", "can", "should", "has") \
                and i + 1 < len(toks) and toks[i + 1] in neg:
            count += 1
        return count % 2 == 1
    def vote(base, i, pat, end):
        # Trailing state negator negates the whole proposition:
        # hideAdsDisabled / hideAdsOff / hideAdsInactive /
        # hideAdsTurnedOff -> return-false, shouldTrackDisabled /
        # showAdsOff -> return-true. Such votes carry the longer
        # span and win over overlapping unmodified patterns
        # (ads off inside hideAdsOff). Mirrored in all three
        # polarity implementations; keep in sync.
        v = base
        if negated(i, pat):
            v = "return-false" if v == "return-true" else "return-true"
        # The negator may be separated from the proposition by
        # grammar tokens only: hideAdsIsDisabled, hideAdsHasBeenOff,
        # hideAdsFeatureIsCurrentlyInactive, hideAdsIsTurnedOff.
        # A later negator after unrecognized intervening tokens
        # (isHideAdsButtonInTheSettingsPageIsDisabled) may modify
        # something else, so that vote is ambiguous, never
        # confident. Scan all remaining tokens: no distance cap.
        grammar = {"is", "are", "was", "were", "has", "have", "had",
                   "been", "be", "now", "currently", "feature",
                   "setting", "option", "state", "mode", "turned",
                   "switched"}
        state_negators = {"disabled", "off", "inactive",
                          "deactivated", "paused", "suspended",
                          "stopped", "blocked", "suppressed",
                          "muted", "down",
                          "frozen", "unavailable", "offline", "halted", "inactivated", "locked",
                          "restricted", "denied", "expired", "revoked", "terminated", "killed",
                          "removed", "deleted", "cleared", "deprecated",
                          "sunset", "retired", "archived", "gone",
                          "erased", "wiped", "purged", "obsolete",
                          "hidden", "dormant", "banned", "forbidden",
                          "prohibited", "disallowed", "dead", "broken",
                          "closed", "disconnected", "unreachable", "idle",
                          "asleep", "inert", "defunct", "shut"}
        disable_family = {"disable", "disables", "disabling",
                          "deactivate", "deactivates",
                          "deactivating", "pause", "pauses",
                          "pausing", "suspend", "suspends",
                          "suspending", "stop", "stops",
                          "stopping", "block", "blocks",
                          "blocking", "suppress", "suppresses",
                          "suppressing", "mute", "mutes",
                          "muting",
                          "freeze", "freezes", "freezing", "inactivate",
                          "inactivates", "inactivating", "lock", "locks",
                          "locking", "restrict", "restricts",
                          "restricting", "deny", "denies", "denying",
                          "expire", "expires", "expiring", "revoke",
                          "revokes", "revoking", "terminate", "terminates",
                          "terminating", "kill", "kills", "killing",
                          "halt", "halts", "halting", "delete", "deletes",
                          "deleting", "remove", "removes", "removing",
                          "hide", "hides", "hiding", "show", "shows",
                          "showing", "display", "displays", "displaying"} | state_negators
        ui_nouns = {"button", "toggle", "icon", "view", "label",
                    "text", "switch", "checkbox", "slider", "radio",
                    "tab", "menu", "dialog", "screen", "image",
                    "row", "card", "chip", "dropdown", "picker",
                    "spinner", "seekbar", "progressbar", "toolbar",
                    "drawer", "popup", "toast", "snackbar",
                    "radiobutton", "edittext", "textview",
                    "imageview", "listview", "gridview", "webview",
                    "scrollview", "layout", "container", "panel",
                    "header", "footer", "sidebar", "navbar",
                    "appbar", "tabbar", "segment", "stepper",
                    "carousel", "gallery", "thumbnail", "avatar",
                    "badge", "tooltip", "popover", "sheet", "modal",
                    "overlay", "widget", "control", "field", "input",
                    "form", "page", "section", "item", "cell",
                    "tile", "box", "area", "zone", "bar",
                    "strip", "ribbon", "fab", "link",
                    "navigation", "scaffold", "surface", "btn",
                    "cta", "nav", "img", "txt", "lbl",
                    "iv", "tv", "rv", "sv", "pb", "cb", "rb", "et",
                    "bg", "hdr", "dlg"}
        def is_ui_noun(t):
            # Digit/plural subject forms own the negator too:
            # button2/buttons/checkboxes/tabs.
            variants = {t}
            frontier = [t]
            while frontier:
                cur = frontier.pop()
                stripped = re.sub(r"[0-9]+$", "", cur)
                cands = {stripped,
                         re.split(r"[0-9]", cur, maxsplit=1)[0]}
                if stripped.endswith("es"):
                    cands.add(stripped[:-2])
                if stripped.endswith("s"):
                    cands.add(stripped[:-1])
                for cand in cands:
                    if cand and cand not in variants:
                        variants.add(cand)
                        frontier.append(cand)
            return bool(variants & ui_nouns)
        kind = "normal"
        # A disable/state word before the proposition negates it
        # too (isDisabledHideAds, shouldDisableShowAds,
        # isOffHideAds, isInactiveHideAds); the safe reading is
        # ambiguous. The disable inside the disable-ads pattern
        # itself is at/after i, so isDisableAds stays return-true.
        before = [t for t in toks[:i] if t in disable_family]
        # disableAdsDisabled / disableAdsOff: the ads-state vote's
        # preceding disable belongs to the disable-ads
        # proposition, whose modified vote (return-false) wins;
        # not ambiguous.
        subject_state = (
            pat[0] in ("ads", "ad", "telemetry", "analytics",
                       "tracking")
            and pat[-1] in state_negators
            and (len(pat) == 2
                 or (len(pat) == 3 and pat[1] in ("is", "are",
                                                     "turned",
                                                     "switched"))))
        verb_proposition = before and len(before) == 1 \
            and toks[i - 1] == before[0] and subject_state and (
                before[0] in ("show", "display")
                or (pat[0] in ("ads", "ad") and before[0] in (
                    "disable", "block", "suppress", "freeze",
                    "inactivate", "lock", "restrict", "deny",
                    "expire", "revoke", "terminate", "kill",
                    "halt", "delete", "remove", "hide")))
        if before and not verb_proposition:
            kind = "ambiguous"
        for j in range(end, len(toks)):
            if toks[j] in disable_family:
                if kind != "ambiguous":
                    kind = ("modified"
                            if toks[j] in state_negators and all(
                                t in grammar for t in toks[end:j])
                            else "ambiguous")
                    if kind == "modified":
                        # Active voice: hideAdsDisabledTracking /
                        # hideAdsHasDisabledTracking mean hide-ads
                        # disabled tracking, not that hide-ads is
                        # disabled. A negator immediately followed
                        # by an object token is ambiguous;
                        # by/for/in/when-style conditions
                        # (hasBeenDisabledByAdmin,
                        # isDisabledForPremiumUsers,
                        # isOffInSettings) stay modified.
                        if j + 1 < len(toks) and toks[j + 1] not in (
                                "by", "for", "in", "on", "at", "when",
                                "during", "until", "unless", "if",
                                "after", "before", "via", "per",
                                "while", "once", "since", "from"):
                            kind = "ambiguous"
                        # has/have/had + negator without been is
                        # active voice even with no object
                        # (hideAdsHasDisabled); hasBeenDisabled
                        # is passive and stays modified. Turned/
                        # switched off is intransitive:
                        # hideAdsHasTurnedOff stays modified.
                        elif {"has", "have", "had"} & set(toks[end:j]) \
                                and "been" not in toks[end:j] \
                                and not (toks[j] == "off" and (
                                    "turned" in toks[end:j]
                                    or "switched" in toks[end:j])):
                            kind = "ambiguous"
                break
        # A UI subject before the proposition may own the trailing
        # negator (isButtonHideAdsDisabled, isSwitchHideAdsOff),
        # unlike qualifier prefixes (isPremiumHideAdsDisabled
        # stays modified). The negator may also be inside the
        # pattern (isButtonAdsDisabled, isCheckboxAdsOff).
        if kind != "ambiguous" and any(is_ui_noun(t) for t in toks[:i]) \
                and (kind == "modified"
                     or any(t in state_negators for t in pat)):
            kind = "ambiguous"
        if kind == "modified":
            v = "return-false" if v == "return-true" else "return-true"
        return v, kind
    limit_votes, limit_modified, limit_ambiguous = set(), set(), False
    for i, pat, end in occurrences(_LIMIT_HIDES):
        v, kind = vote("return-true", i, pat, end)
        if kind == "ambiguous":
            limit_ambiguous = True
        elif kind == "modified":
            limit_modified.add(v)
        else:
            limit_votes.add(v)
    if limit_ambiguous:
        return "unknown"
    if limit_modified or limit_votes:
        chosen = limit_modified or limit_votes
        return chosen.pop() if len(chosen) == 1 else "unknown"
    votes, modified_votes, ambiguous = set(), set(), False
    for patterns, base in ((_TRUE_HIDES, "return-true"),
                           (_FALSE_HIDES, "return-false")):
        for i, pat, end in occurrences(patterns):
            v, kind = vote(base, i, pat, end)
            if kind == "ambiguous":
                ambiguous = True
            elif kind == "modified":
                modified_votes.add(v)
            else:
                votes.add(v)
    if ambiguous:
        return "unknown"
    chosen = modified_votes or votes
    if len(chosen) == 1:
        return chosen.pop()
    return "unknown"

def _action_known(m, kh):
    if kh and kh.get("action") in ("return-void", "return-early",
                                   "return-false", "return-true",
                                   "return-null"):
        return True
    toks = _tokens(m["name"])
    if m["return"] == "V":
        return bool(toks and toks[0] in ACTION_TOKENS)
    if m["return"] == "Z":
        return _polarity(m["name"]) != "unknown"
    return False
def _ascii_norm(s):
    return re.sub(r"[^A-Za-z0-9]", "", s or "").lower()
_CATEGORY_TOKEN_DROP = {"ad", "track", "id", "event", "session", "usage",
                        "crash", "report", "install", "referrer",
                        "advertising", "in", "app", "open", "video",
                        "splash", "google", "facebook", "amazon", "yandex",
                        "digital", "turbine", "unity", "play", "core",
                        "flexible", "immediate", "forced", "force", "check",
                        "flow", "with", "manager", "get", "request"}
def _category_class_tokens(profile):
    toks = set()
    if isinstance(profile.get("id"), str):
        toks.update(_tokens(profile["id"]))
    for kw in profile.get("keywords", []) or []:
        if isinstance(kw, str):
            toks.update(_tokens(kw))
    return toks - _CATEGORY_TOKEN_DROP

def _location_hits(meta):
    """Same shape as the Rust core: four kind lists, always present."""
    src = meta.get("location_hits") if isinstance(meta, dict) else None
    if not isinstance(src, dict):
        src = {}
    return {k: list(src[k]) if isinstance(src.get(k), list) else []
            for k in ("manifest", "resources", "assets", "native")}

def scan_extract(extract_dir, profile, meta, rejected_cap=500, progress=None):
    extract_dir = Path(extract_dir)
    profile = normalize_profile(profile)
    matcher = Matcher(profile["keywords"], profile["excludes"])
    sdk_prefixes = profile["sdk_prefixes"]
    known = {}
    for h in profile["known_hooks"]:
        known[(h["class"], h["name"], h["return"], tuple(h["params"]))] = h
    sinks_spec = profile["sinks"]
    _sdk_cache = {}
    def sdk_of(cls):
        hit = _sdk_cache.get(cls)
        if hit is None:
            hit = ""
            for name, prefix in sdk_prefixes.items():
                if cls.startswith(prefix):
                    hit = name; break
            _sdk_cache[cls] = hit
        return hit
    def is_sink(m):
        if m["name"] in ("<init>", "<clinit>"):
            return False  # norm("<init>")=="init" must not make ctors sinks
        if (m["class"], m["name"], m["return"], tuple(m["params"])) in known:
            return True
        lname = _ascii_norm(m["name"])
        for s in sinks_spec:
            prefix = s.get("class_prefix")
            names = [_ascii_norm(x) for x in s.get("name_in", [])]
            if prefix:
                if m["class"].startswith(prefix) and (not names or lname in names):
                    return True
                continue
            if lname in names:
                # Sink names count only with context: keyword match on the
                # full class+name, an SDK class, or a known hook (above).
                # This is what makes Custom search work with no SDK prefixes.
                if sdk_of(m["class"]) or matcher.match(m["class"] + " " + m["name"]):
                    return True
        if profile.get("network_sinks"):
            c = m["class"]
            if (c.startswith("Ljava/net/") or "okhttp" in c or "retrofit" in c) and \
                    lname in ("connect", "execute", "enqueue", "openconnection"):
                return True
        return False

    dex_files = sorted(extract_dir.glob("*.dex"))
    jadx_file = extract_dir / "jadx_methods.json"
    methods = []
    method_index = {}
    # key -> [access, has_body, strings tuple, callees list, details tuple, local_regs, reg_count, ins_size]
    defined = {}
    supers = {}
    interfaces = {}
    string_pool_counts = defaultdict(int)
    string_methods = defaultdict(set)
    class_count = string_count = 0
    _meta_warnings = meta.get("warnings") if isinstance(meta, dict) else None
    warnings = [w for w in _meta_warnings if isinstance(w, str)] \
        if isinstance(_meta_warnings, list) else []
    def intern(m):
        key = (m["class"], m["name"], m["return"], tuple(m["params"]))
        idx = method_index.get(key)
        if idx is None:
            idx = len(methods); method_index[key] = idx; methods.append(m)
        return idx

    if dex_files:
        for df in dex_files:
            if progress: progress("scan", f"scanning {df.name}")
            try:
                dex = Dex(df.read_bytes())
                dmethods, dstrings = dex.methods(), dex.strings()
                bad_refs = 0
                try:
                    dex.fields()
                except Exception:
                    bad_refs += 1  # malformed field ids ignored, dex kept
                classes = dex.classes()
                prepared = []
                for cname, info in classes.items():
                    for midx, access, code_off in info["defined"]:
                        if code_off:
                            _inv, strs, _f, details, regs, ins = dex.code(code_off)
                        else:
                            strs, details, regs, ins = [], [], 0, 0
                        # Malformed references are ignored with a warning
                        # (Rust parity), not a whole-dex skip.
                        good_details = []
                        for d in details:
                            if d["index"] >= len(dmethods):
                                bad_refs += 1
                            else:
                                good_details.append(d)
                        good_strs = []
                        for si in strs:
                            if si >= len(dstrings):
                                bad_refs += 1
                            else:
                                good_strs.append(si)
                        for fi in _f:
                            if fi >= dex.fids[0]:
                                bad_refs += 1
                        prepared.append((midx, access, bool(code_off),
                                         tuple(dstrings[i] for i in good_strs),
                                         good_details, regs, ins))
                if bad_refs:
                    warnings.append(
                        f"{df.name}: ignored {bad_refs} malformed reference(s)")
            except Exception as e:
                warnings.append(f"{df.name}: skipped malformed dex ({e})")
                continue
            string_count += len(dstrings)
            for s in dstrings: string_pool_counts[s] += 1
            local_ids = [intern(m) for m in dmethods]
            class_count += len(classes)
            for cname, info in classes.items():
                supers.setdefault(cname, info["super"])
                interfaces.setdefault(cname, info.get("interfaces", []))
            for midx, access, has_body, mstrings, details, regs, ins in prepared:
                key = local_ids[midx]
                callees, det, seen_c = [], [], set()
                for d in details:
                    ck = local_ids[d["index"]]
                    if ck not in seen_c:
                        seen_c.add(ck); callees.append(ck)
                    det.append((ck, d["kind"], d["result_used"], d["result_branched"]))
                entry = [access, has_body, mstrings, callees, tuple(det),
                         max(0, regs - ins), regs, ins]
                prev = defined.get(key)
                if prev is None or (entry[1] and not prev[1]):
                    if prev is not None:
                        for s in set(prev[2]): string_methods[s].discard(key)
                    defined[key] = entry
                    for s in set(mstrings): string_methods[s].add(key)
            del dex, dmethods, dstrings, classes, prepared
    elif jadx_file.exists():
        for jm in json.loads(jadx_file.read_text(encoding="utf-8")):
            m = {"class": jm["class"], "name": jm["name"], "return": jm["return"], "params": jm["params"]}
            key = intern(m)
            for s in jm.get("strings", []):
                string_pool_counts[s] += 1; string_methods[s].add(key)
            defined[key] = [1, True, tuple(jm.get("strings", [])), [], (), 0, 0, 0]
        class_count = len({m["class"] for m in methods})
        string_count = len(string_pool_counts)
        warnings.append("jadx input: register safety unknown (local_registers=0); "
                        "exported flip guards for jadx candidates are skipped as unsafe-register")

    n = len(methods)
    callees_map = [[] for _ in range(n)]
    callers = [set() for _ in range(n)]
    for key, info in defined.items():
        callees_map[key] = list(info[3])
        for c in info[3]: callers[c].add(key)
    # Ancestors: superclasses + interfaces (transitive), cached.
    ancestors_cache = {}
    def ancestors(cls):
        if cls in ancestors_cache: return ancestors_cache[cls]
        out, seen, stack = [], set(), []
        if supers.get(cls): stack.append(supers[cls])
        stack += interfaces.get(cls, [])
        while stack:
            cur = stack.pop()
            if cur in seen: continue
            seen.add(cur); out.append(cur)
            if supers.get(cur): stack.append(supers[cur])
            stack += interfaces.get(cur, [])
            if len(out) > 256: break
        ancestors_cache[cls] = out
        return out
    # Virtual/interface dispatch expansion, deterministic cap 32.
    by_sig = defaultdict(list)
    for key in defined:
        m = methods[key]
        by_sig[(m["name"], tuple(m["params"]), m["return"])].append(key)
    for sig in by_sig:
        by_sig[sig].sort(key=lambda k: mid(methods[k]))
    override_cache = {}
    dispatch_truncated = set()
    def _package(cls):
        inner = cls[1:-1] if cls.startswith("L") and cls.endswith(";") else cls
        return inner.rsplit("/", 1)[0] if "/" in inner else ""
    def _override_eligible(o, callee_class):
        access = defined[o][0]
        if access & (0x2 | 0x8):  # private/static cannot override
            return False
        if not access & (0x1 | 0x4) \
                and _package(methods[o]["class"]) != _package(callee_class):
            return False  # package-private across packages
        return True
    def _defined_in(cls, sig):
        for o in by_sig.get(sig, ()):
            if methods[o]["class"] == cls:
                return o
        return None
    resolved_cache = {}
    def resolved_ancestor(callee):
        """Nearest defined implementation in the referenced class's
        hierarchy when the referenced class itself does not define it
        (invoke-virtual Sub.showAd where only Base.showAd exists).
        Superclass chain first, then interface defaults."""
        if callee in resolved_cache:
            return resolved_cache[callee]
        cm = methods[callee]
        sig = (cm["name"], tuple(cm["params"]), cm["return"])
        found = None
        if callee not in defined and cm["name"] not in ("<init>", "<clinit>"):
            chain, seen, cur = [], set(), supers.get(cm["class"])
            while cur and cur not in seen:
                seen.add(cur); chain.append(cur); cur = supers.get(cur)
            for anc in chain:
                o = _defined_in(anc, sig)
                if o is not None and _override_eligible(o, cm["class"]):
                    found = o; break
            if found is None:
                # Interface defaults: interfaces of the class and its
                # superclasses, breadth-first through superinterfaces.
                queue = list(interfaces.get(cm["class"], []))
                for anc in chain:
                    queue += interfaces.get(anc, [])
                seen_i = set()
                while queue and found is None:
                    iface = queue.pop(0)
                    if iface in seen_i:
                        continue
                    seen_i.add(iface)
                    o = _defined_in(iface, sig)
                    if o is not None and _override_eligible(o, cm["class"]):
                        found = o; break
                    queue += interfaces.get(iface, [])
                    if supers.get(iface):
                        queue.append(supers[iface])
        resolved_cache[callee] = found
        return found
    resolved_static_cache = {}
    def resolved_static(callee):
        """invoke-static Sub.showAd where only Base.showAd (static) is
        defined: static methods are inherited through the superclass
        chain only (interface statics are not inherited). The resolved
        target must actually be static and inheritable (not private;
        package-private only within the same package)."""
        if callee in resolved_static_cache:
            return resolved_static_cache[callee]
        cm = methods[callee]
        sig = (cm["name"], tuple(cm["params"]), cm["return"])
        found = None
        if callee not in defined and cm["name"] not in ("<init>", "<clinit>"):
            seen, cur = set(), supers.get(cm["class"])
            while cur and cur not in seen:
                seen.add(cur)
                o = _defined_in(cur, sig)
                if o is not None:
                    access = defined[o][0]
                    if access & 0x8 and not access & 0x2 and (
                            access & (0x1 | 0x4)
                            or _package(cur) == _package(cm["class"])):
                        found = o
                    break  # nearest definition hides ancestors either way
                cur = supers.get(cur)
        resolved_static_cache[callee] = found
        return found
    def overrides_of(callee):
        if callee in override_cache: return override_cache[callee]
        cm = methods[callee]; out = []
        eff = callee if callee in defined else resolved_ancestor(callee)
        callee_access = defined[eff][0] if eff is not None else 0
        # final/private/static methods cannot be overridden: no expansion.
        if cm["name"] not in ("<init>", "<clinit>") and not callee_access & (0x10 | 0x2 | 0x8):
            sig = (cm["name"], tuple(cm["params"]), cm["return"])
            # A package-private callee is only overridden within its
            # defining package; a public same-signature method in a
            # different-package subclass is not an override.
            eff_pkg = None
            if eff is not None and not callee_access & (0x1 | 0x2 | 0x4):
                eff_pkg = _package(methods[eff]["class"])
            matching = [o for o in by_sig.get(sig, ())
                        if o != callee and o != eff
                        and cm["class"] in ancestors(methods[o]["class"])
                        and _override_eligible(o, cm["class"])
                        and (eff_pkg is None
                             or _package(methods[o]["class"]) == eff_pkg)]
            if len(matching) > 32:
                dispatch_truncated.add(callee)
                dispatch_truncated.update(matching[32:])
            out = matching[:32]
        override_cache[callee] = out
        return out
    # Result flags precomputed per callee, propagated to override impls.
    result_used = [False] * n
    result_branched = [False] * n
    for key, info in defined.items():
        seen = set(callees_map[key])
        for callee, kind, used, branched in info[4]:
            targets = [callee]
            extra = []
            if kind in ("virtual", "interface"):
                resolved = resolved_ancestor(callee)
                if resolved is not None:
                    extra.append(resolved)
                extra += overrides_of(callee)
            elif kind == "super":
                resolved = resolved_ancestor(callee)
                if resolved is not None:
                    extra.append(resolved)
            elif kind == "static":
                resolved = resolved_static(callee)
                if resolved is not None:
                    extra.append(resolved)
            for e in extra:
                targets.append(e)
                if e not in seen:
                    seen.add(e); callees_map[key].append(e); callers[e].add(key)
            for t in targets:
                if used: result_used[t] = True
                if branched: result_branched[t] = True
    del by_sig, override_cache
    # Deterministic adjacency order (by method id) so BFS parent chains
    # match the Rust core.
    for key in range(n):
        callees_map[key] = sorted(set(callees_map[key]),
                                  key=lambda i: mid(methods[i]))
    callers = [set() for _ in range(n)]
    for key in range(n):
        for c in callees_map[key]:
            callers[c].add(key)
    # Entry seeding: lifecycle methods of component/manifest classes,
    # <clinit> of component/app classes, explicit meta entries only.
    manifest_classes = set()
    for s in meta.get("manifest_strings", []) or []:
        if isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_$]+(\.[A-Za-z0-9_$]+){2,}", s):
            manifest_classes.add("L" + s.replace(".", "/") + ";")
    meta_entries = set()
    for src in (meta, meta.get("app") or {}):
        if isinstance(src, dict):
            for k in ("entries", "entry_points", "components"):
                for s in _as_str_list(src.get(k)):
                    meta_entries.add(s)
                    if not s.startswith("L") and "." in s and "->" not in s:
                        meta_entries.add("L" + s.replace(".", "/") + ";")
    component_cache = {}
    def is_component(cls):
        if cls in component_cache: return component_cache[cls]
        simple = cls.rstrip(";").split("/")[-1]
        hit = (cls in manifest_classes or cls in meta_entries
               or simple == "MainActivity" or simple.endswith("Application")
               or any(a in ENTRY_SUPERS for a in ancestors(cls))
               or (supers.get(cls) or "") in ENTRY_SUPERS)
        component_cache[cls] = hit
        return hit
    reachable, parent = set(), {}
    entry_distance = {}
    seeds = [key for key in defined
             if mid(methods[key]) in meta_entries
             or (is_component(methods[key]["class"])
                 and (methods[key]["name"] in LIFECYCLE
                      or methods[key]["name"] == "<clinit>"))]
    seeds.sort(key=lambda i: mid(methods[i]))  # BFS order parity with Rust
    dq = deque()
    for key in seeds:
        if key not in reachable:
            reachable.add(key); entry_distance[key] = 0; dq.append(key)
    while dq:
        cur = dq.popleft()
        for c in callees_map[cur]:
            if c not in reachable:
                reachable.add(c); parent[c] = cur
                entry_distance[c] = entry_distance[cur] + 1; dq.append(c)
    sink_keys = {k for k in range(n) if is_sink(methods[k])}
    sink_reach, sink_child = set(sink_keys), {}
    sink_distance = {k: 0 for k in sink_keys}
    dq = deque(sorted(sink_keys, key=lambda i: mid(methods[i])))
    while dq:
        cur = dq.popleft()
        for caller in sorted(callers[cur], key=lambda i: mid(methods[i])):
            if caller not in sink_reach:
                sink_reach.add(caller); sink_child[caller] = cur
                sink_distance[caller] = sink_distance[cur] + 1; dq.append(caller)
    known_keys = {k for k in range(n)
                  if (methods[k]["class"], methods[k]["name"], methods[k]["return"],
                      tuple(methods[k]["params"])) in known}
    calls_known = set()
    for key in defined:
        # Dispatch-expanded callees: wrapper invoking an interface/base
        # whose override is the known hook still counts.
        if any(c in known_keys for c in callees_map[key]):
            calls_known.add(key)
    called_by_known = set()
    for k in known_keys:
        for c in callees_map[k]:
            if c in defined and not sdk_of(methods[c]["class"]):
                called_by_known.add(c)
    def id_str(i): return mid(methods[i])
    def _cap_chain(chain):
        # Same shape as Rust cap_chain: head 6 + "..." + tail 5.
        if len(chain) > 12:
            return chain[:6] + ["..."] + chain[-5:]
        return chain
    def chain_to_entry(key):
        if key not in reachable: return []
        chain, seen = [key], {key}
        while key in parent and parent[key] not in seen:
            key = parent[key]; seen.add(key); chain.append(key)
        return _cap_chain([id_str(i) for i in reversed(chain)])
    def chain_to_sink(key):
        if key not in sink_reach: return []
        chain, seen = [key], {key}
        while key in sink_child and sink_child[key] not in seen:
            key = sink_child[key]; seen.add(key); chain.append(key)
        return _cap_chain([id_str(i) for i in chain])
    _defined_classes = set(supers) if dex_files else \
        {methods[k]["class"] for k in defined}
    sdks_found = sorted({sdk_of(c) for c in _defined_classes if sdk_of(c)})
    # raw_hits = unique matched defined methods + known-hook rows before
    # rejection (same definition as Rust core; includes skipped
    # SDK-internal rows). Set from unique_methods at return.

    # Fingerprint simulation of the exported shape: anchors + definingClass
    # pin (non-obfuscated class) + name pin (len>2) + return/params/access.
    def anchors_for(info):
        if not info: return []
        uniq = {s for s in info[2] if len(s) >= 3}
        return sorted(uniq, key=lambda s: (len(string_methods.get(s, ())), -len(s), s))[:4]
    _fp_by_class = defaultdict(list)
    _fp_by_name_sig = defaultdict(list)
    for _k in defined:
        _fp_by_class[methods[_k]["class"]].append(_k)
        _fp_by_name_sig[(methods[_k]["name"], methods[_k]["return"],
                         tuple(methods[_k]["params"]))].append(_k)
    shape_index = defaultdict(list)
    for _k in defined:
        shape_index[(methods[_k]["return"], tuple(methods[_k]["params"]))].append(_k)
    def fingerprint_matches(key, m, anchors, access):
        pin_class = None if _class_obfuscated(m["class"]) else m["class"]
        pin_name = None if _name_obfuscated(m["name"]) else m["name"]
        flag_bits = (0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100
                     | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000
                     | 0x10000 | 0x20000)  # full exported flag set
        want_flags = access & flag_bits
        if pin_class and pin_name:
            return 1  # exact class+name+signature is unique in the defined map
        if anchors:
            pool = set.intersection(*[string_methods.get(s, set()) for s in anchors])
        elif pin_class:
            pool = _fp_by_class.get(pin_class, [])
        elif pin_name:
            pool = _fp_by_name_sig.get((pin_name, m["return"], tuple(m["params"])), [])
        else:
            pool = shape_index.get((m["return"], tuple(m["params"])), ())
        count = 0
        for k in pool:
            om = methods[k]
            if om["return"] != m["return"] or om["params"] != m["params"]:
                continue
            if pin_class and om["class"] != pin_class: continue
            if pin_name and om["name"] != pin_name: continue
            # Exported accessFlags match exactly, not as a subset --
            # except zero/unlisted-only flags: export omits accessFlags
            # entirely then, so simulation is flag-unconstrained.
            # Count caps at 2: 2 means "2+".
            if want_flags and (defined[k][0] & flag_bits) != want_flags: continue
            count += 1
            if count >= 2:
                return 2
        return count

    candidates, rejected = [], []
    matched_reachable = matched_sink = 0
    rejected_by_reason = defaultdict(int)
    skipped_sdk_internal = 0
    unique_methods = 0
    for key in range(n):
        m = methods[key]
        info = defined.get(key)
        kh = known.get((m["class"], m["name"], m["return"], tuple(m["params"])))
        sdk_profile = sdk_of(m["class"])
        # Known-hook sdk label wins (Rust parity); sdk_profile is the
        # category SDK used for gate context / internal collapse.
        sdk = (kh.get("sdk") if kh and kh.get("sdk") else sdk_profile)
        _simple = _simple_class_name(m["class"])
        name_hit = matcher.match(_simple + " " + m["name"])
        class_only_hit = matcher.match(m["class"])
        full_hit = matcher.match(m["class"] + " " + m["name"])
        class_hit = class_only_hit or (full_hit and not name_hit)
        if info is None and not kh:
            continue  # defined-only matching except known hooks (Rust parity)
        mstrings = info[2] if info else ()
        kw_strings = [s for s in dict.fromkeys(mstrings[:200]) if matcher.match(s)]
        action_named = bool(_tokens(m["name"])[:1] and _tokens(m["name"])[0] in ACTION_TOKENS)
        sdk_action = bool(sdk_profile and action_named)
        # Category-specific gate context only: keyword in class or
        # strings, SDK of this profile, known hook, or calls-known.
        # Name token alone (isPlayingAd / isTrackSupported) never counts.
        category_class_hit = bool(set(_tokens(m["class"]))
                                  & _category_class_tokens(profile))
        boolean_gate = bool(_gate_shape(m["name"]) and m["return"] == "Z"
                            and result_branched[key]
                            and (class_only_hit or category_class_hit
                                 or kw_strings or sdk_profile
                                 or kh or key in calls_known))
        if not (kh or name_hit or class_hit or kw_strings or sdk_action or boolean_gate
                or key in calls_known or key in called_by_known):
            continue
        unique_methods += 1
        if key in reachable or not dex_files: matched_reachable += 1
        if key in sink_reach: matched_sink += 1
        evidence, reject = [], []
        if kh: evidence.append("KNOWN_HOOK")
        if sdk: evidence.append("KNOWN_SDK")
        if sdk_action: evidence.append("SDK_ACTION")
        if name_hit: evidence.append("KEYWORD_NAME")
        if class_hit or (boolean_gate and category_class_hit):
            evidence.append("KEYWORD_CLASS")
        if kw_strings: evidence.append("KEYWORD_STRING")
        if key in calls_known and not kh: evidence.append("CALLS_KNOWN_HOOK")
        if key in called_by_known and not kh: evidence.append("CALLED_BY_KNOWN_HOOK")
        if boolean_gate: evidence.append("BOOLEAN_GATE")
        if key in dispatch_truncated: evidence.append("DISPATCH_TRUNCATED")
        caller_list = sorted(callers[key], key=lambda i: id_str(i))
        # Collapse SDK-internal flood: counted in funnel/reasons, no row.
        if sdk_profile and not kh and not any(
                not sdk_of(methods[c]["class"]) for c in caller_list):
            skipped_sdk_internal += 1
            rejected_by_reason["SDK_INTERNAL"] += 1
            continue
        reach = key in reachable or not dex_files
        sinkr = key in sink_reach
        if reach: evidence.append("REACHABLE")
        if sinkr: evidence.append("SINK_PATH")
        if key in sink_keys: evidence.append("IS_SINK")
        boundary = bool(sdk) and any(not sdk_of(methods[c]["class"]) for c in caller_list)
        if boundary: evidence.append("BOUNDARY")
        if action_named: evidence.append("ACTION_NAME")
        has_body = bool(info and info[1])
        access = info[0] if info else 0
        r_used, r_branched = result_used[key], result_branched[key]
        if r_branched: evidence.append("CALLERS_BRANCH")
        result_ignored = m["return"] != "V" and bool(caller_list) and not r_used and not r_branched
        callback = any(any(w in p.lower() for w in CALLBACK_WORDS) for p in m["params"])
        if callback: evidence.append("CALLBACK_PARAM")
        anchors = anchors_for(info)
        unique_anchor = any(len(string_methods.get(s, ())) == 1 for s in anchors)
        if unique_anchor:
            evidence.append("UNIQUE_ANCHOR")
        fp = fingerprint_matches(key, m, anchors, access) if info else 1
        if fp == 1: evidence.append("FINGERPRINT_UNIQUE")
        proof = "maybe"
        _proof_rank = {"maybe": 0, "weak": 1, "dex-proven": 2, "proven-reject": 3}
        def _set_proof(p):
            nonlocal proof
            if _proof_rank.get(p, 0) > _proof_rank.get(proof, 0):
                proof = p
        if m["name"] in ("<init>", "<clinit>"):
            reject.append("CONSTRUCTOR"); _set_proof("proven-reject")
        if info is None:
            reject.append("NOT_DEFINED"); _set_proof("proven-reject")
        elif not has_body:
            reject.append("NO_BODY"); _set_proof("proven-reject")
        if access & 0x0400:
            reject.append("ABSTRACT"); _set_proof("proven-reject")
        if access & 0x0100:
            reject.append("NATIVE"); _set_proof("proven-reject")
        if info is not None and fp != 1:
            reject.append("AMBIGUOUS_FINGERPRINT"); _set_proof("proven-reject")
        if sdk_profile and not kh and not boundary:
            reject.append("SDK_INTERNAL"); _set_proof("dex-proven")
        if dex_files and not reach and not kh:
            reject.append("UNREACHABLE"); _set_proof("dex-proven")
        if dex_files and not sinkr and not kh and not boolean_gate \
                and key not in calls_known:
            reject.append("NO_SINK_PATH"); _set_proof("dex-proven")
        if kw_strings and not name_hit and not class_hit and not sinkr and not kh and not sdk_profile \
                and not boolean_gate and key not in calls_known:
            reject.append("UI_TEXT_ONLY"); evidence.append("UI_TEXT_ONLY")
            _set_proof("weak")
        if result_ignored and m["return"] == "Z" and not kh:
            reject.append("RESULT_IGNORED")
            _set_proof("weak")
        cand = {
            "id": id_str(key), "class": m["class"], "name": m["name"], "return": m["return"],
            "params": m["params"], "access_flags": access, "has_body": has_body,
            "local_registers": info[5] if info else 0,
            "register_count": info[6] if info else 0,
            "ins_size": info[7] if info else 0,
            "known_hook": (f"{kh.get('sdk','')} {_simple}.{m['name']}".strip() if kh else ""),
            "known_hook_action": kh.get("action", "") if kh else "",
            "sdk": sdk, "reachable": reach, "sink_reachable": sinkr,
            "entry_distance": entry_distance.get(key),
            "sink_distance": sink_distance.get(key),
            "callers": [id_str(i) for i in caller_list[:20]],
            "callees": sorted(id_str(i) for i in callees_map[key])[:20],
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
            for r in dict.fromkeys(reject): rejected_by_reason[r] += 1
            rejected.append(cand)
        else:
            # Proof incorporates action/listener/distance, not just
            # reachability: likely needs a known action, no listener,
            # sink within 8 hops; strong additionally needs a known
            # hook or a close SDK-action boundary with unique anchor.
            _dist = sink_distance.get(key)
            _listener = bool(re.match(r"on[A-Z]", m["name"]))
            _likely = bool(reach and sinkr and fp == 1 and not _listener
                           and _action_known(m, kh)
                           and _dist is not None and _dist <= 8)
            _strong = bool(_likely and not callback and (
                kh or (sdk_profile and sdk_action and boundary
                       and unique_anchor and _dist <= 3)))
            cand["proof"] = ("strong" if _strong
                             else "likely" if _likely
                             else "maybe" if reach or sinkr else "weak")
            candidates.append(cand)
        if kh and not reach:
            cand["evidence"].append("UNREACHABLE_KNOWN_HOOK")
        cand["evidence"] = sorted(set(cand["evidence"]))
    # App wrappers stay candidates (often the best hook); merged hits from
    # generic one-caller wrappers also credit the terminal candidate.
    cand_by_key = {c["_key"]: c for c in candidates}
    for c in candidates:
        nxt = [x for x in callees_map[c["_key"]] if x in cand_by_key and x != c["_key"]]
        generic = len(c["name"]) <= 2 or c["name"].lower() in (
            "invoke", "run", "call", "get", "set", "a", "b", "c")
        if nxt and not c["known_hook"] and not c["sdk"] and (generic or len(c["callers"]) <= 1) \
                and c["return"] == "V":
            term = cand_by_key[nxt[0]]
            seen = {c["_key"]}
            while True:
                nn = [x for x in callees_map[term["_key"]]
                      if x in cand_by_key and x != term["_key"]]
                if len(nn) != 1 or term["_key"] in seen:
                    break
                seen.add(term["_key"]); term = cand_by_key[nn[0]]
            if term is not c:
                term["merged_hits"] += c["merged_hits"]
    for c in candidates + rejected: c.pop("_key", None)
    # Same candidate order as the Rust core (proof, known hook, merged
    # hits desc, id); rejected are id-sorted in both engines.
    _proof_order = {"strong": 0, "likely": 1, "maybe": 2, "weak": 3}
    candidates.sort(key=lambda c: (_proof_order.get(c["proof"], 4),
                                   not c["known_hook"],
                                   -c["merged_hits"], c["id"]))
    rejected.sort(key=lambda c: c["id"])
    return {
        "schema": 1, "engine": "python-fallback",
        "app": {"package": meta.get("package", ""), "version": meta.get("version", ""),
                "sha256": meta.get("sha256", ""), "dex_count": len(dex_files),
                "class_count": class_count, "method_count": len(defined),
                "string_count": string_count},
        "funnel": {"raw_hits": unique_methods, "unique_methods": unique_methods,
                   "reachable": matched_reachable,
                   "sink_path": matched_sink,
                   "candidates": len(candidates), "rejected": len(rejected) + skipped_sdk_internal},
        "sdks_found": sdks_found, "candidates": candidates,
        "rejected": rejected[:max(0, int(rejected_cap))],
        "rejected_by_reason": dict(sorted(rejected_by_reason.items())),
        "location_hits": _location_hits(meta), "warnings": warnings,
    }

def scan_with_core_or_fallback(extract_dir, profile, meta, root, rejected_cap=500, progress=None):
    """Try Rust core subprocess; fall back to Python on any failure."""
    import os, subprocess, tempfile
    root = Path(root)
    core = root / "core" / ("core.exe" if os.name == "nt" else "core")
    if not core.exists(): core = None
    if core is not None:
        try:
            with tempfile.TemporaryDirectory() as td:
                prof_path = Path(td) / "profile.json"; out_path = Path(td) / "evidence.json"
                prof_path.write_text(json.dumps(profile), encoding="utf-8")
                if progress: progress("scan", "running Rust core")
                proc = subprocess.run([str(core), "--input-dir", str(extract_dir),
                                       "--profile", str(prof_path), "--output", str(out_path),
                                       "--rejected-cap", str(int(rejected_cap))],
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
