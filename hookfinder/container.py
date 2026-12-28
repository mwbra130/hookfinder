import hashlib, io, json, re, struct, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

class ContainerError(Exception):
    pass

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def _safe_name(name):
    # zip-slip guard: never trust entry paths
    return Path(name.replace("\\", "/")).name

def _strings_from_bytes(raw, keywords, cap=200):
    hits, seen = [], set()
    kws = [k.lower() for k in keywords if k]
    def consider(s):
        if len(hits) >= cap: return
        low = s.lower()
        if any(k in low for k in kws) and s not in seen:
            seen.add(s); hits.append(s[:300])
    for m in PRINTABLE.finditer(raw):
        consider(m.group().decode("ascii", "replace"))
        if len(hits) >= cap: break
    if len(hits) < cap:
        for m in UTF16.finditer(raw):
            consider(m.group().decode("utf-16le", "replace"))
            if len(hits) >= cap: break
    return hits

def axml_strings(raw):
    """Best-effort binary AndroidManifest string-pool extraction."""
    out = []
    try:
        if len(raw) < 8 or struct.unpack_from("<H", raw, 0)[0] != 0x0003:
            return _strings_from_bytes(raw, [""], 500) if False else []
        pos = 8
        while pos + 8 <= len(raw):
            ctype, hsize, size = struct.unpack_from("<HHI", raw, pos)
            if size < 8: break
            if ctype == 0x0001:  # string pool
                count, _styles, flags, strings_start = struct.unpack_from("<IIII", raw, pos + 8)
                utf8 = bool(flags & 0x100)
                offsets = [struct.unpack_from("<I", raw, pos + hsize + i * 4)[0] for i in range(count)]
                base = pos + strings_start
                for off in offsets:
                    p = base + off
                    try:
                        if utf8:
                            # u8 len (maybe 2 bytes) then u8 byte len
                            for _ in range(2):
                                b = raw[p]; p += 1
                                if b & 0x80: p += 1
                            end = raw.find(b"\x00", p)
                            out.append(raw[p:end].decode("utf-8", "replace"))
                        else:
                            ln = struct.unpack_from("<H", raw, p)[0]; p += 2
                            if ln & 0x8000:
                                ln = ((ln & 0x7FFF) << 16) | struct.unpack_from("<H", raw, p)[0]; p += 2
                            out.append(raw[p:p + ln * 2].decode("utf-16le", "replace"))
                    except Exception:
                        continue
                break
            pos += size
    except Exception:
        return []
    return [s for s in out if s]

def _package_version(manifest_strings, entries_meta):
    pkg = entries_meta.get("package_name") or entries_meta.get("package") or ""
    ver = str(entries_meta.get("version_name") or entries_meta.get("version") or "")
    if not pkg:
        cands = [s for s in manifest_strings
                 if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}", s or "")]
        # package usually appears early and is not a permission/action
        cands = [c for c in cands if not c.startswith(("android.", "com.android.", "androidx."))]
        if cands: pkg = min(cands, key=lambda c: manifest_strings.index(c))
    if not ver:
        for s in manifest_strings:
            if re.fullmatch(r"\d+(\.\d+){1,3}([-.+].*)?", s or ""):
                ver = s; break
    return pkg, ver

def _scan_zip(zf, prefix, keywords, locations, acc, depth=0):
    if depth > 3: return
    for info in zf.infolist():
        name = info.filename
        if info.is_dir(): continue
        acc["entries"].append(prefix + name)
        base = _safe_name(name)
        low = name.lower()
        try:
            if low.endswith(".dex") and ("/" not in name or depth > 0):
                # stream dex to extract dir, dedupe by hash, never hold all in RAM
                import tempfile, os
                h = hashlib.sha256()
                fd, tmp = tempfile.mkstemp(dir=str(acc["extract_dir"]), suffix=".dex.tmp")
                with os.fdopen(fd, "wb") as out, zf.open(info) as src:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        h.update(chunk); out.write(chunk)
                digest = h.hexdigest()
                if digest in acc["dex_hashes"]:
                    os.unlink(tmp)
                else:
                    acc["dex_hashes"].add(digest)
                    out_name = base if re.fullmatch(r"classes\d*\.dex", base) else f"classes{len(acc['dexes'])+1}.dex"
                    target = acc["extract_dir"] / out_name; n = 1
                    while target.exists():
                        target = acc["extract_dir"] / f"classes{len(acc['dexes'])+1}_{n}.dex"; n += 1
                    os.replace(tmp, target)
                    acc["dexes"].append((target.name, None))
            elif low.endswith((".apk",)) and depth < 3:
                import tempfile, os
                fd, tmp = tempfile.mkstemp(dir=str(acc["extract_dir"]), suffix=".apk.tmp")
                with os.fdopen(fd, "wb") as out, zf.open(info) as src:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        out.write(chunk)
                try:
                    with zipfile.ZipFile(tmp) as inner:
                        _scan_zip(inner, prefix + base + "!", keywords, locations, acc, depth + 1)
                finally:
                    try: os.unlink(tmp)
                    except OSError: pass
            elif base == "AndroidManifest.xml":
                raw = zf.read(info)
                strings = axml_strings(raw)
                acc["manifest_strings"] += strings
                if locations.get("manifest"):
                    acc["location_hits"]["manifest"] += [s for s in strings
                        if any(k.lower() in s.lower() for k in keywords)][:200]
            elif base in ("manifest.json",) or low.endswith(".json") and depth == 0 and "manifest" in base:
                try:
                    meta = json.loads(zf.read(info).decode("utf-8", "replace"))
                    if isinstance(meta, dict): acc["container_meta"].update(meta)
                except Exception: pass
            elif locations.get("resources") and (low.startswith("res/") or base == "resources.arsc"):
                if info.file_size <= 64 * 1024 * 1024:
                    acc["location_hits"]["resources"] += _strings_from_bytes(zf.read(info), keywords, 100)
            elif locations.get("assets") and low.startswith("assets/"):
                if info.file_size <= 16 * 1024 * 1024:
                    acc["location_hits"]["assets"] += _strings_from_bytes(zf.read(info), keywords, 100)
            elif locations.get("native") and low.endswith(".so"):
                if info.file_size <= 64 * 1024 * 1024:
                    acc["location_hits"]["native"] += _strings_from_bytes(zf.read(info), keywords, 100)
        except Exception as e:
            acc["warnings"].append(f"entry {name}: {e}")

def _jadx_folder(path, keywords, acc):
    java_files = sorted(Path(path).rglob("*.java"))[:20000]
    if not java_files:
        raise ContainerError("folder has no .java files; not a jadx export")
    methods = []
    method_re = re.compile(r"^\s*(?:public|private|protected|static|final|synchronized|abstract|\s)+"
                           r"([\w<>\[\].]+)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws[^{]+)?\{")
    str_re = re.compile(r'"((?:\\.|[^"\\])*)"')
    pkg_re = re.compile(r"^\s*package\s+([\w.]+);")
    for jf in java_files:
        try: text = jf.read_text(encoding="utf-8", errors="ignore")
        except OSError: continue
        pkg = ""
        m = pkg_re.search(text)
        if m: pkg = m.group(1)
        cls = "L" + (pkg + "." if pkg else "") + jf.stem + ";"
        cls = cls.replace(".", "/")
        cur = None
        for line in text.splitlines():
            mm = method_re.match(line)
            if mm and mm.group(2) not in ("if", "for", "while", "switch", "catch"):
                cur = {"class": cls, "name": mm.group(2), "return": _java_type(mm.group(1)),
                       "params": [_java_type(p.strip().split()[-2] if len(p.strip().split()) >= 2 else p.strip())
                                  for p in mm.group(3).split(",") if p.strip()],
                       "strings": [], "file": str(jf.relative_to(path))}
                methods.append(cur)
            if cur is not None:
                cur["strings"] += [s for s in str_re.findall(line) if len(s) >= 3][:20]
        acc["entries"].append(str(jf.relative_to(path)))
    acc["jadx_methods"] = methods
    acc["warnings"].append("jadx folder input: no dex call graph; reachability is estimated")

def _java_type(t):
    return {"void": "V", "boolean": "Z", "int": "I", "long": "J", "float": "F",
            "double": "D", "byte": "B", "short": "S", "char": "C"}.get(t, "L" + t.replace(".", "/") + ";")

def extract_container(path, profile, cache_root=None, progress=None):
    """Returns (extract_dir, meta). Extract dir contains dex files + meta.json."""
    path = Path(path)
    if not path.exists(): raise ContainerError(f"file not found: {path}")
    keywords = profile.get("keywords", [])
    locations = profile.get("locations", {})
    is_dir = path.is_dir()
    sha = "jadx-" + hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16] if is_dir else sha256_file(path)
    cache_root = Path(cache_root) if cache_root else ROOT / "cache"
    kw_hash = hashlib.sha256(json.dumps([keywords, locations], sort_keys=True).encode()).hexdigest()[:12]
    extract_dir = cache_root / "extract" / f"{sha[:24]}-{kw_hash}"
    meta_path = extract_dir / "meta.json"
    if meta_path.exists():
        return extract_dir, json.loads(meta_path.read_text(encoding="utf-8"))
    extract_dir.mkdir(parents=True, exist_ok=True)
    acc = {"entries": [], "dexes": [], "dex_hashes": set(), "extract_dir": extract_dir,
           "manifest_strings": [],
           "container_meta": {}, "jadx_methods": [], "warnings": [],
           "location_hits": {"manifest": [], "resources": [], "assets": [], "native": []}}
    if progress: progress("unpack", f"unpacking {path.name}")
    if is_dir:
        _jadx_folder(path, keywords, acc)
    else:
        if not zipfile.is_zipfile(path):
            raise ContainerError("not an APK/XAPK/APKM/ZIP file (bad zip signature)")
        try:
            with zipfile.ZipFile(path) as zf:
                _scan_zip(zf, "", keywords, locations, acc)
        except zipfile.BadZipFile as e:
            raise ContainerError(f"corrupt zip container: {e}")
    if not acc["dexes"] and not acc["jadx_methods"]:
        raise ContainerError("no classes*.dex found in container (and not a jadx folder)")
    if acc["jadx_methods"]:
        (extract_dir / "jadx_methods.json").write_text(json.dumps(acc["jadx_methods"]), encoding="utf-8")
    pkg, ver = _package_version(acc["manifest_strings"], acc["container_meta"])
    for k in acc["location_hits"]:
        acc["location_hits"][k] = list(dict.fromkeys(acc["location_hits"][k]))[:200]
    meta = {"package": pkg, "version": ver, "sha256": sha if not is_dir else "",
            "source_name": path.name, "entries": acc["entries"][:5000],
            "manifest_strings": acc["manifest_strings"][:2000],
            "location_hits": acc["location_hits"], "warnings": acc["warnings"],
            "dex_count": len(acc["dexes"]), "jadx": bool(acc["jadx_methods"])}
    meta_path.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    return extract_dir, meta
