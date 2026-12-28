import hashlib, io, json, os, re, shutil, stat as stat_module, struct, tempfile, threading, time, uuid, zipfile
from collections import deque
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

# Zip-bomb / runaway-container caps. Generous enough for huge real apps
# (multi-GB games with split APKs) while still bounding disk/RAM abuse.
MAX_TOTAL_UNCOMPRESSED = 4 * 1024**3      # 4 GiB across all entries/nesting
MAX_ENTRY_COUNT = 200_000                 # entries across all nesting levels
MAX_DEX_BYTES = 512 * 1024**2             # single dex
MAX_NESTED_APK_BYTES = 2 * 1024**3        # single nested split APK
MAX_MANIFEST_BYTES = 32 * 1024**2         # AndroidManifest.xml read
MAX_JSON_BYTES = 16 * 1024**2             # manifest.json read
MAX_JADX_FILES = 20_000
MAX_JADX_FILE_BYTES = 2 * 1024**2
MAX_AXML_STRINGS = 200_000        # string-pool entries per manifest
MAX_MANIFEST_STRINGS = 20_000     # accumulated across nested manifests
MAX_AXML_CHARS = 2_000_000        # cumulative decoded chars per manifest
MAX_LOCATION_HITS = 1_000         # per location kind, capped while accumulating
MAX_ENTRIES = 5_000               # entry names kept, capped while accumulating
MAX_WARNINGS = 1_000              # warnings kept, capped while accumulating
MAX_TEMP_BYTES = 4 * 1024**3      # nested-APK temp files alive at once
MAX_MANIFEST_CHARS = 2_000_000    # cumulative manifest chars across nesting
MAX_MANIFEST_STRING_CHARS = 1_000 # retained manifest strings truncated
MAX_JADX_METHODS = 100_000        # total jadx methods retained
MAX_JADX_STRING_CHARS = 2_000_000 # total jadx string chars retained
MAX_JADX_PARAM_CHARS = 2_000_000  # total jadx param descriptor chars retained
MAX_JADX_STRINGS_PER_METHOD = 100
MAX_JADX_PARAMS_PER_METHOD = 255
MAX_JADX_IDENTITY_CHARS = 16_000_000  # class/file/name/return chars retained
MAX_JADX_IDENTITY_FIELD_CHARS = 1_000  # per class/file/name/return field
MAX_JADX_WALK_VISITED = 200_000   # dirs+entries examined collecting .java
MAX_JADX_HASH_BYTES = 32 * 1024**2  # total bytes read hashing a jadx tree
MAX_DEX_COUNT = 4_096             # unique dex files retained per container
MAX_ENTRY_NAME_CHARS = 300        # entry names retained in meta.json
MAX_WARNING_CHARS = 1_000         # warnings retained in meta.json
MAX_EXTRACT_CACHE_DIRS = 40       # extract dirs kept (LRU)
MAX_EXTRACT_CACHE_BYTES = 2 * 1024**3
EXTRACT_LOCK_STALE_SECONDS = 600  # cross-process extract lock staleness
MAX_PACKAGE_CHARS = 512       # package candidates longer than this are not packages
MAX_PACKAGE_SEGMENTS = 32     # dotted segments considered for package detection
MAX_META_JSON_BYTES = 64 * 1024**2        # cached meta.json read cap
MAX_JADX_METHODS_JSON_BYTES = 64 * 1024**2  # cached jadx_methods.json cap
# Android application IDs are ASCII-only: [A-Za-z][A-Za-z0-9_]* segments.
# A \w tail would admit e.g. com.exämple, which no real package can be.
PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")

class ContainerError(Exception):
    pass

def _rename_aside(path):
    """Move a blocking non-directory/dir at path to a unique sibling.

    Cache/profile/output paths must be directories (or files) for the
    app to run at all; a planted file/FIFO/non-empty dir there used to
    brick startup/save forever. Renaming aside preserves the blocker
    for inspection instead of deleting user data."""
    path = Path(path)
    aside = path.parent / f".{path.name}.blocked-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    os.rename(path, aside)
    return aside

def _ensure_dir(path):
    """mkdir -p that recovers when path or an ancestor is not a dir.

    mkdir(parents=True, exist_ok=True) raises FileExistsError/
    NotADirectoryError forever if e.g. cache/ is a regular file or
    cache/uploads is a FIFO. Each blocking component is renamed
    aside and replaced with a real directory. A symlink to a real
    directory is left alone."""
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
            # Planted dir at a file path, empty or not: rename aside
            # (rmdir only handled empty; replace onto a non-empty dir
            # raised and every later save failed the same way).
            aside = _rename_aside(path)
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        if aside is not None and not os.path.lexists(path):
            try: os.rename(aside, path)
            except OSError: pass
        raise

def _open_regular(path):
    """Open path read-only only if it is a regular file.

    O_NONBLOCK (where available) makes open() on a FIFO return
    immediately instead of blocking until a writer appears; the
    fstat then rejects FIFO/device/socket/directory before any read.
    Checking stat-then-open by path would race a swap to a FIFO
    between the check and the open. Symlinks to regular files are
    followed here; callers that must not follow links lstat first."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        if not stat_module.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")

def _read_regular_capped(path, cap):
    """Whole file as bytes, regular files only, at most cap bytes.
    Cache JSON (meta/evidence/registry/profile/settings) is read
    through this: a planted FIFO must not hang startup/scan and a
    planted multi-hundred-MB cache file must not balloon RAM before
    a hash/parse check rejects it. Legit sizes are bounded by the
    accumulation caps that produced these files."""
    with _open_regular(path) as f:
        if os.fstat(f.fileno()).st_size > cap:
            raise OSError(f"{path} exceeds {cap}-byte read cap")
        raw = f.read(cap + 1)
    if len(raw) > cap:              # grew after fstat
        raise OSError(f"{path} exceeds {cap}-byte read cap")
    return raw

def _account(acc, nbytes, what):
    acc["total_bytes"] = acc.get("total_bytes", 0) + nbytes
    if acc["total_bytes"] > MAX_TOTAL_UNCOMPRESSED:
        raise ContainerError(
            f"container uncompressed size exceeds cap "
            f"({MAX_TOTAL_UNCOMPRESSED // 1024**3} GiB) at {what}; refusing zip-bomb style input")

def _read_capped(zf, info, cap, acc, what):
    if info.file_size > cap:
        raise ContainerError(f"{what} is {info.file_size} bytes, over the {cap}-byte cap")
    # Account actual bytes as read: a lying header must not undercount.
    chunks, total = [], 0
    with zf.open(info) as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            total += len(chunk)
            if total > cap:
                raise ContainerError(f"{what} exceeded the {cap}-byte cap while reading")
            _account(acc, len(chunk), what)
            chunks.append(chunk)
    return b"".join(chunks)

def _stream_capped(zf, info, out_path, cap, acc, what, hash_it=False, account=True):
    if info.file_size > cap:
        raise ContainerError(f"{what} is {info.file_size} bytes, over the {cap}-byte cap")
    h = hashlib.sha256() if hash_it else None
    total = 0
    with open(out_path, "wb") as out, zf.open(info) as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            total += len(chunk)
            if total > cap:
                raise ContainerError(f"{what} exceeded the {cap}-byte cap while extracting")
            if account:
                _account(acc, len(chunk), what)
            if h: h.update(chunk)
            out.write(chunk)
    return h.hexdigest() if h else total

def _sha256_stream(f):
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()

def sha256_file(path):
    with _open_regular(path) as f:
        return _sha256_stream(f)

def _safe_name(name):
    # zip-slip guard: never trust entry paths
    return Path(name.replace("\\", "/")).name

class _KeywordMatcher:
    """Substring matcher for location hits, compiled once per extract.

    Aho-Corasick: build is O(total keyword chars), matching is
    O(candidate length), independent of keyword count. The previous
    escaped-alternation regex was fast on ordinary keyword sets but
    quadratic on prefix chains within the validation caps (keywords
    a^i+"b" for i=1..500 against a 200k-char asset string: 26s match,
    5,000 such keywords 22s compile + 49s match, busy gate held).
    Keywords are pre-lowered once and each candidate string is
    lowered once, not once per keyword. Total keyword chars are
    capped at profile validation (MAX_PROFILE_LIST_CHARS), so the
    automaton itself stays bounded even merged for All."""
    def __init__(self, keywords):
        # transitions[state] = {char: state}; fail[state] = longest
        # proper suffix state; out[state] = some keyword ends here or
        # at a suffix of here.
        transitions = [{}]
        fail = [0]
        out = [False]
        seen = set()
        for k in keywords or []:
            if not isinstance(k, str) or not k:
                continue
            low = k.lower()
            if low in seen:
                continue
            seen.add(low)
            state = 0
            for ch in low:
                nxt = transitions[state].get(ch)
                if nxt is None:
                    nxt = len(transitions)
                    transitions[state][ch] = nxt
                    transitions.append({})
                    fail.append(0)
                    out.append(False)
                state = nxt
            out[state] = True
        # Failure links, breadth-first so a state's fail link is final
        # before its children are processed.
        queue = deque(transitions[0].values())
        while queue:
            state = queue.popleft()
            for ch, nxt in transitions[state].items():
                queue.append(nxt)
                f = fail[state]
                while f and ch not in transitions[f]:
                    f = fail[f]
                fail[nxt] = transitions[f].get(ch, 0)
                out[nxt] = out[nxt] or out[fail[nxt]]
        self._transitions = transitions
        self._fail = fail
        self._out = out
        self._has_keywords = bool(seen)
    def __bool__(self):
        return self._has_keywords
    def matches_lower(self, low):
        transitions, fail, out = self._transitions, self._fail, self._out
        root = transitions[0]
        state = 0
        for ch in low:
            if state == 0:
                state = root.get(ch, 0)
            else:
                nxt = transitions[state].get(ch)
                while nxt is None and state:
                    state = fail[state]
                    nxt = transitions[state].get(ch)
                state = nxt or 0
            if out[state]:
                return True
        return False
    def matches(self, s):
        return self._has_keywords and self.matches_lower(s.lower())

def _keyword_matcher(keywords):
    return keywords if isinstance(keywords, _KeywordMatcher) \
        else _KeywordMatcher(keywords)

def _strings_from_bytes(raw, keywords, cap=200):
    matcher = _keyword_matcher(keywords)
    if not matcher or cap <= 0:
        return []
    hits, seen = [], set()
    def consider(s):
        if len(hits) >= cap or s in seen: return
        if matcher.matches_lower(s.lower()):
            seen.add(s); hits.append(s[:300])
    for m in PRINTABLE.finditer(raw):
        consider(m.group().decode("ascii", "replace"))
        if len(hits) >= cap: break
    if len(hits) < cap:
        for m in UTF16.finditer(raw):
            consider(m.group().decode("utf-16le", "replace"))
            if len(hits) >= cap: break
    return hits

def axml_strings(raw, max_strings=None, max_chars=None):
    """Best-effort binary AndroidManifest string-pool extraction.

    Bounded three ways so a crafted manifest cannot amplify RAM: entry
    count capped by chunk fit, duplicate offsets decoded once, and
    cumulative decoded characters capped at MAX_AXML_CHARS. max_strings
    is the caller's remaining manifest_strings room."""
    out = []
    chars = 0
    char_limit = MAX_AXML_CHARS if max_chars is None else min(MAX_AXML_CHARS, max(0, max_chars))
    try:
        if len(raw) < 8 or struct.unpack_from("<H", raw, 0)[0] != 0x0003:
            return _plain_xml_strings(raw, max_strings, char_limit)
        pos = 8
        while pos + 8 <= len(raw):
            ctype, hsize, size = struct.unpack_from("<HHI", raw, pos)
            if size < 8: break
            if ctype == 0x0001:  # string pool
                count, _styles, flags, strings_start = struct.unpack_from("<IIII", raw, pos + 8)
                utf8 = bool(flags & 0x100)
                max_fit = max(0, (min(size, len(raw) - pos) - hsize) // 4)
                count = min(count, max_fit, MAX_AXML_STRINGS)
                if max_strings is not None:
                    count = min(count, max(0, max_strings))
                offsets = [struct.unpack_from("<I", raw, pos + hsize + i * 4)[0]
                           for i in range(count)
                           if pos + hsize + i * 4 + 4 <= len(raw)]
                base = pos + strings_start
                seen_offsets = set()
                for off in offsets:
                    if off in seen_offsets:
                        continue        # same string referenced again: decode once
                    seen_offsets.add(off)
                    if chars >= char_limit:
                        break
                    p = base + off
                    try:
                        if utf8:
                            for _ in range(2):
                                b = raw[p]; p += 1
                                if b & 0x80: p += 1
                            end = raw.find(b"\x00", p)
                            if end < 0: end = len(raw)
                            end = min(end, p + (char_limit - chars))
                            text = raw[p:end].decode("utf-8", "replace")
                        else:
                            ln = struct.unpack_from("<H", raw, p)[0]; p += 2
                            if ln & 0x8000:
                                ln = ((ln & 0x7FFF) << 16) | struct.unpack_from("<H", raw, p)[0]; p += 2
                            ln = min(ln, char_limit - chars)
                            text = raw[p:p + ln * 2].decode("utf-16le", "replace")
                    except Exception:
                        continue
                    chars += len(text)
                    out.append(text)
                break
            pos += size
    except Exception:
        return []
    return [s for s in out if s]

def _plain_xml_strings(raw, max_strings=None, max_chars=None):
    """Plain-text AndroidManifest.xml fallback (some ZIP/jadx-style inputs):
    attribute values + package/version attributes as strings. Honors the
    same bounds as the binary path: caller's remaining room (max_strings),
    MAX_AXML_STRINGS count, and MAX_AXML_CHARS cumulative characters."""
    limit = MAX_AXML_STRINGS
    char_limit = MAX_AXML_CHARS if max_chars is None else min(MAX_AXML_CHARS, max(0, max_chars))
    if max_strings is not None:
        limit = min(limit, max(0, max_strings))
    if limit == 0 or char_limit == 0:
        return []
    try:
        text = raw[:MAX_MANIFEST_BYTES].decode("utf-8", "replace")
    except Exception:
        return []
    if "<" not in text:
        return []
    out, seen, chars = [], set(), 0
    def add(v):
        nonlocal chars
        if len(out) >= limit or chars >= char_limit:
            return False
        if v in seen:
            return True     # duplicate: skip it, keep collecting others
        v = v[:char_limit - chars]
        seen.add(v); out.append(v); chars += len(v)
        return len(out) < limit and chars < char_limit
    for attr in ("package", "versionName", "version"):
        m = re.search(attr + r"""\s*=\s*(["'])([^"']+)\1""", text)
        if m and not add(m.group(2)):
            return out
    for m in re.finditer(r"""=(["'])([^"'<>]{1,300})\1""", text):
        if not add(m.group(2)):
            break
    return out

def _package_version(manifest_strings, entries_meta):
    # Only validated string package/version from manifest.json count.
    entries_meta = {k: v for k, v in (entries_meta or {}).items()
                    if isinstance(v, str) and v.strip()}
    pkg = entries_meta.get("package_name") or entries_meta.get("package") or ""
    # Re-validate even manifest.json's package: application IDs are
    # ASCII-only, and a non-ASCII or oversized value here flows to the
    # UI/emulator tester as if real. Invalid falls through to
    # detection from manifest strings below.
    if pkg and (len(pkg) > MAX_PACKAGE_CHARS
                or pkg.count(".") >= MAX_PACKAGE_SEGMENTS
                or not PACKAGE_RE.fullmatch(pkg)):
        pkg = ""
    ver = str(entries_meta.get("version_name") or entries_meta.get("version") or "")
    # Dedupe before counting: duplicate strings must not inflate
    # prefix counts, and recounting 2,000 copies of a 999-char dotted
    # string was the remaining quadratic (ancestor joins are
    # O(segments x length) per copy).
    unique_strings = list(dict.fromkeys(
        s for s in manifest_strings if isinstance(s, str)))
    if not pkg:
        cands = []
        cand_set = set()
        for s in unique_strings:
            if len(s) <= MAX_PACKAGE_CHARS \
                    and s.count(".") < MAX_PACKAGE_SEGMENTS \
                    and PACKAGE_RE.fullmatch(s) \
                    and not s.lower().startswith(("android.", "com.android.", "androidx.")):
                cand_set.add(s)
                cands.append(s)
        if cands:
            # Prefer the candidate prefixing the most other manifest
            # strings (activities/authorities live under the package);
            # deprioritize permission/action-shaped candidates, which
            # sort before the real package in AXML string pools.
            # Count in one pass: each string increments its dotted
            # ancestors (and its pre-slash head) that are candidates.
            # Scoring every candidate against every string is O(n^2)
            # and a crafted manifest (20k dotted strings) held the
            # busy gate for ~150s. Ancestors are sliced at dot
            # positions only up to the package caps, so a 500-segment
            # string costs at most MAX_PACKAGE_SEGMENTS short slices
            # instead of 500 joins of growing length.
            prefix_counts = {}
            for s in unique_strings:
                head = s.split("/", 1)[0]
                if head != s and head in cand_set:
                    prefix_counts[head] = prefix_counts.get(head, 0) + 1
                pos = -1
                # Inclusive: a 32-segment package's prefix credit comes
                # from the 32nd dot (com.example...MainActivity), so
                # stopping at 31 left it with no credit at all.
                for segments in range(1, MAX_PACKAGE_SEGMENTS + 1):
                    pos = head.find(".", pos + 1)
                    if pos < 0 or pos > MAX_PACKAGE_CHARS:
                        break
                    if segments >= 2:
                        ancestor = head[:pos]
                        if ancestor in cand_set:
                            prefix_counts[ancestor] = \
                                prefix_counts.get(ancestor, 0) + 1
            def score(item):
                idx, cand = item
                segs = {x.lower() for x in cand.split(".")}
                penalty = 100 if segs & {"permission", "permissions",
                                         "action", "category"} else 0
                # Tuple tiebreak: idx * 0.001 as a float penalty would
                # outweigh real prefix counts at 20k manifest strings.
                return (prefix_counts.get(cand, 0) * 10 - penalty, -idx)
            pkg = max(enumerate(cands), key=score)[1]
    if not ver:
        for s in unique_strings:
            if isinstance(s, str) and re.fullmatch(r"\d+(\.\d+){1,3}([-.+].*)?", s):
                ver = s; break
    return pkg, ver

def _dex_accepted(name, depth):
    """Dex at APK root, inside nested split APKs, or in a single wrapper
    folder of a plain ZIP (e.g. app/classes.dex). Never assets/lib/res dex."""
    parts = [x for x in name.replace("\\", "/").split("/") if x]
    if not parts or not parts[-1].lower().endswith(".dex"):
        return False
    lowered = [x.lower() for x in parts[:-1]]
    if any(x in ("assets", "lib", "res", "resources") for x in lowered):
        return False
    if depth > 0:
        return True
    return len(parts) == 1 or len(parts) == 2

def _add_hits(acc, kind, items):
    """Append location hits with the cap enforced during accumulation,
    not just sliced at the end (250k hits from a 1.9 MB zip otherwise)."""
    hits = acc["location_hits"][kind]
    room = MAX_LOCATION_HITS - len(hits)
    if room > 0:
        hits += [str(x)[:300] for x in list(items)[:room]]

def _add_entry(acc, name):
    # Count cap alone did not bound meta.json: 5,000 retained entry
    # names at zip-entry length (~64 KiB each, more with nesting
    # prefixes) generated a meta far over its own 64 MiB read cap,
    # so every later scan rebuilt the extract. Truncate each name.
    if len(acc["entries"]) < MAX_ENTRIES:
        acc["entries"].append(str(name)[:MAX_ENTRY_NAME_CHARS])

def _add_warning(acc, msg):
    # Warnings embed entry names; same generated-size bound as entries.
    if len(acc["warnings"]) < MAX_WARNINGS:
        acc["warnings"].append(str(msg)[:MAX_WARNING_CHARS])

def _scan_zip(zf, prefix, keywords, locations, acc, depth=0):
    if depth > 3: return
    # Compile the location-keyword matcher once for the whole extract
    # (nested splits reuse it), not once per entry or per string.
    keywords = _keyword_matcher(keywords)
    for info in zf.infolist():
        name = info.filename
        if info.is_dir(): continue
        acc["entry_count"] = acc.get("entry_count", 0) + 1
        if acc["entry_count"] > MAX_ENTRY_COUNT:
            raise ContainerError(f"container has over {MAX_ENTRY_COUNT} entries; refusing")
        _add_entry(acc, prefix + name)
        base = _safe_name(name)
        low = name.lower()
        try:
            if _dex_accepted(name, depth):
                fd, tmp = tempfile.mkstemp(dir=str(acc["extract_dir"]), suffix=".dex.tmp")
                os.close(fd)
                try:
                    digest = _stream_capped(zf, info, tmp, MAX_DEX_BYTES, acc,
                                            f"dex entry {name}", hash_it=True)
                except BaseException:
                    try: os.unlink(tmp)
                    except OSError: pass
                    raise
                if digest in acc["dex_hashes"]:
                    os.unlink(tmp)
                elif len(acc["dexes"]) >= MAX_DEX_COUNT:
                    os.unlink(tmp)
                    raise ContainerError(
                        f"container has over {MAX_DEX_COUNT} unique dex "
                        "files; refusing unbounded dex_info/meta")
                else:
                    acc["dex_hashes"].add(digest)
                    out_name = base if re.fullmatch(r"classes\d*\.dex", base) else f"classes{len(acc['dexes'])+1}.dex"
                    target = acc["extract_dir"] / out_name; n = 1
                    while target.exists():
                        target = acc["extract_dir"] / f"classes{len(acc['dexes'])+1}_{n}.dex"; n += 1
                    os.replace(tmp, target)
                    acc["dexes"].append((target.name, digest))
            elif low.endswith(".apk") and depth < 3:
                # Temp APKs are transient disk outside the uncompressed
                # total: cap bytes alive at once and check free space.
                temp_size = max(0, info.file_size)
                if acc.get("temp_bytes", 0) + temp_size > MAX_TEMP_BYTES:
                    raise ContainerError(
                        f"nested APK temp files exceed {MAX_TEMP_BYTES // 1024**3} GiB cap at {name}")
                try:
                    if shutil.disk_usage(acc["extract_dir"]).free < temp_size:
                        raise ContainerError(f"not enough free disk space for nested APK {name}")
                except ContainerError:
                    raise
                except OSError:
                    pass
                acc["temp_bytes"] = acc.get("temp_bytes", 0) + temp_size
                fd, tmp = tempfile.mkstemp(dir=str(acc["extract_dir"]), suffix=".apk.tmp")
                os.close(fd)
                try:
                    # Account leaf entries only: the nested container's own
                    # bytes are counted again as its inner entries, so
                    # accounting both double-counts legit large splits.
                    _stream_capped(zf, info, tmp, MAX_NESTED_APK_BYTES, acc,
                                   f"nested APK {name}", account=False)
                    with _open_regular(tmp) as inner_file, \
                            zipfile.ZipFile(inner_file) as inner:
                        _scan_zip(inner, prefix + base + "!", keywords, locations, acc, depth + 1)
                finally:
                    acc["temp_bytes"] = max(0, acc.get("temp_bytes", 0) - temp_size)
                    try: os.unlink(tmp)
                    except OSError: pass
            elif base == "AndroidManifest.xml":
                raw = _read_capped(zf, info, MAX_MANIFEST_BYTES, acc, f"manifest {name}")
                room = MAX_MANIFEST_STRINGS - len(acc["manifest_strings"])
                char_room = MAX_MANIFEST_CHARS - acc.get("manifest_chars", 0)
                strings = axml_strings(raw, max_strings=max(room, 0),
                                       max_chars=max(char_room, 0))
                if room > 0 and char_room > 0:
                    retained = []
                    for value in strings[:room]:
                        value = value[:MAX_MANIFEST_STRING_CHARS]
                        if acc.get("manifest_chars", 0) + len(value) > MAX_MANIFEST_CHARS:
                            value = value[:MAX_MANIFEST_CHARS - acc.get("manifest_chars", 0)]
                        if not value:
                            break
                        retained.append(value)
                        acc["manifest_chars"] = acc.get("manifest_chars", 0) + len(value)
                    acc["manifest_strings"] += retained
                if locations.get("manifest") and keywords:
                    _add_hits(acc, "manifest",
                              [s for s in strings if keywords.matches(s)][:200])
            elif depth == 0 and "/" not in name.replace("\\", "/") and base == "manifest.json":
                # Root-level manifest.json only, first one wins; an
                # assets/manifest.json must not overwrite package/version.
                if not acc.get("manifest_json_seen"):
                    acc["manifest_json_seen"] = True
                    try:
                        raw = _read_capped(zf, info, MAX_JSON_BYTES, acc, f"json {name}")
                        meta = json.loads(raw.decode("utf-8-sig", "replace"))
                        if isinstance(meta, dict):
                            for k in ("package_name", "package", "version_name", "version"):
                                v = meta.get(k)
                                if isinstance(v, str) and v.strip() and len(v) <= 200:
                                    if k in ("package_name", "package") and not PACKAGE_RE.fullmatch(
                                            v.strip()):
                                        continue
                                    acc["container_meta"][k] = v.strip()
                    except ContainerError:
                        raise
                    except Exception:
                        pass
                else:
                    _account(acc, max(0, info.file_size), f"entry {name}")
            elif locations.get("resources") and (low.startswith("res/") or base == "resources.arsc"):
                if info.file_size <= 64 * 1024 * 1024:
                    raw = _read_capped(zf, info, 64 * 1024 * 1024, acc, f"resource {name}")
                    _add_hits(acc, "resources", _strings_from_bytes(raw, keywords, 100))
                else:
                    _account(acc, max(0, info.file_size), f"resource {name} (skipped, oversized)")
            elif locations.get("assets") and low.startswith("assets/"):
                if info.file_size <= 16 * 1024 * 1024:
                    raw = _read_capped(zf, info, 16 * 1024 * 1024, acc, f"asset {name}")
                    _add_hits(acc, "assets", _strings_from_bytes(raw, keywords, 100))
                else:
                    _account(acc, max(0, info.file_size), f"asset {name} (skipped, oversized)")
            elif locations.get("native") and low.endswith(".so"):
                if info.file_size <= 64 * 1024 * 1024:
                    raw = _read_capped(zf, info, 64 * 1024 * 1024, acc, f"native lib {name}")
                    _add_hits(acc, "native", _strings_from_bytes(raw, keywords, 100))
                else:
                    _account(acc, max(0, info.file_size), f"native lib {name} (skipped, oversized)")
            else:
                # Still account declared size so the total cap cannot be
                # dodged by hiding bulk in unrecognized entries.
                _account(acc, max(0, info.file_size), f"entry {name}")
        except ContainerError:
            raise
        except Exception as e:
            _add_warning(acc, f"entry {name}: {e}")

class _JadxFiles(list):
    """Sorted .java list plus a walk-truncation flag: the visited cap
    can stop collection before the .java cap, and callers must be
    able to warn/hash that distinctly from a complete walk."""
    truncated = False

def _jadx_files(path):
    """Collect .java files with early stops at both caps.

    sorted(rglob) materialized the whole tree before MAX_JADX_FILES
    was applied by slicing. The .java cap alone was not enough:
    a tree of millions of non-.java entries (home dir/drive root)
    was walked and sorted directory by directory with no bound on
    entries visited. Count every dir/entry examined against
    MAX_JADX_WALK_VISITED and stop there too, flagging truncation.
    Symlinked dirs are not descended."""
    files = _JadxFiles()
    visited = 0
    stack = [Path(path)]
    while stack:
        dirpath = stack.pop()
        visited += 1
        if visited > MAX_JADX_WALK_VISITED:
            files.truncated = True
            break
        subdirs = []
        try:
            with os.scandir(dirpath) as entries:
                for entry in entries:
                    visited += 1
                    if visited > MAX_JADX_WALK_VISITED:
                        files.truncated = True
                        break
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            subdirs.append(Path(entry.path))
                        elif entry.name.endswith(".java"):
                            files.append(Path(entry.path))
                            if len(files) > MAX_JADX_FILES:
                                files.sort()
                                return files
                    except OSError:
                        continue
        except OSError:
            continue
        if files.truncated:
            break
        # Deterministic order: push reversed so pops go sorted.
        stack.extend(sorted(subdirs, reverse=True))
    files.sort()
    return files

def _jadx_manifest_hash(path, files):
    """Content hash of the (capped) java file set, so editing a jadx
    export invalidates the extract/evidence cache even when size
    and mtime are preserved (sync/backup tools do exactly that).

    Reads are budget-capped in total: hashing every file in full
    read up to MAX_JADX_FILES x MAX_JADX_FILE_BYTES (40 GiB) on
    every scan before the parser's own caps engaged. Each file
    gets an equal share of MAX_JADX_HASH_BYTES; files within their
    share are hashed in full, larger ones contribute size +
    mtime_ns + head/tail slices within the share."""
    h = hashlib.sha256()
    h.update(str(Path(path).resolve()).encode())
    capped = list(files[:MAX_JADX_FILES])
    allowance = MAX_JADX_HASH_BYTES // max(1, len(capped))
    for jf in capped:
        try:
            st = jf.stat()
            rel = str(jf.relative_to(path))
            if not stat_module.S_ISREG(st.st_mode):
                # FIFO/device/socket .java (or symlink to one): opening
                # it can block forever or read infinite bytes. The
                # parser skips these too; hash only their identity.
                h.update(f"\n{rel}:nonregular:{st.st_mode}:".encode())
                continue
            h.update(f"\n{rel}:{st.st_size}:{st.st_mtime_ns}:".encode())
            with _open_regular(jf) as f:
                size = os.fstat(f.fileno()).st_size
                if size <= allowance:
                    remaining = allowance
                    while remaining > 0:
                        chunk = f.read(min(1024 * 1024, remaining))
                        if not chunk:
                            break
                        h.update(chunk)
                        remaining -= len(chunk)
                else:
                    head = allowance // 2
                    h.update(f.read(head))
                    f.seek(max(0, size - (allowance - head)))
                    h.update(f.read(allowance - head))
        except OSError:
            continue
    if len(files) > MAX_JADX_FILES:
        h.update(f"\ntruncated:{len(files)}".encode())
    if getattr(files, "truncated", False):
        h.update(b"\nwalk-truncated")
    return "jadx-" + h.hexdigest()

def _jadx_folder(path, keywords, acc, files=None):
    all_files = files if files is not None else _jadx_files(path)
    if not all_files:
        raise ContainerError("folder has no .java files; not a jadx export")
    java_files = all_files[:MAX_JADX_FILES]
    if len(all_files) > MAX_JADX_FILES:
        _add_warning(acc,
            f"jadx folder has more than {MAX_JADX_FILES} .java files; "
            f"only first {MAX_JADX_FILES} scanned (truncated)")
    if getattr(all_files, "truncated", False):
        _add_warning(acc,
            f"jadx folder walk visited over {MAX_JADX_WALK_VISITED} "
            "entries; collection truncated")
    methods = []
    method_re = re.compile(r"^\s*(?:public|private|protected|static|final|synchronized|abstract|\s)+"
                           r"([\w<>\[\].]+)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws[^{]+)?\{")
    str_re = re.compile(r'"((?:\\.|[^"\\])*)"')
    pkg_re = re.compile(r"^\s*package\s+([\w.]+);")
    skipped_big = 0
    skipped_nonregular = 0
    jadx_string_chars = 0
    jadx_param_chars = 0
    jadx_identity_chars = 0
    jadx_truncated = False
    def add_jadx_strings(cur, line):
        nonlocal jadx_string_chars, jadx_truncated
        if cur is None:
            return
        for value in str_re.findall(line):
            if len(value) < 3:
                continue
            if len(cur["strings"]) >= MAX_JADX_STRINGS_PER_METHOD \
                    or jadx_string_chars >= MAX_JADX_STRING_CHARS:
                jadx_truncated = True
                return
            value = value[:MAX_MANIFEST_STRING_CHARS]
            value = value[:MAX_JADX_STRING_CHARS - jadx_string_chars]
            if not value:
                jadx_truncated = True
                return
            cur["strings"].append(value)
            jadx_string_chars += len(value)
    for jf in java_files:
        if len(methods) >= MAX_JADX_METHODS:
            jadx_truncated = True
            break
        try:
            st = jf.stat()
            if not stat_module.S_ISREG(st.st_mode):
                # FIFO/device/socket .java or symlink to one (e.g.
                # /dev/zero, whose stat size 0 passes the byte cap):
                # reading it can hang the scan forever.
                skipped_nonregular += 1
                continue
            if st.st_size > MAX_JADX_FILE_BYTES:
                skipped_big += 1
                continue
            # Capped read, not read_text: a file growing after stat
            # (or a lying size) must not blow past the per-file cap.
            with _open_regular(jf) as f:
                raw = f.read(MAX_JADX_FILE_BYTES + 1)
            if len(raw) > MAX_JADX_FILE_BYTES:
                skipped_big += 1
                continue
            text = raw.decode("utf-8", errors="ignore")
        except OSError:
            continue
        pkg = ""
        m = pkg_re.search(text)
        if m: pkg = m.group(1)
        # Identity fields are retained per method in jadx_methods.json:
        # an unbounded package line (2 MiB file) or deep relative path
        # repeated over 100,000 methods generated a cache file far
        # over its own read cap. Truncate per field here and cap the
        # aggregate where methods are appended.
        cls = "L" + (pkg + "." if pkg else "") + jf.stem + ";"
        cls = cls.replace(".", "/")[:MAX_JADX_IDENTITY_FIELD_CHARS]
        rel_file = str(jf.relative_to(path))[:MAX_JADX_IDENTITY_FIELD_CHARS]
        cur = None
        depth = 0
        method_depth = None
        for line in text.splitlines():
            # Brace counting ignores string literals so "{" in a string
            # does not extend a method.
            bare = str_re.sub('""', line)
            opens = bare.count("{"); closes = bare.count("}")
            mm = method_re.match(line)
            if mm and mm.group(2) not in ("if", "for", "while", "switch", "catch"):
                if len(methods) >= MAX_JADX_METHODS:
                    jadx_truncated = True
                    cur = None; method_depth = None
                    depth += opens - closes
                    continue
                param_parts = [p for p in mm.group(3).split(",") if p.strip()]
                if len(param_parts) > MAX_JADX_PARAMS_PER_METHOD:
                    jadx_truncated = True
                    param_parts = param_parts[:MAX_JADX_PARAMS_PER_METHOD]
                raw_params = [_java_type(p.strip().split()[-2] if len(p.strip().split()) >= 2 else p.strip())
                              for p in param_parts]
                # Param descriptor chars are retained in jadx_methods.json
                # just like strings; cap their total the same way.
                params = []
                for param in raw_params:
                    room = MAX_JADX_PARAM_CHARS - jadx_param_chars
                    if room <= 0:
                        jadx_truncated = True
                        break
                    if len(param) > room:
                        param = param[:room]
                        jadx_truncated = True
                    params.append(param)
                    jadx_param_chars += len(param)
                name = mm.group(2)[:MAX_JADX_IDENTITY_FIELD_CHARS]
                ret = _java_type(mm.group(1))[:MAX_JADX_IDENTITY_FIELD_CHARS]
                identity = len(cls) + len(name) + len(ret) + len(rel_file)
                if jadx_identity_chars + identity > MAX_JADX_IDENTITY_CHARS:
                    jadx_truncated = True
                    cur = None; method_depth = None
                    depth += opens - closes
                    continue
                jadx_identity_chars += identity
                cur = {"class": cls, "name": name, "return": ret,
                       "params": params,
                       "strings": [], "file": rel_file}
                methods.append(cur)
                depth_before = depth
                method_depth = depth + opens - closes
                # One-line method that opens and closes: attribute its
                # strings, then it is already finished.
                add_jadx_strings(cur, line)
                depth += opens - closes
                if depth <= depth_before:
                    # Opened and closed on the same line (or net-negative):
                    # method already ended.
                    cur = None; method_depth = None
                continue
            if cur is not None:
                add_jadx_strings(cur, line)
            depth += opens - closes
            if cur is not None and method_depth is not None and depth < method_depth:
                cur = None; method_depth = None
        _add_entry(acc, str(jf.relative_to(path)))
    if skipped_big:
        _add_warning(acc,
            f"skipped {skipped_big} .java file(s) over {MAX_JADX_FILE_BYTES // 1024**2} MiB")
    if skipped_nonregular:
        _add_warning(acc,
            f"skipped {skipped_nonregular} .java file(s) that are not regular files")
    if jadx_truncated:
        _add_warning(acc,
            f"jadx methods/strings/params/identity truncated at caps "
            f"({MAX_JADX_METHODS} methods, {MAX_JADX_STRING_CHARS} string chars, "
            f"{MAX_JADX_PARAM_CHARS} param chars, "
            f"{MAX_JADX_IDENTITY_CHARS} identity chars)")
    acc["jadx_methods"] = methods
    _add_warning(acc, "jadx folder input: no dex call graph; reachability is estimated")

def _java_type(t):
    return {"void": "V", "boolean": "Z", "int": "I", "long": "J", "float": "F",
            "double": "D", "byte": "B", "short": "S", "char": "C"}.get(t, "L" + t.replace(".", "/") + ";")

def _spot_hash(path, size=None):
    """SHA-256 of first+last 64 KiB (+size). Catches same-size/same-mtime
    cache poisoning on the fast path without hashing multi-hundred-MB
    dex files end to end; identical head+tail+size still needs full hash
    on mtime change."""
    path = Path(path)
    h = hashlib.sha256()
    with _open_regular(path) as f:
        if size is None:
            size = os.fstat(f.fileno()).st_size
        h.update(str(size).encode())
        h.update(f.read(64 * 1024))
        if size > 64 * 1024:
            f.seek(max(0, size - 64 * 1024))
            h.update(f.read(64 * 1024))
    return h.hexdigest()

def _valid_cached_extract(extract_dir, meta):
    """Cached extract is trusted only with full hash metadata and an
    on-disk dex set exactly matching meta. Legacy caches without
    dex_info hashes (v0.1.0/v0.1.1) are rebuilt, never trusted on
    existence alone, and extra planted/leftover dex files force rebuild.

    Cost note: every scan hashes the source file to find its cache dir.
    Fast path requires size+mtime_ns+spot-hash (first/last 64 KiB) to
    match meta; any mismatch falls back to full SHA-256 comparison, and
    meta without a spot hash always gets the full hash."""
    if not isinstance(meta, dict):
        return False
    if meta.get("jadx"):
        if any(extract_dir.glob("*.dex")):
            return False   # planted dex would hijack the jadx scan
        jm = extract_dir / "jadx_methods.json"
        stored = meta.get("jadx_methods_sha256")
        if not stored:
            return False
        try:
            # Regular file only, size-capped: a FIFO jadx_methods.json
            # hung validation forever and a 300 MB sparse one was read
            # whole (617 MB RSS) before the hash check rejected it.
            if not stat_module.S_ISREG(jm.lstat().st_mode):
                return False
            raw = _read_regular_capped(jm, MAX_JADX_METHODS_JSON_BYTES)
            json.loads(raw.decode("utf-8-sig"))
        except Exception:
            return False
        return hashlib.sha256(raw).hexdigest() == stored
    if os.path.lexists(extract_dir / "jadx_methods.json"):
        return False       # stray jadx payload in a dex extract: rebuild
    dex_info = meta.get("dex_info")
    if not isinstance(dex_info, list) or not dex_info \
            or len(dex_info) > MAX_DEX_COUNT:
        return False                    # legacy/oversized cache: rebuild
    expected = set()
    seen_hashes = set()
    for entry in dex_info:
        if not isinstance(entry, dict) or not entry.get("sha256") \
                or entry.get("size") is None or not entry.get("name"):
            return False
        # Unique names AND hashes, exactly as generation writes them
        # (dexes are deduped by hash): duplicates collapsed into the
        # expected set before, so a planted meta could list one dex
        # 200,000 times and force 200,000 spot/full hashes per scan.
        name = entry["name"]
        if not isinstance(name, str) or Path(name).name != name \
                or not name.lower().endswith(".dex") \
                or name in expected or entry["sha256"] in seen_hashes \
                or not isinstance(entry["sha256"], str) \
                or not isinstance(entry["size"], int) \
                or isinstance(entry["size"], bool) or entry["size"] < 0:
            return False
        expected.add(name)
        seen_hashes.add(entry["sha256"])
        f = extract_dir / name
        try:
            # lstat + regular only: a size-0 FIFO dex passed the size
            # check and hung spot/full hashing; a symlinked dex is a
            # planted hijack, extracts only ever write real files.
            st = f.lstat()
            if not stat_module.S_ISREG(st.st_mode):
                return False
            if st.st_size != entry["size"]:
                return False
            spot = entry.get("spot_sha256")
            if spot:
                if _spot_hash(f, st.st_size) != spot:
                    return False        # same-size/same-mtime poisoning
                if entry.get("mtime_ns") is not None and st.st_mtime_ns == entry["mtime_ns"]:
                    continue            # fast path: spot+size+mtime match
            if sha256_file(f) != entry["sha256"]:
                return False
        except OSError:
            return False
    on_disk = {f.name for f in extract_dir.glob("*.dex")}
    return on_disk == expected

def _pid_alive(pid):
    """True/False if holder liveness is known, None if unknown.

    A missing/non-positive PID (empty lock from a crash between
    O_CREAT|O_EXCL and the token write, truncated/garbage token)
    is unknown, not alive: treating it as alive made a stale
    corrupt lock unstealable forever, stalling every rebuild of
    that extract for the full deadline and then proceeding
    unlocked. Unknown is stealable once stale, same as Windows.
    A negative PID must never reach os.kill: kill(-5, 0) probes
    process group 5, not a process."""
    if pid == os.getpid():
        return True
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if os.name == "nt":
        return None                     # no safe signal-0 probe on Windows
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError, ValueError):
        return None

_IDENTITY_READ_CAP = 4096

def _read_file_capped(path, cap=_IDENTITY_READ_CAP):
    """First cap bytes of a regular file; OSError otherwise.
    Lock/marker tokens are ~45 bytes; a planted/corrupt
    multi-hundred-MB lock must not balloon memory on the
    steal/identity paths, and a FIFO lock/marker must not hang
    them forever (open() on a FIFO blocks before any read)."""
    with _open_regular(path) as f:
        return f.read(cap)

def _file_identity(path):
    """(inode, mtime_ns, size, first-cap content bytes) of a
    lock/marker path, or None if it does not exist. Bytes, not
    text: a corrupt-binary token must still have an identity so a
    stale corrupt lock can be stolen. Content read is capped (size
    in the tuple keeps a huge file distinct from a small one with
    the same prefix).

    lstat, never stat+open: a FIFO/directory/dangling-symlink lock
    gets an identity with empty content (stealable once stale, like
    a corrupt token) instead of hanging identity reads forever or
    returning None and stalling every rebuild for the full
    deadline. A symlink lock's identity is the link itself; our
    holders only ever create regular files, so a link is planted."""
    try:
        st = Path(path).lstat()
    except Exception:
        return None
    content = b""
    if stat_module.S_ISREG(st.st_mode):
        try:
            content = _read_file_capped(path)
        except Exception:
            content = b""
    return (st.st_ino, st.st_mtime_ns, st.st_size, content)

def _remove_path(path):
    """Delete a file/symlink/FIFO, or a directory tree. Never follows
    a symlink: rmtree on a symlinked dir fails (leaving trash that
    counts toward prune caps forever) and utime/rmtree through a
    link touch the target."""
    path = Path(path)
    try:
        st = path.lstat()
    except OSError:
        return
    if stat_module.S_ISDIR(st.st_mode):
        shutil.rmtree(path, ignore_errors=True)
    else:
        try: path.unlink()
        except OSError: pass

def _identity_is_token(identity, token):
    return identity is not None and identity[2] == len(token) \
        and identity[3] == token

def _unlink_verified(path, identity):
    """Unlink path only if it is still exactly the file identity
    describes; return True if unlinked (or already gone).

    Check-then-unlink by path races: a stealer/holder that replaces
    the file between the identity check and unlink() loses its
    fresh lock/marker. Rename is the atomic claim instead: move
    the file aside, verify the moved file's identity, delete it on
    match, rename it back on mismatch. A holder heartbeating in
    the window changes mtime, so its file mismatches and is
    restored rather than deleted."""
    path = Path(path)
    if identity is None:
        return False
    trash = path.parent / f".unlink-{os.getpid()}-{uuid.uuid4().hex}"
    try:
        os.rename(path, trash)
    except FileNotFoundError:
        return True                     # already gone: goal reached
    except OSError:
        return False
    if _file_identity(trash) == identity:
        _remove_path(trash)     # dir lock: rmtree, not unlink
        return True
    # Mismatch: this is someone else's (fresh) file. Put it back
    # atomically: os.link fails if a third holder already retook
    # the name, where check-then-rename would overwrite their lock
    # on POSIX (and drop ours on Windows). If the name was retaken
    # the moved copy is superseded and dropping it is the only
    # option (the holder's heartbeat recreates/re-acquires it).
    # On a hardlink-less filesystem (FAT/exFAT cache root) dropping
    # is likewise strictly safer than the check-then-rename
    # fallback, which reintroduced the overwrite race there.
    try:
        if trash.is_symlink():
            os.link(trash, path, follow_symlinks=False)
        elif trash.is_dir():
            # Directory lock/marker: rename back. A third holder's
            # regular-file lock at path makes this fail rather than
            # be overwritten (rename dir onto file is an error).
            os.rename(trash, path)
            return False
        else:
            os.link(trash, path)
    except OSError:
        pass                    # drop the moved copy (see above)
    _remove_path(trash)
    return False

class _ExtractLock:
    """Best-effort cross-process lock (lock file) around extract rebuilds,
    so two HookFinder processes sharing one cache root (start.bat clicked
    twice) cannot rmtree/rebuild the same extract dir concurrently.

    Ownership is a unique token written into the lock file: exit only
    unlinks a lock still carrying our token, so a holder whose lock was
    stolen cannot delete the thief's lock. A heartbeat thread refreshes
    mtime while held; stealing requires staleness AND a dead holder PID
    (where liveness can be probed)."""
    def __init__(self, extract_dir, deadline_seconds=120):
        self.deadline_seconds = deadline_seconds
        self.lock_path = Path(str(extract_dir) + ".lock")
        self.acquired = False
        self.token = f"{os.getpid()}:{uuid.uuid4().hex}"
        self._stop = threading.Event()
        self._heartbeat = None
        # Serializes heartbeat recreation against __exit__: without
        # it a beat could re-create the lock after exit unlinked it,
        # leaving a stale lock owned by this still-live process.
        self._state_lock = threading.Lock()
    def _holder_pid(self):
        try:
            return int(_read_file_capped(self.lock_path, 256).split(b":")[0])
        except Exception:
            return None
    def _beat(self):
        while not self._stop.wait(60):
            try:
                if _read_file_capped(self.lock_path) == self.token.encode():
                    os.utime(self.lock_path, None)
            except FileNotFoundError:
                # Lock deleted under us (lost unlink race in prune,
                # external cleanup): re-acquire via O_EXCL so the
                # rebuild stays protected instead of running
                # unprotected until it finishes. If another holder
                # already took the name, leave theirs alone.
                with self._state_lock:
                    if self._stop.is_set():
                        return
                    try:
                        fd = os.open(self.lock_path,
                                     os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                        try: os.write(fd, self.token.encode())
                        finally: os.close(fd)
                    except OSError:
                        pass
            except Exception:
                # One transient read error (Windows sharing violation
                # while another process stats/globs the file, corrupt
                # token bytes) must not kill the heartbeat: a dead
                # heartbeat lets the lock go stale mid-rebuild and
                # another process steals it. Keep beating until stop.
                continue
    def __enter__(self):
        _ensure_dir(self.lock_path.parent)
        deadline = time.time() + self.deadline_seconds
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, self.token.encode()); os.close(fd)
                self.acquired = True
                self._heartbeat = threading.Thread(target=self._beat, daemon=True)
                self._heartbeat.start()
                return self
            except FileExistsError:
                # Every contention path (stat/read race, stale steal,
                # failed unlink) must honor the deadline and sleep:
                # a bare continue here spins CPU-hot forever when the
                # stale lock cannot be unlinked.
                identity1 = _file_identity(self.lock_path)
                if identity1 is not None:
                    age = time.time() - identity1[1] / 1e9
                    stale = age > EXTRACT_LOCK_STALE_SECONDS
                    if stale and _pid_alive(self._holder_pid()) is not True:
                        # Rename-verify-restore, not check-then-unlink:
                        # another stealer may replace the lock with its
                        # own fresh one inside the check/unlink window,
                        # and unlinking by path would delete theirs.
                        if _unlink_verified(self.lock_path, identity1):
                            continue        # stolen: retry create at once
                remaining = deadline - time.time()
                if remaining <= 0:
                    return self         # best effort: proceed unlocked
                time.sleep(min(0.1, remaining))
            except OSError:
                return self             # best effort: proceed unlocked
    def __exit__(self, *exc):
        with self._state_lock:
            self._stop.set()    # heartbeat must not re-create after this
        if self.acquired:
            identity = _file_identity(self.lock_path)
            if _identity_is_token(identity, self.token.encode()):
                _unlink_verified(self.lock_path, identity)
        return False

class _ExtractInUse:
    """Shared in-use marker held for the whole scan phase.

    The rebuild lock is released when extract_container returns, but
    the scanner then reads the dexes unlocked for minutes. Without a
    marker, another process's prune_extract_cache (startup or after
    its own extract) can LRU-delete this extract mid-scan once the
    cache caps are exceeded. Unlike the rebuild lock this is shared:
    each scan drops its own uniquely-named marker file beside the
    extract dir and heartbeats its mtime; prune skips any dir with a
    fresh marker. A crashed holder's marker goes stale and is ignored
    (and cleaned up) by prune."""
    def __init__(self, extract_dir):
        self.extract_dir = Path(extract_dir)
        self.marker_path = Path(str(extract_dir) +
                                f".inuse-{os.getpid()}-{uuid.uuid4().hex[:8]}")
        self.token = f"{os.getpid()}:{uuid.uuid4().hex}"
        self._stop = threading.Event()
        self._heartbeat = None
        self._state_lock = threading.Lock()
    def _beat(self):
        while not self._stop.wait(60):
            try:
                if _read_file_capped(self.marker_path) == self.token.encode():
                    os.utime(self.marker_path, None)
            except FileNotFoundError:
                # Marker deleted under us (lost unlink race in
                # prune): recreate it. The name is uniquely ours,
                # so recreation cannot clobber another holder.
                with self._state_lock:
                    if self._stop.is_set():
                        return
                    try:
                        # O_EXCL, not write_text: a FIFO planted at
                        # the marker name would hang write_text.
                        fd = os.open(self.marker_path,
                                     os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                        try: os.write(fd, self.token.encode())
                        finally: os.close(fd)
                    except OSError: pass
            except Exception:
                # Transient read error must not kill the heartbeat:
                # a stale marker lets prune delete the extract
                # mid-scan. Keep beating until stop.
                continue
    def __enter__(self):
        try:
            _ensure_dir(self.marker_path.parent)
            for _ in range(3):
                try:
                    fd = os.open(self.marker_path,
                                 os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                except FileExistsError:
                    # Name taken (planted FIFO/dir included): pick a
                    # fresh unique name instead of opening it.
                    self.marker_path = Path(
                        str(self.extract_dir) +
                        f".inuse-{os.getpid()}-{uuid.uuid4().hex[:8]}")
                    continue
                try: os.write(fd, self.token.encode())
                finally: os.close(fd)
                break
            else:
                raise OSError("could not create in-use marker")
            try:
                # LRU touch, real dirs only: utime through a symlinked
                # extract dir would touch the target outside cache.
                if self.extract_dir.is_dir() \
                        and not self.extract_dir.is_symlink():
                    os.utime(self.extract_dir, None)
            except OSError: pass
            self._heartbeat = threading.Thread(target=self._beat, daemon=True)
            self._heartbeat.start()
        except Exception:
            pass            # best effort: marker failure must not fail scan
        return self
    def __exit__(self, *exc):
        with self._state_lock:
            self._stop.set()    # heartbeat must not recreate after this
        identity = _file_identity(self.marker_path)
        if _identity_is_token(identity, self.token.encode()):
            _unlink_verified(self.marker_path, identity)
        return False

def extract_in_use(extract_dir):
    """Context manager marking an extract dir as in use by a running
    scan, so prune_extract_cache in any process sharing the cache
    root leaves it alone. Hold it from extract until scanning ends."""
    return _ExtractInUse(extract_dir)

def _extract_in_use_fresh(extract_dir):
    """True if a fresh in-use marker sits beside extract_dir. Stale
    markers (crashed holder, heartbeat stopped) are removed."""
    extract_dir = Path(extract_dir)
    fresh = False
    try:
        markers = list(extract_dir.parent.glob(extract_dir.name + ".inuse-*"))
    except OSError:
        return False
    for marker in markers:
        identity = _file_identity(marker)
        if identity is None:
            if os.path.lexists(marker):
                fresh = True    # cannot tell: never prune under a scan
            continue
        if time.time() - identity[1] / 1e9 <= EXTRACT_LOCK_STALE_SECONDS:
            fresh = True
        elif not _unlink_verified(marker, identity):
            # Holder heartbeated/replaced it inside the window and
            # the marker was restored: it is live, not stale.
            fresh = True
    return fresh

def _extract_lock_fresh(extract_dir):
    """True if a fresh rebuild lock sits beside extract_dir."""
    lock = Path(str(extract_dir) + ".lock")
    try:
        # lstat: a dangling-symlink/FIFO/dir lock still occupies the
        # name and its own mtime decides freshness.
        return time.time() - lock.lstat().st_mtime \
            <= EXTRACT_LOCK_STALE_SECONDS
    except FileNotFoundError:
        return False
    except OSError:
        return True             # cannot tell: never prune under a rebuild

def _extract_lock_identity(extract_dir):
    """Identity (inode, mtime_ns, token) of the lock beside
    extract_dir, or None if there is no readable lock. Prune captures
    this before deleting an extract and only unlinks the lock
    afterwards if the identity is unchanged: a lock created or
    replaced during the delete (a scan stealing the stale lock and
    starting its own rebuild) must never be unlinked by prune, or a
    third process can acquire the lock concurrently and both rebuild
    the same extract dir."""
    return _file_identity(Path(str(extract_dir) + ".lock"))

def prune_extract_cache(cache_root, keep_dir=None,
                        max_dirs=MAX_EXTRACT_CACHE_DIRS,
                        max_bytes=MAX_EXTRACT_CACHE_BYTES):
    """LRU-prune extract dirs by mtime under count/byte caps. Skips the
    keep_dir (current scan), dirs with a fresh extract lock (another
    process rebuilding them), and dirs with a fresh in-use marker
    (another process scanning them; the rebuild lock alone is released
    before the scan phase reads the dexes). Returns dirs removed.

    Deletion is rename-to-trash + recheck + delete, not check-then-
    rmtree: a marker created after the freshness check but before
    rmtree finished still lost its extract mid-scan. After the rename
    the marker/lock beside the original name is checked again; if one
    appeared, the dir is renamed back. A marker appearing after that
    recheck belongs to a scan that has not validated yet (the marker
    is created before validation), so it sees the dir missing and
    rebuilds it; deleting the trash copy is then safe."""
    extract_root = Path(cache_root) / "extract"
    keep = Path(keep_dir).resolve() if keep_dir else None
    try:
        children = list(extract_root.iterdir())
    except OSError:
        return 0
    entries = []
    total = 0
    sidecar_count = 0
    removed_sidecars = 0
    for d in children:
        # Sidecars beside extract dirs are not extracts and must not
        # be pruned as one. Orphan sidecars (extract gone, or
        # .unlink-* trash) were skipped entirely before: stale
        # orphan lock/marker/unlink dirs accumulated unbounded and
        # counted toward neither cap. Remove stale orphans (verified
        # identity, dir trees included); fresh ones count toward
        # the caps but are never removed (a scan may be about to
        # create/validate the extract they guard). Sidecars whose
        # extract still exists keep their existing steal/cleanup
        # paths and are not swept here.
        base = None
        if d.name.endswith(".lock"):
            base = d.name[:-len(".lock")]
        elif ".inuse-" in d.name:
            base = d.name.split(".inuse-", 1)[0]
        elif d.name.startswith(".unlink-"):
            base = ""
        if base is not None:
            if base and os.path.lexists(extract_root / base):
                continue
            try:
                lst = d.lstat()
            except OSError:
                continue
            if time.time() - lst.st_mtime > EXTRACT_LOCK_STALE_SECONDS:
                identity = _file_identity(d)
                if identity is not None and _unlink_verified(d, identity):
                    removed_sidecars += 1
                    continue
            sidecar_count += 1
            total += lst.st_size
            continue
        try:
            lst = d.lstat()
        except OSError:
            continue
        is_link = stat_module.S_ISLNK(lst.st_mode)
        if not is_link and not stat_module.S_ISDIR(lst.st_mode):
            continue
        try:
            if is_link:
                # Symlinked extract: size/mtime of the link itself.
                # stat/rglob through it counted (and prune then
                # touched) the target outside the cache, rmtree on
                # the link failed, and the trash link counted toward
                # caps forever, re-touching the target each cycle.
                size = lst.st_size
            else:
                size = 0
                for dirpath, _dirnames, filenames in os.walk(d):
                    for name in filenames:
                        try:
                            fst = os.lstat(os.path.join(dirpath, name))
                        except OSError:
                            continue
                        if stat_module.S_ISREG(fst.st_mode):
                            size += fst.st_size
            entries.append([d, lst.st_mtime, size, is_link])
            total += size
        except OSError:
            continue
    entries.sort(key=lambda e: e[1])   # oldest first
    removed = removed_sidecars
    remaining = len(entries) + sidecar_count
    for d, mtime, size, is_link in entries:
        if remaining <= max_dirs and total <= max_bytes:
            break
        # Leftover trash from a crashed prune: only delete once stale.
        # A fresh one may be mid-restore in another process; a stale
        # one is safe (any scan that marked the original name after
        # the rename rebuilt it instead of reading the trash copy).
        if d.name.startswith(".prune-") \
                and time.time() - mtime <= EXTRACT_LOCK_STALE_SECONDS:
            continue
        if keep is not None and d.resolve() == keep:
            continue
        if _extract_lock_fresh(d):
            continue                    # rebuilding: never prune
        if _extract_in_use_fresh(d):
            continue                    # scanning in another process
        lock_identity = _extract_lock_identity(d)
        if is_link:
            # Unlink the link itself: never rename/utime/rmtree
            # through it. No scan reads through a symlinked extract
            # (validation rejects it and rebuild replaces it), so a
            # marker appearing in this window belongs to a scan that
            # will rebuild a real dir at this name.
            try:
                d.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                continue
            if lock_identity is not None and not _extract_lock_fresh(d):
                _unlink_verified(Path(str(d) + ".lock"), lock_identity)
            remaining -= 1; total -= size; removed += 1
            continue
        trash = extract_root / f".prune-{os.getpid()}-{uuid.uuid4().hex}"
        try:
            os.rename(d, trash)
        except FileNotFoundError:
            remaining -= 1; total -= size; removed += 1
            continue                    # another prune already took it
        except OSError:
            continue
        # Trash inherits the extract's old mtime; touch it so another
        # process's prune treats it as fresh (mid-restore) and leaves
        # it alone instead of stealing it from under the recheck.
        try: os.utime(trash, None)
        except OSError: pass
        if _extract_lock_fresh(d) or _extract_in_use_fresh(d):
            # A scan/rebuild claimed this extract during the rename
            # window: put it back unless a fresh dir already replaced
            # it (then the trash copy is superseded and safe to drop).
            if not os.path.lexists(d):
                try:
                    os.rename(trash, d)
                    continue
                except OSError:
                    continue            # leave trash; stale cleanup above
        _remove_path(trash)
        if not os.path.lexists(trash):
            # Only clean up the exact stale lock seen before the
            # delete, via rename-verify-restore: identity-check then
            # unlink-by-path still lost a fresh holder's lock when
            # the replacement landed inside that final window.
            if lock_identity is not None and not _extract_lock_fresh(d):
                _unlink_verified(Path(str(d) + ".lock"), lock_identity)
            remaining -= 1; total -= size; removed += 1
    return removed

def _bounded_jadx_methods_bytes(methods):
    """Serialized jadx_methods.json within its own read cap.

    Field/string/param aggregate caps should already fit, but JSON
    escaping and per-method overhead are not counted there. A
    generated file over MAX_JADX_METHODS_JSON_BYTES would be
    rejected by cache validation on every scan (rebuild loop).
    Trim trailing methods until it fits; return (raw, kept)."""
    kept = list(methods)
    raw = json.dumps(kept).encode("utf-8")
    while len(raw) > MAX_JADX_METHODS_JSON_BYTES and kept:
        kept = kept[:len(kept) // 2]
        raw = json.dumps(kept).encode("utf-8")
    return raw, kept

def _bounded_meta_bytes(meta):
    """Serialized meta.json within its own read cap, trimming the
    informational lists (entries/manifest/warnings/hits) if needed.
    dex_info is never trimmed: it is count-capped at generation and
    validation requires it complete."""
    raw = json.dumps(meta, indent=1).encode("utf-8")
    for key in ("entries", "manifest_strings", "warnings"):
        while len(raw) > MAX_META_JSON_BYTES and meta.get(key):
            meta[key] = meta[key][:len(meta[key]) // 2]
            raw = json.dumps(meta, indent=1).encode("utf-8")
    hits = meta.get("location_hits") or {}
    while len(raw) > MAX_META_JSON_BYTES and any(hits.values()):
        for kind in hits:
            hits[kind] = hits[kind][:len(hits[kind]) // 2]
        raw = json.dumps(meta, indent=1).encode("utf-8")
    if len(raw) > MAX_META_JSON_BYTES:
        raise ContainerError("generated extract metadata exceeds cache cap")
    return raw

@contextmanager
def extract_container_held(path, profile, cache_root=None, progress=None):
    """Yield (extract_dir, meta) with the in-use marker held from
    before cache validation until the caller leaves the context.

    Creating the marker only after extract_container returned left a
    window: another process's prune (caps exceeded) could LRU-delete
    the extract between validation and marker creation, and the scan
    then silently returned 0 candidates from a missing dir. The
    marker now exists before _cached() runs and stays through the
    caller's scan phase. (Prune during the earlier source hash is
    harmless: validation then misses and the extract rebuilds.)"""
    path = Path(path)
    try:
        mode = path.stat().st_mode
    except OSError:
        raise ContainerError(f"file not found: {path}")
    if not (stat_module.S_ISDIR(mode) or stat_module.S_ISREG(mode)):
        raise ContainerError(f"not a regular file or folder: {path}")
    keywords = profile.get("keywords", [])
    locations = profile.get("locations", {})
    is_dir = stat_module.S_ISDIR(mode)
    jadx_files = _jadx_files(path) if is_dir else None
    source_file = None
    source_stat = None
    if is_dir:
        sha = _jadx_manifest_hash(path, jadx_files)
    else:
        # Open the source once as a regular file and hash + unzip
        # from that same object. Reopening by path for ZipFile
        # raced a swap to a FIFO/device (hang) or to different
        # bytes than the hash/cache key describes (poisoning).
        try:
            source_file = _open_regular(path)
        except OSError:
            raise ContainerError(f"not a regular file or folder: {path}")
        source_stat = os.fstat(source_file.fileno())
        sha = _sha256_stream(source_file)
        source_file.seek(0)
    cache_root = Path(cache_root) if cache_root else ROOT / "cache"
    kw_hash = hashlib.sha256(json.dumps([keywords, locations], sort_keys=True).encode()).hexdigest()[:12]
    extract_dir = cache_root / "extract" / f"{sha[:24]}-{kw_hash}"
    meta_path = extract_dir / "meta.json"
    def _cached():
        # A symlinked/non-dir extract is never trusted: validation
        # and the scan would read through the link outside cache,
        # and rebuild overwrote the target. Rebuild replaces it
        # with a real dir. meta.json itself is read regular-only
        # and size-capped (FIFO meta hung, huge meta ballooned).
        try:
            if not stat_module.S_ISDIR(extract_dir.lstat().st_mode):
                return None
            meta = json.loads(_read_regular_capped(
                meta_path, MAX_META_JSON_BYTES).decode("utf-8-sig"))
            if _valid_cached_extract(extract_dir, meta):
                return meta
        except Exception:
            pass
        return None
    try:
        with extract_in_use(extract_dir):
            meta = _cached()
            if meta is None:
                with _ExtractLock(extract_dir):
                    meta = _cached()   # another process may have rebuilt it
                    if meta is None:
                        extract_dir, meta = _rebuild_extract(
                            path, is_dir, jadx_files, sha, keywords,
                            locations, extract_dir, meta_path, progress,
                            source_file=source_file, source_stat=source_stat)
            try:
                if extract_dir.is_dir() and not extract_dir.is_symlink():
                    os.utime(extract_dir, None)   # LRU touch for prune
            except OSError: pass
            yield extract_dir, meta
    finally:
        if source_file is not None:
            source_file.close()

def extract_container(path, profile, cache_root=None, progress=None):
    """Returns (extract_dir, meta). Extract dir contains dex files +
    meta.json. Callers that scan the extract afterwards should use
    extract_container_held so prune cannot delete it mid-scan."""
    with extract_container_held(path, profile, cache_root, progress) as result:
        return result

def _rebuild_extract(path, is_dir, jadx_files, sha, keywords, locations,
                     extract_dir, meta_path, progress,
                     source_file=None, source_stat=None):
    # Corrupt or incomplete cache: wipe and rebuild. _remove_path
    # unlinks a symlinked extract itself; rmtree+mkdir(exist_ok)
    # followed the link and overwrote the target's meta/dex.
    _remove_path(extract_dir)
    _ensure_dir(extract_dir)
    acc = {"entries": [], "dexes": [], "dex_hashes": set(), "extract_dir": extract_dir,
           "manifest_strings": [], "manifest_chars": 0, "total_bytes": 0, "entry_count": 0,
           "container_meta": {}, "jadx_methods": [], "warnings": [], "temp_bytes": 0,
           "location_hits": {"manifest": [], "resources": [], "assets": [], "native": []}}
    try:
        if progress: progress("unpack", f"unpacking {path.name}")
        if is_dir:
            _jadx_folder(path, keywords, acc, jadx_files)
        else:
            # ZipFile on the already-open regular file object, never
            # the path: see extract_container_held.
            if source_file is None:
                source_file = _open_regular(path)
                source_stat = os.fstat(source_file.fileno())
                close_source = True
            else:
                close_source = False
            try:
                source_file.seek(0)
                with zipfile.ZipFile(source_file) as zf:
                    _scan_zip(zf, "", keywords, locations, acc)
            except zipfile.BadZipFile as e:
                raise ContainerError(
                    "not an APK/XAPK/APKM/ZIP file or corrupt zip "
                    f"container: {e}")
            finally:
                if close_source:
                    source_file.close()
        if not acc["dexes"] and not acc["jadx_methods"]:
            raise ContainerError("no classes*.dex found in container (and not a jadx folder)")
        jadx_methods_sha = None
        if acc["jadx_methods"]:
            raw, kept = _bounded_jadx_methods_bytes(acc["jadx_methods"])
            if len(kept) < len(acc["jadx_methods"]):
                _add_warning(acc,
                    f"jadx methods trimmed to {len(kept)} to fit the "
                    "generated cache size cap")
                acc["jadx_methods"] = kept
            jadx_methods_sha = hashlib.sha256(raw).hexdigest()
            _atomic_write_bytes(extract_dir / "jadx_methods.json", raw)
        pkg, ver = _package_version(acc["manifest_strings"], acc["container_meta"])
        for k in acc["location_hits"]:
            acc["location_hits"][k] = list(dict.fromkeys(acc["location_hits"][k]))[:200]
        meta = {"package": pkg, "version": ver[:MAX_WARNING_CHARS], "sha256": sha,
                "source_name": path.name[:MAX_ENTRY_NAME_CHARS], "entries": acc["entries"][:MAX_ENTRIES],
                "manifest_strings": acc["manifest_strings"][:2000],
                "location_hits": acc["location_hits"], "warnings": acc["warnings"],
                "dex_count": len(acc["dexes"]),
                "dex_files": [name for name, _ in acc["dexes"]],
                "dex_info": [{"name": name, "sha256": digest,
                              "size": (extract_dir / name).stat().st_size,
                              "mtime_ns": (extract_dir / name).stat().st_mtime_ns,
                              "spot_sha256": _spot_hash(extract_dir / name)}
                             for name, digest in acc["dexes"]],
                "source_size": (source_stat.st_size if source_stat else None),
                "source_mtime_ns": (source_stat.st_mtime_ns
                                    if source_stat else None),
                "jadx_methods_sha256": jadx_methods_sha,
                "jadx": bool(acc["jadx_methods"])}
        _atomic_write_bytes(meta_path, _bounded_meta_bytes(meta))
        return extract_dir, meta
    except BaseException:
        # Never leave a partial extract behind to poison the next scan.
        _remove_path(extract_dir)
        raise
