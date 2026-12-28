import hashlib, io, json, os, re, stat as stat_module, threading, time, traceback, uuid, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import container as container_mod
from . import emulator as emulator_mod
from . import export_patch, scanner_py, scoring
from .profiles import (Store, PROFILE_IDS, merge_profiles, profile_hash,
                       validate_profile, stripped_profile_keys,
                       stripped_settings_keys)

ROOT = Path(__file__).resolve().parent.parent
SCANNER_VERSION = "scanner-v6"
MAX_JSON_BODY = 64 * 1024 * 1024   # export results can be large, still bounded
MAX_RETAINED_JOBS = 20
MAX_EVIDENCE_CACHE_FILES = 40
MAX_EVIDENCE_CACHE_BYTES = 512 * 1024 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_UPLOAD_AGE_SECONDS = 24 * 3600   # startup sweep of orphaned uploads
UPLOAD_REGISTRY_FRESH_SECONDS = 300  # heartbeat freshness protecting uploads
MAX_REGISTRY_BYTES = 1024 * 1024        # upload registry read cap
MAX_EVIDENCE_JSON_BYTES = 128 * 1024**2 # cached evidence read cap

def _atomic_write_bytes(path, data):
    import tempfile
    path = Path(path); container_mod._ensure_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    aside = None
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        if path.is_dir() and not path.is_symlink():
            aside = container_mod._rename_aside(path)
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        if aside is not None and not os.path.lexists(path):
            try: os.rename(aside, path)
            except OSError: pass
        raise

def _core_fingerprint(root):
    # Fingerprint the binary the scanner actually runs on this OS.
    for name in (("core.exe",) if os.name == "nt" else ("core",)):
        p = Path(root) / "core" / name
        if os.path.lexists(p):
            try:
                st = p.lstat()
                if not stat_module.S_ISREG(st.st_mode):
                    return f"{name}:unreadable"   # FIFO core hung hashing
                h = hashlib.sha256()
                with container_mod._open_regular(p) as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(chunk)
                return f"{name}:{st.st_size}:{st.st_mtime_ns}:{h.hexdigest()[:16]}"
            except OSError:
                return f"{name}:unreadable"
    return "no-core"

def sanitize_upload_name(name):
    name = Path(str(name or "upload.apk").replace("\\", "/")).name
    name = name.split(":")[0]                      # strip NTFS ADS (file.apk:evil)
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    if not name:
        name = "upload.apk"
    stem, dot, ext = name.rpartition(".")
    if dot and len(ext) <= 10:
        stem = stem[:80].strip(" .") or "upload"
        name = f"{stem}.{ext}"
    else:
        name = name[:90].strip(" .") or "upload.apk"
    if name.split(".")[0].upper() in ("CON", "PRN", "AUX", "NUL") or \
            re.fullmatch(r"(COM|LPT)[1-9]", name.split(".")[0].upper()):
        name = "_" + name
    return name

def _valid_evidence(ev):
    """Shape-check cached evidence; a dict with candidates="x" must not
    poison every later scan of that APK/profile."""
    if not isinstance(ev, dict):
        return False
    if not isinstance(ev.get("candidates"), list) or \
            not all(isinstance(c, dict) for c in ev["candidates"]):
        return False
    if "rejected" in ev and (not isinstance(ev["rejected"], list)
            or not all(isinstance(c, dict) for c in ev["rejected"])):
        return False
    for k in ("app", "funnel"):
        if k in ev and not isinstance(ev[k], dict):
            return False
    return True

def _check_extract_present(extract_dir, meta):
    """Hard-fail when meta says dexes exist but they are not on disk.

    Defense in depth for the prune race: scanning a missing extract
    used to return a silent 0-candidate result presented as real.
    A clear error (rescan rebuilds the extract) beats a fake empty
    funnel."""
    extract_dir = Path(extract_dir)
    meta = meta if isinstance(meta, dict) else {}
    if meta.get("jadx"):
        jm = extract_dir / "jadx_methods.json"
        if jm.is_symlink() or not jm.is_file():
            raise RuntimeError(
                "extract cache incomplete: jadx_methods.json is missing; "
                "rescan to rebuild the extract")
        return
    dex_files = meta.get("dex_files")
    dex_files = dex_files if isinstance(dex_files, list) else []
    dex_count = meta.get("dex_count")
    dex_count = dex_count if isinstance(dex_count, int) \
        and not isinstance(dex_count, bool) else len(dex_files)
    if len(dex_files) > container_mod.MAX_DEX_COUNT \
            or len(set(map(str, dex_files))) != len(dex_files) \
            or dex_count > container_mod.MAX_DEX_COUNT:
        raise RuntimeError(
            "extract cache incomplete: dex list is duplicated or over "
            "the dex count cap; rescan to rebuild the extract")
    missing = [str(name) for name in dex_files
               if (extract_dir / Path(str(name)).name).is_symlink()
               or not (extract_dir / Path(str(name)).name).is_file()]
    on_disk = len(list(extract_dir.glob("*.dex"))) \
        if extract_dir.is_dir() else 0
    if missing or on_disk < dex_count or dex_count <= 0:
        raise RuntimeError(
            f"extract cache incomplete: meta lists {dex_count} dex "
            f"file(s), {on_disk} on disk"
            + (f", missing {', '.join(missing)}" if missing else "")
            + "; rescan to rebuild the extract")

class App:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.store = Store(self.root)
        self.store.ensure_defaults()
        self.jobs = {}
        self.lock = threading.Lock()
        self.busy = False          # shared scan/emulator concurrency gate
        self.uploads = {}
        self.uploads_in_use = set()   # upload_ids a running scan is reading
        self._evidence_scoring_failures = set()  # cache keys scoring rejects
        container_mod._ensure_dir(self.root / "cache" / "uploads")
        # Per-process upload registry with heartbeat: a second HookFinder
        # process sharing this root registers its retained uploads here,
        # so startup sweep never deletes another live process's upload
        # (age alone only protected recent ones; retention is for rescan
        # and can legitimately exceed 24h in a long-lived process).
        self._registry_path = (self.root / "cache" / "uploads" /
                               f".registry-{os.getpid()}-{uuid.uuid4().hex[:8]}.json")
        self._sweep_orphan_uploads()
        try:
            container_mod.prune_extract_cache(self.root / "cache")
        except Exception:
            pass
        self._write_upload_registry()
        threading.Thread(target=self._registry_heartbeat, daemon=True).start()
        container_mod._ensure_dir(self.root / "output")

    def _write_upload_registry(self):
        try:
            names = sorted(Path(v).name for v in list(self.uploads.values()))
            _atomic_write_bytes(self._registry_path,
                                json.dumps({"pid": os.getpid(),
                                            "uploads": names}).encode())
        except Exception:
            pass

    def _registry_heartbeat(self):
        while True:
            time.sleep(60)
            self._write_upload_registry()

    def _sweep_orphan_uploads(self):
        """Delete upload files orphaned by a previous process: older than
        24h AND not registered by a live (fresh-heartbeat) process."""
        uploads_dir = self.root / "cache" / "uploads"
        protected = set()
        now = time.time()
        try:
            registries = list(uploads_dir.glob(".registry-*.json"))
        except OSError:
            registries = []
        for reg in registries:
            if reg == self._registry_path:
                continue
            try:
                lst = reg.lstat()
                age = now - lst.st_mtime
                if not stat_module.S_ISREG(lst.st_mode) \
                        or lst.st_size > MAX_REGISTRY_BYTES:
                    # A live registry is a small regular file written
                    # atomically. A fresh FIFO registry hung App
                    # startup forever; a huge one ballooned RAM.
                    # Planted/corrupt: remove it, protect nothing.
                    # _remove_path: a registry that is a directory
                    # made unlink() raise and survived every sweep.
                    container_mod._remove_path(reg)
                    continue
                if age <= UPLOAD_REGISTRY_FRESH_SECONDS:
                    data = json.loads(container_mod._read_regular_capped(
                        reg, MAX_REGISTRY_BYTES).decode("utf-8-sig"))
                    if isinstance(data, dict):
                        for name in data.get("uploads", []):
                            protected.add(Path(str(name)).name)
                elif age > MAX_UPLOAD_AGE_SECONDS:
                    container_mod._remove_path(reg)  # dead registry
            except Exception:
                pass
        cutoff = now - MAX_UPLOAD_AGE_SECONDS
        try:
            for f in uploads_dir.iterdir():
                try:
                    if f.name.startswith(".registry-"):
                        continue
                    lst = f.lstat()
                    if lst.st_mtime >= cutoff or f.name in protected:
                        continue
                    # Regular upload, planted FIFO/link, or orphan
                    # sidecar/upload directory: directories were
                    # skipped forever and accumulated in uploads/.
                    container_mod._remove_path(f)
                except OSError:
                    pass
        except OSError:
            pass

    # -- housekeeping -------------------------------------------------
    def _prune_jobs_locked(self):
        finished = [j for j in self.jobs.values() if j["status"] != "running"]
        excess = len(finished) - MAX_RETAINED_JOBS
        if excess > 0:
            for job in finished[:excess]:
                self.jobs.pop(job["id"], None)

    def _prune_evidence_cache(self):
        try:
            files = sorted((self.root / "cache").glob("evidence-*.json"),
                           key=lambda p: p.lstat().st_mtime)
        except OSError:
            return
        total = 0
        sizes = []
        for p in files:
            try:
                sizes.append((p, p.lstat().st_size)); total += sizes[-1][1]
            except OSError:
                pass
        while sizes and (len(sizes) > MAX_EVIDENCE_CACHE_FILES
                         or total > MAX_EVIDENCE_CACHE_BYTES):
            p, size = sizes.pop(0)
            try:
                p.unlink(); total -= size
            except OSError:
                pass

    def _delete_upload(self, upload_id):
        if not upload_id:
            return
        with self.lock:
            dest = self.uploads.pop(upload_id, None)
            self.uploads_in_use.discard(upload_id)
        if dest:
            try: Path(dest).unlink()
            except OSError: pass
            self._write_upload_registry()
    def _evict_uploads_locked(self, cap=10):
        """Drop oldest uploads beyond cap; never one a scan is using.
        Caller must hold self.lock. Returns paths to unlink."""
        paths = []
        while len(self.uploads) >= cap:
            victim = next((u for u in self.uploads
                           if u not in self.uploads_in_use), None)
            if victim is None:
                break                   # all in use: allow exceeding cap
            paths.append(self.uploads.pop(victim))
        return paths

    # -- scanning ------------------------------------------------------
    def scan(self, source_path, category, mode, progress):
        settings = self.store.load_settings()
        if category == "all":
            profile = merge_profiles([self.store.load_profile(p) for p in PROFILE_IDS if p != "custom"])
            profile["id"] = "custom"; profile["label"] = "All categories"
        else:
            profile = self.store.load_profile(category)
        progress("unpack", "unpacking container")
        # The in-use marker is created inside extract_container_held
        # before cache validation and held through the whole scan
        # phase: creating it after extract returned left a window
        # where another process's prune could delete the extract
        # and the scan silently returned 0 candidates.
        with container_mod.extract_container_held(
                source_path, profile, self.root / "cache", progress) \
                as (extract_dir, meta):
            return self._scan_extracted(extract_dir, meta, profile,
                                        settings, category, mode, progress)

    def _scan_extracted(self, extract_dir, meta, profile, settings,
                        category, mode, progress):
        _check_extract_present(extract_dir, meta)
        try:
            container_mod.prune_extract_cache(self.root / "cache",
                                              keep_dir=extract_dir)
        except Exception:
            pass
        rejected_cap = int(settings["scan"].get("rejected_cap", 500))
        cache_key = hashlib.sha256(json.dumps({
            "sha": meta.get("sha256", ""), "profile": profile_hash(profile),
            "extract": str(extract_dir), "scanner": SCANNER_VERSION,
            "rejected_cap": rejected_cap, "core": _core_fingerprint(self.root),
        }, sort_keys=True).encode()).hexdigest()[:24]
        cache_file = self.root / "cache" / f"evidence-{cache_key}.json"
        def load_cached():
            if os.path.lexists(cache_file) and meta.get("sha256"):
                try:
                    # Regular-only + capped: FIFO evidence hung the
                    # scan, huge planted evidence ballooned RAM.
                    loaded = json.loads(container_mod._read_regular_capped(
                        cache_file, MAX_EVIDENCE_JSON_BYTES)
                        .decode("utf-8-sig"))
                    if _valid_evidence(loaded):
                        progress("scan", "loaded cached evidence")
                        return loaded
                except Exception:
                    pass
                # Corrupt or shape-invalid cache: delete, never trust again.
                try: cache_file.unlink()
                except OSError: pass
            return None
        def run_scan():
            progress("scan", "scanning dex / call graph")
            return scanner_py.scan_with_core_or_fallback(
                extract_dir, profile, meta, self.root,
                rejected_cap=rejected_cap, progress=progress)
        def write_cache(ev):
            # Only after scoring succeeds: caching evidence scoring
            # rejects would force a full rescan on every attempt.
            if meta.get("sha256"):
                raw = json.dumps(ev).encode("utf-8")
                # Skip, never trim: evidence over the read cap would
                # be deleted as corrupt on the next scan and force a
                # rescan loop; trimming candidates/rejected would
                # silently change later scoring/resurrect behavior.
                if len(raw) <= MAX_EVIDENCE_JSON_BYTES:
                    _atomic_write_bytes(cache_file, raw)
                self._prune_evidence_cache()
        evidence = load_cached()
        from_cache = evidence is not None
        if evidence is None:
            evidence = run_scan()
        progress("score", "scoring tiers")
        try:
            result = scoring.apply_scoring(evidence, profile, settings)
        except Exception:
            if not from_cache or cache_key in self._evidence_scoring_failures:
                raise
            # Cached evidence passed shape check but broke scoring:
            # rescan once. If rescanned evidence scores, replace cache;
            # if it also fails, scoring itself is rejecting (settings/
            # profile), so remember the key and keep the cache: later
            # attempts fail fast on cached evidence, no rescan loop.
            fresh = run_scan()
            try:
                result = scoring.apply_scoring(fresh, profile, settings)
            except Exception:
                self._evidence_scoring_failures.add(cache_key)
                raise
            evidence = fresh
            from_cache = False
        if not from_cache:
            write_cache(evidence)
            self._evidence_scoring_failures.discard(cache_key)
        result["category"] = category
        result["profile_label"] = profile.get("label", category)
        result["profile_snapshot"] = profile
        result["mode"] = mode
        result["emulator"] = {"status": "not-run", "reason": "results-only mode", "results": []}
        if mode == "emulator":
            progress("emulator", "emulator testing")
            tester = emulator_mod.EmulatorTester(
                settings, category=category, keywords=profile.get("keywords"),
                output_dir=str(self.root / "output" / "emulator"),
                progress=progress)
            pkg = settings["emulator"].get("package") or result["app"].get("package", "")
            result["emulator"] = tester.test(result["candidates"], pkg)
        return result

    def run_job(self, job_id, source_path, category, mode, upload_id=None):
        job = self.jobs[job_id]
        def progress(stage, msg):
            job["stage"] = stage; job["message"] = msg
            job["log"].append(f"{stage}: {msg}")
        try:
            job["result"] = self.scan(source_path, category, mode, progress)
            job["status"] = "done"; job["stage"] = "done"; job["message"] = "scan complete"
        except Exception as e:
            job["status"] = "error"; job["error"] = str(e)
            job["trace"] = traceback.format_exc(limit=3)
        finally:
            # Upload stays registered for rescan (category/mode change);
            # eviction cap and startup sweep bound its lifetime.
            with self.lock:
                self.uploads_in_use.discard(upload_id)
            with self.lock:
                self.busy = False
                self._prune_jobs_locked()

def _host_ok(host_header):
    if not host_header or not isinstance(host_header, str):
        return False
    host = host_header.strip()
    m = re.fullmatch(r"(?:\[(::1)\]|(127\.0\.0\.1|localhost))(?::(\d{1,5}))?",
                     host, re.IGNORECASE)
    if not m:
        return False
    if m.group(3) is not None and not (1 <= int(m.group(3)) <= 65535):
        return False
    return True

def _origin_ok(headers, server_port=None):
    """Reject cross-origin browser POSTs (CSRF). Same-origin UI sends an
    Origin/Referer for this exact loopback origin (scheme http, same port);
    other local web apps on other localhost ports are rejected too.
    Non-browser clients send neither header."""
    for key in ("Origin", "Referer"):
        value = headers.get(key)
        if value:
            try:
                parsed = urlparse(value)
                port = parsed.port
            except Exception:
                return False
            if parsed.scheme != "http":
                return False
            if (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
                return False
            if server_port is not None and port != server_port:
                return False
    return True

def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _send(self, code, body, ctype="application/json", filename=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            try:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if getattr(self, "close_connection", False):
                    self.send_header("Connection", "close")
                if filename:
                    safe = sanitize_upload_name(filename)
                    self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
        def _parse_content_length(self):
            """Content-Length as int, or None if malformed.

            ASCII digits only: \\d is Unicode-aware and int() parses
            e.g. Arabic-Indic digits, which no HTTP client sends.
            Convert the zero-stripped value, never the raw header:
            Python's 4,300-digit int() limit counts leading zeros, so
            5,000 zeros + "7" raised ValueError (empty response on
            GET, leaked digit-limit text on POST) even though the
            significant-digit check passed. >18 significant digits is
            not a body size this server will ever read (18 keeps
            merely oversized lengths on the OverflowError/413 path)."""
            raw = self.headers.get("Content-Length")
            if raw is None:
                return 0
            raw = raw.strip()
            if not re.fullmatch(r"[0-9]+", raw):
                return None
            significant = raw.lstrip("0") or "0"
            if len(significant) > 18:
                return None
            return int(significant)
        def _content_length(self, cap):
            length = self._parse_content_length()
            if length is None:
                raise ValueError("invalid Content-Length")
            if length > cap:
                raise OverflowError(f"request body over {cap // 1024**2} MiB cap")
            return length
        def _json_body(self):
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                raise PermissionError("JSON APIs require Content-Type: application/json")
            length = self._content_length(MAX_JSON_BODY)
            raw = self.rfile.read(length) if length else b"{}"
            if len(raw) != length:
                raise ValueError("request body truncated")
            self._body_consumed = True
            data = json.loads(raw.decode("utf-8-sig") or "{}")
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data
        def _reject_unread(self, code, msg):
            # Early reject with request body still unread: close the
            # connection so leftover bytes are not parsed as the next
            # keep-alive request line.
            self.close_connection = True
            return self._send(code, {"error": msg})
        def _guard(self):
            if not _host_ok(self.headers.get("Host")):
                self._reject_unread(403, "forbidden host"); return False
            # Request-smuggling shapes: duplicate Content-Length or any
            # Transfer-Encoding. Reject and close the connection so unread
            # bytes cannot poison the next keep-alive request.
            if len(self.headers.get_all("Content-Length") or []) > 1 or \
                    self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                self._send(400, {"error": "duplicate Content-Length / "
                                          "Transfer-Encoding not accepted"})
                return False
            return True
        def _drain_body_or_close(self):
            raw = self.headers.get("Content-Length")
            if raw is None:
                return
            # Same rule as _content_length: negative/signed/garbage
            # lengths (e.g. -5 with body bytes following) must close the
            # connection, not return early and leave the body to be
            # parsed as the next keep-alive request line. Parsing goes
            # through _parse_content_length so huge-digit and
            # leading-zero headers cannot raise here (outside
            # do_GET's try, the client got an empty response).
            length = self._parse_content_length()
            if length is None:
                self.close_connection = True
                return
            if length == 0:
                return
            if length > MAX_JSON_BODY:
                self.close_connection = True
                return
            try:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        self.close_connection = True
                        break
                    remaining -= len(chunk)
            except Exception:
                self.close_connection = True
        def _method_not_allowed(self):
            self._body_consumed = False
            self.close_connection = True
            return self._send(405, {"error": "method not allowed"})
        do_PUT = _method_not_allowed
        do_PATCH = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_OPTIONS = _method_not_allowed
        def do_HEAD(self):
            self._body_consumed = False
            self.close_connection = True
            try:
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            except (BrokenPipeError, ConnectionResetError):
                pass
        def do_GET(self):
            self._body_consumed = False
            if not self._guard(): return
            self._drain_body_or_close()
            u = urlparse(self.path); path = u.path
            try:
                if path in ("/", "/index.html"):
                    ui = container_mod._read_regular_capped(
                        app.root / "hookfinder" / "ui.html",
                        16 * 1024**2).decode("utf-8")
                    return self._send(200, ui, "text/html; charset=utf-8")
                if path == "/api/state":
                    profiles = app.store.load_all_profiles()
                    settings = app.store.load_settings()
                    return self._send(200, {"profiles": profiles,
                                            "settings": settings,
                                            "warnings": list(app.store.warnings),
                                            "profile_ids": PROFILE_IDS})
                if path.startswith("/api/job/"):
                    job = app.jobs.get(path.split("/")[-1])
                    if not job: return self._send(404, {"error": "unknown job"})
                    return self._send(200, {k: job.get(k) for k in
                                            ("status", "stage", "message", "log", "error", "result")})
                m = re.fullmatch(r"/api/profile/(\w+)/export", path)
                if m:
                    if m.group(1) not in PROFILE_IDS:
                        return self._send(404, {"error": "unknown profile"})
                    p = app.store.load_profile(m.group(1))
                    return self._send(200, json.dumps(p, indent=2), "application/json",
                                      filename=f"hookfinder-{m.group(1)}-profile.json")
                return self._send(404, {"error": "not found"})
            except Exception as e:
                if self.headers.get("Content-Length") not in (None, "0"):
                    self.close_connection = True
                return self._send(400, {"error": str(e)})
        def do_POST(self):
            self._body_consumed = False
            if not self._guard(): return
            if not _origin_ok(self.headers, self.server.server_address[1]):
                return self._reject_unread(403, "cross-origin request rejected")
            u = urlparse(self.path); path = u.path; qs = parse_qs(u.query)
            try:
                if path == "/api/upload":
                    name = sanitize_upload_name(qs.get("filename", ["upload.apk"])[0])
                    settings = app.store.load_settings()
                    max_bytes = int(settings["scan"].get("max_upload_mb", 1024)) * 1024 * 1024
                    try:
                        length = self._content_length(max_bytes)
                    except OverflowError:
                        return self._reject_unread(413, "file too large (raise max_upload_mb in Settings)")
                    if length <= 0: return self._send(400, {"error": "empty upload"})
                    uid = uuid.uuid4().hex[:16]
                    dest = app.root / "cache" / "uploads" / f"{uid}-{name}"
                    container_mod._ensure_dir(dest.parent)
                    remaining = length
                    try:
                        with open(dest, "wb") as f:
                            while remaining > 0:
                                chunk = self.rfile.read(min(1024 * 1024, remaining))
                                if not chunk: break
                                f.write(chunk); remaining -= len(chunk)
                    except Exception:
                        try: dest.unlink()
                        except OSError: pass
                        raise
                    if remaining != 0:
                        try: dest.unlink()
                        except OSError: pass
                        return self._reject_unread(400, "upload truncated; file discarded")
                    self._body_consumed = True
                    # Cap retained uploads: drop oldest beyond 10, never
                    # one a running scan is reading. Guarded by app.lock.
                    with app.lock:
                        evicted = app._evict_uploads_locked(10)
                        app.uploads[uid] = str(dest)
                    for old in evicted:
                        try: Path(old).unlink()
                        except OSError: pass
                    app._write_upload_registry()
                    return self._send(200, {"upload_id": uid, "filename": name, "size": length})
                body = self._json_body()
                if path == "/api/scan":
                    with app.lock:
                        if app.busy:
                            return self._send(409, {"error": "a scan or emulator test is already running"})
                        source = body.get("path", "")
                        if not isinstance(source, str):
                            return self._send(400, {"error": "path must be text"})
                        source = source.strip()
                        upload_id = body.get("upload_id")
                        if upload_id:
                            source = app.uploads.get(upload_id, "")
                            if not source: return self._send(400, {"error": "unknown upload"})
                        if not source: return self._send(400, {"error": "pick a file or enter a path"})
                        category = body.get("category", "ads")
                        if category not in PROFILE_IDS + ["all"]:
                            return self._send(400, {"error": "unknown category"})
                        mode = body.get("mode", "results")
                        if mode not in ("results", "emulator"):
                            return self._send(400, {"error": "unknown mode"})
                        job_id = uuid.uuid4().hex[:16]
                        app.jobs[job_id] = {"id": job_id, "status": "running", "stage": "start",
                                            "message": "starting", "log": [], "error": None, "result": None}
                        app.busy = True
                        if upload_id:
                            app.uploads_in_use.add(upload_id)
                        app._prune_jobs_locked()
                    t = threading.Thread(target=app.run_job,
                                         args=(job_id, source, category, mode, upload_id),
                                         daemon=True)
                    try:
                        t.start()
                    except Exception as e:
                        with app.lock:
                            app.busy = False
                            app.uploads_in_use.discard(upload_id)
                            if job_id in app.jobs:
                                app.jobs[job_id].update(status="error",
                                                        error=f"could not start scan thread: {e}")
                        return self._send(500, {"error": f"could not start scan thread: {e}"})
                    return self._send(200, {"job_id": job_id})
                if path == "/api/settings":
                    incoming = body.get("settings", body)
                    known = {"mode", "depth", "auto_advance", "thresholds",
                             "weights", "emulator", "scan"}
                    if not isinstance(incoming, dict) or not (set(incoming) & known):
                        return self._send(400, {"error": "settings object with at "
                                                "least one known key is required; "
                                                "refusing to reset settings to defaults"})
                    return self._send(200, {"settings": app.store.save_settings(incoming),
                                            "stripped_keys": stripped_settings_keys(incoming)})
                if path == "/api/profile/import":
                    raw_profile = body.get("profile", body)
                    profile = validate_profile(raw_profile)
                    return self._send(200, {"profile": app.store.save_profile(profile),
                                            "stripped_keys": stripped_profile_keys(raw_profile)})
                m = re.fullmatch(r"/api/profile/(\w+)/reset", path)
                if m:
                    if m.group(1) not in PROFILE_IDS:
                        return self._send(404, {"error": "unknown profile"})
                    return self._send(200, {"profile": app.store.reset_profile(m.group(1))})
                m = re.fullmatch(r"/api/profile/(\w+)", path)
                if m:
                    if m.group(1) not in PROFILE_IDS:
                        return self._send(404, {"error": "unknown profile"})
                    profile = body.get("profile", body)
                    if not isinstance(profile, dict) or profile.get("id") != m.group(1):
                        return self._send(400, {"error": "profile id mismatch"})
                    return self._send(200, {"profile": app.store.save_profile(profile),
                                            "stripped_keys": stripped_profile_keys(profile)})
                if path in ("/api/export/report", "/api/export/patch", "/api/export/json"):
                    result = body.get("result") or {}
                    if not isinstance(result, dict):
                        return self._send(400, {"error": "result must be an object"})
                    selected = body.get("selected", None)
                    if selected is not None:
                        if not isinstance(selected, list):
                            return self._send(400, {"error": "selected must be a list of candidate ids"})
                        if len(selected) == 0:
                            return self._send(400, {"error": "no candidates selected; tick at least one candidate to export"})
                    category = result.get("category", "ads")
                    if category not in PROFILE_IDS + ["all"]:
                        return self._send(400, {"error": "unknown category in result"})
                    merged_ids = [p for p in PROFILE_IDS if p != "custom"]
                    def stored_profile():
                        if category == "all":
                            merged = merge_profiles([app.store.load_profile(p)
                                                     for p in merged_ids])
                            merged["id"] = "custom"; merged["label"] = "All categories"
                            return merged
                        return app.store.load_profile(category)
                    snapshot = result.get("profile_snapshot")
                    profile = None
                    if isinstance(snapshot, dict) and snapshot.get("id"):
                        try:
                            if category != "all" and snapshot.get("id") == category:
                                profile = validate_profile(snapshot)
                            elif category == "all" and snapshot.get("id") == "custom":
                                # All-merge snapshot: validate merged shape by
                                # checking it against a fresh merge's fields.
                                # Caps scale by the merged profile count: a
                                # legitimate merge exceeds every per-profile
                                # list cap, and validating it unscaled silently
                                # fell back to the stored (possibly edited
                                # since the scan) profile.
                                fresh = stored_profile()
                                merged_snap = dict(fresh)
                                merged_snap.update({k: snapshot[k] for k in
                                    ("keywords", "sdk_prefixes", "known_hooks",
                                     "sinks", "excludes", "locations",
                                     "census_only_classes") if k in snapshot})
                                merged_snap["id"] = "custom"
                                profile = validate_profile(
                                    merged_snap, merged_count=len(merged_ids))
                        except Exception:
                            profile = None   # never trust a raw bad snapshot
                    if profile is None:
                        profile = stored_profile()
                    selected_ids = set(selected) if selected is not None else None
                    def keep(c):
                        return selected_ids is None or (isinstance(c, dict)
                                                        and c.get("id") in selected_ids)
                    cands = [c for c in result.get("candidates", []) + result.get("rejected", [])
                             if keep(c)]
                    if selected_ids is not None and not cands:
                        return self._send(400, {"error": "selected ids match no "
                                                "candidates in this result"})
                    # Report/JSON honor the same selection as patch export.
                    export_result = result
                    if selected_ids is not None:
                        export_result = dict(result)
                        export_result["candidates"] = [c for c in result.get("candidates", []) if keep(c)]
                        export_result["rejected"] = [c for c in result.get("rejected", []) if keep(c)]
                    if path == "/api/export/report":
                        return self._send(200, export_patch.report_html(export_result, profile),
                                          "text/html; charset=utf-8", filename="hookfinder-report.html")
                    if path == "/api/export/json":
                        return self._send(200, json.dumps(export_result, indent=2), "application/json",
                                          filename="hookfinder-result.json")
                    data = export_patch.patch_zip(cands, profile, result.get("app", {}))
                    return self._send(200, data, "application/zip", filename="hookfinder-patch.zip")
                if path == "/api/emulator/test":
                    result = body.get("result") or {}
                    if not isinstance(result, dict):
                        return self._send(400, {"error": "result must be an object"})
                    category = result.get("category", "ads")
                    if category not in PROFILE_IDS + ["all"]:
                        return self._send(400, {"error": "unknown category in result"})
                    snap = result.get("profile_snapshot") or {}
                    keywords = snap.get("keywords") if isinstance(snap, dict) else None
                    if keywords is not None and (not isinstance(keywords, list)
                            or not all(isinstance(k, str) for k in keywords)):
                        return self._send(400, {"error": "profile keywords must be a list of strings"})
                    with app.lock:
                        if app.busy:
                            return self._send(409, {"error": "a scan or emulator test is already running"})
                        app.busy = True
                    try:
                        settings = app.store.load_settings()
                        tester = emulator_mod.EmulatorTester(
                            settings, category=category,
                            keywords=keywords,
                            output_dir=str(app.root / "output" / "emulator"))
                        pkg = settings["emulator"].get("package") or result.get("app", {}).get("package", "")
                        emu = tester.test(result.get("candidates", []), pkg)
                    finally:
                        with app.lock:
                            app.busy = False
                    return self._send(200, {"emulator": emu})
                return self._send(404, {"error": "not found"})
            except PermissionError as e:
                if not getattr(self, "_body_consumed", False):
                    return self._reject_unread(415, str(e))
                return self._send(415, {"error": str(e)})
            except OverflowError as e:
                if not getattr(self, "_body_consumed", False):
                    return self._reject_unread(413, str(e))
                return self._send(413, {"error": str(e)})
            except Exception as e:
                if not getattr(self, "_body_consumed", False):
                    return self._reject_unread(400, str(e))
                return self._send(400, {"error": str(e)})
    return Handler

def serve(root=ROOT, port=8765, open_browser=True):
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError("port must be 1..65535")
    app = App(root)
    last_err = None
    for candidate in range(port, min(port + 50, 65536)):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), make_handler(app))
            break
        except OSError as e:
            last_err = e; continue
    else:
        raise RuntimeError(f"no free port near {port}: {last_err}")
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"HookFinder running at {url}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if open_browser:
        try:
            import webbrowser; webbrowser.open(url)
        except Exception:
            print(f"Open this URL in your browser: {url}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return server
