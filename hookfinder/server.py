import hashlib, io, json, re, threading, time, traceback, uuid, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import container as container_mod
from . import emulator as emulator_mod
from . import export_patch, scanner_py, scoring
from .profiles import Store, PROFILE_IDS, merge_profiles, profile_hash, validate_profile

ROOT = Path(__file__).resolve().parent.parent

class App:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.store = Store(self.root)
        self.store.ensure_defaults()
        self.jobs = {}
        self.lock = threading.Lock()
        self.uploads = {}
        (self.root / "cache" / "uploads").mkdir(parents=True, exist_ok=True)
        (self.root / "output").mkdir(parents=True, exist_ok=True)

    def scan(self, source_path, category, mode, progress):
        settings = self.store.load_settings()
        if category == "all":
            profile = merge_profiles([self.store.load_profile(p) for p in PROFILE_IDS if p != "custom"])
            profile["id"] = "custom"; profile["label"] = "All categories"
        else:
            profile = self.store.load_profile(category)
        progress("unpack", "unpacking container")
        extract_dir, meta = container_mod.extract_container(
            source_path, profile, self.root / "cache", progress)
        # evidence cache
        cache_key = hashlib.sha256(
            (meta.get("sha256", "") + profile_hash(profile) + str(extract_dir) + "scanner-v5").encode()).hexdigest()[:24]
        cache_file = self.root / "cache" / f"evidence-{cache_key}.json"
        if cache_file.exists() and meta.get("sha256"):
            evidence = json.loads(cache_file.read_text(encoding="utf-8"))
            progress("scan", "loaded cached evidence")
        else:
            progress("scan", "scanning dex / call graph")
            evidence = scanner_py.scan_with_core_or_fallback(
                extract_dir, profile, meta, self.root,
                rejected_cap=int(settings["scan"].get("rejected_cap", 500)), progress=progress)
            if meta.get("sha256"):
                cache_file.write_text(json.dumps(evidence), encoding="utf-8")
        progress("score", "scoring tiers")
        result = scoring.apply_scoring(evidence, profile, settings)
        result["category"] = category
        result["profile_label"] = profile.get("label", category)
        result["mode"] = mode
        result["emulator"] = {"status": "not-run", "reason": "results-only mode", "results": []}
        if mode == "emulator":
            progress("emulator", "emulator testing")
            tester = emulator_mod.EmulatorTester(
                settings, category=("telemetry" if category == "telemetry" else "ads"),
                progress=progress)
            pkg = settings["emulator"].get("package") or result["app"].get("package", "")
            result["emulator"] = tester.test(result["candidates"], pkg)
        return result

    def run_job(self, job_id, source_path, category, mode):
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

def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _send(self, code, body, ctype="application/json", filename=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)
        def _json_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")
        def do_GET(self):
            u = urlparse(self.path); path = u.path
            try:
                if path in ("/", "/index.html"):
                    ui = (app.root / "hookfinder" / "ui.html").read_text(encoding="utf-8")
                    return self._send(200, ui, "text/html; charset=utf-8")
                if path == "/api/state":
                    return self._send(200, {"profiles": app.store.load_all_profiles(),
                                            "settings": app.store.load_settings(),
                                            "profile_ids": PROFILE_IDS})
                if path.startswith("/api/job/"):
                    job = app.jobs.get(path.split("/")[-1])
                    if not job: return self._send(404, {"error": "unknown job"})
                    return self._send(200, {k: job.get(k) for k in
                                            ("status", "stage", "message", "log", "error", "result")})
                m = re.fullmatch(r"/api/profile/(\w+)/export", path)
                if m:
                    p = app.store.load_profile(m.group(1))
                    return self._send(200, json.dumps(p, indent=2), "application/json",
                                      filename=f"hookfinder-{m.group(1)}-profile.json")
                return self._send(404, {"error": "not found"})
            except Exception as e:
                return self._send(400, {"error": str(e)})
        def do_POST(self):
            u = urlparse(self.path); path = u.path; qs = parse_qs(u.query)
            try:
                if path == "/api/upload":
                    name = Path(qs.get("filename", ["upload.apk"])[0]).name or "upload.apk"
                    settings = app.store.load_settings()
                    max_bytes = int(settings["scan"].get("max_upload_mb", 1024)) * 1024 * 1024
                    length = int(self.headers.get("Content-Length") or 0)
                    if length <= 0: return self._send(400, {"error": "empty upload"})
                    if length > max_bytes: return self._send(413, {"error": "file too large (raise max_upload_mb in Settings)"})
                    uid = uuid.uuid4().hex[:16]
                    dest = app.root / "cache" / "uploads" / f"{uid}-{name}"
                    remaining = length
                    with open(dest, "wb") as f:
                        while remaining > 0:
                            chunk = self.rfile.read(min(1024 * 1024, remaining))
                            if not chunk: break
                            f.write(chunk); remaining -= len(chunk)
                    app.uploads[uid] = str(dest)
                    return self._send(200, {"upload_id": uid, "filename": name, "size": length})
                body = self._json_body()
                if path == "/api/scan":
                    with app.lock:
                        if any(j["status"] == "running" for j in app.jobs.values()):
                            return self._send(409, {"error": "a scan is already running"})
                        source = body.get("path", "").strip()
                        if body.get("upload_id"):
                            source = app.uploads.get(body["upload_id"], "")
                            if not source: return self._send(400, {"error": "unknown upload"})
                        if not source: return self._send(400, {"error": "pick a file or enter a path"})
                        category = body.get("category", "ads")
                        if category not in PROFILE_IDS + ["all"]:
                            return self._send(400, {"error": "unknown category"})
                        mode = body.get("mode", "results")
                        if mode not in ("results", "emulator"):
                            return self._send(400, {"error": "unknown mode"})
                        job_id = uuid.uuid4().hex[:16]
                        app.jobs[job_id] = {"status": "running", "stage": "start",
                                            "message": "starting", "log": [], "error": None, "result": None}
                    t = threading.Thread(target=app.run_job, args=(job_id, source, category, mode), daemon=True)
                    t.start()
                    return self._send(200, {"job_id": job_id})
                if path == "/api/settings":
                    return self._send(200, {"settings": app.store.save_settings(body.get("settings", body))})
                m = re.fullmatch(r"/api/profile/(\w+)", path)
                if m:
                    profile = body.get("profile", body)
                    if profile.get("id") != m.group(1):
                        return self._send(400, {"error": "profile id mismatch"})
                    return self._send(200, {"profile": app.store.save_profile(profile)})
                m = re.fullmatch(r"/api/profile/(\w+)/reset", path)
                if m:
                    return self._send(200, {"profile": app.store.reset_profile(m.group(1))})
                if path == "/api/profile/import":
                    profile = validate_profile(body.get("profile", body))
                    return self._send(200, {"profile": app.store.save_profile(profile)})
                if path in ("/api/export/report", "/api/export/patch", "/api/export/json"):
                    result = body.get("result") or {}
                    category = result.get("category", "ads")
                    profile = (merge_profiles([app.store.load_profile(p) for p in PROFILE_IDS if p != "custom"])
                               if category == "all" else app.store.load_profile(category))
                    selected_ids = set(body.get("selected") or [])
                    cands = [c for c in result.get("candidates", []) + result.get("rejected", [])
                             if not selected_ids or c.get("id") in selected_ids]
                    if path == "/api/export/report":
                        return self._send(200, export_patch.report_html(result, profile),
                                          "text/html; charset=utf-8", filename="hookfinder-report.html")
                    if path == "/api/export/json":
                        return self._send(200, json.dumps(result, indent=2), "application/json",
                                          filename="hookfinder-result.json")
                    data = export_patch.patch_zip(cands, profile, result.get("app", {}))
                    return self._send(200, data, "application/zip", filename="hookfinder-patch.zip")
                if path == "/api/emulator/test":
                    result = body.get("result") or {}
                    settings = app.store.load_settings()
                    category = result.get("category", "ads")
                    tester = emulator_mod.EmulatorTester(
                        settings, category=("telemetry" if category == "telemetry" else "ads"))
                    pkg = settings["emulator"].get("package") or result.get("app", {}).get("package", "")
                    emu = tester.test(result.get("candidates", []), pkg)
                    # strip screenshots bytes if any
                    return self._send(200, {"emulator": emu})
                return self._send(404, {"error": "not found"})
            except Exception as e:
                return self._send(400, {"error": str(e)})
    return Handler

def serve(root=ROOT, port=8765, open_browser=True):
    app = App(root)
    last_err = None
    for candidate in range(port, port + 50):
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
