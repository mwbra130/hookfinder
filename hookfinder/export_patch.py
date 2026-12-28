import html, io, json, re, zipfile
from pathlib import Path

def kotlin_escape(s):
    out = []
    for ch in str(s):
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "$":
            out.append("\\$")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7f or 0xD800 <= ord(ch) <= 0xDFFF:
            # Control chars and lone surrogates (dex MUTF-8 can carry them)
            # must be \uXXXX or the Kotlin source / zip encoding breaks.
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)

def _comment_safe(s):
    """Strip CR/LF/control chars so APK-derived text cannot break out of
    a Kotlin line comment or the README structure."""
    return "".join(ch if ord(ch) >= 0x20 and ord(ch) != 0x7f
                   and not 0xD800 <= ord(ch) <= 0xDFFF else " "
                   for ch in str(s if s is not None else "")).strip()

# Android application IDs are ASCII-only; \w would accept "com.exämple".
PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")

def valid_package(package):
    # fullmatch, not match+$: $ also matches before a trailing newline,
    # which would let "com.example\n" into README adb commands.
    return isinstance(package, str) and bool(PACKAGE_RE.fullmatch(package))

_MEANINGFUL_SHORT = {"show", "load", "init", "track", "send", "open", "play",
                     "hide", "stop", "log", "fetch", "start", "close",
                     "flush", "screen"}

def _simple_class(cls):
    """Simple name from a dex descriptor: strip the L...; wrapper first,
    then take the last package segment. Lcom/foo/Load; -> Load (not oad),
    Lads; -> ads, La; -> a."""
    text = str(cls or "")
    if text.startswith("L") and text.endswith(";") and len(text) > 2:
        text = text[1:-1]
    else:
        text = text.rstrip(";")
    return text.split("/")[-1]

def _is_obfuscated(cls):
    # Shared spec with the scanners: len<=2, or [a-z][0-9]*, or
    # len<=4 all-lowercase-alpha. Load/Login/Label are NOT obfuscated;
    # La/dhk/AB/A1/Ab/Lads/Lfoo are.
    simple = _simple_class(cls)
    return (len(simple) <= 2
            or bool(re.fullmatch(r"[a-z]\d*", simple))
            or (len(simple) <= 4 and simple.islower() and simple.isalpha()))

def _name_pinnable(name):
    name = str(name or "")
    return not (len(name) <= 2
                or (len(name) <= 4 and name.islower() and name.isalpha()
                    and name not in _MEANINGFUL_SHORT))

MAX_FLIP = 2**31 - 1  # Flip.active(int) / smali const signed-32 ceiling

def _valid_flip(idx):
    return idx if isinstance(idx, int) and not isinstance(idx, bool) \
        and 1 <= idx <= MAX_FLIP else None

def flip_index_of(c):
    """Permanent flip index from scoring, or None. Missing indexes are
    never invented here: a number invented from the selected subset would
    diverge from the emulator's full-list numbering."""
    return _valid_flip(c.get("flip_index")) if isinstance(c, dict) else None

def _anchors(c):
    strings = c.get("strings") if isinstance(c, dict) else None
    if not isinstance(strings, (list, tuple)):
        return []
    return [s["value"] for s in strings
            if isinstance(s, dict) and isinstance(s.get("value"), str) and s["value"]]

def _weak_fingerprint(c):
    """No usable anchor strings + obfuscated class or short name =
    fingerprint would match by return/params/flags alone. Anchors under
    3 chars are not usable anchors (scanners filter them out), so an
    obfuscated class with only a 2-char anchor is still weak."""
    if any(len(a) >= 3 for a in _anchors(c)):
        return False
    return _is_obfuscated(c.get("class", "")) or not _name_pinnable(c.get("name", ""))

# Dex SimpleName rules: non-empty, no control characters, and none of
# . ; [ / < > -- everything else is legal, including spaces, hyphens and
# colons (Kotlin backtick names), digit-leading and non-ASCII segments
# (protector-obfuscated classes). <init>/<clinit> are the sole
# angle-bracket exceptions and are classified no-body in _classify.
_SIMPLE_NAME_FORBIDDEN = frozenset(".;[/<>")

def _valid_simple_name(name):
    return isinstance(name, str) and bool(name) and all(
        ch not in _SIMPLE_NAME_FORBIDDEN
        and ord(ch) >= 0x20 and not 0x7F <= ord(ch) <= 0x9F
        for ch in name)

def _valid_descriptor(desc, allow_void=False):
    if not isinstance(desc, str) or not desc:
        return False
    if desc == "V":
        return allow_void
    body = desc.lstrip("[")
    if not body:
        return False
    if len(body) == 1:
        return body in "ZBCSIJFD"
    # Object descriptor L<segment>(/<segment>)*; -- a trailing newline
    # or any other junk after ";" fails the endswith/segment checks,
    # so no fingerprint that can never resolve is generated.
    if not body.startswith("L") or not body.endswith(";"):
        return False
    return all(_valid_simple_name(seg)
               for seg in body[1:-1].split("/"))

def _action_problem(c):
    """Return skip reason or None. Action must match return type exactly."""
    action = c.get("action", "unknown")
    ret = c.get("return", "V")
    if not _valid_descriptor(ret, allow_void=True):
        return "invalid"
    params = c.get("params", [])
    if params is not None and (not isinstance(params, (list, tuple))
                               or any(not _valid_descriptor(x) for x in params)):
        return "invalid"
    cls = c.get("class", "")
    name = c.get("name", "")
    # Class must be a real dex object descriptor and the method name
    # a dex simple name; otherwise the generated definingClass/name
    # fingerprint is garbage that can never resolve (legacy/
    # client-supplied rows only -- scanner output is well-formed).
    if not isinstance(cls, str) or not cls.startswith("L") \
            or not _valid_descriptor(cls):
        return "invalid"
    if name not in ("<init>", "<clinit>") \
            and not _valid_simple_name(name):
        return "invalid"
    if action == "census-only":
        return "census"
    if action in ("unknown", "", None):
        return "unknown"
    if action in ("return-early", "return-void"):
        return None if ret == "V" else "invalid"
    if action in ("return-true", "return-false"):
        return None if ret == "Z" else "invalid"
    if action == "return-null":
        # _valid_descriptor already rejected bare "L"/"["; only a real
        # object/array descriptor can take a null return.
        return None if ret.startswith("L") or ret.startswith("[") else "invalid"
    return "invalid"

def _register_problem(c):
    """Guard writes v0 at method entry; v0 must be a local register.
    Wide returns also need v1 as the second half of the pair."""
    lr = c.get("local_registers")
    if not isinstance(lr, int) or isinstance(lr, bool) or lr < 1:
        return "unsafe-register"
    if c.get("return") in ("J", "D") and lr < 2:
        return "unsafe-register"
    return None

# dex method access flags -> dexlib2 AccessFlags names.
# 0x40 is BRIDGE for methods (VOLATILE for fields); 0x80 is VARARGS
# for methods (TRANSIENT for fields). Candidates are methods.
_FLAG_NAMES = [
    (0x0001, "PUBLIC"), (0x0002, "PRIVATE"), (0x0004, "PROTECTED"),
    (0x0008, "STATIC"), (0x0010, "FINAL"), (0x0020, "SYNCHRONIZED"),
    (0x0040, "BRIDGE"), (0x0080, "VARARGS"), (0x0100, "NATIVE"),
    (0x0200, "INTERFACE"), (0x0400, "ABSTRACT"), (0x0800, "STRICT"),
    (0x1000, "SYNTHETIC"), (0x2000, "ANNOTATION"), (0x4000, "ENUM"),
    (0x10000, "CONSTRUCTOR"), (0x20000, "DECLARED_SYNCHRONIZED"),
]

def _fingerprint(c, idx):
    anchors = _anchors(c)
    lines = [f"internal object Hook{idx}Fingerprint : Fingerprint("]
    if anchors:
        lines.append("    strings = listOf(" + ", ".join(f'"{kotlin_escape(a)}"' for a in anchors) + "),")
    if not _is_obfuscated(c.get("class", "")):
        lines.append(f'    definingClass = "{kotlin_escape(c.get("class", ""))}",')
    if _name_pinnable(c.get("name", "")):
        lines.append(f'    name = "{kotlin_escape(c.get("name", ""))}",')
    lines.append(f'    returnType = "{kotlin_escape(c.get("return", "V"))}",')
    raw_params = c.get("params") or []
    params = list(raw_params) if isinstance(raw_params, (list, tuple)) \
        and all(isinstance(x, str) for x in raw_params) else []
    if params:
        lines.append("    parameters = listOf(" + ", ".join(f'"{kotlin_escape(p)}"' for p in params) + "),")
    else:
        lines.append("    parameters = emptyList(),")
    flags = c.get("access_flags", 0)
    if not isinstance(flags, int) or isinstance(flags, bool):
        flags = 0
    names = [n for bit, n in _FLAG_NAMES if flags & bit]
    if names:
        lines.append("    accessFlags = listOf(" + ", ".join("AccessFlags." + n for n in names) + "),")
    lines.append(")")
    return "\n".join(lines)

def _smali_return(c):
    action, ret = c.get("action", "unknown"), c.get("return", "V")
    if action in ("return-early", "return-void") and ret == "V":
        return "return-void"
    if action in ("return-true", "return-false") and ret == "Z":
        val = "0x1" if action == "return-true" else "0x0"
        return f"const/4 v0, {val}\n            return v0"
    if action == "return-null" and (ret.startswith("L") or ret.startswith("[")):
        return "const/4 v0, 0x0\n            return-object v0"
    return None

_SKIP_NOTES = {
    "census": "sign-in census only, no hook generated",
    "unknown": "action/polarity unknown; flip-test polarity first",
    "invalid": "invalid candidate shape (action/return mismatch or malformed dex descriptor/name); refusing to generate a broken hook",
    "weak": "weak fingerprint (no anchor strings, obfuscated class/short name); would match the wrong method",
    "unsafe-register": "local_registers missing/0 (or <2 for wide return); v0 guard could corrupt a parameter register",
    "duplicate": "duplicate flip_index; every row sharing a flip number is rejected so export and emulator can never disagree on which candidate a flip means",
    "ambiguous": "fingerprint_matches is not 1; the exported fingerprint would match 2+ methods (or none) and Morphe resolution would fail or pick the wrong method",
    "no-body": "method has no body to patch (has_body false, abstract/native/constructor, or <init>/<clinit>)",
    "missing-flip": "no permanent flip_index (legacy/client-supplied result); refusing to invent a set-dependent number -- rescan or resurrect in the UI",
}

# ABSTRACT | NATIVE | CONSTRUCTOR: no patchable body at this method.
_NO_BODY_FLAGS = 0x0400 | 0x0100 | 0x10000

def _classify(c):
    """Return skip-reason key or None if the hook is safe to generate.
    Shared with the emulator tester so both agree on the usable set:
    a resurrected AMBIGUOUS_FINGERPRINT row, an abstract/native/
    constructor method, or a malformed descriptor must never become
    a generated hook or a flip test."""
    if not isinstance(c, dict):
        return "invalid"
    problem = _action_problem(c)
    if problem:
        return problem
    if c.get("name") in ("<init>", "<clinit>"):
        return "no-body"
    flags = c.get("access_flags", 0)
    if not isinstance(flags, int) or isinstance(flags, bool):
        return "invalid"
    if flags & _NO_BODY_FLAGS or ("has_body" in c
                                  and c.get("has_body") is not True):
        # Present-but-not-True (False, 0, "yes", None) means no
        # proven body; absent is legacy rows and stays allowed.
        return "no-body"
    if "fingerprint_matches" in c and (
            not isinstance(c.get("fingerprint_matches"), int)
            or isinstance(c.get("fingerprint_matches"), bool)
            or c.get("fingerprint_matches") != 1):
        return "ambiguous"
    if _weak_fingerprint(c):
        return "weak"
    if _register_problem(c):
        return "unsafe-register"
    return None

def _hook_body(c, idx, skip_reason):
    cid = _comment_safe(c.get("id", ""))
    if skip_reason:
        hook = f"Hook{idx} " if idx is not None else ""
        return (f"        // {hook}SKIPPED ({skip_reason}): {_SKIP_NOTES[skip_reason]}.\n"
                f"        // Candidate: {cid}")
    action = _comment_safe(c.get("action", ""))
    ret_smali = _smali_return(c)
    return (f"        Hook{idx}Fingerprint.method.addInstructions(0, \"\"\"\n"
            f"            const v0, {idx}\n"
            f"            invoke-static {{v0}}, Lapp/hookfinder/Flip;->active(I)Z\n"
            f"            move-result v0\n"
            f"            if-eqz v0, :hookfinder_off_{idx}\n"
            f"            {ret_smali}\n"
            f"            :hookfinder_off_{idx}\n"
            f"            nop\n"
            f"        \"\"\")  // flip {idx}; action: {action}; remove guard for clean build")

FLIP_JAVA = '''package app.hookfinder;

import android.content.Context;
import android.provider.Settings;

import java.lang.ref.WeakReference;

/** Flip switch for HookFinder emulator testing.
 *
 *  The setting is a comma-separated list of candidate flip indexes:
 *    adb shell settings put global hookfinder_test "1,5,9"
 *    adb shell settings put global hookfinder_test all
 *    adb shell settings put global hookfinder_test 0      (off)
 *  A single number ("5") and the old -1-for-all value are also accepted.
 *  There is no candidate-count limit. Reset to 0 when done.
 *
 *  Call Flip.init(context) once, early (Application.onCreate). The context
 *  is kept in a WeakReference and the setting is re-read on every active()
 *  call, so changing the setting and relaunching (or even without
 *  relaunching, if the hook runs again) picks up the new value.
 *  With no context, every hook stays off. */
public final class Flip {
    private static volatile WeakReference<Context> contextRef;

    private Flip() {}

    public static void init(Context context) {
        if (context != null) {
            contextRef = new WeakReference<>(context.getApplicationContext());
        }
    }

    public static String value() {
        WeakReference<Context> ref = contextRef;
        Context context = ref == null ? null : ref.get();
        if (context == null) {
            return "0";
        }
        try {
            String v = Settings.Global.getString(
                    context.getContentResolver(), "hookfinder_test");
            return v == null ? "0" : v.trim();
        } catch (Throwable ignored) {
            return "0";
        }
    }

    public static boolean active(int candidate) {
        if (candidate < 1) {
            return false;
        }
        String v = value();
        if (v.isEmpty() || v.equals("0")) {
            return false;
        }
        if (v.equalsIgnoreCase("all") || v.equals("-1")) {
            return true;
        }
        for (String part : v.split(",")) {
            try {
                if (Integer.parseInt(part.trim()) == candidate) {
                    return true;
                }
            } catch (NumberFormatException ignored) {
                // Skip malformed entries; valid ones still count.
            }
        }
        return false;
    }
}
'''

def generate_patch_files(candidates, profile, app):
    if not isinstance(candidates, (list, tuple)):
        candidates = []
    candidates = list(candidates)
    if not isinstance(profile, dict):
        profile = {}
    if not isinstance(app, dict):
        app = {}
    label = _comment_safe(profile.get("label", "HookFinder"))
    raw_package = app.get("package")
    if valid_package(raw_package):
        package = raw_package
        package_cmd = raw_package
    else:
        # Never interpolate an unvalidated package into README shell
        # commands the user pastes into PowerShell/adb.
        package = "unknown package (invalid package name omitted)"
        package_cmd = "<your.package.name>"
    version = _comment_safe(app.get("version") or "")
    patch_name = {"ads": "Remove ads", "telemetry": "Remove telemetry",
                  "update": "Disable update prompts", "signin": "Sign-in census",
                  "custom": "Custom hooks"}.get(profile.get("id"), "Custom hooks")

    entries = []  # (flip_index|None, candidate, skip_reason)
    counts = {"usable": 0, "census": 0, "unknown": 0, "invalid": 0,
              "weak": 0, "unsafe-register": 0, "duplicate": 0,
              "missing-flip": 0, "ambiguous": 0, "no-body": 0}
    # Duplicate flips are rejected outright, every row sharing the
    # number: first-usable ownership depends on which subset/tier scope
    # each side was handed, so export and emulator could attribute the
    # same flip to different candidates.
    flip_counts = {}
    for c in candidates:
        idx = flip_index_of(c)
        if idx is not None:
            flip_counts[idx] = flip_counts.get(idx, 0) + 1
    for c in candidates:
        if not isinstance(c, dict):
            counts["invalid"] += 1
            entries.append((None, {}, "invalid"))
            continue
        idx = flip_index_of(c)
        if idx is not None and flip_counts.get(idx, 0) > 1:
            skip = "duplicate"
        else:
            skip = _classify(c)  # census/unknown/etc. win over missing-flip
            if skip is None and idx is None:
                skip = "missing-flip"
        if skip is None:
            counts["usable"] += 1
        else:
            counts[skip] += 1
        entries.append((idx, c, skip))

    # Exactly one Hook{idx}Fingerprint declaration per flip number, or
    # the Kotlin will not compile. Duplicate flips are all rejected and
    # none of them emits a declaration; a uniquely-numbered skipped
    # candidate keeps its fingerprint for reference.
    fps = "\n\n".join(
        f"// Fingerprint omitted: {skip}."
        if skip == "duplicate" or idx is None else _fingerprint(c, idx)
        for idx, c, skip in entries)
    bodies = "\n".join(_hook_body(c, idx, skip) for idx, c, skip in entries)
    summary = (f"usable {counts['usable']}, skipped: unknown-action {counts['unknown']}, "
               f"invalid-action {counts['invalid']}, weak-fingerprint {counts['weak']}, "
               f"unsafe-register {counts['unsafe-register']}, census-only {counts['census']}, "
               f"duplicate-flip {counts['duplicate']}, missing-flip {counts['missing-flip']}, "
               f"ambiguous-fingerprint {counts['ambiguous']}, no-body {counts['no-body']}")
    kotlin = f'''package app.hookfinder.patches

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.bytecodePatch
import com.android.tools.smali.dexlib2.AccessFlags

// Generated by HookFinder for {package} ({label}).
// Candidates are evidence-ranked, not device-proven. Flip-test before shipping.
// Selected candidates: {len(candidates)}; {summary}.
// Flip indexes are permanent (full candidate list) and match the emulator
// tester: settings put global hookfinder_test "1,5,9" / all / 0.

{fps}

@Suppress("unused")
val hookFinderPatch = bytecodePatch(
    name = "{patch_name}",
    description = "Generated {patch_name.lower()} hooks from HookFinder. Test on device before use.",
    default = false,
) {{
    execute {{
{bodies if bodies else "        // No candidates selected."}
    }}
}}
'''
    skipped_lines = "\n".join(
        f"- flip {idx if idx is not None else 'none'}: {_comment_safe(c.get('id', ''))} -- {skip}: {_SKIP_NOTES[skip]}"
        for idx, c, skip in entries if skip) or "- none"
    readme = f"""HookFinder patch export
=======================
App: {package} {version}
Category: {label}
Selected candidates: {len(candidates)}
Export summary: {summary}

Skipped candidates (fingerprint generated, hook NOT generated):
{skipped_lines}

Files
- HookFinderPatch.kt  Morphe bytecode patch + fingerprints (string anchors,
  full parameters/access flags, no obfuscated class pins alone,
  addInstructions import included).
- Flip.java           Flip extension reading Settings.Global hookfinder_test
  as a comma-separated list of flip indexes. No candidate-count limit.
- candidates.json     Full evidence for the selected candidates.

Steps
1. Copy HookFinderPatch.kt into your Morphe patches project and adjust the
   package/imports to your repo layout.
2. For flip testing, include Flip.java as an extension and call
   Flip.init(context) early (Application.onCreate). Without init, every
   hook stays off. Flip re-reads the setting on every check.
   The generated hooks are guarded: hook N only activates when N is in the
   hookfinder_test list. Flip indexes are permanent numbers from the full
   candidate list, so exporting a subset does not renumber them.
   For a final clean build, remove the Flip guard lines and keep only the
   return instruction.
   Hooks are only generated when the candidate has at least one local
   register (v0); unsafe candidates are skipped above, never guessed.
3. From PowerShell (quote the list so commas survive):
     adb shell settings put global hookfinder_test "5"
     adb shell settings put global hookfinder_test "1,5,9"
     adb shell settings put global hookfinder_test all
     adb shell am force-stop {package_cmd}
     adb shell monkey -p {package_cmd} -c android.intent.category.LAUNCHER 1
   Repeat per candidate or combination. Reset afterwards:
     adb shell settings put global hookfinder_test 0
4. Nothing here is device-proven. Test on your phone before shipping.
"""
    return {"HookFinderPatch.kt": kotlin, "Flip.java": FLIP_JAVA,
            "candidates.json": json.dumps(candidates, indent=2), "README.txt": readme}

def patch_zip(candidates, profile, app):
    files = generate_patch_files(candidates, profile, app)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()

def report_html(result, profile):
    if not isinstance(result, dict):
        result = {}
    if not isinstance(profile, dict):
        profile = {}
    app = result.get("app") if isinstance(result.get("app"), dict) else {}
    funnel = result.get("funnel") if isinstance(result.get("funnel"), dict) else {}
    def esc(x):
        text = "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch
                       for ch in str(x))
        return html.escape(text, quote=True)
    rows = []
    cands = result.get("candidates")
    for c in cands if isinstance(cands, (list, tuple)) else []:
        if not isinstance(c, dict):
            continue
        strings = c.get("strings") if isinstance(c.get("strings"), (list, tuple)) else []
        anchors = ", ".join(esc(s.get("value", "")) for s in strings
                            if isinstance(s, dict))
        reasons = c.get("score_reasons")
        reasons = reasons if isinstance(reasons, (list, tuple)) else []
        # Scanner caps the exact count at 2, so 2 means "2 or more".
        fp_matches = c.get("fingerprint_matches", 1)
        fp_label = "2+" if isinstance(fp_matches, (int, float)) \
            and not isinstance(fp_matches, bool) and fp_matches >= 2 \
            else fp_matches
        rows.append(f"<tr><td>{esc(c.get('tier', ''))}</td><td>{esc(c.get('score', ''))}</td>"
                    f"<td>{esc(c.get('flip_index', ''))}</td><td>{esc(fp_label)}</td>"
                    f"<td><code>{esc(c.get('id', ''))}</code></td><td>{esc(c.get('action', ''))}</td>"
                    f"<td>{esc(c.get('proof', ''))}</td><td>{anchors}</td>"
                    f"<td>{esc('; '.join(str(r) for r in reasons))}</td></tr>")
    sdks = result.get("sdks_found")
    sdks = sdks if isinstance(sdks, (list, tuple)) else []
    rej_map = result.get("rejected_by_reason")
    rej = "".join(f"<li>{esc(k)}: {esc(v)}</li>"
                  for k, v in (rej_map.items() if isinstance(rej_map, dict) else []))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>HookFinder report</title><style>
body{{background:#0b0e14;color:#e6e6e6;font-family:system-ui,sans-serif;margin:24px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #333;padding:6px;text-align:left;vertical-align:top}}
code{{word-break:break-all}}</style></head><body>
<h1>HookFinder report: {esc(profile.get('label', ''))}</h1>
<p>App: {esc(app.get('package', ''))} {esc(app.get('version', ''))} | Engine: {esc(result.get('engine', ''))}</p>
<p>Funnel: raw hits {esc(funnel.get('raw_hits', 0))}, unique methods {esc(funnel.get('unique_methods', 0))},
candidates {esc(funnel.get('candidates', 0))}, rejected {esc(funnel.get('rejected', 0))}</p>
<p>SDKs found: {esc(', '.join(str(s) for s in sdks))}</p>
<table><tr><th>Tier</th><th>Score</th><th>Flip</th><th>Fingerprint matches</th><th>Method</th><th>Action</th><th>Proof</th><th>Anchors</th><th>Reasons</th></tr>
{''.join(rows)}</table>
<h2>Rejected by reason</h2><ul>{rej}</ul>
<p>Evidence-ranked only. Nothing is device-proven until tested.</p>
</body></html>"""
