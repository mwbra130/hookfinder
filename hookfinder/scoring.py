import re

ACTION_NAMES = {"show", "load", "init", "initialize", "start", "track", "capture",
                "logevent", "log", "showad", "loadad", "showinterstitial",
                "loadinterstitial", "showbanner", "loadbanner", "showrewarded",
                "loadrewarded", "initializeads", "initads", "initsdk", "identify",
                "screen", "flush", "startupdateflow", "checkforupdate"}
# boolean name semantics: value that HIDES/stops the thing
FALSE_HIDES = ("canshow", "shouldshow", "showads", "adsenabled", "isenabled",
               "telemetryenabled", "analyticsenabled", "trackingenabled",
               "isloaded", "adloaded", "hasad", "shouldtrack", "updateavailable",
               "hasupdate", "shouldupdate", "isadready", "adready")
TRUE_HIDES = ("hideads", "adfree", "isadfree", "noads", "removeads", "adsremoved",
              "optout", "optedout", "telemetrydisabled", "analyticsdisabled",
              "donottrack", "skipads", "suppressads", "blockads")
GENERIC = {"a", "b", "c", "d", "e", "f", "g", "h", "invoke", "run", "call", "get", "set"}

def _norm(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())

def calculate_action(c, profile):
    """Return (action, polarity_note). action in return-early/return-false/
    return-true/return-null/unknown/census-only."""
    hint = profile.get("action_hint", "")
    if hint == "census" or c.get("known_hook_action") == "census-only":
        return "census-only", "sign-in census: no hook generated"
    if c.get("name") in ("<init>", "<clinit>"):
        return "unknown", "constructor/class-init: early return leaves uninitialized object"
    known = c.get("known_hook_action")
    if not known and c.get("known_hook"):
        for h in profile.get("known_hooks", []):
            if (h.get("class") == c.get("class") and h.get("name") == c.get("name")
                    and h.get("return", c.get("return")) == c.get("return")):
                known = h.get("action", "")
                break
    if known in ("return-void",):
        return "return-early", "known SDK hook returns void"
    if known == "return-false":
        return "return-false", "known SDK hook"
    if known == "return-null":
        return "return-null", "known SDK hook; caller null-safety unproven"
    ret, name = c.get("return", ""), _norm(c.get("name", ""))
    if ret == "V":
        if name in ACTION_NAMES or any(name.startswith(a) for a in ("show", "load", "init", "track", "capture", "log")):
            return "return-early", "void action method"
        return "return-early", "void method; early return is type-safe"
    if ret == "Z":
        if any(name.startswith(p) or p in name for p in TRUE_HIDES):
            return "return-true", f"name '{c.get('name')}' reads as hide/stop flag"
        if any(name.startswith(p) or p in name for p in FALSE_HIDES):
            return "return-false", f"name '{c.get('name')}' reads as show/enabled flag"
        if c.get("result_branched"):
            return "unknown", "callers branch on result but polarity unknown; flip-test both"
        return "unknown", "boolean polarity unknown"
    if ret.startswith("L") or ret.startswith("["):
        return "unknown", "object return; null may crash callers"
    return "unknown", f"primitive return {ret}; safe value unknown"

def score_candidate(c, profile, settings):
    w = settings["weights"]; ev = set(c.get("evidence", []))
    score, reasons = 0, []
    def add(key, label):
        nonlocal score
        if key in w and w[key]:
            score += w[key]; reasons.append(f"{label} ({w[key]:+g})")
    if c.get("name") in ("<init>", "<clinit>"):
        score -= 60; reasons.append("constructor/class-init, unsafe to hook (-60)")
    if c.get("known_hook"): add("known_hook", "known SDK hook")
    if c.get("sdk"): add("sdk_class", f"SDK class {c['sdk']}")
    if c.get("reachable"): add("reachable", "reachable from entry point")
    elif c.get("known_hook") and "unreachable" in w:
        # Reachability models differ between engines; a known hook with a
        # sink path should not be buried by a missed entry edge.
        penalty = round(w["unreachable"] * 0.3)
        score += penalty; reasons.append(f"known hook not reached in dex graph ({penalty:+g})")
    else: add("unreachable", "not reachable in dex call graph")
    if c.get("sink_reachable"): add("sink_path", "path to sink")
    else: add("no_sink", "no path to sink")
    if any(s.get("count") == 1 for s in c.get("strings", [])): add("unique_string", "unique anchor string")
    if "KEYWORD_NAME" in ev or "KEYWORD_MATCH" in ev: add("keyword_name", "keyword in name/class")
    if "KEYWORD_STRING" in ev: add("keyword_string", "keyword in strings")
    if "SDK_ACTION" in ev and not c.get("known_hook"):
        score += 10; reasons.append("SDK action boundary (+10)")
    if c.get("result_branched"): add("result_branched", "callers branch on result")
    if len(c.get("callers", [])) >= 3: add("many_callers", "3+ callers")
    if c.get("name") not in ("<init>", "<clinit>") and _norm(c.get("name", "")) in ACTION_NAMES:
        add("action_name", "action method name")
    if c.get("result_ignored"): add("result_ignored", "result ignored by callers")
    if c.get("callback_param"): add("callback_param", "callback param: early return may hang caller")
    if c.get("fingerprint_matches", 1) != 1: add("ambiguous_fingerprint", "fingerprint not unique")
    if "UI_TEXT_ONLY" in ev: add("ui_text_only", "UI text only")
    if _norm(c.get("name", "")) in GENERIC: add("generic_name", "generic/obfuscated name")
    return score, reasons

def tier_for(score, settings):
    th = settings["thresholds"]
    if score >= th["tier1"]: return 1
    if score >= th["tier2"]: return 2
    if score >= th["tier3"]: return 3
    if score >= th["tier4"]: return 4
    return 5

TIER_LABELS = {1: "Most likely", 2: "Likely", 3: "Maybe", 4: "Less likely", 5: "Long shots"}

def apply_scoring(evidence, profile, settings):
    out = dict(evidence)
    cands = []
    for c in evidence.get("candidates", []):
        c = dict(c)
        c["score"], c["score_reasons"] = score_candidate(c, profile, settings)
        c["tier"] = tier_for(c["score"], settings)
        c["action"], c["action_note"] = calculate_action(c, profile)
        if c["action"] == "unknown" and c["tier"] == 1:
            c["tier"] = 2  # never most-likely with unknown action
        cands.append(c)
    cands.sort(key=lambda c: (-c["score"], c["id"]))
    out["candidates"] = cands
    tiers = {}
    for c in cands: tiers.setdefault(str(c["tier"]), []).append(c["id"])
    out["tiers"] = tiers
    out["tier_labels"] = {str(k): v for k, v in TIER_LABELS.items()}
    rej = []
    for c in evidence.get("rejected", []):
        c = dict(c)
        c["score"], c["score_reasons"] = score_candidate(c, profile, settings)
        c["action"], c["action_note"] = calculate_action(c, profile)
        rej.append(c)
    out["rejected"] = rej
    return out
