// HookFinder Rust core: dex parsing, call graph, reachability, evidence JSON.
// Facts only; scoring/tiers live in the Python app. Schema v1 per PLAN.md.
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------- small helpers ----------
fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn uleb(d: &[u8], mut o: usize) -> Option<(u32, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let b = *d.get(o)?;
        o += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((result.min(u32::MAX as u64) as u32, o));
        }
        shift += 7;
        if shift > 35 {
            return None;
        }
    }
}
fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}
/// Split camelCase / snake_case / paths into lowercase tokens.
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                out.push(cur.to_lowercase());
                cur = String::new();
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            cur.push(c);
        } else {
            if !cur.is_empty() {
                out.push(cur.to_lowercase());
                cur = String::new();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_lowercase());
    }
    out
}


/// Minimal Aho-Corasick over normalized keywords (len>=4) for substring hits.
struct AhoCorasick {
    next: Vec<HashMap<u8, usize>>,
    fail: Vec<usize>,
    out: Vec<bool>,
}
impl AhoCorasick {
    fn new(patterns: &[String]) -> Self {
        let mut ac = AhoCorasick { next: vec![HashMap::new()], fail: vec![0], out: vec![false] };
        for p in patterns.iter().filter(|p| p.len() >= 4) {
            let mut node = 0;
            for &b in p.as_bytes() {
                let nxt = match ac.next[node].get(&b) {
                    Some(&n) => n,
                    None => {
                        ac.next.push(HashMap::new());
                        ac.fail.push(0);
                        ac.out.push(false);
                        let n = ac.next.len() - 1;
                        ac.next[node].insert(b, n);
                        n
                    }
                };
                node = nxt;
            }
            ac.out[node] = true;
        }
        let mut queue: VecDeque<usize> = VecDeque::new();
        let root_children: Vec<usize> = ac.next[0].values().copied().collect();
        for c in root_children {
            ac.fail[c] = 0;
            queue.push_back(c);
        }
        while let Some(node) = queue.pop_front() {
            let children: Vec<(u8, usize)> = ac.next[node].iter().map(|(&b, &n)| (b, n)).collect();
            for (b, child) in children {
                let mut f = ac.fail[node];
                while f != 0 && !ac.next[f].contains_key(&b) {
                    f = ac.fail[f];
                }
                ac.fail[child] = ac.next[f].get(&b).copied().unwrap_or(0);
                if ac.out[ac.fail[child]] {
                    ac.out[child] = true;
                }
                queue.push_back(child);
            }
        }
        ac
    }
    fn any_match(&self, text: &str) -> bool {
        if self.next.len() <= 1 {
            return false;
        }
        let mut node = 0;
        for &b in text.as_bytes() {
            while node != 0 && !self.next[node].contains_key(&b) {
                node = self.fail[node];
            }
            node = self.next[node].get(&b).copied().unwrap_or(0);
            if self.out[node] {
                return true;
            }
        }
        false
    }
}

// ---------- dex model ----------
#[derive(Clone, PartialEq, Eq, Hash)]
struct MethodKey {
    class: String,
    name: String,
    ret: String,
    params: Vec<String>,
}
impl MethodKey {
    fn id(&self) -> String {
        format!("{}->{}({}){}", self.class, self.name, self.params.concat(), self.ret)
    }
}
#[derive(Default, Clone)]
struct Invoke {
    callee: usize,
    result_used: bool,
    result_branched: bool,
    dispatch: bool,
}
#[derive(Default)]
struct MethodInfo {
    key: MethodKey,
    defined: bool,
    has_body: bool,
    access_flags: u32,
    strings: Vec<String>,
    invokes: Vec<Invoke>,
    callees: Vec<usize>,
}
impl Default for MethodKey {
    fn default() -> Self {
        MethodKey { class: String::new(), name: String::new(), ret: String::new(), params: Vec::new() }
    }
}

struct DexData {
    strings: Vec<String>,
    methods: Vec<MethodKey>,
    classes: Vec<(String, Option<String>, u32)>, // name, super, access
    defined: Vec<DefinedMethod>,
}
struct DefinedMethod {
    key: MethodKey,
    access_flags: u32,
    has_body: bool,
    string_refs: Vec<String>,
    invokes: Vec<(usize, bool, bool, bool)>, // dex method idx, result_used, result_branched, dispatch
}

const fn opcode_lengths() -> [u8; 256] {
    let mut l = [1u8; 256];
    let twos = [0x02usize, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23, 0x29];
    let mut i = 0;
    while i < twos.len() { l[twos[i]] = 2; i += 1; }
    let threes = [0x03usize, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c];
    i = 0;
    while i < threes.len() { l[threes[i]] = 3; i += 1; }
    l[0x18] = 5;
    let ranges = [(0x2dusize, 0x3dusize, 2u8), (0x44, 0x6d, 2), (0x6e, 0x72, 3),
                  (0x74, 0x78, 3), (0x90, 0xaf, 2), (0xd0, 0xe2, 2)];
    i = 0;
    while i < ranges.len() {
        let mut op = ranges[i].0;
        while op <= ranges[i].1 { l[op] = ranges[i].2; op += 1; }
        i += 1;
    }
    l[0xfa] = 4;
    l[0xfb] = 4;
    l[0xfc] = 3;
    l[0xfd] = 3;
    l[0xfe] = 2;
    l[0xff] = 2;
    l
}

fn scan_code(units: &[u16], methods: &[MethodKey], strings: &[String])
    -> (Vec<String>, Vec<(usize, bool, bool, bool)>)
{
    const LENS: [u8; 256] = opcode_lengths();
    let lens = &LENS;
    let mut srefs = Vec::new();
    let mut invokes = Vec::new();
    let mut i = 0usize;
    while i < units.len() {
        let unit = units[i];
        // Payload pseudo-instructions.
        if unit == 0x0100 {
            // packed-switch: ident, size, first_key(2), targets[size*2]
            if let Some(&size) = units.get(i + 1) {
                i += 4 + size as usize * 2;
                continue;
            }
            break;
        }
        if unit == 0x0200 {
            // sparse-switch: ident, size, keys[size*2], targets[size*2]
            if let Some(&size) = units.get(i + 1) {
                i += 2 + size as usize * 4;
                continue;
            }
            break;
        }
        if unit == 0x0300 {
            // fill-array-data: ident, width, size(2), data
            if let (Some(&w), Some(&lo), Some(&hi)) = (units.get(i + 1), units.get(i + 2), units.get(i + 3)) {
                let size = lo as usize | ((hi as usize) << 16);
                i += 4 + (size * w as usize + 1) / 2;
                continue;
            }
            break;
        }
        let op = (unit & 0xff) as usize;
        let is_invoke = (0x6e..=0x72).contains(&op) || (0x74..=0x78).contains(&op) || op == 0xfa || op == 0xfb;
        if is_invoke {
            if let Some(&idx) = units.get(i + 1) {
                if methods.get(idx as usize).is_some() {
                    let after = i + lens[op] as usize;
                    let mut used = false;
                    let mut branched = false;
                    if let Some(&next) = units.get(after) {
                        if (0x0a..=0x0c).contains(&(next & 0xff)) {
                            used = true;
                            for u in units.iter().skip(after + 1).take(12) {
                                let o = u & 0xff;
                                if (0x32..=0x3d).contains(&o) {
                                    branched = true;
                                    break;
                                }
                                if (0x0f..=0x11).contains(&o) {
                                    break; // returned directly, not branched
                                }
                            }
                        }
                    }
                    let dispatch = matches!(op, 0x6e | 0x6f | 0x72 | 0x74 | 0x75 | 0x78 | 0xfa | 0xfb);
                    invokes.push((idx as usize, used, branched, dispatch));
                }
            }
        } else if op == 0x1a {
            if let Some(&idx) = units.get(i + 1) {
                if let Some(s) = strings.get(idx as usize) {
                    srefs.push(s.clone());
                }
            }
        } else if op == 0x1b {
            if let (Some(&lo), Some(&hi)) = (units.get(i + 1), units.get(i + 2)) {
                let idx = lo as usize | ((hi as usize) << 16);
                if let Some(s) = strings.get(idx) {
                    srefs.push(s.clone());
                }
            }
        }
        i += lens[op] as usize;
    }
    (srefs, invokes)
}

fn parse_dex(data: &[u8]) -> Result<DexData, String> {
    if data.len() < 0x70 || &data[0..3] != b"dex" {
        return Err("not a dex file".into());
    }
    let u32at = |o: usize| u32le(data, o).ok_or_else(|| "truncated dex header".to_string());
    let (s_size, s_off) = (u32at(0x38)? as usize, u32at(0x3c)? as usize);
    let (t_size, t_off) = (u32at(0x40)? as usize, u32at(0x44)? as usize);
    let (p_size, p_off) = (u32at(0x48)? as usize, u32at(0x4c)? as usize);
    let (m_size, m_off) = (u32at(0x58)? as usize, u32at(0x5c)? as usize);
    let (c_size, c_off) = (u32at(0x60)? as usize, u32at(0x64)? as usize);
    if s_size > 5_000_000 || m_size > 5_000_000 || c_size > 2_000_000 {
        return Err("dex header counts implausible".into());
    }
    let mut strings = Vec::with_capacity(s_size);
    for i in 0..s_size {
        let off = u32le(data, s_off + i * 4).unwrap_or(0) as usize;
        let s = (|| -> Option<String> {
            let (_len, pos) = uleb(data, off)?;
            let end = data[pos..].iter().position(|&b| b == 0).map(|p| pos + p)?;
            // MUTF-8: lossy UTF-8 is fine for keyword evidence.
            Some(String::from_utf8_lossy(&data[pos..end]).into_owned())
        })()
        .unwrap_or_default();
        strings.push(s);
    }
    let sget = |i: usize| strings.get(i).cloned().unwrap_or_default();
    let mut types = Vec::with_capacity(t_size);
    for i in 0..t_size {
        let idx = u32le(data, t_off + i * 4).unwrap_or(0) as usize;
        types.push(sget(idx));
    }
    let tget = |i: usize| types.get(i).cloned().unwrap_or_else(|| "?".into());
    let proto = |pi: usize| -> (String, Vec<String>) {
        if pi >= p_size {
            return ("?".into(), Vec::new());
        }
        let base = p_off + pi * 12;
        let ret = tget(u32le(data, base + 4).unwrap_or(0) as usize);
        let params_off = u32le(data, base + 8).unwrap_or(0) as usize;
        let mut params = Vec::new();
        if params_off > 0 {
            if let Some(size) = u32le(data, params_off) {
                for j in 0..(size as usize).min(64) {
                    if let Some(ti) = u16le(data, params_off + 4 + j * 2) {
                        params.push(tget(ti as usize));
                    }
                }
            }
        }
        (ret, params)
    };
    let mut methods = Vec::with_capacity(m_size);
    for i in 0..m_size {
        let base = m_off + i * 8;
        let class_idx = u16le(data, base).unwrap_or(0) as usize;
        let proto_idx = u16le(data, base + 2).unwrap_or(0) as usize;
        let name_idx = u32le(data, base + 4).unwrap_or(0) as usize;
        let (ret, params) = proto(proto_idx);
        methods.push(MethodKey { class: tget(class_idx), name: sget(name_idx), ret, params });
    }
    let mut classes = Vec::new();
    let mut defined = Vec::new();
    for i in 0..c_size {
        let base = c_off + i * 32;
        let (Some(class_idx), Some(access), Some(super_idx)) =
            (u32le(data, base), u32le(data, base + 4), u32le(data, base + 8))
        else {
            continue;
        };
        let class_name = tget(class_idx as usize);
        let super_name = if super_idx == u32::MAX { None } else { Some(tget(super_idx as usize)) };
        classes.push((class_name.clone(), super_name, access));
        let class_data_off = u32le(data, base + 24).unwrap_or(0) as usize;
        if class_data_off == 0 {
            continue;
        }
        // class_data: 4 uleb counts, fields, then direct/virtual methods.
        let mut pos = class_data_off;
        let mut counts = [0u32; 4];
        let mut ok = true;
        for c in counts.iter_mut() {
            match uleb(data, pos) {
                Some((v, p)) => {
                    *c = v;
                    pos = p;
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || counts.iter().any(|&c| c > 100_000) {
            continue;
        }
        for _ in 0..(counts[0] + counts[1]) {
            match uleb(data, pos).and_then(|(_, p)| uleb(data, p)) {
                Some((_, p)) => pos = p,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        for group in 0..2 {
            let mut method_idx: u64 = 0;
            for _ in 0..counts[2 + group] {
                let step = (|| -> Option<(u32, u32, usize)> {
                    let (diff, p1) = uleb(data, pos)?;
                    let (access, p2) = uleb(data, p1)?;
                    let (code_off, p3) = uleb(data, p2)?;
                    method_idx += diff as u64;
                    Some((access, code_off, p3))
                })();
                let Some((access, code_off, p)) = step else { break };
                pos = p;
                let Some(key) = methods.get(method_idx as usize).cloned() else { continue };
                let mut dm = DefinedMethod {
                    key,
                    access_flags: access,
                    has_body: false,
                    string_refs: Vec::new(),
                    invokes: Vec::new(),
                };
                if code_off > 0 {
                    let co = code_off as usize;
                    if let Some(insns_size) = u32le(data, co + 12) {
                        let n = insns_size as usize;
                        if n <= 1_000_000 {
                            let mut units = Vec::with_capacity(n);
                            let mut good = true;
                            for j in 0..n {
                                match u16le(data, co + 16 + j * 2) {
                                    Some(u) => units.push(u),
                                    None => {
                                        good = false;
                                        break;
                                    }
                                }
                            }
                            if good {
                                dm.has_body = true;
                                let (srefs, inv) = scan_code(&units, &methods, &strings);
                                dm.string_refs = srefs;
                                dm.invokes = inv;
                            }
                        }
                    }
                }
                defined.push(dm);
            }
        }
    }
    Ok(DexData { strings, methods, classes, defined })
}

// ---------- profile ----------
#[derive(Default, Clone)]
struct KnownHook {
    sdk: String,
    key: MethodKey,
    label: String,
    action: String,
}
#[derive(Default, Clone)]
struct SinkRule {
    class_prefix: Option<String>,
    names: HashSet<String>, // normalized
}
#[derive(Default)]
struct Profile {
    keywords: Vec<String>, // normalized
    sdk_prefixes: Vec<(String, String)>, // (name, prefix)
    known_hooks: Vec<KnownHook>,
    sink_rules: Vec<SinkRule>,
    excludes: Vec<String>, // normalized
    network_sinks: bool,
}
fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}
fn parse_profile(v: &Value) -> Profile {
    let root = v.get("profile").unwrap_or(v);
    let mut p = Profile::default();
    p.keywords = str_list(root.get("keywords")).iter().map(|s| norm(s)).filter(|s| !s.is_empty()).collect();
    match root.get("sdk_prefixes").or_else(|| root.get("sdks")) {
        Some(Value::Object(m)) => {
            for (name, prefix) in m {
                if let Some(prefix) = prefix.as_str() {
                    p.sdk_prefixes.push((name.clone(), prefix.to_string()));
                }
            }
        }
        Some(Value::Array(a)) => {
            for item in a {
                if let Some(s) = item.as_str() {
                    p.sdk_prefixes.push((s.to_string(), s.to_string()));
                } else if let Some(o) = item.as_object() {
                    let name = o.get("name").and_then(|x| x.as_str()).unwrap_or("");
                    let prefix = o.get("prefix").or_else(|| o.get("class_prefix")).and_then(|x| x.as_str()).unwrap_or("");
                    if !prefix.is_empty() {
                        p.sdk_prefixes.push((name.to_string(), prefix.to_string()));
                    }
                }
            }
        }
        _ => {}
    }
    // Longest prefix first so specific SDKs win.
    p.sdk_prefixes.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    if let Some(Value::Array(hooks)) = root.get("known_hooks") {
        for h in hooks {
            let class = h.get("class").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let name = h.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if class.is_empty() || name.is_empty() {
                continue;
            }
            let sdk = h.get("sdk").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let simple = class.trim_start_matches('L').trim_end_matches(';')
                .rsplit('/').next().unwrap_or(&class).to_string();
            let label = h.get("label").and_then(|x| x.as_str()).map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if sdk.is_empty() { format!("{}.{}", simple, name) }
                    else { format!("{} {}.{}", sdk, simple, name) }
                });
            p.known_hooks.push(KnownHook {
                sdk,
                label,
                action: h.get("action").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                key: MethodKey {
                    class,
                    name,
                    ret: h.get("return").and_then(|x| x.as_str()).unwrap_or("V").to_string(),
                    params: str_list(h.get("params")),
                },
            });
        }
    }
    // Sinks: actual profile shape {"sinks":[{"class_prefix":..,"name_in":[..]}]}
    // plus task-spec shape sink_classes[] / sink_names[].
    if let Some(Value::Array(sinks)) = root.get("sinks") {
        for s in sinks {
            if let Some(name) = s.as_str() {
                p.sink_rules.push(SinkRule { class_prefix: None, names: [norm(name)].into_iter().collect() });
            } else if s.is_object() {
                let mut names: HashSet<String> = HashSet::new();
                for key in ["name_in", "names", "name", "sink_names"] {
                    for n in str_list(s.get(key)) {
                        names.insert(norm(&n));
                    }
                }
                p.sink_rules.push(SinkRule {
                    class_prefix: s.get("class_prefix").or_else(|| s.get("class"))
                        .and_then(|x| x.as_str()).map(|x| x.to_string()),
                    names,
                });
            }
        }
    }
    let sink_names = str_list(root.get("sink_names"));
    if !sink_names.is_empty() {
        p.sink_rules.push(SinkRule {
            class_prefix: None,
            names: sink_names.iter().map(|n| norm(n)).collect(),
        });
    }
    for c in str_list(root.get("sink_classes")) {
        p.sink_rules.push(SinkRule { class_prefix: Some(c), names: HashSet::new() });
    }
    for key in ["excludes", "exclude_keywords", "exclude"] {
        for e in str_list(root.get(key)) {
            let n = norm(&e);
            if !n.is_empty() {
                p.excludes.push(n);
            }
        }
    }
    p.network_sinks = matches!(root.get("network_sinks"), Some(Value::Bool(true)))
        || root.get("network_sinks").map(|v| v.is_array()).unwrap_or(false);
    p
}
impl Profile {
    fn sdk_of(&self, class: &str) -> Option<&str> {
        self.sdk_prefixes.iter().find(|(_, prefix)| class.starts_with(prefix.as_str()))
            .map(|(name, _)| name.as_str())
    }
    fn is_sink(&self, key: &MethodKey) -> bool {
        const GENERIC: &[&str] = &["init", "initialize", "start", "track", "capture", "log",
            "screen", "flush", "identify", "show", "load", "register", "enable"];
        let nname = norm(&key.name);
        for rule in &self.sink_rules {
            if let Some(prefix) = &rule.class_prefix {
                if !key.class.starts_with(prefix.as_str()) {
                    continue;
                }
                if rule.names.is_empty() || rule.names.contains(&nname) {
                    return true;
                }
            } else if rule.names.contains(&nname) {
                // Generic names only count as sinks inside a known SDK,
                // otherwise every start()/init() in the app is a sink.
                if GENERIC.contains(&nname.as_str()) && self.sdk_of(&key.class).is_none() {
                    continue;
                }
                return true;
            }
        }
        if self.network_sinks {
            let c = key.class.as_str();
            if (c.starts_with("Ljava/net/") || c.contains("okhttp") || c.contains("retrofit"))
                && ["connect", "execute", "enqueue", "openconnection"].contains(&nname.as_str())
            {
                return true;
            }
        }
        false
    }
}

// ---------- output ----------
#[derive(Serialize)]
struct StringHit {
    value: String,
    count: usize,
}
#[derive(Serialize)]
struct CandidateOut {
    id: String,
    class: String,
    name: String,
    #[serde(rename = "return")]
    ret: String,
    params: Vec<String>,
    access_flags: u32,
    has_body: bool,
    known_hook: Option<String>,
    known_hook_action: Option<String>,
    sdk: Option<String>,
    reachable: bool,
    sink_reachable: bool,
    callers: Vec<String>,
    callees: Vec<String>,
    chain_entry: Vec<String>,
    chain_sink: Vec<String>,
    strings: Vec<StringHit>,
    result_branched: bool,
    result_ignored: bool,
    callback_param: bool,
    fingerprint_matches: usize,
    merged_hits: usize,
    evidence: Vec<String>,
    reject_reasons: Vec<String>,
    proof: String,
}

const ACTION_TOKENS: &[&str] = &["show", "load", "init", "initialize", "start", "track", "log",
    "capture", "request", "display", "preload", "fetch", "register", "enable", "identify",
    "screen", "flush", "send", "report", "open", "present", "play"];
fn action_named(name: &str) -> bool {
    tokens(name).iter().any(|t| ACTION_TOKENS.contains(&t.as_str()))
}
fn obfuscated_name(class: &str, name: &str) -> bool {
    let simple = class.trim_start_matches('L').trim_end_matches(';').rsplit('/').next().unwrap_or("");
    (simple.len() <= 2 && simple.chars().all(|c| c.is_ascii_alphabetic()))
        || (name.len() <= 2 && name.chars().all(|c| c.is_ascii_alphabetic()))
}
fn cap_chain(mut chain: Vec<String>) -> Vec<String> {
    if chain.len() > 16 {
        let tail: Vec<String> = chain.split_off(chain.len() - 7);
        chain.truncate(8);
        chain.push("...".into());
        chain.extend(tail);
    }
    chain
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut input_dir: Option<PathBuf> = None;
    let mut profile_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--input-dir" => { i += 1; input_dir = args.get(i).map(PathBuf::from); }
            "--profile" => { i += 1; profile_path = args.get(i).map(PathBuf::from); }
            "--output" => { i += 1; output_path = args.get(i).map(PathBuf::from); }
            "--help" | "-h" => {
                println!("hookfinder-core --input-dir <extract-dir> --profile <profile.json> --output <evidence.json>");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument {}", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(input_dir), Some(profile_path), Some(output_path)) = (input_dir, profile_path, output_path) else {
        eprintln!("error: --input-dir, --profile and --output are required (see --help)");
        return ExitCode::from(2);
    };
    match run(&input_dir, &profile_path, &output_path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(2)
        }
    }
}

fn run(input_dir: &Path, profile_path: &Path, output_path: &Path) -> Result<(), String> {
    let profile_text = std::fs::read_to_string(profile_path)
        .map_err(|e| format!("cannot read profile {}: {}", profile_path.display(), e))?;
    let profile_json: Value = serde_json::from_str(&profile_text)
        .map_err(|e| format!("profile is not valid JSON: {}", e))?;
    let profile = parse_profile(&profile_json);
    let meta: Value = std::fs::read_to_string(input_dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    let mut warnings: Vec<String> = Vec::new();

    // Collect dex files, dedupe identical bytes (split duplicates).
    let mut dex_paths: Vec<PathBuf> = Vec::new();
    let entries = std::fs::read_dir(input_dir)
        .map_err(|e| format!("cannot read input dir {}: {}", input_dir.display(), e))?;
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().map(|x| x == "dex").unwrap_or(false) {
            dex_paths.push(p);
        }
    }
    dex_paths.sort();
    if dex_paths.is_empty() {
        return Err(format!("no .dex files in {}", input_dir.display()));
    }
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    let mut dex_blobs: Vec<Vec<u8>> = Vec::new();
    for p in &dex_paths {
        match std::fs::read(p) {
            Ok(bytes) => {
                // FNV-1a hash for dedupe.
                let mut h: u64 = 0xcbf29ce484222325;
                for b in &bytes {
                    h ^= *b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                if seen_hashes.insert(h) {
                    dex_blobs.push(bytes);
                } else {
                    warnings.push(format!("duplicate dex skipped: {}", p.display()));
                }
            }
            Err(e) => warnings.push(format!("cannot read {}: {}", p.display(), e)),
        }
    }
    // Parse dexes in parallel.
    let mut parsed: Vec<Result<DexData, String>> = Vec::new();
    for chunk in dex_blobs.chunks(4) {
        let batch: Vec<Result<DexData, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk.iter()
                .map(|blob| scope.spawn(|| parse_dex(blob)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("dex parse thread failed".into()))).collect()
        });
        parsed.extend(batch);
    }
    drop(dex_blobs);
    let mut dexes: Vec<DexData> = Vec::new();
    for (idx, r) in parsed.into_iter().enumerate() {
        match r {
            Ok(d) => dexes.push(d),
            Err(e) => warnings.push(format!("dex {} skipped: {}", idx, e)),
        }
    }
    if dexes.is_empty() {
        return Err("no readable dex files (all corrupt or truncated)".into());
    }

    // Global method table.
    let mut methods: Vec<MethodInfo> = Vec::new();
    let mut index_of: HashMap<String, usize> = HashMap::new();
    let intern = |methods: &mut Vec<MethodInfo>, index_of: &mut HashMap<String, usize>, key: &MethodKey| -> usize {
        let id = key.id();
        if let Some(&i) = index_of.get(&id) {
            return i;
        }
        let i = methods.len();
        methods.push(MethodInfo { key: key.clone(), ..Default::default() });
        index_of.insert(id, i);
        i
    };
    let mut string_counts: HashMap<String, usize> = HashMap::new();
    let mut class_super: HashMap<String, Option<String>> = HashMap::new();
    let mut class_count = 0usize;
    let mut string_count = 0usize;
    for dex in &dexes {
        string_count += dex.strings.len();
        class_count += dex.classes.len();
        for s in &dex.strings {
            *string_counts.entry(s.clone()).or_insert(0) += 1;
        }
        for (name, sup, _) in &dex.classes {
            class_super.entry(name.clone()).or_insert_with(|| sup.clone());
        }
        for key in &dex.methods {
            intern(&mut methods, &mut index_of, key);
        }
    }
    for dex in &dexes {
        for dm in &dex.defined {
            let idx = intern(&mut methods, &mut index_of, &dm.key);
            let mut invokes = Vec::new();
            for (callee_idx, used, branched, dispatch) in &dm.invokes {
                let Some(callee_key) = dex.methods.get(*callee_idx) else { continue };
                let ci = intern(&mut methods, &mut index_of, callee_key);
                invokes.push(Invoke { callee: ci, result_used: *used, result_branched: *branched, dispatch: *dispatch });
            }
            let m = &mut methods[idx];
            if m.defined && m.has_body {
                continue; // duplicate definition across dexes: keep first
            }
            m.defined = true;
            m.has_body = dm.has_body;
            m.access_flags = dm.access_flags;
            m.strings = dm.string_refs.clone();
            m.invokes = invokes;
        }
    }
    let dex_count = dexes.len();
    drop(dexes);
    // Callees + virtual-dispatch edges to overrides.
    let mut by_sig: HashMap<(String, String, Vec<String>), Vec<usize>> = HashMap::new();
    for (i, m) in methods.iter().enumerate() {
        if m.defined {
            by_sig.entry((m.key.name.clone(), m.key.ret.clone(), m.key.params.clone()))
                .or_default().push(i);
        }
    }
    fn is_subclass<'a>(class_super: &'a HashMap<String, Option<String>>, mut class: &'a str, ancestor: &str) -> bool {
        for _ in 0..32 {
            if class == ancestor {
                return true;
            }
            match class_super.get(class) {
                Some(Some(sup)) => class = sup.as_str(),
                _ => return false,
            }
        }
        false
    }
    let mut subclass_cache: HashMap<(String, String), bool> = HashMap::new();
    for i in 0..methods.len() {
        let mut callees: Vec<usize> = methods[i].invokes.iter().map(|v| v.callee).collect();
        let direct: Vec<usize> = methods[i].invokes.iter().filter(|v| v.dispatch).map(|v| v.callee).collect();
        for ci in direct {
            let (cname, cret, cparams, cclass) = {
                let c = &methods[ci].key;
                (c.name.clone(), c.ret.clone(), c.params.clone(), c.class.clone())
            };
            if cclass == "Ljava/lang/Object;" || cname.starts_with('<') {
                continue;
            }
            // Concrete defined target: direct edge is enough for reachability;
            // dispatch expansion is for abstract/interface/undefined targets.
            if methods[ci].defined && methods[ci].has_body
                && methods[ci].access_flags & 0x0400 == 0
            {
                continue;
            }
            if let Some(overrides) = by_sig.get(&(cname, cret, cparams)) {
                if overrides.len() > 256 {
                    continue;
                }
                let mut added = 0;
                for &oi in overrides {
                    let sub = oi != ci && *subclass_cache
                        .entry((methods[oi].key.class.clone(), cclass.clone()))
                        .or_insert_with(|| is_subclass(&class_super, &methods[oi].key.class, &cclass));
                    if sub && added < 8 {
                        callees.push(oi);
                        added += 1;
                    }
                }
            }
        }
        callees.sort_unstable();
        callees.dedup();
        methods[i].callees = callees;
    }
    drop(by_sig);
    drop(subclass_cache);
    // Callers (reverse graph) + per-method caller result flags.
    let mut callers: Vec<Vec<usize>> = vec![Vec::new(); methods.len()];
    for i in 0..methods.len() {
        for &c in &methods[i].callees {
            callers[c].push(i);
        }
    }
    let mut caller_branched = vec![false; methods.len()];
    let mut caller_used = vec![false; methods.len()];
    for m in methods.iter() {
        for v in &m.invokes {
            if v.result_branched {
                caller_branched[v.callee] = true;
            }
            if v.result_used {
                caller_used[v.callee] = true;
            }
        }
    }

    let method_ids: Vec<String> = methods.iter().map(|m| m.key.id()).collect();
    // Entry points.
    let meta_entries: HashSet<String> = {
        let mut set = HashSet::new();
        let collect = |v: Option<&Value>, set: &mut HashSet<String>| {
            for s in str_list(v) {
                set.insert(s.clone());
                // Normalize dotted class name to descriptor.
                if !s.starts_with('L') && s.contains('.') {
                    set.insert(format!("L{};", s.replace('.', "/")));
                }
            }
        };
        collect(meta.get("entries"), &mut set);
        collect(meta.get("entry_points"), &mut set);
        collect(meta.get("components"), &mut set);
        if let Some(app) = meta.get("app") {
            collect(app.get("entries"), &mut set);
            collect(app.get("components"), &mut set);
        }
        set
    };
    const COMPONENT_SUPERS: &[&str] = &["Landroid/app/Application;", "Landroid/app/Activity;",
        "Landroidx/appcompat/app/AppCompatActivity;", "Landroidx/activity/ComponentActivity;",
        "Landroid/app/Service;", "Landroid/content/BroadcastReceiver;",
        "Landroid/content/ContentProvider;"];
    let is_component_class = |class: &str| -> bool {
        if meta_entries.contains(class) {
            return true;
        }
        let simple = class.rsplit('/').next().unwrap_or("");
        if simple == "MainActivity;" || simple.ends_with("Application;") {
            return true;
        }
        let mut cur = class;
        for _ in 0..16 {
            match class_super.get(cur) {
                Some(Some(sup)) => {
                    if COMPONENT_SUPERS.contains(&sup.as_str())
                        || sup.ends_with("Activity;") || sup.ends_with("Service;")
                        || sup.ends_with("BroadcastReceiver;") || sup.ends_with("ContentProvider;")
                    {
                        return true;
                    }
                    cur = sup.as_str();
                }
                _ => return false,
            }
        }
        false
    };
    let mut component_cache: HashMap<String, bool> = HashMap::new();
    let mut entry_seeds: Vec<usize> = Vec::new();
    for (i, m) in methods.iter().enumerate() {
        if !m.defined {
            continue;
        }
        if meta_entries.contains(&method_ids[i]) || meta_entries.contains(&m.key.class) {
            entry_seeds.push(i);
        } else if *component_cache.entry(m.key.class.clone())
                .or_insert_with(|| is_component_class(&m.key.class))
            || m.key.name == "<clinit>"
            || (m.key.name.starts_with("on") && m.key.name.len() > 2
                && m.key.name[2..].chars().next().map(|c| c.is_uppercase()).unwrap_or(false))
            || ["run", "call", "invoke", "handleMessage", "doInBackground", "onEvent"]
                .contains(&m.key.name.as_str())
        {
            // Component methods + framework callbacks are entry points:
            // Android calls them, no in-app caller exists.
            entry_seeds.push(i);
        }
    }
    if entry_seeds.is_empty() {
        warnings.push("no entry points found; reachability may be empty".into());
    }
    // Forward BFS from entries (parent = shortest chain).
    fn bfs<'a>(n: usize, seeds: &[usize], next: impl Fn(usize) -> &'a [usize])
        -> (Vec<bool>, Vec<Option<usize>>)
    {
        let mut seen = vec![false; n];
        let mut parent: Vec<Option<usize>> = vec![None; n];
        let mut queue = VecDeque::new();
        for &s in seeds {
            if !seen[s] {
                seen[s] = true;
                queue.push_back(s);
            }
        }
        while let Some(cur) = queue.pop_front() {
            for &nx in next(cur) {
                if !seen[nx] {
                    seen[nx] = true;
                    parent[nx] = Some(cur);
                    queue.push_back(nx);
                }
            }
        }
        (seen, parent)
    }
    let (reachable, entry_parent) = bfs(methods.len(), &entry_seeds, |i| &methods[i].callees);
    // Sinks + backward BFS (parent = next hop toward sink).
    let known_by_id: HashMap<String, &KnownHook> = profile.known_hooks.iter()
        .map(|h| (h.key.id(), h)).collect();
    let mut sink_seeds: Vec<usize> = Vec::new();
    let mut is_sink = vec![false; methods.len()];
    for (i, m) in methods.iter().enumerate() {
        if known_by_id.contains_key(&method_ids[i]) || profile.is_sink(&m.key) {
            is_sink[i] = true;
            sink_seeds.push(i);
        }
    }
    let (sink_reachable, sink_parent) = bfs(methods.len(), &sink_seeds, |i| &callers[i]);
    let chain_to = |parent: &[Option<usize>], mut idx: usize, reverse: bool| -> Vec<String> {
        let mut chain = vec![method_ids[idx].clone()];
        let mut guard = 0;
        while let Some(p) = parent[idx] {
            chain.push(method_ids[p].clone());
            idx = p;
            guard += 1;
            if guard > 64 {
                break;
            }
        }
        if reverse {
            chain.reverse();
        }
        cap_chain(chain)
    };

    // SDKs found among defined classes.
    let mut sdks_found: Vec<String> = Vec::new();
    for (name, prefix) in &profile.sdk_prefixes {
        if class_super.keys().any(|c| c.starts_with(prefix.as_str())) && !sdks_found.contains(name) {
            sdks_found.push(name.clone());
        }
    }

    // Candidate matching.
    struct Match {
        hits: usize,
        reasons: HashSet<&'static str>,
        string_hits: usize,
    }
    let mut matched: HashMap<usize, Match> = HashMap::new();
    let add_match = |matched: &mut HashMap<usize, Match>, idx: usize, reason: &'static str, n: usize| {
        let e = matched.entry(idx).or_insert(Match { hits: 0, reasons: HashSet::new(), string_hits: 0 });
        e.hits += n;
        e.reasons.insert(reason);
    };
    let keyword_set: HashSet<&str> = profile.keywords.iter().map(|k| k.as_str()).collect();
    let keyword_ac = AhoCorasick::new(&profile.keywords);
    let exclude_set: HashSet<&str> = profile.excludes.iter().map(|k| k.as_str()).collect();
    let exclude_ac = AhoCorasick::new(&profile.excludes);
    let mut string_kw_cache: HashMap<String, bool> = HashMap::new();
    let mut skipped_sdk_internal = 0usize;
    for (i, m) in methods.iter().enumerate() {
        let key = &m.key;
        if known_by_id.contains_key(&method_ids[i]) {
            add_match(&mut matched, i, "KNOWN_HOOK", 3);
        }
        if !m.defined {
            continue;
        }
        let sdk = profile.sdk_of(&key.class);
        if sdk.is_some() && action_named(&key.name) {
            add_match(&mut matched, i, "SDK_ACTION", 2);
        }
        // Keyword matching on class/name tokens and referenced strings.
        let class_simple = key.class.trim_start_matches('L').trim_end_matches(';')
            .rsplit('/').next().unwrap_or("").to_string();
        let mut toks = tokens(&class_simple);
        toks.extend(tokens(&key.name));
        let joined = norm(&format!("{}{}", class_simple, key.name));
        let excluded = toks.iter().any(|t| exclude_set.contains(t.as_str()))
            || exclude_ac.any_match(&joined);
        if !excluded {
            let mut kw_hits = toks.iter().filter(|t| keyword_set.contains(t.as_str())).count();
            if kw_hits == 0 && keyword_ac.any_match(&joined) {
                kw_hits = 1;
            }
            if kw_hits > 0 {
                add_match(&mut matched, i, "KEYWORD_MATCH", kw_hits);
            }
            if m.defined && !m.strings.is_empty() {
                let mut s_hits = 0usize;
                for s in m.strings.iter().take(200) {
                    let hit = *string_kw_cache.entry(s.clone()).or_insert_with(|| {
                        let stoks = tokens(s);
                        stoks.iter().any(|t| keyword_set.contains(t.as_str()))
                            || keyword_ac.any_match(&norm(s))
                    });
                    if hit {
                        s_hits += 1;
                    }
                }
                if s_hits > 0 {
                    let capped = s_hits.min(10);
                    add_match(&mut matched, i, "STRING_MATCH", capped);
                    if let Some(e) = matched.get_mut(&i) {
                        e.string_hits += s_hits;
                    }
                }
            }
        }
    }
    // Callers/callees of known hooks (boundary wrappers).
    let known_idxs: Vec<usize> = profile.known_hooks.iter()
        .filter_map(|h| index_of.get(&h.key.id()).copied()).collect();
    for &ki in &known_idxs {
        for &caller in &callers[ki] {
            if methods[caller].defined {
                add_match(&mut matched, caller, "CALLS_KNOWN_HOOK", 2);
            }
        }
        for &callee in &methods[ki].callees {
            if methods[callee].defined && profile.sdk_of(&methods[callee].key.class).is_none() {
                add_match(&mut matched, callee, "CALLED_BY_KNOWN_HOOK", 1);
            }
        }
    }

    // Collapse SDK-internal flood: matched SDK methods with no caller from
    // outside their SDK are counted as rejected, not emitted as rows.
    matched.retain(|&idx, _| {
        let sdk = profile.sdk_of(&methods[idx].key.class);
        if sdk.is_some() && !known_by_id.contains_key(&method_ids[idx]) {
            let boundary = callers[idx].iter()
                .any(|&c| profile.sdk_of(&methods[c].key.class) != sdk);
            if !boundary {
                skipped_sdk_internal += 1;
                return false;
            }
        }
        true
    });

    // Fingerprint simulation helper: defined methods with same ret+params
    // containing all anchor strings (rarest up to 3).
    let mut anchor_index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, m) in methods.iter().enumerate() {
        if m.defined {
            let mut refs: Vec<&str> = m.strings.iter().map(|s| s.as_str()).collect();
            refs.sort_unstable();
            refs.dedup();
            for s in refs {
                anchor_index.entry(s).or_default().push(i);
            }
        }
    }
    let fingerprint_matches = |idx: usize| -> usize {
        let m = &methods[idx];
        if !obfuscated_name(&m.key.class, &m.key.name) {
            // definingClass+name+signature fingerprint is exact by construction.
            return 1;
        }
        let mut anchors: Vec<&String> = m.strings.iter()
            .filter(|s| s.len() >= 3)
            .collect();
        anchors.sort_by_key(|s| string_counts.get(*s).copied().unwrap_or(0));
        anchors.dedup();
        let anchors: Vec<&String> = anchors.into_iter().take(3).collect();
        if anchors.is_empty() {
            // Obfuscated with no anchor: count same-shape methods in class.
            return methods.iter()
                .filter(|o| o.defined && o.key.class == m.key.class
                    && o.key.ret == m.key.ret && o.key.params == m.key.params)
                .count()
                .max(1);
        }
        let pool: &[usize] = anchors.iter()
            .filter_map(|a| anchor_index.get(a.as_str()))
            .min_by_key(|v| v.len())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        pool.iter()
            .filter(|&&oi| {
                let o = &methods[oi];
                o.key.ret == m.key.ret && o.key.params == m.key.params
                    && anchors.iter().all(|a| o.strings.contains(a))
            })
            .count()
            .max(1)
    };

    let mut candidates: Vec<CandidateOut> = Vec::new();
    let mut rejected: Vec<CandidateOut> = Vec::new();
    let mut rejected_by_reason: HashMap<String, usize> = HashMap::new();
    let mut raw_hits = 0usize;
    let mut matched_reachable = 0usize;
    let mut matched_sink = 0usize;
    let mut matched_idxs: Vec<usize> = matched.keys().copied().collect();
    matched_idxs.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    for idx in matched_idxs {
        let m = &methods[idx];
        let mt = &matched[&idx];
        raw_hits += mt.hits;
        if reachable[idx] {
            matched_reachable += 1;
        }
        if sink_reachable[idx] {
            matched_sink += 1;
        }
        let known = known_by_id.get(&method_ids[idx]).copied();
        let sdk = known.map(|h| h.sdk.clone()).filter(|s| !s.is_empty())
            .or_else(|| profile.sdk_of(&m.key.class).map(|s| s.to_string()));
        let fp = fingerprint_matches(idx);
        let callback_param = m.key.params.iter()
            .any(|p| p.contains("Callback") || p.contains("Listener"));
        let result_branched = caller_branched[idx];
        let result_ignored = m.key.ret != "V" && !callers[idx].is_empty()
            && !caller_used[idx] && !caller_branched[idx];
        let boundary = sdk.is_some() && callers[idx].iter()
            .any(|&c| profile.sdk_of(&methods[c].key.class).is_none());
        let mut evidence: Vec<String> = Vec::new();
        for r in ["KNOWN_HOOK", "SDK_ACTION", "KEYWORD_MATCH", "STRING_MATCH",
                  "CALLS_KNOWN_HOOK", "CALLED_BY_KNOWN_HOOK"] {
            if mt.reasons.contains(r) {
                evidence.push(r.into());
            }
        }
        if sdk.is_some() { evidence.push("KNOWN_SDK".into()); }
        if reachable[idx] { evidence.push("REACHABLE".into()); }
        if sink_reachable[idx] { evidence.push("SINK_PATH".into()); }
        if is_sink[idx] { evidence.push("IS_SINK".into()); }
        if boundary { evidence.push("BOUNDARY".into()); }
        if result_branched { evidence.push("CALLERS_BRANCH".into()); }
        if action_named(&m.key.name) { evidence.push("ACTION_NAME".into()); }
        if callback_param { evidence.push("CALLBACK_PARAM".into()); }
        if fp == 1 { evidence.push("FINGERPRINT_UNIQUE".into()); }
        // Unique anchor strings, rarest first, capped.
        let mut strs: Vec<String> = m.strings.clone();
        strs.sort();
        strs.dedup();
        strs.sort_by_key(|s| string_counts.get(s).copied().unwrap_or(0));
        if strs.iter().any(|s| string_counts.get(s).copied().unwrap_or(0) == 1 && s.len() >= 3) {
            evidence.push("UNIQUE_ANCHOR".into());
        }
        let strings_out: Vec<StringHit> = strs.into_iter().take(20)
            .map(|s| StringHit { count: string_counts.get(&s).copied().unwrap_or(0), value: s })
            .collect();

        // Rejection rules, in proof order.
        let mut reject: Vec<String> = Vec::new();
        let mut proof = String::new();
        let class_l = m.key.class.to_lowercase();
        if !m.defined || !m.has_body {
            reject.push("NO_BODY".into());
            proof = "proven-reject".into();
        } else if fp != 1 {
            reject.push("AMBIGUOUS_FINGERPRINT".into());
            proof = "proven-reject".into();
        } else if class_l.contains("/test/") || class_l.contains("debug") && class_l.contains("test") {
            reject.push("TEST_DEBUG".into());
            proof = "weak".into();
        } else if sdk.is_some() && known.is_none() && !boundary {
            // Purely SDK-internal: every caller is inside an SDK (or none).
            reject.push("SDK_INTERNAL".into());
            proof = "dex-proven".into();
        } else if known.is_none() && !reachable[idx] {
            reject.push("UNREACHABLE".into());
            proof = "dex-proven".into();
        } else if known.is_none() && !sink_reachable[idx]
            && !(action_named(&m.key.name) && sdk.is_some())
            && !mt.reasons.contains("CALLS_KNOWN_HOOK")
        {
            reject.push(if mt.string_hits > 0 && mt.reasons.len() == 1 {
                "UI_TEXT_ONLY".into()
            } else {
                "NO_SINK_PATH".into()
            });
            proof = "dex-proven".into();
        } else if known.is_none() && result_ignored && m.key.ret == "Z" {
            reject.push("RESULT_IGNORED".into());
            proof = "dex-proven".into();
        }
        if reject.is_empty() {
            proof = if known.is_some() || (sdk.is_some() && reachable[idx] && sink_reachable[idx]) {
                "strong".into()
            } else if reachable[idx] && sink_reachable[idx] {
                "likely".into()
            } else if reachable[idx] || sink_reachable[idx] {
                "maybe".into()
            } else {
                "weak".into()
            };
            if known.is_some() && !reachable[idx] {
                evidence.push("UNREACHABLE_KNOWN_HOOK".into());
            }
        }
        let out = CandidateOut {
            id: method_ids[idx].clone(),
            class: m.key.class.clone(),
            name: m.key.name.clone(),
            ret: m.key.ret.clone(),
            params: m.key.params.clone(),
            access_flags: m.access_flags,
            has_body: m.has_body,
            known_hook: known.map(|h| h.label.clone()),
            known_hook_action: known.map(|h| h.action.clone()).filter(|a| !a.is_empty()),
            sdk,
            reachable: reachable[idx],
            sink_reachable: sink_reachable[idx],
            callers: callers[idx].iter().take(20).map(|&c| method_ids[c].clone()).collect(),
            callees: m.callees.iter().take(20).map(|&c| method_ids[c].clone()).collect(),
            chain_entry: if reachable[idx] { chain_to(&entry_parent, idx, true) } else { Vec::new() },
            chain_sink: if sink_reachable[idx] { chain_to(&sink_parent, idx, false) } else { Vec::new() },
            strings: strings_out,
            result_branched,
            result_ignored,
            callback_param,
            fingerprint_matches: fp,
            merged_hits: mt.hits,
            evidence,
            reject_reasons: reject.clone(),
            proof,
        };
        if reject.is_empty() {
            candidates.push(out);
        } else {
            for r in &reject {
                *rejected_by_reason.entry(r.clone()).or_insert(0) += 1;
            }
            rejected.push(out);
        }
    }
    // Sort candidates: known hooks first, then merged hits desc, then id.
    let proof_rank = |p: &str| match p {
        "strong" => 0, "likely" => 1, "maybe" => 2, "weak" => 3, _ => 4,
    };
    candidates.sort_by(|a, b| {
        proof_rank(&a.proof).cmp(&proof_rank(&b.proof))
            .then(b.known_hook.is_some().cmp(&a.known_hook.is_some()))
            .then(b.merged_hits.cmp(&a.merged_hits))
            .then(a.id.cmp(&b.id))
    });
    if skipped_sdk_internal > 0 {
        *rejected_by_reason.entry("SDK_INTERNAL".into()).or_insert(0) += skipped_sdk_internal;
    }
    let rejected_total = rejected.len();
    rejected.truncate(2000);

    let app_meta = meta.get("app").cloned().unwrap_or_else(|| json!({}));
    let pick = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(s) = meta.get(k).and_then(|v| v.as_str()) {
                return s.to_string();
            }
            if let Some(s) = app_meta.get(k).and_then(|v| v.as_str()) {
                return s.to_string();
            }
        }
        String::new()
    };
    let location_hits = {
        let src = meta.get("location_hits").cloned().unwrap_or_else(|| json!({}));
        json!({
            "manifest": src.get("manifest").cloned().unwrap_or_else(|| json!([])),
            "resources": src.get("resources").cloned().unwrap_or_else(|| json!([])),
            "assets": src.get("assets").cloned().unwrap_or_else(|| json!([])),
            "native": src.get("native").cloned().unwrap_or_else(|| json!([])),
        })
    };
    let evidence = json!({
        "schema": 1,
        "engine": "rust-core",
        "app": {
            "package": pick(&["package", "package_name"]),
            "version": pick(&["version", "version_name", "versionName"]),
            "sha256": pick(&["sha256", "hash"]),
            "dex_count": dex_count,
            "class_count": class_count,
            "method_count": methods.iter().filter(|m| m.defined).count(),
            "string_count": string_count,
        },
        "funnel": {
            "raw_hits": raw_hits + skipped_sdk_internal,
            "unique_methods": candidates.len() + rejected_total + skipped_sdk_internal,
            "reachable": matched_reachable,
            "sink_path": matched_sink,
            "candidates": candidates.len(),
            "rejected": rejected_total + skipped_sdk_internal,
        },
        "sdks_found": sdks_found,
        "candidates": serde_json::to_value(&candidates).unwrap_or_else(|_| json!([])),
        "rejected": serde_json::to_value(&rejected).unwrap_or_else(|_| json!([])),
        "rejected_by_reason": rejected_by_reason,
        "location_hits": location_hits,
        "warnings": warnings,
    });
    let text = serde_json::to_string(&evidence).map_err(|e| e.to_string())?;
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    std::fs::write(output_path, text)
        .map_err(|e| format!("cannot write {}: {}", output_path.display(), e))?;
    Ok(())
}
