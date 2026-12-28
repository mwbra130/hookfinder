// HookFinder Rust core: dex parsing, call graph, reachability, evidence JSON.
// Facts only; scoring/tiers live in the Python app. Schema v1 per PLAN.md.
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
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
    // ASCII only, matching Python: unicode alphanumerics are dropped.
    s.chars().filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase()).collect()
}
/// Split camelCase / snake_case / paths into lowercase tokens.
fn tokens(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };
            let next = chars.get(i + 1).copied();
            let boundary = !cur.is_empty() && c.is_ascii_uppercase() && prev.map(|p| {
                p.is_ascii_lowercase() || p.is_ascii_digit()
                    || (p.is_ascii_uppercase() && next.map(|n| n.is_ascii_lowercase()).unwrap_or(false))
            }).unwrap_or(false);
            if boundary {
                out.push(cur.to_ascii_lowercase());
                cur = String::new();
            }
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur = String::new();
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}



#[derive(Default)]
struct AhoCorasick {
    next: Vec<HashMap<u8, usize>>,
    fail: Vec<usize>,
    out: Vec<bool>,
}
impl AhoCorasick {
    fn new(patterns: &[String]) -> Self {
        let mut ac = AhoCorasick { next: vec![HashMap::new()], fail: vec![0], out: vec![false] };
        for pat in patterns {
            let mut node = 0;
            for &b in pat.as_bytes() {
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
        for c in ac.next[0].values().copied().collect::<Vec<_>>() {
            ac.fail[c] = 0;
            queue.push_back(c);
        }
        while let Some(node) = queue.pop_front() {
            for (b, child) in ac.next[node].iter().map(|(&b, &n)| (b, n)).collect::<Vec<_>>() {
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
    is_super: bool,
    is_static: bool,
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
    local_registers: u32,
    register_count: u32,
    ins_size: u32,
}
impl Default for MethodKey {
    fn default() -> Self {
        MethodKey { class: String::new(), name: String::new(), ret: String::new(), params: Vec::new() }
    }
}

struct DexData {
    strings: Vec<String>,
    methods: Vec<MethodKey>,
    classes: Vec<(String, Option<String>, u32, Vec<String>)>, // name, super, access, interfaces
    defined: Vec<DefinedMethod>,
    bad_refs: usize,
}
struct DefinedMethod {
    key: MethodKey,
    access_flags: u32,
    has_body: bool,
    string_refs: Vec<String>,
    invokes: Vec<(usize, bool, bool, bool, bool, bool)>, // dex method idx, result_used, result_branched, dispatch, is_super, is_static
    local_registers: u32,
    register_count: u32,
    ins_size: u32,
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


fn decode_units(units: &[u16]) -> Vec<(usize, usize)> {
    const LENS: [u8; 256] = opcode_lengths();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < units.len() {
        let unit = units[i];
        if unit == 0x0100 {
            match units.get(i + 1) { Some(&size) => { i += 4 + size as usize * 2; continue; } None => break }
        }
        if unit == 0x0200 {
            match units.get(i + 1) { Some(&size) => { i += 2 + size as usize * 4; continue; } None => break }
        }
        if unit == 0x0300 {
            if let (Some(&w), Some(&lo), Some(&hi)) = (units.get(i+1), units.get(i+2), units.get(i+3)) {
                let size = lo as usize | ((hi as usize) << 16);
                i += 4 + (size * w as usize + 1) / 2;
                continue;
            }
            break;
        }
        let op = (unit & 0xff) as usize;
        out.push((i, op));
        i += LENS[op] as usize;
    }
    out
}

// Registers are u32 so a wide pair at v65535 yields 65536 instead of
// wrapping to v0 on malformed dex (Python parity).
fn dest_reg(op: usize, unit: u16, units: &[u16], i: usize) -> Option<u32> {
    let hi = (unit >> 8) as u32;
    match op {
        0x01 | 0x04 | 0x07 => Some(hi & 0xf),
        0x02 | 0x05 | 0x08 => Some(hi),
        0x03 | 0x06 | 0x09 => units.get(i + 1).map(|&r| r as u32),
        0x0a..=0x0d => Some(hi),
        0x12 => Some(hi & 0xf),
        0x13..=0x1c | 0x22 | 0xfe | 0xff => Some(hi),
        0x20 => Some(hi & 0xf), // instance-of 22c
        0x21 | 0x7b..=0x8f | 0xb0..=0xcf => Some(hi & 0xf),
        // Only get halves write a register; aput*/iput*/sput* read
        // their value register, so storing a result keeps its alias.
        0x2d..=0x31 | 0x44..=0x4a | 0x90..=0xaf => Some(hi),
        0x23 | 0x52..=0x58 | 0xd0..=0xe2 => Some(hi & 0xf),
        0x60..=0x66 => Some(hi),
        _ => None,
    }
}
/// Instructions writing a wide (register-pair) destination.
fn wide_dest(op: usize) -> bool {
    matches!(op, 0x04..=0x06 | 0x0b | 0x16..=0x19 | 0x45 | 0x53 | 0x61
        | 0x7d | 0x7e | 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
        | 0x9b..=0xa5 | 0xab..=0xaf | 0xbb..=0xc5 | 0xcb..=0xcf)
}
fn dest_regs(op: usize, unit: u16, units: &[u16], i: usize) -> Vec<u32> {
    match dest_reg(op, unit, units, i) {
        None => Vec::new(),
        Some(d) if wide_dest(op) => vec![d, d + 1],
        Some(d) => vec![d],
    }
}
fn move_src(op: usize, unit: u16, units: &[u16], i: usize) -> Option<u32> {
    match op {
        0x01 | 0x04 | 0x07 => Some(((unit >> 12) & 0xf) as u32),
        0x02 | 0x05 | 0x08 => units.get(i + 1).map(|&r| r as u32),
        0x03 | 0x06 | 0x09 => units.get(i + 2).map(|&r| r as u32),
        _ => None,
    }
}
fn scan_code(units: &[u16], methods: &[MethodKey], strings: &[String], field_count: usize)
    -> (Vec<String>, Vec<(usize, bool, bool, bool, bool, bool)>, usize)
{
    let mut srefs = Vec::new();
    let mut invokes = Vec::new();
    let mut bad_refs = 0usize;
    let decoded = decode_units(units);
    for (pos, &(i, op)) in decoded.iter().enumerate() {
        let is_invoke = (0x6e..=0x72).contains(&op) || (0x74..=0x78).contains(&op) || op == 0xfa || op == 0xfb;
        if is_invoke {
            if let Some(&idx) = units.get(i + 1) {
                if methods.get(idx as usize).is_none() {
                    bad_refs += 1; // malformed reference ignored (Python parity)
                    continue;
                }
                let mut used = false;
                let mut branched = false;
                if let Some(&(ni, nop)) = decoded.get(pos + 1) {
                    if (0x0a..=0x0c).contains(&nop) {
                        used = true;
                        // Registers currently holding the invoke result.
                        let mut aliases: HashSet<u32> = HashSet::new();
                        aliases.insert((units[ni] >> 8) as u32);
                        if nop == 0x0b { // move-result-wide: pair
                            aliases.insert((units[ni] >> 8) as u32 + 1);
                        }
                        for &(bi, bop) in decoded.iter().skip(pos + 2).take(12) {
                            let branch_hit = if (0x32..=0x37).contains(&bop) {
                                let hi = (units[bi] >> 8) as u32;
                                aliases.contains(&(hi & 0xf)) || aliases.contains(&(hi >> 4))
                            } else {
                                // if-*z and packed/sparse-switch on result
                                ((0x38..=0x3d).contains(&bop)
                                    || bop == 0x2b || bop == 0x2c)
                                    && aliases.contains(&((units[bi] >> 8) as u32))
                            };
                            if branch_hit {
                                branched = true;
                                break;
                            }
                            // return/throw/goto leave the window;
                            // switch falls through when no case matches.
                            if matches!(bop, 0x0f..=0x11 | 0x27..=0x2a) { break; }
                            let dests = dest_regs(bop, units[bi], units, bi);
                            if !dests.is_empty() {
                                let mut mapped: Vec<u32> = Vec::new();
                                if let Some(src) = move_src(bop, units[bi], units, bi) {
                                    // Copy of the result; a wide copy
                                    // aliases both halves at same offset.
                                    if aliases.contains(&src) {
                                        mapped.push(dests[0]);
                                    }
                                    if matches!(bop, 0x04..=0x06)
                                        && aliases.contains(&(src + 1)) {
                                        mapped.push(dests[0] + 1);
                                    }
                                }
                                for d in &dests { aliases.remove(d); }
                                for m in mapped { aliases.insert(m); }
                                if aliases.is_empty() { break; }
                            }
                        }
                    }
                }
                let dispatch = matches!(op, 0x6e | 0x72 | 0x74 | 0x78 | 0xfa | 0xfb);
                let is_super = matches!(op, 0x6f | 0x75);
                let is_static = matches!(op, 0x71 | 0x77);
                invokes.push((idx as usize, used, branched, dispatch, is_super, is_static));
            }
        } else if op == 0x1a {
            if let Some(&idx) = units.get(i + 1) {
                match strings.get(idx as usize) {
                    Some(s) => srefs.push(s.clone()),
                    None => bad_refs += 1,
                }
            }
        } else if op == 0x1b {
            if let (Some(&lo), Some(&hi)) = (units.get(i + 1), units.get(i + 2)) {
                let idx = lo as usize | ((hi as usize) << 16);
                match strings.get(idx) {
                    Some(s) => srefs.push(s.clone()),
                    None => bad_refs += 1,
                }
            }
        } else if (0x52..=0x6d).contains(&op) {
            if let Some(&idx) = units.get(i + 1) {
                if idx as usize >= field_count {
                    bad_refs += 1;
                }
            }
        }
    }
    (srefs, invokes, bad_refs)
}

fn parse_dex(data: &[u8]) -> Result<DexData, String> {
    if data.len() < 0x70 || &data[0..3] != b"dex" || data[3] != 10 {
        return Err("not a dex file".into());
    }
    let u32at = |o: usize| u32le(data, o).ok_or_else(|| "truncated dex header".to_string());
    let file_size = u32at(0x20)? as usize;
    let header_size = u32at(0x24)? as usize;
    if header_size < 0x70 || header_size > data.len() {
        return Err("implausible dex header size".into());
    }
    if file_size > data.len() {
        return Err("truncated dex file (header size beyond data)".into());
    }
    let section = |name: &str, count_off: usize, item: usize| -> Result<(usize, usize), String> {
        let count = u32at(count_off)? as usize;
        let off = u32at(count_off + 4)? as usize;
        if count > 0 && (off == 0 || off > data.len() || count > (data.len() - off) / item) {
            return Err(format!("dex {} section out of bounds", name));
        }
        Ok((count, off))
    };
    let (s_size, s_off) = section("string_ids", 0x38, 4)?;
    let (t_size, t_off) = section("type_ids", 0x40, 4)?;
    let (p_size, p_off) = section("proto_ids", 0x48, 12)?;
    let (f_size, f_off) = section("field_ids", 0x50, 8)?;
    let (m_size, m_off) = section("method_ids", 0x58, 8)?;
    let (c_size, c_off) = section("class_defs", 0x60, 32)?;
    let mut strings = Vec::with_capacity(s_size.min(data.len() / 4 + 1));
    for i in 0..s_size {
        let off = u32le(data, s_off + i * 4).ok_or("string_ids truncated")? as usize;
        if off >= data.len() {
            return Err("string offset out of bounds".into());
        }
        let (_len, pos) = uleb(data, off).ok_or("bad string length uleb")?;
        let end = data[pos..].iter().position(|&b| b == 0).map(|p| pos + p)
            .ok_or("unterminated dex string")?;
        strings.push(String::from_utf8_lossy(&data[pos..end]).into_owned());
    }
    let sget = |i: usize| -> Result<String, String> {
        strings.get(i).cloned().ok_or_else(|| "string index out of bounds".to_string())
    };
    let mut types = Vec::with_capacity(t_size.min(data.len() / 4 + 1));
    for i in 0..t_size {
        let idx = u32le(data, t_off + i * 4).ok_or("type_ids truncated")? as usize;
        types.push(sget(idx)?);
    }
    let tget = |i: usize| -> Result<String, String> {
        types.get(i).cloned().ok_or_else(|| "type index out of bounds".to_string())
    };
    let proto = |pi: usize| -> Result<(String, Vec<String>), String> {
        if pi >= p_size {
            return Err("proto index out of bounds".into());
        }
        let base = p_off + pi * 12;
        let ret = tget(u32le(data, base + 4).ok_or("proto truncated")? as usize)?;
        let params_off = u32le(data, base + 8).ok_or("proto truncated")? as usize;
        let mut params = Vec::new();
        if params_off > 0 {
            let size = u32le(data, params_off).ok_or("proto params out of bounds")? as usize;
            if size > 255 {
                return Err("proto params count implausible (>255)".into());
            }
            if params_off.checked_add(4 + size * 2).map(|e| e > data.len()).unwrap_or(true) {
                return Err("proto params truncated".into());
            }
            for j in 0..size {
                let ti = u16le(data, params_off + 4 + j * 2).ok_or("proto params truncated")?;
                params.push(tget(ti as usize)?);
            }
        }
        Ok((ret, params))
    };
    let mut methods = Vec::with_capacity(m_size.min(data.len() / 8 + 1));
    for i in 0..m_size {
        let base = m_off + i * 8;
        let class_idx = u16le(data, base).ok_or("method_ids truncated")? as usize;
        let proto_idx = u16le(data, base + 2).ok_or("method_ids truncated")? as usize;
        let name_idx = u32le(data, base + 4).ok_or("method_ids truncated")? as usize;
        let (ret, params) = proto(proto_idx)?;
        methods.push(MethodKey { class: tget(class_idx)?, name: sget(name_idx)?, ret, params });
    }
    // Malformed field ids are ignored with a warning count, not a
    // whole-dex skip (Python parity).
    let mut bad_refs = 0usize;
    for i in 0..f_size {
        let base = f_off + i * 8;
        let ci = u16le(data, base).unwrap_or(u16::MAX) as usize;
        let ti = u16le(data, base + 2).unwrap_or(u16::MAX) as usize;
        let ni = u32le(data, base + 4).unwrap_or(u32::MAX) as usize;
        if ci >= types.len() || ti >= types.len() || ni >= strings.len() {
            bad_refs += 1;
        }
    }
    let mut classes = Vec::new();
    let mut defined = Vec::new();
    for i in 0..c_size {
        let base = c_off + i * 32;
        let class_idx = u32le(data, base).ok_or("class_defs truncated")?;
        let access = u32le(data, base + 4).ok_or("class_defs truncated")?;
        let super_idx = u32le(data, base + 8).ok_or("class_defs truncated")?;
        let interfaces_off = u32le(data, base + 12).ok_or("class_defs truncated")? as usize;
        let class_name = tget(class_idx as usize)?;
        let super_name = if super_idx == u32::MAX { None } else { Some(tget(super_idx as usize)?) };
        let mut interfaces = Vec::new();
        if interfaces_off > 0 {
            let size = u32le(data, interfaces_off).ok_or("interfaces list out of bounds")? as usize;
            if size > 1024
                || interfaces_off.checked_add(4 + size * 2).map(|e| e > data.len()).unwrap_or(true) {
                return Err("interfaces list truncated/implausible".into());
            }
            for j in 0..size {
                let ti = u16le(data, interfaces_off + 4 + j * 2).ok_or("interfaces truncated")?;
                interfaces.push(tget(ti as usize)?);
            }
        }
        classes.push((class_name.clone(), super_name, access, interfaces));
        let class_data_off = u32le(data, base + 24).ok_or("class_defs truncated")? as usize;
        if class_data_off == 0 {
            continue;
        }
        if class_data_off >= data.len() {
            return Err("class_data offset out of bounds".into());
        }
        let mut pos = class_data_off;
        let mut counts = [0u32; 4];
        for c in counts.iter_mut() {
            let (v, p) = uleb(data, pos).ok_or("class_data counts truncated")?;
            *c = v;
            pos = p;
        }
        if counts.iter().any(|&c| c > 100_000)
            || counts.iter().map(|&c| c as usize).sum::<usize>() > data.len() {
            return Err("class_data counts implausible".into());
        }
        for _ in 0..(counts[0] + counts[1]) {
            let (_, p) = uleb(data, pos).ok_or("class_data fields truncated")?;
            let (_, p) = uleb(data, p).ok_or("class_data fields truncated")?;
            pos = p;
        }
        for group in 0..2 {
            let mut method_idx: u64 = 0;
            for _ in 0..counts[2 + group] {
                let (diff, p1) = uleb(data, pos).ok_or("class_data methods truncated")?;
                let (access, p2) = uleb(data, p1).ok_or("class_data methods truncated")?;
                let (code_off, p3) = uleb(data, p2).ok_or("class_data methods truncated")?;
                pos = p3;
                method_idx += diff as u64;
                if method_idx as usize >= methods.len() {
                    return Err("defined method index out of bounds".into());
                }
                let key = methods[method_idx as usize].clone();
                let mut dm = DefinedMethod {
                    key,
                    access_flags: access,
                    has_body: false,
                    string_refs: Vec::new(),
                    invokes: Vec::new(),
                    local_registers: 0,
                    register_count: 0,
                    ins_size: 0,
                };
                if code_off > 0 {
                    let co = code_off as usize;
                    if co.checked_add(16).map(|e| e > data.len()).unwrap_or(true) {
                        return Err("code_item out of bounds".into());
                    }
                    let registers = u16le(data, co).ok_or("code_item truncated")? as u32;
                    let ins = u16le(data, co + 2).ok_or("code_item truncated")? as u32;
                    let insns_size = u32le(data, co + 12).ok_or("code_item truncated")? as usize;
                    if insns_size > (data.len() - (co + 16)) / 2 {
                        return Err("code insns truncated".into());
                    }
                    let mut units = Vec::with_capacity(insns_size);
                    for j in 0..insns_size {
                        units.push(u16le(data, co + 16 + j * 2).ok_or("code insns truncated")?);
                    }
                    dm.has_body = true;
                    dm.register_count = registers;
                    dm.ins_size = ins;
                    dm.local_registers = registers.saturating_sub(ins);
                    let (srefs, inv, bad) = scan_code(&units, &methods, &strings, f_size);
                    bad_refs += bad;
                    dm.string_refs = srefs;
                    dm.invokes = inv;
                }
                defined.push(dm);
            }
        }
    }
    Ok(DexData { strings, methods, classes, defined, bad_refs })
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
    keyword_phrases: Vec<(Vec<String>, String)>,
    exclude_phrases: Vec<(Vec<String>, String)>,
    keyword_single: HashSet<String>,
    keyword_joined: Vec<String>,
    keyword_ac: AhoCorasick,
    sdk_cache: std::cell::RefCell<HashMap<String, Option<String>>>,
    sdk_prefixes: Vec<(String, String)>, // (name, prefix)
    known_hooks: Vec<KnownHook>,
    sink_rules: Vec<SinkRule>,
    excludes: Vec<String>, // normalized
    network_sinks: bool,
    category_class_tokens: HashSet<String>,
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
    let raw_keywords = str_list(root.get("keywords"));
    p.keywords = raw_keywords.iter().map(|s| norm(s)).filter(|s| !s.is_empty()).collect();
    p.keyword_phrases = raw_keywords.iter()
        .map(|s| (tokens(s), norm(s))).filter(|(t, _)| !t.is_empty()).collect();
    p.keyword_single = p.keyword_phrases.iter()
        .filter(|(t, _)| t.len() == 1).map(|(t, _)| t[0].clone()).collect();
    p.keyword_joined = p.keyword_phrases.iter()
        .map(|(_, j)| j.clone()).filter(|j| j.len() >= 4).collect();
    p.keyword_ac = AhoCorasick::new(&p.keyword_joined);
    match root.get("sdk_prefixes").or_else(|| root.get("sdks")) {
        Some(Value::Object(m)) => {
            for (name, prefix) in m {
                if let Some(prefix) = prefix.as_str() {
                    if !prefix.is_empty() {
                        p.sdk_prefixes.push((name.clone(), prefix.to_string()));
                    }
                }
            }
        }
        Some(Value::Array(a)) => {
            for item in a {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        p.sdk_prefixes.push((s.to_string(), s.to_string()));
                    }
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
            let simple = simple_class_name(&class).to_string();
            let label = if sdk.is_empty() { format!("{}.{}", simple, name) }
                else { format!("{} {}.{}", sdk, simple, name) };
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
                        .and_then(|x| x.as_str())
                        .filter(|x| !x.is_empty()).map(|x| x.to_string()),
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
        if !c.is_empty() {
            p.sink_rules.push(SinkRule { class_prefix: Some(c), names: HashSet::new() });
        }
    }
    for key in ["excludes", "exclude_keywords", "exclude"] {
        for e in str_list(root.get(key)) {
            let n = norm(&e);
            if !n.is_empty() {
                p.excludes.push(n);
                p.exclude_phrases.push((tokens(&e), norm(&e)));
            }
        }
    }
    {
        // Class-descriptor tokens that count as category gate context.
        // Generic tokens dropped so telemetry ad_id/event tracking do
        // not make ExoPlayer isPlayingAd/isTrackSupported gates.
        const DROP: &[&str] = &["ad", "track", "id", "event", "session",
            "usage", "crash", "report", "install", "referrer", "advertising",
            "in", "app", "open", "video", "splash", "google", "facebook",
            "amazon", "yandex", "digital", "turbine", "unity", "play",
            "core", "flexible", "immediate", "forced", "force", "check",
            "flow", "with", "manager", "get", "request"];
        let mut toks: HashSet<String> = HashSet::new();
        if let Some(id) = root.get("id").and_then(|v| v.as_str()) {
            toks.extend(tokens(id));
        }
        for kw in &raw_keywords {
            toks.extend(tokens(kw));
        }
        toks.retain(|t| !DROP.contains(&t.as_str()));
        p.category_class_tokens = toks;
    }
    p.network_sinks = matches!(root.get("network_sinks"), Some(Value::Bool(true)))
        || root.get("network_sinks").map(|v| v.is_array()).unwrap_or(false);
    p
}
impl Profile {
    fn sdk_of(&self, class: &str) -> Option<String> {
        if let Some(v) = self.sdk_cache.borrow().get(class) {
            return v.clone();
        }
        let found = self.sdk_prefixes.iter()
            .find(|(_, prefix)| class.starts_with(prefix.as_str()))
            .map(|(name, _)| name.clone());
        self.sdk_cache.borrow_mut().insert(class.to_string(), found.clone());
        found
    }
    fn phrase_in(toks: &[String], seq: &[String]) -> bool {
        !seq.is_empty() && seq.len() <= toks.len()
            && toks.windows(seq.len()).any(|w| w == seq)
    }
    /// Shared semantics with Python Matcher: excludes are token-boundary
    /// only; keywords match token, token sequence, or >=4-char substring of
    /// joined tokens. Text is the full class descriptor + name.
    fn keyword_match(&self, text: &str) -> bool {
        let toks = tokens(text);
        let token_hit = toks.iter().any(|t| self.keyword_single.contains(t))
            || self.keyword_phrases.iter()
                .filter(|(seq, _)| seq.len() > 1)
                .any(|(seq, _)| Self::phrase_in(&toks, seq));
        if self.exclude_phrases.iter().any(|(seq, _)| Self::phrase_in(&toks, seq))
            && !token_hit {
            return false;
        }
        if token_hit {
            return true;
        }
        let joined: String = toks.concat();
        self.keyword_ac.any_match(&joined)
    }
    fn is_sink(&self, key: &MethodKey) -> bool {
        if key.name == "<init>" || key.name == "<clinit>" {
            return false; // norm("<init>")=="init" must not make ctors sinks
        }
        let nname = norm(&key.name);
        for rule in &self.sink_rules {
            if let Some(prefix) = &rule.class_prefix {
                if key.class.starts_with(prefix.as_str())
                    && (rule.names.is_empty() || rule.names.contains(&nname)) {
                    return true;
                }
            } else if rule.names.contains(&nname) {
                // Sink names count only with context: keyword match on the
                // full class+name or an SDK class. Makes Custom search work
                // with no SDK prefixes.
                if self.sdk_of(&key.class).is_some()
                    || self.keyword_match(&format!("{} {}", key.class, key.name)) {
                    return true;
                }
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
    known_hook: String,
    known_hook_action: String,
    sdk: String,
    local_registers: u32,
    register_count: u32,
    ins_size: u32,
    reachable: bool,
    sink_reachable: bool,
    entry_distance: Option<usize>,
    sink_distance: Option<usize>,
    keyword_strings: Vec<String>,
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
    tokens(name).first().map(|t| ACTION_TOKENS.contains(&t.as_str())).unwrap_or(false)
}
const GATE_LEAD: &[&str] = &["can", "cannot", "is", "should", "has", "hide", "no", "opt", "never"];
const GATE_TOKENS: &[&str] = &["ad", "ads", "telemetry", "analytics", "tracking", "track",
    "update", "consent", "rewarded", "ready", "loaded", "enabled", "free", "show",
    "display", "banner", "interstitial", "signin", "sign", "signed", "login", "auth",
    "credential", "purchase", "premium", "subscription", "version", "available",
    "limited", "limit", "disabled", "off", "inactive", "deactivated",
    "paused", "suspended", "stopped", "blocked", "suppressed", "muted",
    "down", "frozen", "unavailable", "offline", "halted",
    "inactivated", "locked", "restricted", "denied", "expired",
    "revoked", "terminated", "killed",
    "removed", "deleted", "cleared", "deprecated", "sunset", "retired", "archived", "gone", "erased", "wiped", "purged", "obsolete", "hidden", "dormant", "banned", "forbidden", "prohibited", "disallowed", "dead", "broken", "closed", "disconnected", "unreachable", "idle", "asleep", "inert", "defunct", "shut"];

fn normalize_state_token(t: &str) -> String {
    // Versioned flag names: disabled2/disabled2a/enabled2/paused2
    // are still disabled/enabled/paused.
    for base in [
                 "deactivating", "disconnected", "inactivating",
                 "deactivated", "deactivates", "inactivated",
                 "inactivates", "restricting", "suppressing",
                 "terminating", "unavailable", "unreachable", "deactivate",
                 "deprecated", "disallowed", "displaying", "inactivate",
                 "prohibited", "restricted", "suppressed", "suppresses",
                 "suspending", "terminated", "terminates", "disabling",
                 "forbidden", "restricts", "suspended", "terminate",
                 "archived", "blocking", "deleting", "disabled",
                 "disables", "displays", "expiring", "freezing",
                 "inactive", "obsolete", "removing", "restrict",
                 "revoking", "stopping", "suppress", "suspends", "blocked",
                 "cleared", "defunct", "deleted", "deletes", "denying",
                 "disable", "display", "dormant", "enabled", "expired",
                 "expires", "freezes", "halting", "killing", "locking",
                 "offline", "pausing", "removed", "removes", "retired",
                 "revoked", "revokes", "showing", "stopped", "suspend",
                 "asleep", "banned", "blocks", "broken", "closed",
                 "delete", "denied", "denies", "erased", "expire",
                 "freeze", "frozen", "halted", "hidden", "hiding",
                 "killed", "locked", "muting", "paused", "pauses",
                 "purged", "remove", "revoke", "sunset", "block", "halts",
                 "hides", "inert", "kills", "locks", "muted", "mutes",
                 "pause", "shows", "stops", "wiped", "dead", "deny",
                 "down", "gone", "halt", "hide", "idle", "kill", "lock",
                 "mute", "show", "shut", "off"] {
        if t.len() > base.len() && t.starts_with(base) {
            let suffix = &t[base.len()..];
            let digits = suffix.chars()
                .take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 && suffix[digits..].chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                return base.to_string();
            }
        }
    }
    t.to_string()
}
/// Boolean-gate name shape only. Context (keyword class/string, SDK of
/// this profile, known hook, calls-known) is checked by the caller; the
/// name token alone is never context.
fn gate_shape(name: &str) -> bool {
    let toks = tokens(name);
    !toks.is_empty() && GATE_LEAD.contains(&toks[0].as_str())
        && toks[1..].iter().any(|t|
            GATE_TOKENS.contains(&normalize_state_token(t).as_str()))
}
// Polarity patterns mirrored from scoring._polarity for proof labels.
fn seq_in(toks: &[String], seq: &[&str]) -> bool {
    !seq.is_empty() && seq.len() <= toks.len()
        && toks.windows(seq.len()).any(|w| w.iter().map(|s| s.as_str()).eq(seq.iter().copied()))
}
fn polarity(name: &str) -> &'static str {
    const FALSE_HIDES: &[&[&str]] = &[
        &["show", "ads"], &["show", "ad"], &["show", "interstitial"],
        &["show", "banner"], &["show", "rewarded"], &["ads", "enabled"],
        &["is", "enabled"], &["telemetry", "enabled"], &["analytics", "enabled"],
        &["tracking", "enabled"], &["is", "loaded"], &["ad", "loaded"],
        &["has", "ad"], &["should", "track"], &["update", "available"],
        &["has", "update"], &["should", "update"], &["is", "ad", "ready"],
        &["ad", "ready"], &["is", "ready"], &["is", "rewarded"],
        &["is", "signed", "in"], &["can", "show", "ad"],
        &["should", "show", "ad"], &["ad", "available"], &["ads", "available"],
        &["interstitial", "available"], &["interstitial", "ready"],
        &["rewarded", "available"], &["rewarded", "ready"],
        &["banner", "available"], &["banner", "ready"],
        &["should", "display"], &["can", "display"], &["display", "ad"],
        &["display", "ads"], &["display", "interstitial"],
        &["display", "banner"], &["display", "rewarded"], &["is", "available"]];
    const TRUE_HIDES: &[&[&str]] = &[
        &["hide", "ads"], &["ad", "free"], &["is", "ad", "free"],
        &["no", "ads"], &["remove", "ads"], &["ads", "removed"],
        &["opt", "out"], &["opted", "out"], &["telemetry", "disabled"],
        &["analytics", "disabled"], &["tracking", "disabled"],
        &["ads", "disabled"], &["ad", "disabled"],
        &["ads", "are", "disabled"], &["ads", "is", "disabled"],
        &["ad", "is", "disabled"], &["telemetry", "is", "disabled"],
        &["analytics", "is", "disabled"], &["tracking", "is", "disabled"],
        &["telemetry", "are", "disabled"], &["analytics", "are", "disabled"],
        &["tracking", "are", "disabled"],
        &["ads", "off"], &["ad", "off"], &["telemetry", "off"],
        &["analytics", "off"], &["tracking", "off"],
        &["ads", "are", "off"], &["ads", "is", "off"],
        &["ad", "is", "off"], &["telemetry", "is", "off"],
        &["analytics", "is", "off"], &["tracking", "is", "off"],
        &["telemetry", "are", "off"], &["analytics", "are", "off"],
        &["tracking", "are", "off"],
        &["ads", "inactive"], &["ad", "inactive"], &["telemetry", "inactive"],
        &["analytics", "inactive"], &["tracking", "inactive"],
        &["ads", "are", "inactive"], &["ads", "is", "inactive"],
        &["ad", "is", "inactive"], &["telemetry", "is", "inactive"],
        &["analytics", "is", "inactive"], &["tracking", "is", "inactive"],
        &["telemetry", "are", "inactive"], &["analytics", "are", "inactive"],
        &["tracking", "are", "inactive"],
        &["ads", "deactivated"], &["ad", "deactivated"], &["telemetry", "deactivated"],
        &["analytics", "deactivated"], &["tracking", "deactivated"],
        &["ads", "are", "deactivated"], &["ads", "is", "deactivated"],
        &["ad", "is", "deactivated"], &["telemetry", "is", "deactivated"],
        &["analytics", "is", "deactivated"], &["tracking", "is", "deactivated"],
        &["telemetry", "are", "deactivated"], &["analytics", "are", "deactivated"],
        &["tracking", "are", "deactivated"],
        &["ads", "paused"], &["ad", "paused"], &["telemetry", "paused"],
        &["analytics", "paused"], &["tracking", "paused"],
        &["ads", "are", "paused"], &["ads", "is", "paused"],
        &["ad", "is", "paused"], &["telemetry", "is", "paused"], &["analytics", "is", "paused"],
        &["tracking", "is", "paused"], &["telemetry", "are", "paused"], &["analytics", "are", "paused"],
        &["ads", "suspended"], &["ad", "suspended"], &["telemetry", "suspended"],
        &["analytics", "suspended"], &["tracking", "suspended"],
        &["ads", "are", "suspended"], &["ads", "is", "suspended"],
        &["ad", "is", "suspended"], &["telemetry", "is", "suspended"], &["analytics", "is", "suspended"],
        &["tracking", "is", "suspended"], &["telemetry", "are", "suspended"], &["analytics", "are", "suspended"],
        &["ads", "stopped"], &["ad", "stopped"], &["telemetry", "stopped"],
        &["analytics", "stopped"], &["tracking", "stopped"],
        &["ads", "are", "stopped"], &["ads", "is", "stopped"],
        &["ad", "is", "stopped"], &["telemetry", "is", "stopped"], &["analytics", "is", "stopped"],
        &["tracking", "is", "stopped"], &["telemetry", "are", "stopped"], &["analytics", "are", "stopped"],
        &["ads", "blocked"], &["ad", "blocked"], &["telemetry", "blocked"],
        &["analytics", "blocked"], &["tracking", "blocked"],
        &["ads", "are", "blocked"], &["ads", "is", "blocked"],
        &["ad", "is", "blocked"], &["telemetry", "is", "blocked"], &["analytics", "is", "blocked"],
        &["tracking", "is", "blocked"], &["telemetry", "are", "blocked"], &["analytics", "are", "blocked"],
        &["ads", "suppressed"], &["ad", "suppressed"], &["telemetry", "suppressed"],
        &["analytics", "suppressed"], &["tracking", "suppressed"],
        &["ads", "are", "suppressed"], &["ads", "is", "suppressed"],
        &["ad", "is", "suppressed"], &["telemetry", "is", "suppressed"], &["analytics", "is", "suppressed"],
        &["tracking", "is", "suppressed"], &["telemetry", "are", "suppressed"], &["analytics", "are", "suppressed"],
        &["ads", "muted"], &["ad", "muted"], &["telemetry", "muted"],
        &["analytics", "muted"], &["tracking", "muted"],
        &["ads", "are", "muted"], &["ads", "is", "muted"],
        &["ad", "is", "muted"], &["telemetry", "is", "muted"], &["analytics", "is", "muted"],
        &["tracking", "is", "muted"], &["telemetry", "are", "muted"], &["analytics", "are", "muted"],
        &["ads", "down"], &["ad", "down"], &["telemetry", "down"],
        &["analytics", "down"], &["tracking", "down"],
        &["ads", "are", "down"], &["ads", "is", "down"],
        &["ad", "is", "down"], &["telemetry", "is", "down"], &["analytics", "is", "down"],
        &["tracking", "is", "down"], &["telemetry", "are", "down"], &["analytics", "are", "down"],
        &["ads", "frozen"], &["ad", "frozen"], &["telemetry", "frozen"],
        &["analytics", "frozen"], &["tracking", "frozen"], &["ads", "are", "frozen"],
        &["ads", "is", "frozen"], &["ad", "is", "frozen"], &["telemetry", "is", "frozen"],
        &["analytics", "is", "frozen"], &["tracking", "is", "frozen"], &["telemetry", "are", "frozen"],
        &["analytics", "are", "frozen"], &["tracking", "are", "frozen"],
        &["ads", "unavailable"], &["ad", "unavailable"], &["telemetry", "unavailable"],
        &["analytics", "unavailable"], &["tracking", "unavailable"], &["ads", "are", "unavailable"],
        &["ads", "is", "unavailable"], &["ad", "is", "unavailable"], &["telemetry", "is", "unavailable"],
        &["analytics", "is", "unavailable"], &["tracking", "is", "unavailable"], &["telemetry", "are", "unavailable"],
        &["analytics", "are", "unavailable"], &["tracking", "are", "unavailable"],
        &["ads", "offline"], &["ad", "offline"], &["telemetry", "offline"],
        &["analytics", "offline"], &["tracking", "offline"], &["ads", "are", "offline"],
        &["ads", "is", "offline"], &["ad", "is", "offline"], &["telemetry", "is", "offline"],
        &["analytics", "is", "offline"], &["tracking", "is", "offline"], &["telemetry", "are", "offline"],
        &["analytics", "are", "offline"], &["tracking", "are", "offline"],
        &["ads", "halted"], &["ad", "halted"], &["telemetry", "halted"],
        &["analytics", "halted"], &["tracking", "halted"], &["ads", "are", "halted"],
        &["ads", "is", "halted"], &["ad", "is", "halted"], &["telemetry", "is", "halted"],
        &["analytics", "is", "halted"], &["tracking", "is", "halted"], &["telemetry", "are", "halted"],
        &["analytics", "are", "halted"], &["tracking", "are", "halted"],
        &["ads", "inactivated"], &["ad", "inactivated"], &["telemetry", "inactivated"],
        &["analytics", "inactivated"], &["tracking", "inactivated"], &["ads", "are", "inactivated"],
        &["ads", "is", "inactivated"], &["ad", "is", "inactivated"], &["telemetry", "is", "inactivated"],
        &["analytics", "is", "inactivated"], &["tracking", "is", "inactivated"], &["telemetry", "are", "inactivated"],
        &["analytics", "are", "inactivated"], &["tracking", "are", "inactivated"],
        &["ads", "locked"], &["ad", "locked"], &["telemetry", "locked"],
        &["analytics", "locked"], &["tracking", "locked"], &["ads", "are", "locked"],
        &["ads", "is", "locked"], &["ad", "is", "locked"], &["telemetry", "is", "locked"],
        &["analytics", "is", "locked"], &["tracking", "is", "locked"], &["telemetry", "are", "locked"],
        &["analytics", "are", "locked"], &["tracking", "are", "locked"],
        &["ads", "restricted"], &["ad", "restricted"], &["telemetry", "restricted"],
        &["analytics", "restricted"], &["tracking", "restricted"], &["ads", "are", "restricted"],
        &["ads", "is", "restricted"], &["ad", "is", "restricted"], &["telemetry", "is", "restricted"],
        &["analytics", "is", "restricted"], &["tracking", "is", "restricted"], &["telemetry", "are", "restricted"],
        &["analytics", "are", "restricted"], &["tracking", "are", "restricted"],
        &["ads", "denied"], &["ad", "denied"], &["telemetry", "denied"],
        &["analytics", "denied"], &["tracking", "denied"], &["ads", "are", "denied"],
        &["ads", "is", "denied"], &["ad", "is", "denied"], &["telemetry", "is", "denied"],
        &["analytics", "is", "denied"], &["tracking", "is", "denied"], &["telemetry", "are", "denied"],
        &["analytics", "are", "denied"], &["tracking", "are", "denied"],
        &["ads", "expired"], &["ad", "expired"], &["telemetry", "expired"],
        &["analytics", "expired"], &["tracking", "expired"], &["ads", "are", "expired"],
        &["ads", "is", "expired"], &["ad", "is", "expired"], &["telemetry", "is", "expired"],
        &["analytics", "is", "expired"], &["tracking", "is", "expired"], &["telemetry", "are", "expired"],
        &["analytics", "are", "expired"], &["tracking", "are", "expired"],
        &["ads", "revoked"], &["ad", "revoked"], &["telemetry", "revoked"],
        &["analytics", "revoked"], &["tracking", "revoked"], &["ads", "are", "revoked"],
        &["ads", "is", "revoked"], &["ad", "is", "revoked"], &["telemetry", "is", "revoked"],
        &["analytics", "is", "revoked"], &["tracking", "is", "revoked"], &["telemetry", "are", "revoked"],
        &["analytics", "are", "revoked"], &["tracking", "are", "revoked"],
        &["ads", "terminated"], &["ad", "terminated"], &["telemetry", "terminated"],
        &["analytics", "terminated"], &["tracking", "terminated"], &["ads", "are", "terminated"],
        &["ads", "is", "terminated"], &["ad", "is", "terminated"], &["telemetry", "is", "terminated"],
        &["analytics", "is", "terminated"], &["tracking", "is", "terminated"], &["telemetry", "are", "terminated"],
        &["analytics", "are", "terminated"], &["tracking", "are", "terminated"],
        &["ads", "killed"], &["ad", "killed"], &["telemetry", "killed"],
        &["analytics", "killed"], &["tracking", "killed"], &["ads", "are", "killed"],
        &["ads", "is", "killed"], &["ad", "is", "killed"], &["telemetry", "is", "killed"],
        &["analytics", "is", "killed"], &["tracking", "is", "killed"], &["telemetry", "are", "killed"],
        &["analytics", "are", "killed"], &["tracking", "are", "killed"],
        &["ads", "turned", "off"], &["ad", "turned", "off"],
        &["telemetry", "turned", "off"], &["analytics", "turned", "off"],
        &["tracking", "turned", "off"],
        &["ads", "switched", "off"], &["ad", "switched", "off"],
        &["telemetry", "switched", "off"], &["analytics", "switched", "off"],
        &["tracking", "switched", "off"],
        &["do", "not", "track"],
        &["no", "tracking"], &["skip", "ads"], &["suppress", "ads"],
        &["block", "ads"], &["hide", "ad"], &["ads", "hidden"],
        &["disable", "ads"]];
    const LIMIT_HIDES: &[&[&str]] = &[
        &["limit", "ad", "tracking"], &["limit", "tracking"],
        &["ad", "tracking", "limited"], &["tracking", "limited"],
        &["limit", "ads"], &["ads", "limited"], &["opt", "out"],
        &["opted", "out"], &["do", "not", "track"], &["do", "not", "show"],
        &["do", "not", "display"]];
    let mut toks = tokens(name);
    for t in toks.iter_mut() {
        *t = normalize_state_token(t);
    }
    if toks.first().map(|t| t.as_str()) == Some("has")
        && !toks.iter().any(|t| ["show", "load", "display"].contains(&t.as_str()))
        && (seq_in(&toks, &["has", "banner"])
            || (seq_in(&toks, &["has", "ad"])
                && toks.iter().any(|t| ["type", "banner", "format", "unit", "size"]
                    .contains(&t.as_str()))))
    {
        return "unknown";
    }
    if toks.len() >= 2 && ["can", "should"].contains(&toks[0].as_str())
        && ["show", "display"].contains(&toks[1].as_str())
        && !toks.iter().any(|t| ["ad", "ads", "interstitial", "banner",
            "rewarded", "video", "splash"].contains(&t.as_str()))
    {
        return "unknown";
    }
    // General negation inversion, mirroring scoring._polarity.
    const NEG: &[&str] = &["not", "cannot", "never", "no", "non"];
    // (start, pattern, end): end is just past the matched span
    // (negation-inserted spans are one token longer).
    let occurrences = |patterns: &[&[&str]]| -> Vec<(usize, Vec<String>, usize)> {
        let mut out = Vec::new();
        for pat in patterns {
            let n = pat.len();
            if n <= toks.len() {
                for i in 0..=(toks.len() - n) {
                    if toks[i..i + n].iter().map(|t| t.as_str()).eq(pat.iter().copied()) {
                        out.push((i, pat.iter().map(|t| t.to_string()).collect(), i + n));
                    }
                }
            }
            if !pat.is_empty() && ["is", "can", "should", "has"].contains(&pat[0])
                && n < toks.len() {
                for i in 0..(toks.len() - n) {
                    if toks[i] == pat[0] && NEG.contains(&toks[i + 1].as_str())
                        && toks[i + 2..i + n + 1].iter().map(|t| t.as_str())
                            .eq(pat[1..].iter().copied()) {
                        out.push((i, pat.iter().map(|t| t.to_string()).collect(), i + n + 1));
                    }
                }
            }
        }
        out
    };
    let negated = |i: usize, pat: &[String]| -> bool {
        let mut count = 0usize;
        let mut j = i;
        while j > 0 && NEG.contains(&toks[j - 1].as_str()) {
            count += 1;
            j -= 1;
        }
        if !pat.is_empty() && ["is", "can", "should", "has"].contains(&pat[0].as_str())
            && i + 1 < toks.len() && NEG.contains(&toks[i + 1].as_str()) {
            count += 1;
        }
        count % 2 == 1
    };
    // Trailing state negator negates the whole proposition
    // (hideAdsDisabled / hideAdsOff / hideAdsInactive /
    // hideAdsTurnedOff -> return-false, shouldTrackDisabled /
    // showAdsOff -> return-true) and wins over overlapping
    // unmodified patterns (ads off inside hideAdsOff).
    // kind: 0 normal, 1 grammar-separated negator inverts
    // (hideAdsHasBeenDisabled, hideAdsIsTurnedOff), 2 a later
    // negator after unrecognized intervening tokens is ambiguous
    // (isHideAdsButtonInTheSettingsPageIsDisabled). All remaining
    // tokens are scanned, no distance cap. Mirrors scoring._polarity.
    let vote = |base: &'static str, i: usize, pat: &[String], end: usize|
        -> (&'static str, u8) {
        let mut v = base;
        if negated(i, pat) {
            v = if v == "return-true" { "return-false" } else { "return-true" };
        }
        const GRAMMAR: &[&str] = &["is", "are", "was", "were", "has",
            "have", "had", "been", "be", "now", "currently", "feature",
            "setting", "option", "state", "mode", "turned", "switched"];
        const STATE_NEGATORS: &[&str] =
            &["disabled", "off", "inactive", "deactivated", "paused",
              "suspended", "stopped", "blocked", "suppressed", "muted",
              "down", "frozen", "unavailable", "offline", "halted",
              "inactivated", "locked", "restricted", "denied",
              "expired", "revoked", "terminated", "killed",
              "removed", "deleted", "cleared", "deprecated", "sunset",
              "retired", "archived", "gone", "erased", "wiped", "purged",
              "obsolete", "hidden", "dormant", "banned", "forbidden",
              "prohibited", "disallowed", "dead", "broken", "closed",
              "disconnected", "unreachable", "idle", "asleep", "inert",
              "defunct", "shut"];
        const DISABLE_FAMILY: &[&str] = &["disable", "disables",
            "disabling", "deactivate", "deactivates", "deactivating",
            "pause", "pauses", "pausing", "suspend", "suspends",
            "suspending", "stop", "stops", "stopping", "block",
            "blocks", "blocking", "suppress", "suppresses",
            "suppressing", "mute", "mutes", "muting",
            "freeze", "freezes", "freezing", "inactivate", "inactivates", "inactivating", "lock", "locks", "locking", "restrict", "restricts", "restricting", "deny", "denies", "denying", "expire", "expires", "expiring", "revoke", "revokes", "revoking", "terminate", "terminates", "terminating", "kill", "kills", "killing", "halt", "halts", "halting", "delete", "deletes", "deleting", "remove", "removes", "removing", "hide", "hides", "hiding", "show", "shows", "showing", "display", "displays", "displaying",
            "disabled", "off", "inactive", "deactivated", "paused",
            "suspended", "stopped", "blocked", "suppressed", "muted",
            "down", "frozen", "unavailable", "offline", "halted",
            "inactivated", "locked", "restricted", "denied",
            "expired", "revoked", "terminated", "killed",
            "removed", "deleted", "cleared", "deprecated", "sunset",
            "retired", "archived", "gone", "erased", "wiped", "purged",
            "obsolete", "hidden", "dormant", "banned", "forbidden",
            "prohibited", "disallowed", "dead", "broken", "closed",
            "disconnected", "unreachable", "idle", "asleep", "inert",
            "defunct", "shut"];
        const UI_NOUNS: &[&str] = &["button", "toggle", "icon", "view",
            "label", "text", "switch", "checkbox", "slider", "radio",
            "tab", "menu", "dialog", "screen", "image", "row", "card",
            "chip", "dropdown", "picker", "spinner", "seekbar",
            "progressbar", "toolbar", "drawer", "popup", "toast",
            "snackbar", "radiobutton", "edittext", "textview",
            "imageview", "listview", "gridview", "webview",
            "scrollview", "layout", "container", "panel", "header",
            "footer", "sidebar", "navbar", "appbar", "tabbar",
            "segment", "stepper", "carousel", "gallery", "thumbnail",
            "avatar", "badge", "tooltip", "popover", "sheet", "modal",
            "overlay", "widget", "control", "field", "input", "form",
            "page", "section", "item", "cell", "tile", "box", "area",
            "zone", "bar", "strip", "ribbon", "fab", "link",
            "navigation", "scaffold", "surface", "btn", "cta",
            "nav", "img", "txt", "lbl", "iv", "tv",
            "rv", "sv", "pb", "cb", "rb", "et", "bg", "hdr", "dlg"];
        // Digit/plural subject forms own the negator too:
        // button2/buttons/checkboxes/tabs.
        let is_ui_noun = |t: &str| -> bool {
            let mut variants: Vec<String> = vec![t.to_string()];
            let mut idx = 0;
            while idx < variants.len() {
                let cur = variants[idx].clone();
                idx += 1;
                let stripped = cur.trim_end_matches(
                    |c: char| c.is_ascii_digit());
                let mut cands = vec![stripped.to_string(),
                    cur.split(|c: char| c.is_ascii_digit())
                        .next().unwrap_or("").to_string()];
                if let Some(x) = stripped.strip_suffix("es") {
                    cands.push(x.to_string());
                }
                if let Some(x) = stripped.strip_suffix('s') {
                    cands.push(x.to_string());
                }
                for cand in cands {
                    if !cand.is_empty() && !variants.contains(&cand) {
                        variants.push(cand);
                    }
                }
            }
            variants.iter().any(|v| UI_NOUNS.contains(&v.as_str()))
        };
        let mut kind = 0u8;
        // Disable/state word before the proposition
        // (isDisabledHideAds, isOffHideAds, isInactiveHideAds) is
        // ambiguous; disable inside disable-ads is at/after i, so
        // isDisableAds stays return-true. Mirrors scoring._polarity.
        let before: Vec<&str> = toks[..i].iter().map(|t| t.as_str())
            .filter(|t| DISABLE_FAMILY.contains(t)).collect();
        // disableAdsDisabled / disableAdsOff: the ads-state vote's
        // preceding disable belongs to the disable-ads proposition,
        // whose modified vote (return-false) wins; not ambiguous.
        let subject_state = ["ads", "ad", "telemetry", "analytics",
                "tracking"].contains(&pat[0].as_str())
            && STATE_NEGATORS.contains(&pat[pat.len() - 1].as_str())
            && (pat.len() == 2
                || (pat.len() == 3
                    && ["is", "are", "turned", "switched"]
                        .contains(&pat[1].as_str())));
        let verb_proposition = before.len() == 1
            && toks[i - 1] == before[0] && subject_state
            && (["show", "display"].contains(&before[0])
                || (["ads", "ad"].contains(&pat[0].as_str())
                    && ["disable", "block", "suppress", "freeze",
                        "inactivate", "lock", "restrict", "deny",
                        "expire", "revoke", "terminate", "kill",
                        "halt", "delete", "remove", "hide"]
                        .contains(&before[0])));
        if !before.is_empty() && !verb_proposition {
            kind = 2;
        }
        for j in end..toks.len() {
            if DISABLE_FAMILY.contains(&toks[j].as_str()) {
                if kind != 2 {
                    kind = if STATE_NEGATORS.contains(&toks[j].as_str())
                        && toks[end..j].iter()
                            .all(|t| GRAMMAR.contains(&t.as_str()))
                        { 1 } else { 2 };
                    if kind == 1 {
                        // Active voice: hideAdsDisabledTracking /
                        // hideAdsHasDisabledTracking mean hide-ads
                        // disabled tracking. A negator immediately
                        // followed by an object token is ambiguous;
                        // by/for/in/when-style conditions
                        // (hasBeenDisabledByAdmin,
                        // isDisabledForPremiumUsers, isOffInSettings)
                        // stay modified.
                        if j + 1 < toks.len() && !["by", "for", "in",
                            "on", "at", "when", "during", "until",
                            "unless", "if", "after", "before", "via",
                            "per", "while", "once", "since", "from"]
                            .contains(&toks[j + 1].as_str()) {
                            kind = 2;
                        // has/have/had + negator without been is
                        // active voice even with no object
                        // (hideAdsHasDisabled); hasBeenDisabled is
                        // passive. Turned/switched off is
                        // intransitive: hideAdsHasTurnedOff stays
                        // modified.
                        } else if toks[end..j].iter().any(|t|
                                ["has", "have", "had"].contains(&t.as_str()))
                            && !toks[end..j].iter().any(|t| t == "been")
                            && !(toks[j] == "off" && toks[end..j].iter()
                                .any(|t| t == "turned" || t == "switched")) {
                            kind = 2;
                        }
                    }
                }
                break;
            }
        }
        // UI subject before the proposition may own the trailing
        // negator (isButtonHideAdsDisabled, isSwitchHideAdsOff,
        // isButtonAdsDisabled, isCheckboxAdsOff); qualifier
        // prefixes stay modified.
        if kind != 2
            && toks[..i].iter().any(|t| is_ui_noun(t))
            && (kind == 1 || pat.iter()
                .any(|t| STATE_NEGATORS.contains(&t.as_str()))) {
            kind = 2;
        }
        if kind == 1 {
            v = if v == "return-true" { "return-false" } else { "return-true" };
        }
        (v, kind)
    };
    let mut limit_votes: HashSet<&str> = HashSet::new();
    let mut limit_modified: HashSet<&str> = HashSet::new();
    let mut limit_ambiguous = false;
    for (i, pat, end) in occurrences(LIMIT_HIDES) {
        let (v, kind) = vote("return-true", i, &pat, end);
        match kind {
            2 => limit_ambiguous = true,
            1 => { limit_modified.insert(v); }
            _ => { limit_votes.insert(v); }
        }
    }
    if limit_ambiguous {
        return "unknown";
    }
    if !limit_modified.is_empty() || !limit_votes.is_empty() {
        let chosen = if limit_modified.is_empty() { limit_votes } else { limit_modified };
        return if chosen.len() == 1 {
            chosen.into_iter().next().unwrap()
        } else { "unknown" };
    }
    let mut votes: HashSet<&str> = HashSet::new();
    let mut modified_votes: HashSet<&str> = HashSet::new();
    let mut ambiguous = false;
    for (patterns, base) in [(TRUE_HIDES, "return-true"),
                             (FALSE_HIDES, "return-false")] {
        for (i, pat, end) in occurrences(patterns) {
            let (v, kind) = vote(base, i, &pat, end);
            match kind {
                2 => ambiguous = true,
                1 => { modified_votes.insert(v); }
                _ => { votes.insert(v); }
            }
        }
    }
    if ambiguous {
        return "unknown";
    }
    let chosen = if modified_votes.is_empty() { votes } else { modified_votes };
    if chosen.len() == 1 {
        chosen.into_iter().next().unwrap()
    } else {
        "unknown"
    }
}
fn action_known(key: &MethodKey, known_action: &str) -> bool {
    if ["return-void", "return-early", "return-false", "return-true",
        "return-null"].contains(&known_action) {
        return true;
    }
    if key.ret == "V" {
        return action_named(&key.name);
    }
    if key.ret == "Z" {
        return polarity(&key.name) != "unknown";
    }
    false
}
fn simple_class_name(class: &str) -> &str {
    // Shared spec: strip descriptor L...; wrapper, then last segment.
    let inner = if class.starts_with('L') && class.ends_with(';') && class.len() >= 2 {
        &class[1..class.len() - 1]
    } else {
        class.trim_end_matches(';')
    };
    inner.rsplit('/').next().unwrap_or(inner)
}
fn class_obfuscated(class: &str) -> bool {
    let simple = simple_class_name(class);
    let n = simple.chars().count(); // char length, not bytes (Python parity)
    n <= 2
        || (n <= 4 && simple.chars().all(|c| c.is_ascii_lowercase() && c.is_ascii_alphabetic()))
        || (simple.chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
            && n > 1 && simple.chars().skip(1).all(|c| c.is_ascii_digit()))
}
fn name_obfuscated(name: &str) -> bool {
    const MEANINGFUL: &[&str] = &["show", "load", "init", "track", "send", "open", "play",
        "hide", "stop", "log", "start", "flush", "screen", "fetch", "close"];
    name.chars().count() <= 2
        || (name.chars().count() <= 4
            && name.chars().all(|c| c.is_ascii_lowercase() && c.is_ascii_alphabetic())
            && !MEANINGFUL.contains(&name))
}
fn package_of(class: &str) -> &str {
    let inner = if class.starts_with('L') && class.ends_with(';') && class.len() >= 2 {
        &class[1..class.len() - 1]
    } else {
        class.trim_end_matches(';')
    };
    match inner.rfind('/') {
        Some(pos) => &inner[..pos],
        None => "",
    }
}
fn override_eligible(access: u32, override_class: &str, callee_class: &str) -> bool {
    if access & (0x2 | 0x8) != 0 {
        return false; // private/static cannot override
    }
    if access & (0x1 | 0x4) == 0
        && package_of(override_class) != package_of(callee_class) {
        return false; // package-private across packages
    }
    true
}
fn cap_chain(mut chain: Vec<String>) -> Vec<String> {
    if chain.len() > 12 {
        let tail: Vec<String> = chain.split_off(chain.len() - 5);
        chain.truncate(6);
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
    let mut rejected_cap: usize = 500;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--input-dir" => { i += 1; input_dir = args.get(i).map(PathBuf::from); }
            "--profile" => { i += 1; profile_path = args.get(i).map(PathBuf::from); }
            "--output" => { i += 1; output_path = args.get(i).map(PathBuf::from); }
            "--rejected-cap" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => rejected_cap = n,
                    None => {
                        eprintln!("error: --rejected-cap needs a non-negative integer");
                        return ExitCode::from(2);
                    }
                }
            }
            "--help" | "-h" => {
                println!("hookfinder-core --input-dir <extract-dir> --profile <profile.json> --output <evidence.json> [--rejected-cap N]");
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
    match run(&input_dir, &profile_path, &output_path, rejected_cap) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(2)
        }
    }
}

fn run(input_dir: &Path, profile_path: &Path, output_path: &Path, rejected_cap: usize) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let timing = std::env::var("HOOKFINDER_DEBUG_TIMING").is_ok();
    macro_rules! mark { ($label:expr) => { if timing { eprintln!("[timing] {} {:?}", $label, t0.elapsed()); } } }
    let profile_text = std::fs::read_to_string(profile_path)
        .map_err(|e| format!("cannot read profile {}: {}", profile_path.display(), e))?;
    let profile_json: Value = serde_json::from_str(&profile_text)
        .map_err(|e| format!("profile is not valid JSON: {}", e))?;
    let profile = parse_profile(&profile_json);
    let meta: Value = std::fs::read_to_string(input_dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    // Container warnings (corrupt entry skipped, jadx truncation)
    // must surface on the Rust path too, not only Python fallback.
    let mut warnings: Vec<String> = meta.get("warnings")
        .and_then(|w| w.as_array())
        .map(|a| a.iter().filter_map(|w| w.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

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
            Ok(d) => {
                if d.bad_refs > 0 {
                    warnings.push(format!("dex {}: ignored {} malformed reference(s)", idx, d.bad_refs));
                }
                dexes.push(d);
            }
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
    let mut class_super: HashMap<String, Option<String>> = HashMap::new();
    let mut class_interfaces: HashMap<String, Vec<String>> = HashMap::new();
    let mut class_count = 0usize;
    let mut string_count = 0usize;
    for dex in &dexes {
        string_count += dex.strings.len();
        class_count += dex.classes.len();
        for (name, sup, _access, interfaces) in &dex.classes {
            class_super.entry(name.clone()).or_insert_with(|| sup.clone());
            class_interfaces.entry(name.clone()).or_insert_with(|| interfaces.clone());
        }
        for key in &dex.methods {
            intern(&mut methods, &mut index_of, key);
        }
    }
    for dex in &dexes {
        for dm in &dex.defined {
            let idx = intern(&mut methods, &mut index_of, &dm.key);
            let mut invokes = Vec::new();
            for (callee_idx, used, branched, dispatch, is_super, is_static) in &dm.invokes {
                let Some(callee_key) = dex.methods.get(*callee_idx) else { continue };
                let ci = intern(&mut methods, &mut index_of, callee_key);
                invokes.push(Invoke { callee: ci, result_used: *used, result_branched: *branched, dispatch: *dispatch, is_super: *is_super, is_static: *is_static });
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
            m.local_registers = dm.local_registers;
            m.register_count = dm.register_count;
            m.ins_size = dm.ins_size;
        }
    }
    mark!("parsed+interned");
    let dex_count = dexes.len();
    drop(dexes);
    // Callees + virtual/interface dispatch edges to overrides (cap 32,
    // deterministic by method id; concrete targets expand too, super does not).
    let method_ids: Vec<String> = methods.iter().map(|m| m.key.id()).collect();
    let mut ancestors_cache: HashMap<String, Rc<Vec<String>>> = HashMap::new();
    let ancestors_of = |cache: &mut HashMap<String, Rc<Vec<String>>>, class: &str| -> Rc<Vec<String>> {
        if let Some(v) = cache.get(class) {
            return v.clone();
        }
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = Vec::new();
        if let Some(Some(sup)) = class_super.get(class) {
            stack.push(sup.clone());
        }
        if let Some(ifaces) = class_interfaces.get(class) {
            stack.extend(ifaces.iter().cloned());
        }
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur.clone()) {
                continue;
            }
            out.push(cur.clone());
            if out.len() > 256 {
                break;
            }
            if let Some(Some(sup)) = class_super.get(&cur) {
                stack.push(sup.clone());
            }
            if let Some(ifaces) = class_interfaces.get(&cur) {
                stack.extend(ifaces.iter().cloned());
            }
        }
        let rc = Rc::new(out);
        cache.insert(class.to_string(), rc.clone());
        rc
    };
    let mut by_sig: HashMap<(String, String, Vec<String>), Vec<usize>> = HashMap::new();
    for (i, m) in methods.iter().enumerate() {
        if m.defined {
            by_sig.entry((m.key.name.clone(), m.key.ret.clone(), m.key.params.clone()))
                .or_default().push(i);
        }
    }
    for group in by_sig.values_mut() {
        group.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    }
    let mut override_index: HashMap<(String, String, Vec<String>),
        HashMap<String, Vec<usize>>> = HashMap::new();
    let mut override_counts: HashMap<(String, String, Vec<String>),
        HashMap<String, usize>> = HashMap::new();
    let mut dispatch_truncated: HashSet<usize> = HashSet::new();
    let mut truncated_callees: HashSet<usize> = HashSet::new();
    let mut caller_branched = vec![false; methods.len()];
    let mut caller_used = vec![false; methods.len()];
    let mut resolved_cache: HashMap<(usize, bool), Option<usize>> = HashMap::new();
    for i in 0..methods.len() {
        let mut callees: Vec<usize> = methods[i].invokes.iter().map(|v| v.callee).collect();
        let invokes = methods[i].invokes.clone();
        for v in &invokes {
            let mut targets = vec![v.callee];
            // Inherited implementation: referenced class does not define
            // it, nearest ancestor/interface default does.
            let resolved: Option<usize> = if (v.dispatch || v.is_super || v.is_static)
                && !methods[v.callee].defined
                && !methods[v.callee].key.name.starts_with('<') {
                if let Some(&cached) = resolved_cache.get(&(v.callee, v.is_static)) {
                    cached
                } else {
                    let cm = methods[v.callee].key.clone();
                    let sig = (cm.name.clone(), cm.ret.clone(), cm.params.clone());
                    let defined_in = |cls: &str| -> Option<usize> {
                        by_sig.get(&sig).and_then(|g| g.iter().copied()
                            .find(|&oi| methods[oi].key.class == cls
                                && override_eligible(methods[oi].access_flags,
                                    &methods[oi].key.class, &cm.class)))
                    };
                    let mut chain: Vec<String> = Vec::new();
                    let mut seen: HashSet<String> = HashSet::new();
                    let mut cur = class_super.get(&cm.class).cloned().flatten();
                    while let Some(c) = cur {
                        if !seen.insert(c.clone()) { break; }
                        chain.push(c.clone());
                        cur = class_super.get(&c).cloned().flatten();
                    }
                    let mut found = None;
                    if v.is_static {
                        // Static methods are inherited through the
                        // superclass chain only (interface statics are
                        // not inherited); target must actually be
                        // static and inheritable. The nearest
                        // definition hides ancestors either way.
                        for anc in &chain {
                            let any = by_sig.get(&sig).and_then(|g| g.iter().copied()
                                .find(|&oi| methods[oi].key.class == *anc));
                            if let Some(o) = any {
                                let access = methods[o].access_flags;
                                if access & 0x8 != 0 && access & 0x2 == 0
                                    && (access & (0x1 | 0x4) != 0
                                        || package_of(anc) == package_of(&cm.class)) {
                                    found = Some(o);
                                }
                                break;
                            }
                        }
                    } else {
                    for anc in &chain {
                        if let Some(o) = defined_in(anc) {
                            found = Some(o);
                            break;
                        }
                    }
                    }
                    if found.is_none() && !v.is_static {
                        let mut queue: VecDeque<String> = VecDeque::new();
                        if let Some(ifaces) = class_interfaces.get(&cm.class) {
                            queue.extend(ifaces.iter().cloned());
                        }
                        for anc in &chain {
                            if let Some(ifaces) = class_interfaces.get(anc) {
                                queue.extend(ifaces.iter().cloned());
                            }
                        }
                        let mut seen_i: HashSet<String> = HashSet::new();
                        while let Some(iface) = queue.pop_front() {
                            if !seen_i.insert(iface.clone()) {
                                continue;
                            }
                            if let Some(o) = defined_in(&iface) {
                                found = Some(o);
                                break;
                            }
                            if let Some(ifaces) = class_interfaces.get(&iface) {
                                queue.extend(ifaces.iter().cloned());
                            }
                            if let Some(Some(sup)) = class_super.get(&iface) {
                                queue.push_back(sup.clone());
                            }
                        }
                    }
                    resolved_cache.insert((v.callee, v.is_static), found);
                    found
                }
            } else {
                None
            };
            if let Some(r) = resolved {
                targets.push(r);
                callees.push(r);
            }
            let eff_idx: Option<usize> = if methods[v.callee].defined {
                Some(v.callee)
            } else {
                resolved
            };
            let eff_access = eff_idx.map(|e| methods[e].access_flags).unwrap_or(0);
            if v.dispatch && !methods[v.callee].key.name.starts_with('<')
                && eff_access & (0x10 | 0x2 | 0x8) == 0 {
                let sig = {
                    let c = &methods[v.callee].key;
                    (c.name.clone(), c.ret.clone(), c.params.clone())
                };
                // A package-private callee is only overridden within
                // its defining package. Compute that matching set
                // directly (the shared index is not package-filtered).
                let eff_pkg: Option<String> = eff_idx
                    .filter(|_| eff_access & (0x1 | 0x2 | 0x4) == 0)
                    .map(|e| package_of(&methods[e].key.class).to_string());
                if let Some(pkg) = &eff_pkg {
                    let cclass = methods[v.callee].key.class.clone();
                    let matching: Vec<usize> = by_sig.get(&sig)
                        .map(|group| group.iter().copied()
                            .filter(|&oi| oi != v.callee && Some(oi) != eff_idx
                                && override_eligible(methods[oi].access_flags,
                                    &methods[oi].key.class, &cclass)
                                && package_of(&methods[oi].key.class) == pkg.as_str()
                                && ancestors_of(&mut ancestors_cache,
                                        &methods[oi].key.class)
                                    .iter().any(|a| a == &cclass))
                            .collect())
                        .unwrap_or_default();
                    if matching.len() > 32 {
                        dispatch_truncated.insert(v.callee);
                        for oi in matching.iter().skip(32) {
                            dispatch_truncated.insert(*oi);
                        }
                    }
                    for oi in matching.into_iter().take(32) {
                        targets.push(oi);
                        callees.push(oi);
                    }
                } else if !override_index.contains_key(&sig) {
                    let mut idx: HashMap<String, Vec<usize>> = HashMap::new();
                    let mut counts: HashMap<String, usize> = HashMap::new();
                    if let Some(group) = by_sig.get(&sig) {
                        for &oi in group {
                            for anc in ancestors_of(&mut ancestors_cache,
                                    &methods[oi].key.class).iter() {
                                if !override_eligible(methods[oi].access_flags,
                                        &methods[oi].key.class, anc) {
                                    continue;
                                }
                                *counts.entry(anc.clone()).or_insert(0) += 1;
                                let entry = idx.entry(anc.clone()).or_default();
                                if entry.len() < 32 {
                                    entry.push(oi);
                                }
                            }
                        }
                    }
                    override_index.insert(sig.clone(), idx);
                    override_counts.insert(sig.clone(), counts);
                }
                if eff_pkg.is_none() {
                    if override_counts.get(&sig)
                        .and_then(|c| c.get(&methods[v.callee].key.class))
                        .map(|&n| n > 32).unwrap_or(false) {
                        dispatch_truncated.insert(v.callee);
                        truncated_callees.insert(v.callee);
                    }
                    let cclass = methods[v.callee].key.class.clone();
                    if let Some(overrides) = override_index.get(&sig)
                        .and_then(|idx| idx.get(&cclass)) {
                        for &oi in overrides.iter()
                            .filter(|&&oi| oi != v.callee && Some(oi) != resolved).take(32) {
                            targets.push(oi);
                            callees.push(oi);
                        }
                    }
                }
            }
            for t in targets {
                if v.result_used {
                    caller_used[t] = true;
                }
                if v.result_branched {
                    caller_branched[t] = true;
                }
            }
        }
        callees.sort_unstable();
        callees.dedup();
        // Deterministic adjacency order (by method id) so BFS parent
        // chains match the Python scanner.
        callees.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
        methods[i].callees = callees;
    }
    // Mark only past-cap override members of original truncated
    // callees. Seeding from the whole marked set would cascade into
    // overrides of stored overrides.
    for callee in truncated_callees.iter().copied().collect::<Vec<_>>() {
        let ckey = methods[callee].key.clone();
        let sig = (ckey.name.clone(), ckey.ret.clone(), ckey.params.clone());
        if let Some(group) = by_sig.get(&sig) {
            let matching: Vec<usize> = group.iter().copied()
                .filter(|&oi| oi != callee
                    && override_eligible(methods[oi].access_flags,
                        &methods[oi].key.class, &ckey.class)
                    && ancestors_of(&mut ancestors_cache, &methods[oi].key.class)
                        .iter().any(|a| a == &ckey.class))
                .collect();
            for oi in matching.into_iter().skip(32) {
                dispatch_truncated.insert(oi);
            }
        }
    }
    drop(by_sig);
    mark!("dispatch");
    drop(override_index);
    // Callers (reverse graph).
    let mut callers: Vec<Vec<usize>> = vec![Vec::new(); methods.len()];
    for i in 0..methods.len() {
        for &c in &methods[i].callees {
            callers[c].push(i);
        }
    }
    for list in callers.iter_mut() {
        list.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    }

    // Entry points: lifecycle methods of component/manifest classes,
    // <clinit> of component/app classes, explicit meta entries only.
    let meta_entries: HashSet<String> = {
        let mut set = HashSet::new();
        let collect = |v: Option<&Value>, set: &mut HashSet<String>| {
            for s in str_list(v) {
                set.insert(s.clone());
                if !s.starts_with('L') && s.contains('.') && !s.contains("->") {
                    set.insert(format!("L{};", s.replace('.', "/")));
                }
            }
        };
        collect(meta.get("entries"), &mut set);
        collect(meta.get("entry_points"), &mut set);
        collect(meta.get("components"), &mut set);
        if let Some(app) = meta.get("app") {
            collect(app.get("entries"), &mut set);
            collect(app.get("entry_points"), &mut set);
            collect(app.get("components"), &mut set);
        }
        set
    };
    let manifest_classes: HashSet<String> = str_list(meta.get("manifest_strings"))
        .iter()
        .filter(|s| {
            let parts: Vec<&str> = s.split('.').collect();
            parts.len() >= 3 && parts.iter().all(|p| {
                !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$')
            })
        })
        .map(|s| format!("L{};", s.replace('.', "/")))
        .collect();
    const COMPONENT_SUPERS: &[&str] = &["Landroid/app/Application;", "Landroid/app/Activity;",
        "Landroidx/appcompat/app/AppCompatActivity;", "Landroidx/activity/ComponentActivity;",
        "Landroid/app/Service;", "Landroid/content/BroadcastReceiver;",
        "Landroid/content/ContentProvider;", "Landroidx/fragment/app/Fragment;",
        "Landroid/app/Fragment;"];
    const LIFECYCLE: &[&str] = &["onCreate", "onStart", "onRestart", "onResume", "onPause",
        "onStop", "onDestroy", "onReceive", "onHandleIntent", "onBind", "onUnbind",
        "onStartCommand", "attachBaseContext", "onActivityResult", "onNewIntent",
        "onViewCreated", "onCreateView", "onDestroyView", "onAttach", "onDetach",
        "onSaveInstanceState", "onConfigurationChanged", "query", "insert", "update",
        "delete", "getType", "main"];
    let mut component_cache: HashMap<String, bool> = HashMap::new();
    let mut entry_seeds: Vec<usize> = Vec::new();
    for (i, m) in methods.iter().enumerate() {
        if !m.defined {
            continue;
        }
        let is_component = *component_cache.entry(m.key.class.clone()).or_insert_with(|| {
            let simple = m.key.class.rsplit('/').next().unwrap_or("");
            manifest_classes.contains(&m.key.class)
                || meta_entries.contains(&m.key.class)
                || simple == "MainActivity;"
                || simple.ends_with("Application;")
                || ancestors_of(&mut ancestors_cache, &m.key.class)
                    .iter().any(|a| COMPONENT_SUPERS.contains(&a.as_str()))
        });
        if meta_entries.contains(&method_ids[i])
            || (is_component && (LIFECYCLE.contains(&m.key.name.as_str()) || m.key.name == "<clinit>"))
        {
            entry_seeds.push(i);
        }
    }
    if entry_seeds.is_empty() {
        warnings.push("no entry points found; reachability may be empty".into());
    }
    // Forward BFS from entries (parent = shortest chain).
    fn bfs<'a>(n: usize, seeds: &[usize], next: impl Fn(usize) -> &'a [usize])
        -> (Vec<bool>, Vec<Option<usize>>, Vec<Option<usize>>)
    {
        let mut seen = vec![false; n];
        let mut parent: Vec<Option<usize>> = vec![None; n];
        let mut dist: Vec<Option<usize>> = vec![None; n];
        let mut queue = VecDeque::new();
        for &s in seeds {
            if !seen[s] {
                seen[s] = true;
                dist[s] = Some(0);
                queue.push_back(s);
            }
        }
        while let Some(cur) = queue.pop_front() {
            for &nx in next(cur) {
                if !seen[nx] {
                    seen[nx] = true;
                    parent[nx] = Some(cur);
                    dist[nx] = dist[cur].map(|d| d + 1);
                    queue.push_back(nx);
                }
            }
        }
        (seen, parent, dist)
    }
    entry_seeds.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    mark!("entry");
    let (reachable, entry_parent, entry_distance) = bfs(methods.len(), &entry_seeds, |i| &methods[i].callees);
    // Sinks + backward BFS (parent = next hop toward sink).
    let known_by_id: HashMap<String, &KnownHook> = profile.known_hooks.iter()
        .map(|h| (h.key.id(), h)).collect();
    let mut sink_seeds: Vec<usize> = Vec::new();
    let mut is_sink = vec![false; methods.len()];
    for (i, m) in methods.iter().enumerate() {
        if m.key.name != "<init>" && m.key.name != "<clinit>"
            && (known_by_id.contains_key(&method_ids[i]) || profile.is_sink(&m.key)) {
            is_sink[i] = true;
            sink_seeds.push(i);
        }
    }
    sink_seeds.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    mark!("sink");
    let (sink_reachable, sink_parent, sink_distance) = bfs(methods.len(), &sink_seeds, |i| &callers[i]);
    let chain_to = |parent: &[Option<usize>], mut idx: usize, reverse: bool| -> Vec<String> {
        let mut chain = vec![method_ids[idx].clone()];
        let mut guard = 0;
        while let Some(p) = parent[idx] {
            chain.push(method_ids[p].clone());
            idx = p;
            guard += 1;
            if guard > 100000 {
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
        keyword_strings: Vec<String>,
    }
    let mut matched: HashMap<usize, Match> = HashMap::new();
    let add_match = |matched: &mut HashMap<usize, Match>, idx: usize, reason: &'static str, n: usize| {
        let e = matched.entry(idx).or_insert(Match { hits: 0, reasons: HashSet::new(), string_hits: 0, keyword_strings: Vec::new() });
        e.hits += n;
        e.reasons.insert(reason);
    };
    let mut string_kw_cache: HashMap<String, bool> = HashMap::new();
    let mut skipped_sdk_internal = 0usize;
    for (i, m) in methods.iter().enumerate() {
        let key = &m.key;
        if known_by_id.contains_key(&method_ids[i]) {
            add_match(&mut matched, i, "KNOWN_HOOK", 3);
        }
        if !m.defined && !known_by_id.contains_key(&method_ids[i]) {
            continue; // defined-only matching except known hooks
        }
        let sdk = profile.sdk_of(&key.class);
        if sdk.is_some() && action_named(&key.name) {
            add_match(&mut matched, i, "SDK_ACTION", 2);
        }
        // Keyword matching: simple class+name (KEYWORD_NAME), class
        // descriptor alone (KEYWORD_CLASS context), full descriptor.
        let simple = simple_class_name(&key.class);
        let name_hit = profile.keyword_match(&format!("{} {}", simple, key.name));
        let class_only_hit = profile.keyword_match(&key.class);
        let full_hit = profile.keyword_match(&format!("{} {}", key.class, key.name));
        if name_hit {
            add_match(&mut matched, i, "KEYWORD_NAME", 1);
        }
        if class_only_hit || (full_hit && !name_hit) {
            add_match(&mut matched, i, "KEYWORD_CLASS", 1);
        }
        // Boolean gate inclusion: shape + branched + category-specific
        // context (keyword class/string, SDK of this profile, known
        // hook, calls-known below). Name token alone never counts:
        // isPlayingAd / isTrackSupported stay out of telemetry.
        let category_class_hit = tokens(&key.class).iter()
            .any(|t| profile.category_class_tokens.contains(t));
        let gate_candidate = gate_shape(&key.name) && key.ret == "Z" && caller_branched[i];
        if gate_candidate && (class_only_hit || category_class_hit || sdk.is_some()
                || known_by_id.contains_key(&method_ids[i])) {
            add_match(&mut matched, i, "BOOLEAN_GATE", 1);
            if category_class_hit {
                add_match(&mut matched, i, "KEYWORD_CLASS", 1);
            }
        }
        if !m.strings.is_empty() {
            let mut seen_str: HashSet<&str> = HashSet::new();
            let mut s_hits = 0usize;
            let mut kw_strs: Vec<String> = Vec::new();
            for st in m.strings.iter().take(200) {
                if !seen_str.insert(st.as_str()) {
                    continue;
                }
                let hit = *string_kw_cache.entry(st.clone())
                    .or_insert_with(|| profile.keyword_match(st));
                if hit {
                    s_hits += 1;
                    if kw_strs.len() < 10 { kw_strs.push(st.clone()); }
                }
            }
            if s_hits > 0 {
                if gate_candidate {
                    add_match(&mut matched, i, "BOOLEAN_GATE", 1);
                }
                add_match(&mut matched, i, "KEYWORD_STRING", s_hits.min(10));
                if let Some(e) = matched.get_mut(&i) {
                    e.string_hits += s_hits;
                    e.keyword_strings = kw_strs;
                }
            }
        }
    }
    mark!("matched");
    // Callers/callees of known hooks (boundary wrappers).
    let known_idxs: Vec<usize> = profile.known_hooks.iter()
        .filter_map(|h| index_of.get(&h.key.id()).copied()).collect();
    for &ki in &known_idxs {
        for &caller in &callers[ki] {
            if methods[caller].defined {
                add_match(&mut matched, caller, "CALLS_KNOWN_HOOK", 2);
                if gate_shape(&methods[caller].key.name)
                    && methods[caller].key.ret == "Z" && caller_branched[caller] {
                    add_match(&mut matched, caller, "BOOLEAN_GATE", 1);
                }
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
    let mut skipped_reachable = 0usize;
    let mut skipped_sink = 0usize;
    matched.retain(|&idx, _| {
        let sdk = profile.sdk_of(&methods[idx].key.class);
        if sdk.is_some() && !known_by_id.contains_key(&method_ids[idx]) {
            let boundary = callers[idx].iter()
                .any(|&c| profile.sdk_of(&methods[c].key.class).is_none());
            if !boundary {
                skipped_sdk_internal += 1;
                if reachable[idx] { skipped_reachable += 1; }
                if sink_reachable[idx] { skipped_sink += 1; }
                return false;
            }
        }
        true
    });

    // Anchor index: string -> defined methods referencing it. Counts in
    // output are referencing-method counts (same as Python), not pool counts.
    let mut anchor_index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, m) in methods.iter().enumerate() {
        if m.defined {
            let mut refs: Vec<&str> = m.strings.iter().map(|s| s.as_str()).collect();
            refs.sort_unstable();
            refs.dedup();
            for st in refs {
                anchor_index.entry(st).or_default().push(i);
            }
        }
    }
    let anchors_for = |idx: usize| -> Vec<String> {
        let mut uniq: Vec<String> = methods[idx].strings.iter()
            .filter(|st| st.chars().count() >= 3).cloned().collect();
        uniq.sort();
        uniq.dedup();
        uniq.sort_by(|a, b| {
            let ca = anchor_index.get(a.as_str()).map(|v| v.len()).unwrap_or(0);
            let cb = anchor_index.get(b.as_str()).map(|v| v.len()).unwrap_or(0);
            ca.cmp(&cb).then(b.chars().count().cmp(&a.chars().count())).then(a.cmp(b))
        });
        uniq.into_iter().take(4).collect()
    };
    // Simulate the exported fingerprint: anchors + definingClass pin
    // unless obfuscated + name pin unless obfuscated + return/params +
    // exact access flags. Count caps at 2 ("2+").
    let mut shape_index: HashMap<(String, Vec<String>), Vec<usize>> = HashMap::new();
    for (i, m) in methods.iter().enumerate() {
        if m.defined {
            shape_index.entry((m.key.ret.clone(), m.key.params.clone()))
                .or_default().push(i);
        }
    }
    let fingerprint_matches = |idx: usize, anchors: &[String]| -> usize {
        let m = &methods[idx];
        if !m.defined {
            return 1;
        }
        let pin_class = if class_obfuscated(&m.key.class) { None } else { Some(m.key.class.as_str()) };
        let pin_name = if name_obfuscated(&m.key.name) { None } else { Some(m.key.name.as_str()) };
        if pin_class.is_some() && pin_name.is_some() {
            return 1; // exact class+name+signature is unique in the defined map
        }
        let want_flags = m.access_flags & (0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80
            | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x10000 | 0x20000);
        let empty_pool: Vec<usize> = Vec::new();
        let pool: &Vec<usize> = if anchors.is_empty() {
            shape_index.get(&(m.key.ret.clone(), m.key.params.clone()))
                .unwrap_or(&empty_pool)
        } else {
            anchors.iter()
                .filter_map(|a| anchor_index.get(a.as_str()))
                .min_by_key(|v| v.len())
                .unwrap_or(&empty_pool)
        };
        let mut count = 0usize;
        for &oi in pool {
            let o = &methods[oi];
            if o.defined
                && o.key.ret == m.key.ret && o.key.params == m.key.params
                && pin_class.map(|c| o.key.class == c).unwrap_or(true)
                && pin_name.map(|n| o.key.name == n).unwrap_or(true)
                && (want_flags == 0
                    || (o.access_flags & (0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20
                    | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000
                    | 0x2000 | 0x4000 | 0x10000 | 0x20000)) == want_flags)
                && anchors.iter().all(|a| anchor_index.get(a.as_str())
                    .map(|v| v.binary_search(&oi).is_ok()).unwrap_or(false))
            {
                count += 1;
                if count >= 2 {
                    return 2; // 2 means "2+"; only ==1 vs >1 matters
                }
            }
        }
        count
    };

    mark!("fingerprint-index");
    let mut candidates: Vec<CandidateOut> = Vec::new();
    let mut rejected: Vec<CandidateOut> = Vec::new();
    let mut rejected_by_reason: HashMap<String, usize> = HashMap::new();
    let mut rejected_total = 0usize;
    let mut matched_reachable = 0usize;
    let mut matched_sink = 0usize;
    let mut matched_idxs: Vec<usize> = matched.keys().copied().collect();
    matched_idxs.sort_by(|a, b| method_ids[*a].cmp(&method_ids[*b]));
    let mut t_anchors = std::time::Duration::ZERO;
    let mut t_fp = std::time::Duration::ZERO;
    let mut t_rest = std::time::Duration::ZERO;
    for (loop_i, idx) in matched_idxs.into_iter().enumerate() {
        if timing && loop_i % 2000 == 0 { eprintln!("[timing] loop {} anchors {:?} fp {:?} rest {:?}", loop_i, t_anchors, t_fp, t_rest); }
        let t_loop = std::time::Instant::now();
        let m = &methods[idx];
        let mt = &matched[&idx];
        if reachable[idx] {
            matched_reachable += 1;
        }
        if sink_reachable[idx] {
            matched_sink += 1;
        }
        let known = known_by_id.get(&method_ids[idx]).copied();
        let sdk_profile = profile.sdk_of(&m.key.class);
        let sdk = known.map(|h| h.sdk.clone()).filter(|s| !s.is_empty())
            .or_else(|| sdk_profile.clone());
        let anchors = anchors_for(idx);
        t_anchors += t_loop.elapsed();
        let t_fp0 = std::time::Instant::now();
        let fp = fingerprint_matches(idx, &anchors);
        t_fp += t_fp0.elapsed();
        let t_rest0 = std::time::Instant::now();
        let callback_param = m.key.params.iter().any(|p| {
            let lp = p.to_ascii_lowercase();
            ["callback", "listener", "observer", "handler", "continuation",
             "function", "consumer", "runnable"].iter().any(|w| lp.contains(w))
        });
        let result_branched = caller_branched[idx];
        let result_ignored = m.key.ret != "V" && !callers[idx].is_empty()
            && !caller_used[idx] && !caller_branched[idx];
        let boundary = sdk.is_some() && callers[idx].iter()
            .any(|&c| profile.sdk_of(&methods[c].key.class).is_none());
        let mut evidence: Vec<String> = Vec::new();
        for r in ["KNOWN_HOOK", "SDK_ACTION", "KEYWORD_NAME", "KEYWORD_CLASS", "KEYWORD_STRING",
                  "CALLS_KNOWN_HOOK", "CALLED_BY_KNOWN_HOOK", "BOOLEAN_GATE"] {
            if mt.reasons.contains(r) {
                evidence.push(r.into());
            }
        }
        if sdk.is_some() { evidence.push("KNOWN_SDK".into()); }
        if reachable[idx] { evidence.push("REACHABLE".into()); }
        if sink_reachable[idx] { evidence.push("SINK_PATH".into()); }
        if is_sink[idx] { evidence.push("IS_SINK".into()); }
        if boundary { evidence.push("BOUNDARY".into()); }
        if dispatch_truncated.contains(&idx) { evidence.push("DISPATCH_TRUNCATED".into()); }
        if result_branched { evidence.push("CALLERS_BRANCH".into()); }
        if action_named(&m.key.name) { evidence.push("ACTION_NAME".into()); }
        if callback_param { evidence.push("CALLBACK_PARAM".into()); }
        if fp == 1 { evidence.push("FINGERPRINT_UNIQUE".into()); }
        let unique_anchor = anchors.iter()
            .any(|a| anchor_index.get(a.as_str()).map(|v| v.len()).unwrap_or(0) == 1);
        if unique_anchor {
            evidence.push("UNIQUE_ANCHOR".into());
        }
        let strings_out: Vec<StringHit> = anchors.iter()
            .map(|a| StringHit {
                count: anchor_index.get(a.as_str()).map(|v| v.len()).unwrap_or(0),
                value: a.clone(),
            })
            .collect();

        // Rejection rules. Known hooks get no exemption from
        // no-body/abstract/native/ambiguous/constructor.
        let mut reject: Vec<String> = Vec::new();
        let mut proof = "maybe".to_string();
        macro_rules! set_proof { ($p:expr) => {{
            let rank = |x: &str| match x { "proven-reject" => 3, "dex-proven" => 2, "weak" => 1, _ => 0 };
            if rank($p) > rank(&proof) { proof = $p.to_string(); }
        }} }
        if m.key.name == "<init>" || m.key.name == "<clinit>" {
            reject.push("CONSTRUCTOR".into());
            set_proof!("proven-reject");
        }
        if !m.defined {
            reject.push("NOT_DEFINED".into());
            set_proof!("proven-reject");
        } else if !m.has_body {
            reject.push("NO_BODY".into());
            set_proof!("proven-reject");
        }
        if m.access_flags & 0x0400 != 0 {
            reject.push("ABSTRACT".into());
            set_proof!("proven-reject");
        }
        if m.access_flags & 0x0100 != 0 {
            reject.push("NATIVE".into());
            set_proof!("proven-reject");
        }
        if m.defined && fp != 1 {
            reject.push("AMBIGUOUS_FINGERPRINT".into());
            set_proof!("proven-reject");
        }
        if sdk.is_some() && known.is_none() && !boundary && !is_sink[idx] {
            reject.push("SDK_INTERNAL".into());
            set_proof!("dex-proven");
        }
        if known.is_none() && !reachable[idx] {
            reject.push("UNREACHABLE".into());
            set_proof!("dex-proven");
        }
        let boolean_gate = mt.reasons.contains("BOOLEAN_GATE");
        if known.is_none() && !sink_reachable[idx] && !boolean_gate
            && !mt.reasons.contains("CALLS_KNOWN_HOOK")
        {
            reject.push("NO_SINK_PATH".into());
            set_proof!("dex-proven");
        }
        if mt.string_hits > 0 && !mt.reasons.contains("KEYWORD_NAME")
            && !mt.reasons.contains("KEYWORD_CLASS")
            && !sink_reachable[idx] && known.is_none() && sdk.is_none()
            && !boolean_gate && !mt.reasons.contains("CALLS_KNOWN_HOOK")
        {
            reject.push("UI_TEXT_ONLY".into());
            evidence.push("UI_TEXT_ONLY".into());
            set_proof!("weak");
        }
        if known.is_none() && result_ignored && m.key.ret == "Z" {
            reject.push("RESULT_IGNORED".into());
            set_proof!("weak");
        }
        if known.is_some() && !reachable[idx] {
            evidence.push("UNREACHABLE_KNOWN_HOOK".into());
        }
        if reject.is_empty() {
            // Proof incorporates action/listener/distance (Python parity).
            let dist = sink_distance[idx];
            let listener = m.key.name.starts_with("on")
                && m.key.name[2..].chars().next()
                    .map(|c| c.is_ascii_uppercase()).unwrap_or(false);
            let likely = reachable[idx] && sink_reachable[idx] && fp == 1
                && !listener
                && action_known(&m.key, known.map(|h| h.action.as_str()).unwrap_or(""))
                && dist.map(|d| d <= 8).unwrap_or(false);
            let strong = likely && !callback_param && (known.is_some()
                || (sdk_profile.is_some() && mt.reasons.contains("SDK_ACTION")
                    && boundary && unique_anchor
                    && dist.map(|d| d <= 3).unwrap_or(false)));
            proof = if strong {
                "strong".into()
            } else if likely {
                "likely".into()
            } else if reachable[idx] || sink_reachable[idx] {
                "maybe".into()
            } else {
                "weak".into()
            };
        }
        evidence.sort();
        evidence.dedup();
        if !reject.is_empty() {
            rejected_total += 1;
            for r in &reject {
                *rejected_by_reason.entry(r.clone()).or_insert(0) += 1;
            }
            if rejected.len() >= rejected_cap {
                continue;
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
            known_hook: known.map(|h| h.label.clone()).unwrap_or_default(),
            known_hook_action: known.map(|h| h.action.clone()).unwrap_or_default(),
            sdk: sdk.clone().unwrap_or_default(),
            local_registers: m.local_registers,
            register_count: m.register_count,
            ins_size: m.ins_size,
            reachable: reachable[idx],
            sink_reachable: sink_reachable[idx],
            entry_distance: entry_distance[idx],
            sink_distance: sink_distance[idx],
            keyword_strings: mt.keyword_strings.clone(),
            callers: {
                let mut v: Vec<String> = callers[idx].iter()
                    .map(|&c| method_ids[c].clone()).collect();
                v.sort(); v.truncate(20); v
            },
            callees: {
                let mut v: Vec<String> = m.callees.iter()
                    .map(|&c| method_ids[c].clone()).collect();
                v.sort(); v.truncate(20); v
            },
            chain_entry: if reachable[idx] { chain_to(&entry_parent, idx, true) } else { Vec::new() },
            chain_sink: if sink_reachable[idx] { chain_to(&sink_parent, idx, false) } else { Vec::new() },
            strings: strings_out,
            result_branched,
            result_ignored,
            callback_param,
            fingerprint_matches: fp,
            merged_hits: 1 + mt.string_hits, // Python parity definition
            evidence,
            reject_reasons: reject.clone(),
            proof,
        };
        if reject.is_empty() {
            candidates.push(out);
        } else {
            rejected.push(out);
        }
        t_rest += t_rest0.elapsed();
    }
    if timing { eprintln!("[timing] anchors {:?} fp {:?} rest {:?}", t_anchors, t_fp, t_rest); }
    // App wrappers stay candidates; merged hits from generic one-caller
    // wrappers also credit the terminal candidate (Python parity).
    {
        let pos_of: HashMap<String, usize> = candidates.iter().enumerate()
            .map(|(i, c)| (c.id.clone(), i)).collect();
        let snapshot: Vec<(String, String, String, bool, bool, usize, usize,
            Vec<String>)> = candidates.iter().map(|c| (
            c.id.clone(), c.name.clone(), c.ret.clone(),
            !c.known_hook.is_empty(),
            profile.sdk_of(&c.class).is_some(),
            c.callers.len(), c.merged_hits, c.callees.clone(),
        )).collect();
        let mut credits: Vec<(usize, usize)> = Vec::new();
        for (id, name, ret, known, in_sdk, n_callers, merged, callees) in &snapshot {
            let generic = name.len() <= 2
                || ["invoke", "run", "call", "get", "set", "a", "b", "c"]
                    .contains(&name.to_ascii_lowercase().as_str());
            if *known || *in_sdk || ret != "V" || !(generic || *n_callers <= 1) {
                continue;
            }
            let Some(&start) = pos_of.get(id) else { continue };
            let next: Vec<usize> = callees.iter()
                .filter_map(|cid| pos_of.get(cid).copied())
                .filter(|&x| x != start).collect();
            if next.is_empty() {
                continue;
            }
            let mut term = next[0];
            let mut seen: HashSet<usize> = HashSet::from([start]);
            loop {
                let nn: Vec<usize> = snapshot[term].7.iter()
                    .filter_map(|cid| pos_of.get(cid).copied())
                    .filter(|&x| x != term).collect();
                if nn.len() != 1 || seen.contains(&term) {
                    break;
                }
                seen.insert(term);
                term = nn[0];
            }
            if term != start {
                credits.push((term, *merged));
            }
        }
        for (term, merged) in credits {
            candidates[term].merged_hits += merged;
        }
    }
    // Sort candidates: known hooks first, then merged hits desc, then id.
    let proof_rank = |p: &str| match p {
        "strong" => 0, "likely" => 1, "maybe" => 2, "weak" => 3, _ => 4,
    };
    candidates.sort_by(|a, b| {
        proof_rank(&a.proof).cmp(&proof_rank(&b.proof))
            .then((!b.known_hook.is_empty()).cmp(&(!a.known_hook.is_empty())))
            .then(b.merged_hits.cmp(&a.merged_hits))
            .then(a.id.cmp(&b.id))
    });
    if skipped_sdk_internal > 0 {
        *rejected_by_reason.entry("SDK_INTERNAL".into()).or_insert(0) += skipped_sdk_internal;
    }
    rejected.truncate(rejected_cap);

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
        // Same shape as Python: four kind lists; malformed meta
        // values coerce to empty lists, extra kinds dropped.
        let src = meta.get("location_hits").cloned().unwrap_or_else(|| json!({}));
        let kind = |k: &str| match src.get(k) {
            Some(v) if v.is_array() => v.clone(),
            _ => json!([]),
        };
        json!({
            "manifest": kind("manifest"),
            "resources": kind("resources"),
            "assets": kind("assets"),
            "native": kind("native"),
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
            "raw_hits": candidates.len() + rejected_total + skipped_sdk_internal,
            "unique_methods": candidates.len() + rejected_total + skipped_sdk_internal,
            "reachable": matched_reachable + skipped_reachable,
            "sink_path": matched_sink + skipped_sink,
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
