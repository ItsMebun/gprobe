// gprobe: query-by-example structural clone search with a persistent
// token-shape fingerprint index.  Everything except POSIX directory
// primitives (open/read/close dir, lstat) lives in Goose.
//
//   gprobe index <root> [--cache <file>]
//   gprobe query <root> --query <file> [--cache <file>] [--top N]
//                    [--min-shape 0.65] [--refresh] [--trust]
//   gprobe version

import std;
import dictionary;
import os;
import json;

extern fn gs_dir_open(path: const u8[:]) -> u64;
extern fn gs_dir_next(handle: u64, out: u8[:], dtype: i32&) -> i32;
extern fn gs_dir_close(handle: u64);
extern fn gs_lstat(path: const u8[:], size_out: i64&, mtime_out: i64&,
                   kind_out: i32&, err_out: i32&) -> i32;

let KGRAM = 5;
let WINNOW = 10;
let DF_CAP = 128;
let MAX_FILE_BYTES = 1048576;
let MAX_FILE_TOKENS = 12000;
let MAX_QUERY_TOKENS = 4000;
let MIN_QUERY_TOKENS = 14;
let MIN_PARTIAL_TOKENS = 14;
let INDEX_VERSION = 1;

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

fn is_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == 11 || b == 12;
}

fn is_ident_start(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$';
}

fn is_ident_char(b: u8) -> bool {
    return is_ident_start(b) || (b >= '0' && b <= '9');
}

fn is_num_char(b: u8) -> bool {
    return is_ident_char(b) || b == '.';
}

fn mix64(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

fn fnv64(data: const u8[:]) -> u64 {
    var h: u64 = 0xCBF29CE484222325;
    for i in 0..data.len {
        h = h ^ (data[i] as u64);
        h = h * 0x100000001B3;
    }
    return h;
}

fn utf8_valid(s: const u8[:]) -> bool {
    var i = 0;
    while i < s.len {
        let b = s[i];
        if b < 0x80 { i++; continue; }
        var need = 0;
        if b >= 0xC2 && b <= 0xDF { need = 1; }
        else if b >= 0xE0 && b <= 0xEF { need = 2; }
        else if b >= 0xF0 && b <= 0xF4 { need = 3; }
        else { return false; }
        if i + need >= s.len { return false; }
        for k in 1..need+1 {
            if (s[i + k] & 0xC0) != 0x80 { return false; }
        }
        i += need + 1;
    }
    return true;
}

fn binary_like(text: const u8[:]) -> bool {
    let lim = min(text.len, 8192);
    for i in 0..lim {
        if text[i] == 0 { return true; }
    }
    return false;
}

fn append_u32(out: u8[>..]&, v: u32) {
    out.push((v & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 24) & 0xFF) as u8);
}

fn append_i32(out: u8[>..]&, v: i32) {
    append_u32(out, v as u32);
}

fn append_u64(out: u8[>..]&, v: u64) {
    append_u32(out, (v & 0xFFFFFFFF) as u32);
    append_u32(out, (v >> 32) as u32);
}

fn append_i64(out: u8[>..]&, v: i64) {
    append_u64(out, v as u64);
}

fn rd_u32(d: const u8[:], p: i64) -> u32 {
    return (d[p] as u32) | ((d[p + 1] as u32) << 8) | ((d[p + 2] as u32) << 16) |
           ((d[p + 3] as u32) << 24);
}

fn rd_i32(d: const u8[:], p: i64) -> i32 {
    return rd_u32(d, p) as i32;
}

fn rd_u64(d: const u8[:], p: i64) -> u64 {
    return (rd_u32(d, p) as u64) | ((rd_u32(d, p + 4) as u64) << 32);
}

fn rd_i64(d: const u8[:], p: i64) -> i64 {
    return rd_u64(d, p) as i64;
}

fn append_hex64(out: u8[>..]&, v: u64) {
    let digits = "0123456789abcdef";
    var shift = 60;
    loop {
        let nib = ((v >> shift) & 0xF) as i64;
        out.push(digits[nib]);
        if shift == 0 { break; }
        shift -= 4;
    }
}

// ---------------------------------------------------------------------------
// lexer and token-shape fingerprints
// ---------------------------------------------------------------------------

fn tokenize(data: const u8[:], kw: dictionary<const u8[:], u32>&,
            norm: u32[>..]&, roff: i32[>..]&, rlen: i32[>..]&, cap: i64) -> i64 {
    let n = data.len;
    var i = 0;
    while i < n {
        let b = data[i];
        if is_ws(b) { i++; continue; }
        if b == '/' && i + 1 < n && data[i + 1] == '/' {
            i += 2;
            while i < n && data[i] != '\n' { i++; }
            continue;
        }
        if b == '/' && i + 1 < n && data[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(data[i] == '*' && data[i + 1] == '/') { i++; }
            if i + 1 < n { i += 2; } else { i = n; }
            continue;
        }
        if b == '#' {
            while i < n && data[i] != '\n' { i++; }
            continue;
        }
        if norm.len >= cap { return -1; }
        let start = i;
        var code: u32 = 0;
        if b == '"' || b == '\'' || b == '`' {
            let q = b;
            i++;
            while i < n {
                let c = data[i];
                if c == '\\' { i += 2; continue; }
                i++;
                if c == q { break; }
            }
            code = 3;
        } else if b >= '0' && b <= '9' {
            i++;
            while i < n && is_num_char(data[i]) { i++; }
            code = 2;
        } else if is_ident_start(b) {
            i++;
            while i < n && is_ident_char(data[i]) { i++; }
            let word = data[start..i];
            let found = kw.get(word);
            if found { code = found; } else { code = 1; }
        } else {
            i++;
            code = 512 + (b as u32);
        }
        norm.push(code);
        roff.push(start as i32);
        rlen.push((i - start) as i32);
    }
    return norm.len;
}

fn kgram_hash(norm: const u32[:], pos: i64) -> u64 {
    var h: u64 = 0xCBF29CE484222325;
    for j in 0..KGRAM {
        h = h ^ (norm[pos + j] as u64);
        h = h * 0x100000001B3;
    }
    return mix64(h);
}

fn fingerprints(norm: const u32[:], out: u64[>..]&) {
    let n = norm.len;
    if n < KGRAM + WINNOW - 1 { return; }
    let ngrams = n - KGRAM + 1;
    var ring: u64[10] = [0; 10];
    var last: u64 = 0;
    var have_last = false;
    for i in 0..ngrams {
        ring[i % 10] = kgram_hash(norm, i);
        if i >= WINNOW - 1 {
            var best = ring[i % 10];
            var j = 1;
            while j < WINNOW {
                let p = i - j;
                let v = ring[p % 10];
                if v < best { best = v; }
                j++;
            }
            if !have_last || best != last {
                out.push(best);
                last = best;
                have_last = true;
            }
        }
    }
}

fn dump_json_error(code: const u8[:], msg: const u8[:]) {
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string("gprobe.result.v1");
        w.write_key("ok"); w.write_bool(false);
        w.write_key("error"); w.write_object() {
            w.write_key("code"); w.write_string(code);
            w.write_key("message"); w.write_string(msg);
        };
    };
    out.push('\n');
    write_stdout(out);
}

// ---------------------------------------------------------------------------
// index building
// ---------------------------------------------------------------------------

root struct Idx {
    relbuf: u8[>..] = [],
    dir_off: i64[>..] = [],
    dir_len: i64[>..] = [],
    dir_mtime: i64[>..] = [],
    file_dir: i32[>..] = [],
    file_name: u8[>..] = [],
    file_noff: i64[>..] = [],
    file_nlen: i64[>..] = [],
    file_tokens: i32[>..] = [],
    file_fp_off: i64[>..] = [],
    file_fp_len: i32[>..] = [],
    fps_all: u64[>..] = [],
    pathbuf: u8[>..] = [],
}

struct BuildSummary {
    dirs: i64,
    files: i64,
    tokens: i64,
    stored_fps: i64,
    kept_keys: i64,
    postings: i64,
    bytes: i64,
}

recursive fn walk_build(st: Idx&, df: dictionary<u64, i32>&,
                        kw: dictionary<const u8[:], u32>&,
                        full_off: i64, full_len: i64,
                        rel_off: i64, rel_len: i64, depth: i64) {
    let full = st.pathbuf[full_off..full_off + full_len];
    let h = gs_dir_open(full);
    if h == 0 { return; }
    var sz: i64 = 0;
    var mt: i64 = 0;
    var kind: i32 = 0;
    var err: i32 = 0;
    let rc = gs_lstat(full, sz, mt, kind, err);
    let dir_id = st.dir_mtime.len;
    st.dir_mtime.push(if rc == 0 { mt } else { 0 });
    st.dir_off.push(rel_off);
    st.dir_len.push(rel_len);

    var namebuf: u8[512] = [0; 512];
    loop {
        var dt: i32 = 0;
        let nlen = gs_dir_next(h, namebuf, dt);
        if nlen <= 0 { break; }
        let name = namebuf[..nlen];
        if name[0] == '.' { continue; }
        if !utf8_valid(name) { continue; }

        let cfull_off = st.pathbuf.len;
        for k in 0..full_len { st.pathbuf.push(st.pathbuf[full_off + k]); }
        st.pathbuf.push('/');
        for k in 0..nlen { st.pathbuf.push(name[k]); }
        let cfull_len = st.pathbuf.len - cfull_off;
        if cfull_len > 3900 { continue; }

        var is_dir = dt == 4;
        var is_reg = dt == 8;
        if dt == 0 {
            let cp = st.pathbuf[cfull_off..cfull_off + cfull_len];
            var s2: i64 = 0;
            var m2: i64 = 0;
            var k2: i32 = 0;
            var e2: i32 = 0;
            if gs_lstat(cp, s2, m2, k2, e2) == 0 {
                if k2 == 1 { is_dir = true; }
                if k2 == 0 { is_reg = true; }
            }
        }

        if is_dir {
            let crel_off = st.relbuf.len;
            for k in 0..rel_len { st.relbuf.push(st.relbuf[rel_off + k]); }
            if rel_len > 0 { st.relbuf.push('/'); }
            for k in 0..nlen { st.relbuf.push(name[k]); }
            let crel_len = st.relbuf.len - crel_off;
            if depth < 64 && crel_len <= 3000 {
                walk_build(st, df, kw, cfull_off, cfull_len, crel_off, crel_len, depth + 1);
            }
        } else if is_reg {
            let cp = st.pathbuf[cfull_off..cfull_off + cfull_len];
            var text: u8[>..] = [];
            if !read_file(cp, text) { continue; }
            if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
            if binary_like(text) { continue; }
            var norm: u32[>..] = [];
            var roff: i32[>..] = [];
            var rlen: i32[>..] = [];
            let nt = tokenize(text, kw, norm, roff, rlen, MAX_FILE_TOKENS);
            if nt < MIN_QUERY_TOKENS { continue; }
            var fps: u64[>..] = [];
            fingerprints(norm, fps);
            if fps.len == 0 { continue; }
            var seen = dictionary<u64, bool> {};
            for f in fps {
                if !seen.contains(f) {
                    seen.insert(f, true);
                    df.update(f, 0) { it += 1; };
                }
            }
            st.file_dir.push(dir_id as i32);
            st.file_noff.push(st.file_name.len);
            st.file_nlen.push(nlen as i64);
            st.file_name.append(name);
            st.file_tokens.push(nt as i32);
            st.file_fp_off.push(st.fps_all.len);
            st.file_fp_len.push(fps.len as i32);
            for f in fps { st.fps_all.push(f); }
        }
    }
    gs_dir_close(h);
}

fn build_index(root: const u8[:], kw: dictionary<const u8[:], u32>&,
               cache_path: const u8[:]) -> BuildSummary, bool {
    var st = Idx { .. };
    var df = dictionary<u64, i32> {};
    st.pathbuf.append(root);
    walk_build(st, df, kw, 0, root.len, 0, 0, 0);

    let ndirs = st.dir_mtime.len;
    let nfiles = st.file_dir.len;
    var tokens_total = 0;
    for t in st.file_tokens { tokens_total += t; }
    let stored_fps = st.fps_all.len as i64;

    var kept: i64 = 0;
    df.each() { f, c => if c <= DF_CAP { kept++; } };
    var cap: i64 = 16;
    while cap < kept * 2 + 1 { cap = cap * 2; }
    let mask = cap - 1;

    var tkeys: u64[>..] = [];
    var theads: i32[>..] = [];
    for i in 0..cap { tkeys.push(0); theads.push(-2); }
    df.each() { f, c => if c <= DF_CAP {
        var slot = (mix64(f) & (mask as u64)) as i64;
        while theads[slot] != -2 { slot = (slot + 1) & mask; }
        tkeys[slot] = f;
        theads[slot] = -1;
    }};

    var p_fid: i32[>..] = [];
    var p_next: i32[>..] = [];
    var fi = 0;
    while fi < nfiles {
        let off = st.file_fp_off[fi];
        let flen = st.file_fp_len[fi] as i64;
        var seen2 = dictionary<u64, bool> {};
        for k in 0..flen {
            let f = st.fps_all[off + k];
            if seen2.contains(f) { continue; }
            seen2.insert(f, true);
            let dv = df.get(f);
            if !dv { continue; }
            if dv > DF_CAP { continue; }
            var slot = (mix64(f) & (mask as u64)) as i64;
            while theads[slot] != -2 && tkeys[slot] != f { slot = (slot + 1) & mask; }
            let pi = p_fid.len;
            p_fid.push(fi as i32);
            p_next.push(theads[slot]);
            theads[slot] = pi as i32;
        }
        fi++;
    }

    var out: u8[>..] = [];
    out.append("GPIDX001");
    append_u32(out, INDEX_VERSION as u32);
    append_u32(out, KGRAM as u32);
    append_u32(out, WINNOW as u32);
    append_u32(out, DF_CAP as u32);
    append_u32(out, root.len as u32);
    out.append(root);
    append_u32(out, ndirs as u32);
    for i in 0..ndirs {
        append_i64(out, st.dir_mtime[i]);
        append_u32(out, st.dir_off[i] as u32);
        append_u32(out, st.dir_len[i] as u32);
    }
    append_u32(out, st.relbuf.len as u32);
    out.append(st.relbuf);
    append_u32(out, nfiles as u32);
    for i in 0..nfiles {
        append_i32(out, st.file_dir[i]);
        append_u32(out, st.file_noff[i] as u32);
        append_u32(out, st.file_nlen[i] as u32);
        append_i32(out, st.file_tokens[i]);
        append_u32(out, st.file_fp_off[i] as u32);
        append_u32(out, st.file_fp_len[i] as u32);
    }
    append_u32(out, st.file_name.len as u32);
    out.append(st.file_name);
    append_u32(out, cap as u32);
    for i in 0..cap {
        append_u64(out, tkeys[i]);
        append_i32(out, theads[i]);
    }
    append_u32(out, p_fid.len as u32);
    for i in 0..p_fid.len {
        append_i32(out, p_fid[i]);
        append_i32(out, p_next[i]);
    }
    let nbytes = out.len as i64;
    let ok = write_file_atomic(cache_path, out);
    var sum = BuildSummary {
        dirs: ndirs, files: nfiles, tokens: tokens_total, stored_fps: stored_fps,
        kept_keys: kept, postings: p_fid.len as i64, bytes: nbytes,
    };
    return sum, ok;
}

// ---------------------------------------------------------------------------
// index loading and validation
// ---------------------------------------------------------------------------

root struct Loaded {
    relbuf: u8[>..] = [],
    dir_off: i64[>..] = [],
    dir_len: i64[>..] = [],
    dir_mtime: i64[>..] = [],
    file_dir: i32[>..] = [],
    file_name: u8[>..] = [],
    file_noff: i64[>..] = [],
    file_nlen: i64[>..] = [],
    file_tokens: i32[>..] = [],
    tkeys: u64[>..] = [],
    theads: i32[>..] = [],
    p_fid: i32[>..] = [],
    p_next: i32[>..] = [],
    cap: i64 = 0,
    n_files: i64 = 0,
}

fn parse_index(data: const u8[:], root: const u8[:], ld: Loaded&) -> bool {
    if data.len < 40 { return false; }
    if data[..8] != "GPIDX001" { return false; }
    var p = 8;
    if rd_u32(data, p) != INDEX_VERSION as u32 { return false; }
    p += 4;
    if rd_u32(data, p) != KGRAM as u32 { return false; }
    p += 4;
    if rd_u32(data, p) != WINNOW as u32 { return false; }
    p += 4;
    if rd_u32(data, p) != DF_CAP as u32 { return false; }
    p += 4;
    let rlen = rd_u32(data, p) as i64;
    p += 4;
    if p + rlen > data.len || rlen != root.len { return false; }
    if data[p..p + rlen] != root { return false; }
    p += rlen;
    if p + 4 > data.len { return false; }
    let ndirs = rd_u32(data, p) as i64;
    p += 4;
    if ndirs < 0 || ndirs > 5000000 { return false; }
    if p + ndirs * 16 > data.len { return false; }
    for i in 0..ndirs {
        ld.dir_mtime.push(rd_i64(data, p));
        ld.dir_off.push(rd_u32(data, p + 8) as i64);
        ld.dir_len.push(rd_u32(data, p + 12) as i64);
        p += 16;
    }
    if p + 4 > data.len { return false; }
    let rel_len = rd_u32(data, p) as i64;
    p += 4;
    if p + rel_len > data.len { return false; }
    ld.relbuf.append(data[p..p + rel_len]);
    p += rel_len;
    for i in 0..ndirs {
        let o = ld.dir_off[i];
        let l = ld.dir_len[i];
        if o < 0 || l < 0 || o + l > rel_len { return false; }
    }
    if p + 4 > data.len { return false; }
    let nfiles = rd_u32(data, p) as i64;
    p += 4;
    if nfiles < 0 || nfiles > 5000000 { return false; }
    if p + nfiles * 24 > data.len { return false; }
    for i in 0..nfiles {
        ld.file_dir.push(rd_i32(data, p));
        ld.file_noff.push(rd_u32(data, p + 4) as i64);
        ld.file_nlen.push(rd_u32(data, p + 8) as i64);
        ld.file_tokens.push(rd_i32(data, p + 12));
        p += 24;
    }
    if p + 4 > data.len { return false; }
    let fnlen = rd_u32(data, p) as i64;
    p += 4;
    if p + fnlen > data.len { return false; }
    ld.file_name.append(data[p..p + fnlen]);
    p += fnlen;
    for i in 0..nfiles {
        let d = ld.file_dir[i] as i64;
        let o = ld.file_noff[i];
        let l = ld.file_nlen[i];
        if d < 0 || d >= ndirs || o < 0 || l < 0 || o + l > fnlen { return false; }
    }
    if p + 4 > data.len { return false; }
    let cap = rd_u32(data, p) as i64;
    p += 4;
    if cap <= 0 || cap > 268435456 { return false; }
    if (cap & (cap - 1)) != 0 { return false; }
    if p + cap * 12 > data.len { return false; }
    for i in 0..cap {
        ld.tkeys.push(rd_u64(data, p));
        ld.theads.push(rd_i32(data, p + 8));
        p += 12;
    }
    if p + 4 > data.len { return false; }
    let npost = rd_u32(data, p) as i64;
    p += 4;
    if npost < 0 || npost > 100000000 { return false; }
    if p + npost * 8 > data.len { return false; }
    for i in 0..npost {
        ld.p_fid.push(rd_i32(data, p));
        ld.p_next.push(rd_i32(data, p + 4));
        p += 8;
    }
    if p != data.len { return false; }
    for i in 0..npost {
        let f = ld.p_fid[i] as i64;
        let nx = ld.p_next[i];
        if f < 0 || f >= nfiles { return false; }
        if nx < -1 || nx >= npost || nx == i as i32 { return false; }
    }
    ld.cap = cap;
    ld.n_files = nfiles;
    return true;
}

root struct Val {
    pathbuf: u8[>..] = [],
    relbuf: u8[>..] = [],
    seen: i64 = 0,
    ok: bool = true,
}

recursive fn walk_validate(v: Val&, exp: dictionary<const u8[:], i64>&,
                           full_off: i64, full_len: i64,
                           rel_off: i64, rel_len: i64, depth: i64) {
    if !v.ok { return; }
    let full = v.pathbuf[full_off..full_off + full_len];
    let h = gs_dir_open(full);
    if h == 0 { return; }
    var sz: i64 = 0;
    var mt: i64 = 0;
    var kind: i32 = 0;
    var err: i32 = 0;
    if gs_lstat(full, sz, mt, kind, err) != 0 {
        v.ok = false;
        gs_dir_close(h);
        return;
    }
    let rel = v.relbuf[rel_off..rel_off + rel_len];
    let ev = exp.get(rel);
    if !ev {
        v.ok = false;
        gs_dir_close(h);
        return;
    }
    if ev != mt {
        v.ok = false;
        gs_dir_close(h);
        return;
    }
    v.seen += 1;

    var namebuf: u8[512] = [0; 512];
    loop {
        if !v.ok { break; }
        var dt: i32 = 0;
        let nlen = gs_dir_next(h, namebuf, dt);
        if nlen <= 0 { break; }
        let name = namebuf[..nlen];
        if name[0] == '.' { continue; }
        if !utf8_valid(name) { continue; }
        var is_dir = dt == 4;
        if dt == 0 {
            // resolve type below from the child path
            is_dir = true;
        }
        if !is_dir { continue; }
        let cfull_off = v.pathbuf.len;
        for k in 0..full_len { v.pathbuf.push(v.pathbuf[full_off + k]); }
        v.pathbuf.push('/');
        for k in 0..nlen { v.pathbuf.push(name[k]); }
        let cfull_len = v.pathbuf.len - cfull_off;
        if dt == 0 {
            let cp = v.pathbuf[cfull_off..cfull_off + cfull_len];
            var s2: i64 = 0;
            var m2: i64 = 0;
            var k2: i32 = 0;
            var e2: i32 = 0;
            if gs_lstat(cp, s2, m2, k2, e2) != 0 || k2 != 1 {
                continue;
            }
        }
        let crel_off = v.relbuf.len;
        for k in 0..rel_len { v.relbuf.push(v.relbuf[rel_off + k]); }
        if rel_len > 0 { v.relbuf.push('/'); }
        for k in 0..nlen { v.relbuf.push(name[k]); }
        let crel_len = v.relbuf.len - crel_off;
        if depth < 64 && crel_len <= 3000 && cfull_len <= 3900 {
            walk_validate(v, exp, cfull_off, cfull_len, crel_off, crel_len, depth + 1);
        }
    }
    gs_dir_close(h);
}

fn validate_index(root: const u8[:], ld: Loaded&) -> bool {
    let nd = ld.dir_mtime.len;
    var exp = dictionary<const u8[:], i64> {};
    for i in 0..nd {
        let o = ld.dir_off[i];
        let l = ld.dir_len[i];
        exp.insert(ld.relbuf[o..o + l], ld.dir_mtime[i]);
    }
    var v = Val { .. };
    v.pathbuf.append(root);
    walk_validate(v, exp, 0, root.len, 0, 0, 0);
    return v.ok && v.seen == nd;
}

// ---------------------------------------------------------------------------
// matching and verification
// ---------------------------------------------------------------------------

fn find_sub(hay: const u32[:], needle: const u32[:]) -> i64 {
    let m = needle.len;
    if m == 0 { return 0; }
    if m > hay.len { return -1; }
    var lps: i32[>..] = [];
    for j in 0..m { lps.push(0); }
    var k = 0;
    var i = 1;
    while i < m {
        while k > 0 && needle[i] != needle[k] { k = lps[k - 1] as i64; }
        if needle[i] == needle[k] { k++; }
        lps[i] = k as i32;
        i++;
    }
    i = 0;
    k = 0;
    while i < hay.len {
        while k > 0 && hay[i] != needle[k] { k = lps[k - 1] as i64; }
        if hay[i] == needle[k] { k++; }
        if k == m { return i - m + 1; }
        i++;
    }
    return -1;
}

fn dp_row(qt: u32, cand: const u32[:], prev: const i32[:], cur: i32[:],
          row: i64) -> i64, i64, i64 {
    var best: i64 = 0;
    var bi: i64 = 0;
    var bj: i64 = 0;
    for j in 0..cand.len {
        var v: i32 = 0;
        if qt == cand[j] {
            v = 1;
            if j > 0 { v += prev[j - 1]; }
        }
        cur[j] = v;
        if v as i64 > best {
            best = v as i64;
            bi = row;
            bj = j;
        }
    }
    return best, bi, bj;
}

fn raw_token_equal(a: const u8[:], aoff: i32, alen: i32,
                   b: const u8[:], boff: i32, blen: i32) -> bool {
    if alen != blen { return false; }
    let x = a[aoff..aoff + alen];
    let y = b[boff..boff + blen];
    return x == y;
}

fn raw_agreement(qtext: const u8[:], qroff: const i32[:], qrlen: const i32[:], qs: i64,
                 ctext: const u8[:], croff: const i32[:], crlen: const i32[:], cs: i64,
                 run_len: i64) -> i64 {
    var agree = 0;
    for t in 0..run_len {
        let qi = qs + t;
        let ci = cs + t;
        if raw_token_equal(qtext, qroff[qi], qrlen[qi], ctext, croff[ci], crlen[ci]) {
            agree++;
        }
    }
    return agree;
}

fn line_of(text: const u8[:], byte_off: i64) -> i64 {
    var line: i64 = 1;
    var i = 0;
    while i < byte_off && i < text.len {
        if text[i] == '\n' { line++; }
        i++;
    }
    return line;
}

fn lookup_slot(ld: Loaded&, fp: u64) -> i64 {
    if ld.cap <= 0 { return -1; }
    let mask = ld.cap - 1;
    var slot = (mix64(fp) & (mask as u64)) as i64;
    var probes: i64 = 0;
    while probes <= ld.cap {
        let head = ld.theads[slot];
        if head == -2 { return -1; }
        if ld.tkeys[slot] == fp { return slot; }
        slot = (slot + 1) & mask;
        probes++;
    }
    return -1;
}

struct Match {
    fid: i32,
    kind: i32,
    line: i32,
    run: i32,
    qlen: i32,
    poff: i64,
    plen: i64,
    score: f64,
    shape: f64,
    exact: f64,
}

struct Cand {
    fid: i32,
    hits: i32,
}

root struct QOut {
    matches: Match[>..] = [],
    m_rel: u8[>..] = [],
}

fn run_verify(ld: Loaded&, root: const u8[:], qtext: const u8[:],
              qnorm: const u32[:], qroff: const i32[:], qrlen: const i32[:],
              kw: dictionary<const u8[:], u32>&, top: i64, min_shape: f64,
              cands: const Cand[:], qout: QOut&, verified_out: i64&) {
    let qlen = qnorm.len;
    var verified: i64 = 0;
    for cand in cands {
        let fid = cand.fid as i64;
        if fid < 0 || fid >= ld.n_files { continue; }
        let dir_id = ld.file_dir[fid] as i64;
        let ro = ld.dir_off[dir_id];
        let rl = ld.dir_len[dir_id];
        let no = ld.file_noff[fid];
        let nl = ld.file_nlen[fid];
        var path: u8[>..] = [];
        path.append(root);
        if rl > 0 {
            path.push('/');
            path.append(ld.relbuf[ro..ro + rl]);
        }
        path.push('/');
        path.append(ld.file_name[no..no + nl]);
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        var cnorm: u32[>..] = [];
        var croff: i32[>..] = [];
        var crlen: i32[>..] = [];
        let cnt = tokenize(text, kw, cnorm, croff, crlen, MAX_FILE_TOKENS);
        if cnt < 0 { continue; }
        verified++;
        if cnorm.len == 0 { continue; }

        var run: i64 = 0;
        var qstart: i64 = 0;
        var cstart: i64 = 0;
        var full = false;
        let pos = find_sub(cnorm, qnorm);
        if pos >= 0 {
            run = qlen;
            qstart = 0;
            cstart = pos;
            full = true;
        } else {
            if qlen == 0 || cnorm.len == 0 { continue; }
            var prev: i32[>..] = [];
            var cur: i32[>..] = [];
            for j in 0..cnorm.len {
                prev.push(0);
                cur.push(0);
            }
            var best: i64 = 0;
            var bi: i64 = 0;
            var bj: i64 = 0;
            var qi = 0;
            while qi < qlen {
                if qi % 2 == 0 {
                    let b, x, y = dp_row(qnorm[qi], cnorm, prev, cur, qi);
                    if b > best { best = b; bi = x; bj = y; }
                } else {
                    let b, x, y = dp_row(qnorm[qi], cnorm, cur, prev, qi);
                    if b > best { best = b; bi = x; bj = y; }
                }
                qi++;
            }
            if best <= 0 { continue; }
            run = best;
            qstart = bi - best + 1;
            cstart = bj - best + 1;
        }
        if !full {
            if run < MIN_PARTIAL_TOKENS { continue; }
        }
        let shape = (run as f64) / (qlen as f64);
        if shape < min_shape { continue; }
        let agree = raw_agreement(qtext, qroff, qrlen, qstart, text, croff, crlen, cstart, run);
        let exact = (agree as f64) / (run as f64);
        let score = 0.70 * shape + 0.30 * exact;
        var kind: i32 = 2;
        if full {
            if agree == run { kind = 0; } else { kind = 1; }
        }
        let line = line_of(text, croff[cstart] as i64);
        let poff = qout.m_rel.len;
        if rl > 0 {
            qout.m_rel.append(ld.relbuf[ro..ro + rl]);
            qout.m_rel.push('/');
        }
        qout.m_rel.append(ld.file_name[no..no + nl]);
        let plen = qout.m_rel.len - poff;
        qout.matches.push(Match {
            fid: fid as i32, kind: kind, line: line as i32, run: run as i32,
            qlen: qlen as i32, poff: poff, plen: plen,
            score: score, shape: shape, exact: exact,
        });
    }
    verified_out = verified;
}

fn round4(x: f64) -> f64 {
    let y = x * 10000.0;
    let r = if y >= 0.0 { (y + 0.5) as i64 } else { (y - 0.5) as i64 };
    return (r as f64) / 10000.0;
}

fn kind_name(k: i32) -> const u8[:] {
    if k == 0 { return "exact"; }
    if k == 1 { return "renamed"; }
    return "partial";
}

fn cache_is_usable(root: const u8[:], cache_path: const u8[:], trust: bool,
                     refresh: bool) -> bool {
    if refresh { return false; }
    var data: u8[>..] = [];
    if !read_file(cache_path, data) { return false; }
    var tmp = Loaded { .. };
    if !parse_index(data, root, tmp) { return false; }
    if !trust && !validate_index(root, tmp) { return false; }
    return true;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn default_cache_path(root: const u8[:]) -> u8[>..] {
    var dir: u8[>..] = [];
    if !env("GPROBE_CACHE_DIR", dir) || dir.len == 0 {
        var home: u8[>..] = [];
        if env("HOME", home) && home.len > 0 {
            let cdir = str(home, "/.cache");
            make_dir(cdir);
            dir.append(home);
            dir.append("/.cache/gprobe");
        } else {
            dir.append("/tmp/gprobe-cache");
        }
    }
    if !is_dir(dir) { make_dir(dir); }
    var base: u8[>..] = [];
    if is_dir(dir) {
        base.append(dir);
    } else {
        base.append("/tmp/gprobe-cache");
        make_dir(base);
    }
    var out: u8[>..] = [];
    out.append(base);
    out.push('/');
    out.append("gprobe-");
    append_hex64(out, mix64(fnv64(root)));
    out.append(".gpb");
    return out;
}

fn parse_ratio(s: const u8[:]) -> f64, bool {
    var val: f64 = 0.0;
    var scale: f64 = 0.1;
    var dot = false;
    var seen = false;
    for i in 0..s.len {
        let b = s[i];
        if b >= '0' && b <= '9' {
            seen = true;
            if !dot {
                val = val * 10.0 + ((b - '0') as f64);
            } else {
                val = val + ((b - '0') as f64) * scale;
                scale = scale * 0.1;
            }
        } else if b == '.' && !dot {
            dot = true;
        } else {
            return 0.0, false;
        }
    }
    return val, seen;
}

fn emit_error(code: const u8[:], msg: const u8[:]) {
    dump_json_error(code, msg);
    exit(2);
}

fn main() {
    let t0 = clock_ns();
    let a = args();
    if a.len < 2 { emit_error("usage", "usage: gprobe index|query <root> ..."); }
    let cmd = a[1];
    if cmd == "version" {
        print("gprobe 1.0 (token-shape fingerprint clone search, Goose v2026.6)");
        return;
    }
    if cmd != "index" && cmd != "query" {
        emit_error("usage", "unknown command; expected index, query, or version");
    }

    var kw = dictionary<const u8[:], u32> {};
    kw.insert("function", 100); kw.insert("return", 101); kw.insert("const", 102);
    kw.insert("let", 103); kw.insert("var", 104); kw.insert("for", 105);
    kw.insert("while", 106); kw.insert("if", 107); kw.insert("else", 108);
    kw.insert("def", 109); kw.insert("in", 110); kw.insert("range", 111);
    kw.insert("is", 112); kw.insert("not", 113); kw.insert("None", 114);
    kw.insert("True", 115); kw.insert("False", 116); kw.insert("import", 117);
    kw.insert("from", 118); kw.insert("as", 119); kw.insert("class", 120);
    kw.insert("fn", 121); kw.insert("mut", 122); kw.insert("loop", 123);
    kw.insert("break", 124); kw.insert("continue", 125); kw.insert("match", 126);
    kw.insert("struct", 127); kw.insert("enum", 128); kw.insert("impl", 129);
    kw.insert("use", 130); kw.insert("pub", 131); kw.insert("static", 132);
    kw.insert("int", 133); kw.insert("char", 134); kw.insert("void", 135);
    kw.insert("auto", 136); kw.insert("switch", 137); kw.insert("case", 138);
    kw.insert("default", 139); kw.insert("typedef", 140); kw.insert("unsigned", 141);
    kw.insert("signed", 142); kw.insert("long", 143); kw.insert("short", 144);
    kw.insert("double", 145); kw.insert("float", 146); kw.insert("bool", 147);
    kw.insert("new", 148); kw.insert("delete", 149); kw.insert("try", 150);
    kw.insert("catch", 151); kw.insert("throw", 152); kw.insert("nil", 153);
    kw.insert("null", 154); kw.insert("true", 155); kw.insert("false", 156);
    kw.insert("this", 157); kw.insert("self", 158); kw.insert("async", 159);
    kw.insert("await", 160); kw.insert("yield", 161); kw.insert("export", 162);
    kw.insert("type", 163); kw.insert("interface", 164); kw.insert("extends", 165);
    kw.insert("public", 166); kw.insert("private", 167); kw.insert("protected", 168);
    kw.insert("package", 169); kw.insert("func", 170); kw.insert("go", 171);
    kw.insert("defer", 172); kw.insert("chan", 173); kw.insert("map", 174);
    kw.insert("select", 175); kw.insert("sizeof", 176); kw.insert("do", 177);
    kw.insert("elif", 178); kw.insert("pass", 179); kw.insert("with", 180);
    kw.insert("lambda", 181); kw.insert("and", 182); kw.insert("or", 183);
    kw.insert("None", 114); kw.insert("match", 126);

    var root: const u8[:] = "";
    var qpath: const u8[:] = "";
    var cache_arg: const u8[:] = "";
    var top: i64 = 20;
    var min_shape: f64 = 0.65;
    var refresh = false;
    var trust = false;
    var i = 2;
    while i < a.len {
        let arg = a[i];
        if arg == "--query" && i + 1 < a.len {
            qpath = a[i + 1];
            i += 2;
        } else if arg == "--cache" && i + 1 < a.len {
            cache_arg = a[i + 1];
            i += 2;
        } else if arg == "--top" && i + 1 < a.len {
            let t, ok = parse_int(a[i + 1]);
            if !ok || t < 1 || t > 1000 { emit_error("usage", "--top expects 1..1000"); }
            top = t;
            i += 2;
        } else if arg == "--min-shape" && i + 1 < a.len {
            let r, ok = parse_ratio(a[i + 1]);
            if !ok || r < 0.0 || r > 1.0 { emit_error("usage", "--min-shape expects 0.0..1.0"); }
            min_shape = r;
            i += 2;
        } else if arg == "--refresh" {
            refresh = true;
            i++;
        } else if arg == "--trust" {
            trust = true;
            i++;
        } else if arg.len > 0 && arg[0] == '-' {
            emit_error("usage", "unknown option");
        } else if root.len == 0 {
            root = arg;
            i++;
        } else {
            emit_error("usage", "unexpected positional argument");
        }
    }
    if root.len == 0 { emit_error("usage", "missing <root>"); }
    if root.len > 1 && root[root.len - 1] == '/' {
        root = root[..root.len - 1];
    }
    if !is_dir(root) { emit_error("root_missing", "root is not a directory"); }

    var cache_path: u8[>..] = [];
    if cache_arg.len > 0 {
        cache_path.append(cache_arg);
    } else {
        cache_path = default_cache_path(root);
    }

    if cmd == "index" {
        let sum, ok = build_index(root, kw, cache_path);
        if !ok { emit_error("cache_write_failed", "could not write index cache"); }
        var out: u8[>..] = [];
        var w = json::Writer { out: out, .. };
        w.write_object() {
            w.write_key("schema"); w.write_string("gprobe.index.v1");
            w.write_key("ok"); w.write_bool(true);
            w.write_key("root"); w.write_string(root);
            w.write_key("cache_path"); w.write_string(cache_path);
            w.write_key("dirs"); w.write_int(sum.dirs);
            w.write_key("files"); w.write_int(sum.files);
            w.write_key("tokens"); w.write_int(sum.tokens);
            w.write_key("stored_fingerprints"); w.write_int(sum.stored_fps);
            w.write_key("kept_fingerprints"); w.write_int(sum.kept_keys);
            w.write_key("postings"); w.write_int(sum.postings);
            w.write_key("index_bytes"); w.write_int(sum.bytes);
        };
        out.push('\n');
        write_stdout(out);
        return;
    }

    // ---- query mode -------------------------------------------------------
    if qpath.len == 0 { emit_error("usage", "query requires --query <file>"); }
    var qtext: u8[>..] = [];
    if !read_file(qpath, qtext) { emit_error("query_read_failed", "cannot read query file"); }
    if qtext.len == 0 || qtext.len > 4194304 {
        emit_error("query_too_large", "query file is empty or larger than 4 MiB");
    }
    if binary_like(qtext) { emit_error("query_binary", "query file looks binary"); }
    var qnorm: u32[>..] = [];
    var qroff: i32[>..] = [];
    var qrlen: i32[>..] = [];
    let qnt = tokenize(qtext, kw, qnorm, qroff, qrlen, MAX_QUERY_TOKENS);
    if qnt < 0 { emit_error("query_too_large", "query exceeds 4000 tokens"); }
    if qnt < MIN_QUERY_TOKENS {
        emit_error("query_too_short", "query needs at least 14 tokens");
    }
    var qfps: u64[>..] = [];
    fingerprints(qnorm, qfps);

    var status: const u8[:] = "loaded";
    var need_build = !cache_is_usable(root, cache_path, trust, refresh);
    if need_build {
        let sum, ok = build_index(root, kw, cache_path);
        if !ok { emit_error("cache_write_failed", "could not build/write index cache"); }
        status = "rebuilt";
    }
    var ld = Loaded { .. };
    var data2: u8[>..] = [];
    if !read_file(cache_path, data2) { emit_error("cache_read_failed", "cannot read index cache"); }
    let index_bytes = data2.len;
    if !parse_index(data2, root, ld) { emit_error("cache_corrupt", "index cache failed validation"); }


    // candidate accumulation from rare-fingerprint postings
    var hits = dictionary<i32, i32> {};
    var matched_query_fps = 0;
    for qf in qfps {
        let slot = lookup_slot(ld, qf);
        if slot >= 0 {
            matched_query_fps += 1;
            var pi = ld.theads[slot];
            while pi >= 0 {
                let fid = ld.p_fid[pi];
                hits.update(fid, 0) { it += 1; };
                pi = ld.p_next[pi];
            }
        }
    }
    var cands: Cand[>..] = [];
    if matched_query_fps == 0 && ld.n_files > 0 {
        // Every query fingerprint is absent or too common to index
        // (df > DF_CAP).  Fall back to verifying the whole indexed file
        // set so common/boilerplate queries do not silently return zero.
        for fid in 0..ld.n_files {
            cands.push(Cand { fid: fid as i32, hits: 0 });
        }
    } else {
        hits.each() { fid, h => cands.push(Cand { fid: fid, hits: h }); };
    }

    var qout = QOut { .. };
    var verified: i64 = 0;
    run_verify(ld, root, qtext, qnorm, qroff, qrlen, kw, top, min_shape, cands, qout, verified);
    sort(qout.matches) { a, b =>
        if a.score != b.score { a.score > b.score }
        else if a.exact != b.exact { a.exact > b.exact }
        else { a.fid < b.fid }
    };

    let elapsed_ms = ((clock_ns() - t0) as f64) / 1000000.0;
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string("gprobe.result.v1");
        w.write_key("ok"); w.write_bool(true);
        w.write_key("query"); w.write_object() {
            w.write_key("path"); w.write_string(qpath);
            w.write_key("tokens"); w.write_int(qnt);
            w.write_key("fingerprints"); w.write_int(qfps.len);
            w.write_key("min_shape"); w.write_number(min_shape);
        };
        w.write_key("matches"); w.write_array() {
            let limit = min(top, qout.matches.len);
            for mi in 0..limit {
                let m = qout.matches[mi];
                w.write_object() {
                    w.write_key("path"); w.write_string(qout.m_rel[m.poff..m.poff + m.plen]);
                    w.write_key("kind"); w.write_string(kind_name(m.kind));
                    w.write_key("score"); w.write_number(round4(m.score));
                    w.write_key("shape"); w.write_number(round4(m.shape));
                    w.write_key("exact"); w.write_number(round4(m.exact));
                    w.write_key("line"); w.write_int(m.line);
                    w.write_key("matched_tokens"); w.write_int(m.run);
                    w.write_key("query_tokens"); w.write_int(m.qlen);
                };
            }
        };
        w.write_key("stats"); w.write_object() {
            w.write_key("root"); w.write_string(root);
            w.write_key("index"); w.write_string(status);
            w.write_key("index_bytes"); w.write_int(index_bytes);
            w.write_key("files"); w.write_int(ld.n_files);
            w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
            w.write_key("candidates"); w.write_int(cands.len);
            w.write_key("verified"); w.write_int(verified);
            w.write_key("total_matches"); w.write_int(qout.matches.len);
            w.write_key("returned"); w.write_int(min(top, qout.matches.len));
            w.write_key("elapsed_ms"); w.write_number(elapsed_ms);
        };
    };
    out.push('\n');
    write_stdout(out);
}
