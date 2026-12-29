// SPDX-License-Identifier: MIT
// gprobe: query-by-example structural clone search with a persistent
// token-shape fingerprint index, plus a deterministic lexical-semantic mode.
// Everything except POSIX directory primitives (open/read/close dir, lstat)
// lives in Goose.
//
//   gprobe index <root> [--cache <file>] [--incremental] [--delta]
//                    [--full] [--refresh]
//   gprobe query <root> --query <file> [--cache <file>] [--top N]
//                    [--min-shape 0.65] [--min-score 0.15]
//                    [--mode structural|pattern|semantic]
//                    [--explain] [--diff] [--per-file N] [--cross-language]
//                    [--context 0..20] [--receipt] [--format json|ansi]
//                    [--refresh] [--full] [--incremental] [--trust]
//   gprobe patch <root> (--diff <file> | --before <file> --after <file>)
//                    [--cache <file>] [--top N] [--min-shape 0.65]
//                    [--min-score 0.15] [--receipt] ...
//   gprobe version
//
// This is a heuristic tokenizer / lexical clone search tool, not a parser,
// compiler front end, or neural embedding model.  See README.md and
// docs/REPORT.md for exact semantics and limitations.

import std;
import dictionary;
import os;
import json;
import math;

extern fn gs_dir_open(path: const u8[:]) -> u64;
extern fn gs_dir_next(handle: u64, out: u8[:], dtype: i32&) -> i32;
extern fn gs_dir_close(handle: u64);
extern fn gs_lstat(path: const u8[:], size_out: i64&, mtime_out: i64&,
                   ctime_out: i64&, kind_out: i32&, err_out: i32&) -> i32;
extern fn gs_graph_append(path: const u8[:], line: const u8[:], max_bytes: i64) -> i32;
extern fn gs_graph_write(path: const u8[:], data: const u8[:]) -> i32;
extern fn gs_file_hash(path: const u8[:]) -> u64;
extern fn gs_env_set(name: const u8[:], value: const u8[:]) -> i32;
extern fn gs_proc_run(argv: const u8[:], input: const u8[:], timeout_ms: i64,
                      max_out: i64, max_err: i64,
                      out: u8[>..]&, err: u8[>..]&,
                      exit_out: i32&, timed_out_out: i32&,
                      out_truncated_out: i32&, err_truncated_out: i32&) -> i32;

let GPROBE_VERSION = "1.10";
let GRAPH_SCHEMA = "gprobe.graph.v1";
let GRAPH_MAX_BYTES = 524288;
let GRAPH_MAX_EVENTS = 1200;
let GRAPH_MAX_QUERY_EVENTS = 200;
let GRAPH_DEFAULT_NEG_TTL = 86400;
let ZWORD_SCHEMA = "gprobe.zword.v1";
let ZWORD_MIN_VERSION = "0.2.6";
let ZWORD_PROBE_TIMEOUT_MS = 3000;
let ZWORD_CALL_TIMEOUT_MS = 30000;
let ZWORD_MAX_STDOUT = 262144;
let ZWORD_MAX_STDERR = 8192;
let ZWORD_MAX_ARG_BYTES = 4096;
let ZWORD_MAX_ARGS = 64;
let ZWORD_MAX_ARGV_BYTES = 65536;
let ZW_CAP_IMPORT = 1;
let ZW_CAP_FUNCTIONS = 2;
let ZW_CAP_DECOMPILE = 4;
let ZW_CAP_CALLERS = 8;
let ZW_CAP_CALLEES = 16;
let ZW_CAP_XREFS = 32;
let ZW_CAP_FIND_STRING = 64;
let ZW_CAP_FIND_FUNCTION = 128;
let ZW_CAP_FUNCTION_AT = 256;
let ZW_CAP_DIFF = 512;
let ZW_CAP_SOURCE_IMPORT = 1024;
let ZW_CAP_SOURCE_INVENTORY = 2048;
let ZW_CAP_SOURCE_SEARCH = 4096;
let ZW_CAP_SOURCE_READ = 8192;
let ZW_CAP_SOURCE_BUILD_SYMBOLS = 16384;
let ZW_CAP_SOURCE_SYMBOLS = 32768;
let ZW_CAP_PREVIEW_FUNCTION_INVENTORY = 65536;
let ZW_CAP_REQUIRED_MASK = 1023;
let ZW_CAP_SOURCE_MASK = 64512;
let ZWORD_DEFAULT_MAX_FUNCTIONS = 25;
let ZWORD_MAX_FUNCTIONS = 256;
let ZWORD_DECOMPILE_MAX_BYTES = 65536;
let GRAPH_AGENT_MAX_NODES = 25;
let GRAPH_AGENT_MAX_EDGES = 50;
let GRAPH_AGENT_MAX_BYTES = 16384;

let KGRAM = 5;
let WINNOW = 10;
let DF_CAP = 128;
let MAX_FILE_BYTES = 1048576;
let MAX_FILE_TOKENS = 12000;
let MAX_QUERY_TOKENS = 4000;
let MAX_PATCH_TOKENS = 1000;
let MIN_PATCH_TOKENS = 4;
let MIN_QUERY_TOKENS = 4;
let MIN_FILE_TOKENS = 4;
let MIN_PARTIAL_TOKENS = 14;
let INDEX_VERSION = 3;
let INDEX_MAGIC = "GPIDX003";
let BLOOM_MAGIC = "GPBLM005";
let DELTA_MAGIC = "GPDLT001";
let DELTA_MAX_OPS = 256;
let DELTA_MAX_BYTES = 1048576;
let BLOOM_TOKEN_BITS = 4096;
let BLOOM_WORD_BITS = 4096;
let BLOOM_TOKEN_BYTES = 512;
let BLOOM_WORD_BYTES = 512;
let BLOOM_BYTES = 1024;
let MIN_SCORE = 0.15;
let MAX_CONTEXT_LINES = 20;
let MAX_CONTEXT_LINE_BYTES = 240;
let SEM_KEYWORD_WEIGHT = 0.15;
let SEM_ID_WEIGHT = 1.0;

// Language identifiers stored per file in the index (v2) and reported in JSON.
let LANG_UNKNOWN = 0;
let LANG_PYTHON = 1;
let LANG_C = 2;
let LANG_CPP = 3;
let LANG_JAVA = 4;
let LANG_TS = 5;
let LANG_JS = 6;
let LANG_RUST = 7;
let LANG_GO = 8;
let LANG_SHELL = 9;
let LANG_YAML = 10;
let LANG_TOML = 11;
let LANG_RUBY = 12;
let LANG_PHP = 13;
let LANG_CSHARP = 14;
let LANG_KOTLIN = 15;
let LANG_SWIFT = 16;
let LANG_SQL = 17;
let LANG_LUA = 18;
let LANG_DART = 19;
let LANG_SCALA = 20;
let LANG_MAX = 20;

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

fn lower_byte(b: u8) -> u8 {
    if b >= 'A' && b <= 'Z' { return (b + 32) as u8; }
    return b;
}

fn lower_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if lower_byte(a[i]) != lower_byte(b[i]) { return false; }
    }
    return true;
}

fn path_ext(path: const u8[:]) -> const u8[:] {
    var dot: i64 = -1;
    var i = path.len;
    while i > 0 {
        i--;
        let b = path[i];
        if b == '/' { break; }
        if b == '.' { dot = i; break; }
    }
    if dot < 0 || dot + 1 >= path.len { return path[0..0]; }
    return path[dot + 1..path.len];
}

fn ext_eq(ext: const u8[:], name: const u8[:]) -> bool {
    return lower_eq(ext, name);
}

fn detect_language(path: const u8[:]) -> i32 {
    let ext = path_ext(path);
    if ext_eq(ext, "py") || ext_eq(ext, "pyw") || ext_eq(ext, "pyi") { return LANG_PYTHON; }
    if ext_eq(ext, "c") || ext_eq(ext, "h") { return LANG_C; }
    if ext_eq(ext, "cc") || ext_eq(ext, "cpp") || ext_eq(ext, "cxx") ||
       ext_eq(ext, "hpp") || ext_eq(ext, "hh") || ext_eq(ext, "hxx") { return LANG_CPP; }
    if ext_eq(ext, "java") { return LANG_JAVA; }
    if ext_eq(ext, "ts") || ext_eq(ext, "tsx") || ext_eq(ext, "mts") ||
       ext_eq(ext, "cts") { return LANG_TS; }
    if ext_eq(ext, "js") || ext_eq(ext, "jsx") || ext_eq(ext, "mjs") ||
       ext_eq(ext, "cjs") { return LANG_JS; }
    if ext_eq(ext, "rs") { return LANG_RUST; }
    if ext_eq(ext, "go") { return LANG_GO; }
    if ext_eq(ext, "sh") || ext_eq(ext, "bash") || ext_eq(ext, "zsh") ||
       ext_eq(ext, "ksh") || ext_eq(ext, "fish") { return LANG_SHELL; }
    if ext_eq(ext, "yaml") || ext_eq(ext, "yml") { return LANG_YAML; }
    if ext_eq(ext, "toml") { return LANG_TOML; }
    if ext_eq(ext, "rb") || ext_eq(ext, "rake") || ext_eq(ext, "gemspec") { return LANG_RUBY; }
    if ext_eq(ext, "php") || ext_eq(ext, "phtml") { return LANG_PHP; }
    if ext_eq(ext, "cs") || ext_eq(ext, "csx") { return LANG_CSHARP; }
    if ext_eq(ext, "kt") || ext_eq(ext, "kts") { return LANG_KOTLIN; }
    if ext_eq(ext, "swift") { return LANG_SWIFT; }
    if ext_eq(ext, "sql") { return LANG_SQL; }
    if ext_eq(ext, "lua") { return LANG_LUA; }
    if ext_eq(ext, "dart") { return LANG_DART; }
    if ext_eq(ext, "scala") || ext_eq(ext, "sc") { return LANG_SCALA; }
    return LANG_UNKNOWN;
}

fn lang_name(lang: i32) -> const u8[:] {
    if lang == LANG_PYTHON { return "python"; }
    if lang == LANG_C { return "c"; }
    if lang == LANG_CPP { return "cpp"; }
    if lang == LANG_JAVA { return "java"; }
    if lang == LANG_TS { return "typescript"; }
    if lang == LANG_JS { return "javascript"; }
    if lang == LANG_RUST { return "rust"; }
    if lang == LANG_GO { return "go"; }
    if lang == LANG_SHELL { return "shell"; }
    if lang == LANG_YAML { return "yaml"; }
    if lang == LANG_TOML { return "toml"; }
    if lang == LANG_RUBY { return "ruby"; }
    if lang == LANG_PHP { return "php"; }
    if lang == LANG_CSHARP { return "csharp"; }
    if lang == LANG_KOTLIN { return "kotlin"; }
    if lang == LANG_SWIFT { return "swift"; }
    if lang == LANG_SQL { return "sql"; }
    if lang == LANG_LUA { return "lua"; }
    if lang == LANG_DART { return "dart"; }
    if lang == LANG_SCALA { return "scala"; }
    return "unknown";
}

// Comment profile: 0 = fallback // + # + /* */; 1 = C-style // and /* */;
// 2 = # line comments; 3 = PHP // + # + /* */; 4 = SQL -- and /* */;
// 5 = Lua -- and --[[ ]] block comments.
fn lang_comment_style(lang: i32) -> i32 {
    if lang == LANG_PYTHON || lang == LANG_SHELL || lang == LANG_YAML ||
       lang == LANG_TOML || lang == LANG_RUBY { return 2; }
    if lang == LANG_C || lang == LANG_CPP || lang == LANG_JAVA ||
       lang == LANG_TS || lang == LANG_JS || lang == LANG_RUST ||
       lang == LANG_GO || lang == LANG_CSHARP || lang == LANG_KOTLIN ||
       lang == LANG_SWIFT || lang == LANG_DART || lang == LANG_SCALA {
        return 1;
    }
    if lang == LANG_PHP { return 3; }
    if lang == LANG_SQL { return 4; }
    if lang == LANG_LUA { return 5; }
    return 0;
}

fn lower_prefix_eq(s: const u8[:], prefix: const u8[:]) -> bool {
    if s.len < prefix.len { return false; }
    for i in 0..prefix.len {
        if lower_byte(s[i]) != prefix[i] { return false; }
    }
    return true;
}

fn path_base_start(tok: const u8[:]) -> i64 {
    var s: i64 = 0;
    for i in 0..tok.len {
        if tok[i] == '/' { s = i + 1; }
    }
    return s;
}

fn path_base(tok: const u8[:]) -> const u8[:] {
    let s = path_base_start(tok);
    return tok[s..tok.len];
}

fn shebang_interp_language(name: const u8[:]) -> i32 {
    if lower_prefix_eq(name, "python") || lower_prefix_eq(name, "pypy") {
        return LANG_PYTHON;
    }
    if lower_eq(name, "sh") || lower_eq(name, "bash") || lower_eq(name, "zsh") ||
       lower_eq(name, "dash") || lower_eq(name, "ksh") || lower_eq(name, "ash") ||
       lower_eq(name, "fish") {
        return LANG_SHELL;
    }
    if lower_prefix_eq(name, "ruby") { return LANG_RUBY; }
    if lower_prefix_eq(name, "php") { return LANG_PHP; }
    if lower_prefix_eq(name, "lua") { return LANG_LUA; }
    if lower_eq(name, "node") || lower_eq(name, "nodejs") ||
       lower_eq(name, "deno") || lower_eq(name, "bun") {
        return LANG_JS;
    }
    return LANG_UNKNOWN;
}

fn is_shebang_space(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\r';
}

fn detect_shebang_language(text: const u8[:]) -> i32 {
    if text.len < 3 || text[0] != '#' || text[1] != '!' { return LANG_UNKNOWN; }
    var end = 2;
    while end < text.len && text[end] != '\n' && end < 256 { end++; }
    var pos = 2;
    while pos < end && is_shebang_space(text[pos]) { pos++; }
    if pos >= end { return LANG_UNKNOWN; }
    let s0 = pos;
    while pos < end && !is_shebang_space(text[pos]) { pos++; }
    if pos == s0 { return LANG_UNKNOWN; }
    var name = path_base(text[s0..pos]);
    if lower_eq(name, "env") {
        var found = false;
        while pos < end {
            while pos < end && is_shebang_space(text[pos]) { pos++; }
            if pos >= end { break; }
            let s1 = pos;
            while pos < end && !is_shebang_space(text[pos]) { pos++; }
            let tok = text[s1..pos];
            if tok.len == 0 { break; }
            if tok[0] == '-' { continue; }
            name = path_base(tok);
            found = true;
            break;
        }
        if !found { return LANG_UNKNOWN; }
    }
    if name.len > 0 && (name[0] == '"' || name[0] == '\'') {
        name = name[1..name.len];
    }
    return shebang_interp_language(name);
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

// Advisory per-file bloom sidecar (cache_path + ".bloom") used as a sound
// preflight for live-scanned pattern/semantic queries.  It never replaces
// correctness: entries are used only when lstat metadata matches the index,
// otherwise the file is read live as before.  Bytes 0..511 are a 4096-bit
// two-hash bloom of exact raw tokens (pattern anchors); bytes 512..1023 are a
// 4096-bit two-hash bloom of canonical identifier/keyword terms (semantic).
// The raw sidecar is kept in place and indexed by offsets (zero-copy).
root struct BloomCache {
    raw: u8[>..] = [],
    path_off: i64[>..] = [],
    path_len: i64[>..] = [],
    b_off: i64[>..] = [],
    b_size: i64[>..] = [],
    b_mtime: i64[>..] = [],
    b_ctime: i64[>..] = [],
    fullbuf: u8[>..] = [],
    full_off: i64[>..] = [],
    full_len: i64[>..] = [],
    ok: bool = false,
}

fn bloom_sidecar_path(cache_path: const u8[:]) -> u8[>..] {
    var p: u8[>..] = [];
    p.append(cache_path);
    p.append(".bloom");
    return p;
}

fn bloom_h2(h: u64) -> u64 {
    return mix64(h ^ 0x9E3779B97F4A7C15);
}

// Two bit positions per key on a 4096-bit region: with ~180 words per file
// this cuts the per-term false-positive rate from ~4% to under 1%.
fn bloom_mark(b: u8[1024]&, base: i64, bits: i64, h: u64) {
    let bit1 = (h & ((bits - 1) as u64)) as i64;
    let i1 = base + (bit1 >> 3);
    b[i1] = b[i1] | ((1 << (bit1 & 7)) as u8);
    let h2 = bloom_h2(h);
    let bit2 = (h2 & ((bits - 1) as u64)) as i64;
    let i2 = base + (bit2 >> 3);
    b[i2] = b[i2] | ((1 << (bit2 & 7)) as u8);
}

fn bloom_probe(data: const u8[:], base: i64, bits: i64, h: u64) -> bool {
    let bit1 = (h & ((bits - 1) as u64)) as i64;
    let i1 = base + (bit1 >> 3);
    if (data[i1] & ((1 << (bit1 & 7)) as u8)) == 0 { return false; }
    let h2 = bloom_h2(h);
    let bit2 = (h2 & ((bits - 1) as u64)) as i64;
    let i2 = base + (bit2 >> 3);
    return (data[i2] & ((1 << (bit2 & 7)) as u8)) != 0;
}

fn bloom_set_token(b: u8[1024]&, h: u64) {
    bloom_mark(b, 0, BLOOM_TOKEN_BITS, h);
}

// Words are stored under their canonical term hash (the same mapping as
// extract_terms via the synonym table), so semantic queries can probe for a
// handful of canonical query terms instead of the union of all aliases.
fn bloom_set_word(b: u8[1024]&, syn: dictionary<u64, i32>&,
                  word: const u8[:]) {
    if word.len < 2 || word.len > 64 { return; }
    let wh = fnv64(word);
    var h = wh;
    let cid = syn.get(wh);
    if cid {
        let cn = syn_name(cid);
        h = fnv64(cn);
    }
    bloom_mark(b, BLOOM_TOKEN_BYTES, BLOOM_WORD_BITS, h);
}

fn bloom_build_file(text: const u8[:], norm: const u32[:],
                    roff: const i32[:], rlen: const i32[:],
                    syn: dictionary<u64, i32>&, b: u8[1024]&) {
    for ti in 0..norm.len {
        let off = roff[ti] as i64;
        let len = rlen[ti] as i64;
        bloom_set_token(b, fnv64(text[off..off + len]));
        let code = norm[ti];
        if !(code == 1 || (code >= 100 && code <= 183)) { continue; }
        // Mirror extract_terms word splitting so only identifier/keyword
        // derived canonical terms occupy the semantic bloom region (comments
        // and string literals cannot contribute to semantic scores).
        var wb: u8[64] = [0; 64];
        var wlen: i64 = 0;
        var k: i64 = 0;
        while k < len {
            let c = text[off + k];
            if !is_ascii_alpha(c) {
                if wlen > 0 {
                    bloom_set_word(b, syn, wb[..wlen]);
                    wlen = 0;
                }
                k++;
                continue;
            }
            if wlen > 0 && c >= 'A' && c <= 'Z' {
                let prev = text[off + k - 1];
                let prev_lower = (prev >= 'a' && prev <= 'z') ||
                                 (prev >= '0' && prev <= '9');
                let prev_upper = prev >= 'A' && prev <= 'Z';
                var next_lower = false;
                if k + 1 < len {
                    let nb = text[off + k + 1];
                    next_lower = nb >= 'a' && nb <= 'z';
                }
                if prev_lower || (prev_upper && next_lower) {
                    bloom_set_word(b, syn, wb[..wlen]);
                    wlen = 0;
                }
            }
            if wlen >= 64 {
                bloom_set_word(b, syn, wb[..wlen]);
                wlen = 0;
            }
            wb[wlen] = lower_byte(c);
            wlen++;
            k++;
        }
        if wlen > 0 { bloom_set_word(b, syn, wb[..wlen]); }
    }
}

fn load_bloom_cache(cache_path: const u8[:], root: const u8[:],
                    bc: BloomCache&) -> bool {
    let sp = bloom_sidecar_path(cache_path);
    if !read_file(sp, bc.raw) { return false; }
    let n = bc.raw.len;
    if n < 28 { return false; }
    for i in 0..8 {
        if bc.raw[i] != BLOOM_MAGIC[i] { return false; }
    }
    let payload = n - 8;
    if fnv64(bc.raw[..payload]) != rd_u64(bc.raw, payload) { return false; }
    var p: i64 = 8;
    let rl = rd_u32(bc.raw, p) as i64;
    p += 4;
    if rl != root.len || p + rl + 4 > payload { return false; }
    if bc.raw[p..p + rl] != root { return false; }
    p += rl;
    let nf = rd_u32(bc.raw, p) as i64;
    p += 4;
    if nf < 0 || nf > 20000000 { return false; }
    for e in 0..nf {
        if p + 4 > payload { return false; }
        let pl = rd_u32(bc.raw, p) as i64;
        p += 4;
        if pl <= 0 || p + pl + 24 + BLOOM_BYTES > payload { return false; }
        if !utf8_valid(bc.raw[p..p + pl]) { return false; }
        bc.path_off.push(p);
        bc.path_len.push(pl);
        p += pl;
        bc.b_size.push(rd_i64(bc.raw, p)); p += 8;
        bc.b_mtime.push(rd_i64(bc.raw, p)); p += 8;
        bc.b_ctime.push(rd_i64(bc.raw, p)); p += 8;
        bc.b_off.push(p);
        p += BLOOM_BYTES;
    }
    if p != payload { return false; }
    bc.ok = true;
    return true;
}

// Build the lookup map keyed by full path (root + "/" + relative path), so
// callers can probe with the path they already constructed for the file.
fn bloom_map_build(bc: BloomCache&, root: const u8[:],
                   map: dictionary<const u8[:], i64>&) {
    if !bc.ok { return; }
    for i in 0..bc.path_off.len {
        let o = bc.path_off[i];
        let l = bc.path_len[i];
        bc.full_off.push(bc.fullbuf.len);
        bc.full_len.push(root.len + 1 + l);
        bc.fullbuf.append(root);
        bc.fullbuf.push('/');
        for k in 0..l { bc.fullbuf.push(bc.raw[o + k]); }
    }
    for i in 0..bc.full_off.len {
        let o = bc.full_off[i];
        let l = bc.full_len[i];
        map.insert(bc.fullbuf[o..o + l], i);
    }
}

fn bloom_tokens_may_match(data: const u8[:], base: i64,
                          hashes: const u64[:]) -> bool {
    for hi in 0..hashes.len {
        if !bloom_probe(data, base, BLOOM_TOKEN_BITS, hashes[hi]) {
            return false;
        }
    }
    return true;
}

// For patch-sibling search, a matching span only needs to contain at least
// one stable keyword/punctuation anchor from the pre-fix hunk, so preflight
// skips a file only when the bloom proves *none* of those anchors occur.
fn bloom_tokens_any_may_match(data: const u8[:], base: i64,
                              hashes: const u64[:]) -> bool {
    for hi in 0..hashes.len {
        if bloom_probe(data, base, BLOOM_TOKEN_BITS, hashes[hi]) {
            return true;
        }
    }
    return false;
}

fn bloom_words_may_match(data: const u8[:], base: i64,
                         hashes: const u64[:]) -> bool {
    for hi in 0..hashes.len {
        if bloom_probe(data, base + BLOOM_TOKEN_BYTES, BLOOM_WORD_BITS,
                       hashes[hi]) {
            return true;
        }
    }
    return false;
}

// Return true only when the bloom sidecar proves no match and a live lstat
// confirms the file is still byte-identical to the indexed snapshot (same
// size, mtime and ctime).  Positive bloom probes and any metadata mismatch
// return false so the caller reads and scans the live file.  This keeps the
// live-scan contract intact while avoiding stat calls for bloom candidates
// and avoiding content reads for definite non-candidates.
fn bloom_preflight_skip(bc: BloomCache&, bmap: dictionary<const u8[:], i64>&,
                        path: const u8[:], fid: i64,
                        ld: Loaded&, hashes: const u64[:],
                        tokens: bool) -> bool {
    if !bc.ok || hashes.len == 0 { return false; }
    let eopt = bmap.get(path);
    if !eopt { return false; }
    let bi = eopt;
    let isz = ld.file_size[fid];
    let imt = ld.file_mtime[fid];
    let ict = ld.file_ctime[fid];
    if bc.b_size[bi] != isz || bc.b_mtime[bi] != imt ||
       bc.b_ctime[bi] != ict {
        return false;
    }
    var maybe = false;
    if tokens {
        maybe = bloom_tokens_may_match(bc.raw, bc.b_off[bi], hashes);
    } else {
        maybe = bloom_words_may_match(bc.raw, bc.b_off[bi], hashes);
    }
    if maybe { return false; }
    var lsz: i64 = 0;
    var lmt: i64 = 0;
    var lct: i64 = 0;
    var lk: i32 = 0;
    var le: i32 = 0;
    if gs_lstat(path, lsz, lmt, lct, lk, le) != 0 || lk != 0 {
        return false;
    }
    return lsz == isz && lmt == imt && lct == ict;
}

fn bloom_preflight_skip_any(bc: BloomCache&,
                            bmap: dictionary<const u8[:], i64>&,
                            path: const u8[:], fid: i64,
                            ld: Loaded&, hashes: const u64[:]) -> bool {
    if !bc.ok || hashes.len == 0 { return false; }
    let eopt = bmap.get(path);
    if !eopt { return false; }
    let bi = eopt;
    let isz = ld.file_size[fid];
    let imt = ld.file_mtime[fid];
    let ict = ld.file_ctime[fid];
    if bc.b_size[bi] != isz || bc.b_mtime[bi] != imt ||
       bc.b_ctime[bi] != ict {
        return false;
    }
    if bloom_tokens_any_may_match(bc.raw, bc.b_off[bi], hashes) {
        return false;
    }
    var lsz: i64 = 0;
    var lmt: i64 = 0;
    var lct: i64 = 0;
    var lk: i32 = 0;
    var le: i32 = 0;
    if gs_lstat(path, lsz, lmt, lct, lk, le) != 0 || lk != 0 {
        return false;
    }
    return lsz == isz && lmt == imt && lct == ict;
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

fn append_dec(out: u8[>..]&, v: i64) {
    var x = v;
    if x < 0 {
        out.push('-');
        x = -x;
    }
    var buf: u8[32] = [0; 32];
    var n: i64 = 0;
    if x == 0 {
        out.push('0');
        return;
    }
    while x > 0 && n < 32 {
        buf[n] = (48 + (x % 10)) as u8;
        x = x / 10;
        n++;
    }
    while n > 0 {
        n--;
        out.push(buf[n]);
    }
}

// ---------------------------------------------------------------------------
// language-aware lexer and token-shape fingerprints
// ---------------------------------------------------------------------------

fn js_regex_allowed(norm: const u32[:]) -> bool {
    if norm.len == 0 { return true; }
    let p = norm[norm.len - 1];
    if p == 512 + '(' || p == 512 + '[' || p == 512 + '{' ||
       p == 512 + ',' || p == 512 + ';' || p == 512 + ':' ||
       p == 512 + '=' || p == 512 + '!' || p == 512 + '&' ||
       p == 512 + '|' || p == 512 + '?' || p == 512 + '+' ||
       p == 512 + '-' || p == 512 + '*' || p == 512 + '%' ||
       p == 512 + '<' || p == 512 + '>' || p == 512 + '~' ||
       p == 512 + '^' {
        return true;
    }
    if p == 101 || p == 108 || p == 138 || p == 148 || p == 150 ||
       p == 151 || p == 152 || p == 160 || p == 161 || p == 177 ||
       p == 178 || p == 110 {
        return true;
    }
    return false;
}

fn js_shebang_line(data: const u8[:], i: i64) -> bool {
    if data.len < 2 || data[0] != '#' || data[1] != '!' { return false; }
    for j in 0..i {
        if j < data.len && data[j] == '\n' { return false; }
    }
    return true;
}

fn shell_hash_comment(data: const u8[:], i: i64) -> bool {
    if i <= 0 { return true; }
    let p = data[i - 1];
    return is_ws(p) || p == ';' || p == '|' || p == '&' ||
           p == '(' || p == ')' || p == '<' || p == '>';
}

fn tokenize(data: const u8[:], lang: i32, kw: dictionary<const u8[:], u32>&,
            norm: u32[>..]&, roff: i32[>..]&, rlen: i32[>..]&, cap: i64) -> i64 {
    let n = data.len;
    let style = lang_comment_style(lang);
    let slash_comments = style == 1 || style == 0 || style == 3;
    let hash_comments = style == 2 || style == 0 || style == 3;
    let block_comments = style == 1 || style == 0 || style == 3 || style == 4;
    let dash_comments = style == 4;
    let lua = lang == LANG_LUA;
    let sql_like = lang == LANG_SQL;
    let python = lang == LANG_PYTHON;
    let go = lang == LANG_GO;
    let shell = lang == LANG_SHELL;
    let rust = lang == LANG_RUST;
    let java = lang == LANG_JAVA;
    let js_like = lang == LANG_JS || lang == LANG_TS;
    var i = 0;
    while i < n {
        let b = data[i];
        if is_ws(b) { i++; continue; }
        if slash_comments && b == '/' && i + 1 < n && data[i + 1] == '/' {
            i += 2;
            while i < n && data[i] != '\n' { i++; }
            continue;
        }
        if block_comments && b == '/' && i + 1 < n && data[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(data[i] == '*' && data[i + 1] == '/') { i++; }
            if i + 1 < n { i += 2; } else { i = n; }
            continue;
        }
        if lua && b == '-' && i + 1 < n && data[i + 1] == '-' {
            if i + 3 < n && data[i + 2] == '[' && data[i + 3] == '[' {
                i += 4;
                while i + 1 < n && !(data[i] == ']' && data[i + 1] == ']') { i++; }
                if i + 1 < n { i += 2; } else { i = n; }
            } else {
                i += 2;
                while i < n && data[i] != '\n' { i++; }
            }
            continue;
        }
        if dash_comments && b == '-' && i + 1 < n && data[i + 1] == '-' {
            i += 2;
            while i < n && data[i] != '\n' { i++; }
            continue;
        }
        if hash_comments && b == '#' && (!shell || shell_hash_comment(data, i)) {
            while i < n && data[i] != '\n' { i++; }
            continue;
        }
        if norm.len >= cap { return -1; }
        let start = i;
        var code: u32 = 0;
        var py_pref = false;
        var py_q = i;
        if python && (b == 'f' || b == 'F' || b == 'r' || b == 'R' ||
                      b == 'b' || b == 'B' || b == 'u' || b == 'U') {
            if i + 1 < n && (data[i + 1] == '"' || data[i + 1] == '\'') {
                py_pref = true;
                py_q = i + 1;
            } else if i + 2 < n &&
                      (data[i + 1] == 'r' || data[i + 1] == 'R' ||
                       data[i + 1] == 'f' || data[i + 1] == 'F' ||
                       data[i + 1] == 'b' || data[i + 1] == 'B') &&
                      (data[i + 2] == '"' || data[i + 2] == '\'') {
                py_pref = true;
                py_q = i + 2;
            }
        }
        var rust_raw_ok = false;
        var rust_q = i;
        var rust_hashes: i64 = 0;
        if rust {
            var rp = i;
            if b == 'r' {
                rp = i + 1;
            } else if b == 'b' && i + 1 < n && data[i + 1] == 'r' {
                rp = i + 2;
            }
            if rp > i {
                while rp < n && data[rp] == '#' {
                    rust_hashes++;
                    rp++;
                }
                if rp < n && data[rp] == '"' {
                    rust_raw_ok = true;
                    rust_q = rp;
                }
            }
        }
        if python && (py_pref || b == '"' || b == '\'') &&
           py_q + 2 < n && data[py_q + 1] == data[py_q] &&
           data[py_q + 2] == data[py_q] {
            // Python triple-quoted string / docstring: one raw string token.
            let q = data[py_q];
            i = py_q + 3;
            var closed = false;
            while i + 2 < n {
                let c = data[i];
                if c == '\\' {
                    if i + 1 < n { i += 2; } else { i = n; }
                    continue;
                }
                if c == q && data[i + 1] == q && data[i + 2] == q {
                    i += 3;
                    closed = true;
                    break;
                }
                i++;
            }
            if !closed { i = n; }
            code = 3;
        } else if rust_raw_ok {
            i = rust_q + 1;
            var closed = false;
            while i < n {
                if data[i] == '"' {
                    var j = i + 1;
                    var h: i64 = 0;
                    while h < rust_hashes && j < n && data[j] == '#' {
                        j++;
                        h++;
                    }
                    if h == rust_hashes {
                        i = j;
                        closed = true;
                        break;
                    }
                }
                i++;
            }
            if !closed { i = n; }
            code = 3;
        } else if java && b == '"' && i + 2 < n &&
                  data[i + 1] == '"' && data[i + 2] == '"' {
            i += 3;
            var closed = false;
            while i + 2 < n {
                if data[i] == '\\' {
                    if i + 1 < n { i += 2; } else { i = n; }
                    continue;
                }
                if data[i] == '"' && data[i + 1] == '"' && data[i + 2] == '"' {
                    i += 3;
                    closed = true;
                    break;
                }
                i++;
            }
            if !closed { i = n; }
            code = 3;
        } else if js_like && b == '/' &&
                  !(i + 1 < n && (data[i + 1] == '/' || data[i + 1] == '*')) &&
                  !js_shebang_line(data, i) && js_regex_allowed(norm) {
            i++;
            var in_class = false;
            var closed = false;
            while i < n {
                let c = data[i];
                if c == '\\' {
                    if i + 1 < n { i += 2; } else { i = n; }
                    continue;
                }
                if c == '\n' { break; }
                if c == '[' { in_class = true; i++; continue; }
                if c == ']' { in_class = false; i++; continue; }
                if c == '/' && !in_class { i++; closed = true; break; }
                i++;
            }
            if closed {
                while i < n && ((data[i] >= 'a' && data[i] <= 'z') ||
                                (data[i] >= 'A' && data[i] <= 'Z')) { i++; }
                code = 3;
            } else {
                i = start + 1;
                code = 512 + '/';
            }
        } else if lua && b == '[' && i + 1 < n && data[i + 1] == '[' {
            i += 2;
            while i + 1 < n && !(data[i] == ']' && data[i + 1] == ']') { i++; }
            if i + 1 < n { i += 2; } else { i = n; }
            code = 3;
        } else if (python && py_pref) || b == '"' || b == '\'' || b == '`' {
            if py_pref { i = py_q; }
            let q = data[i];
            i++;
            if go && q == '`' {
                // Go raw string literals: no backslash escapes.
                while i < n && data[i] != '`' { i++; }
                if i < n { i++; }
            } else if shell && q == '\'' {
                // POSIX shell single quotes: no backslash escapes.
                while i < n && data[i] != '\'' { i++; }
                if i < n { i++; }
            } else if sql_like && (q == '\'' || q == '"') {
                // SQL quoted literals/identifiers escape a quote by doubling.
                while i < n {
                    if data[i] == q {
                        if i + 1 < n && data[i + 1] == q { i += 2; continue; }
                        i++;
                        break;
                    }
                    i++;
                }
            } else {
                while i < n {
                    let c = data[i];
                    if c == '\\' {
                        if i + 1 < n { i += 2; } else { i = n; }
                        continue;
                    }
                    i++;
                    if c == q { break; }
                }
            }
            if i > n { i = n; }
            code = 3;
        } else if shell && b == '<' && i + 1 < n && data[i + 1] == '<' &&
                  !(i + 2 < n && data[i + 2] == '<') {
            // Shell heredoc: consume the operator, delimiter, body and closing
            // delimiter line as one STR token so heredoc data is not tokenized
            // as shell commands.  Falls back to '<' punctuation if unclosed.
            var j = i + 2;
            if j < n && data[j] == '-' { j++; }
            while j < n && (data[j] == ' ' || data[j] == '\t') { j++; }
            var d0 = j;
            var d1 = j;
            if j < n && (data[j] == '\'' || data[j] == '"') {
                let dq = data[j];
                j++;
                d0 = j;
                while j < n && data[j] != dq && data[j] != '\n' { j++; }
                d1 = j;
                if j < n && data[j] == dq { j++; }
            } else {
                while j < n && !is_ws(data[j]) && data[j] != ';' { j++; }
                d1 = j;
            }
            if d1 > d0 {
                var nl = j;
                while nl < n && data[nl] != '\n' { nl++; }
                var p = nl + 1;
                var found = -1;
                while p <= n {
                    var le = p;
                    while le < n && data[le] != '\n' { le++; }
                    var ce = le;
                    if ce > p && data[ce - 1] == '\r' { ce--; }
                    if ce - p == d1 - d0 &&
                       byte_eq(data, p, ce - p, data, d0, d1 - d0) {
                        found = le;
                        break;
                    }
                    if le >= n { break; }
                    p = le + 1;
                }
                if found >= 0 {
                    i = found;
                    code = 3;
                } else {
                    i = start + 1;
                    code = 512 + '<';
                }
            } else {
                i = start + 1;
                code = 512 + '<';
            }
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
// index building and incremental updates
// ---------------------------------------------------------------------------

root struct Idx {
    relbuf: u8[>..] = [],
    dir_off: i64[>..] = [],
    dir_len: i64[>..] = [],
    dir_mtime: i64[>..] = [],
    dir_ctime: i64[>..] = [],
    file_dir: i32[>..] = [],
    file_name: u8[>..] = [],
    file_noff: i64[>..] = [],
    file_nlen: i64[>..] = [],
    file_tokens: i32[>..] = [],
    file_size: i64[>..] = [],
    file_mtime: i64[>..] = [],
    file_ctime: i64[>..] = [],
    file_lang: i32[>..] = [],
    file_fp_off: i64[>..] = [],
    file_fp_len: i32[>..] = [],
    fps_all: u64[>..] = [],
    file_bloom_ok: i32[>..] = [],
    blooms_all: u8[>..] = [],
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
    reused: i64,
    updated: i64,
    added: i64,
    removed: i64,
    renamed: i64,
    changed: bool,
}

root struct Scan {
    relbuf: u8[>..] = [],
    dir_off: i64[>..] = [],
    dir_len: i64[>..] = [],
    dir_mtime: i64[>..] = [],
    dir_ctime: i64[>..] = [],
    cf_dir: i32[>..] = [],
    cf_noff: i64[>..] = [],
    cf_nlen: i64[>..] = [],
    cf_name: u8[>..] = [],
    cf_size: i64[>..] = [],
    cf_mtime: i64[>..] = [],
    cf_ctime: i64[>..] = [],
    cf_lang: i32[>..] = [],
    cf_relbuf: u8[>..] = [],
    cf_reloff: i64[>..] = [],
    cf_rellen: i64[>..] = [],
    pathbuf: u8[>..] = [],
}

recursive fn walk_scan(sc: Scan&, full_off: i64, full_len: i64,
                       rel_off: i64, rel_len: i64, depth: i64) {
    let full = sc.pathbuf[full_off..full_off + full_len];
    let h = gs_dir_open(full);
    if h == 0 { return; }
    var sz: i64 = 0;
    var mt: i64 = 0;
    var ct: i64 = 0;
    var kind: i32 = 0;
    var err: i32 = 0;
    let rc = gs_lstat(full, sz, mt, ct, kind, err);
    let dir_id = sc.dir_mtime.len;
    sc.dir_mtime.push(if rc == 0 { mt } else { 0 });
    sc.dir_ctime.push(if rc == 0 { ct } else { 0 });
    sc.dir_off.push(rel_off);
    sc.dir_len.push(rel_len);

    var namebuf: u8[512] = [0; 512];
    loop {
        var dt: i32 = 0;
        let nlen = gs_dir_next(h, namebuf, dt);
        if nlen <= 0 { break; }
        let name = namebuf[..nlen];
        if name[0] == '.' { continue; }
        if !utf8_valid(name) { continue; }

        let cfull_off = sc.pathbuf.len;
        for k in 0..full_len { sc.pathbuf.push(sc.pathbuf[full_off + k]); }
        sc.pathbuf.push('/');
        for k in 0..nlen { sc.pathbuf.push(name[k]); }
        let cfull_len = sc.pathbuf.len - cfull_off;
        if cfull_len > 3900 { continue; }

        var is_dir = dt == 4;
        var is_reg = dt == 8;
        if dt == 0 {
            let cp = sc.pathbuf[cfull_off..cfull_off + cfull_len];
            var s2: i64 = 0;
            var m2: i64 = 0;
            var c2: i64 = 0;
            var k2: i32 = 0;
            var e2: i32 = 0;
            if gs_lstat(cp, s2, m2, c2, k2, e2) == 0 {
                if k2 == 1 { is_dir = true; }
                if k2 == 0 { is_reg = true; }
            }
        }

        if is_dir {
            let crel_off = sc.relbuf.len;
            for k in 0..rel_len { sc.relbuf.push(sc.relbuf[rel_off + k]); }
            if rel_len > 0 { sc.relbuf.push('/'); }
            for k in 0..nlen { sc.relbuf.push(name[k]); }
            let crel_len = sc.relbuf.len - crel_off;
            if depth < 64 && crel_len <= 3000 {
                walk_scan(sc, cfull_off, cfull_len, crel_off, crel_len, depth + 1);
            }
        } else if is_reg {
            let cp = sc.pathbuf[cfull_off..cfull_off + cfull_len];
            var fsz: i64 = 0;
            var fmt: i64 = 0;
            var fct: i64 = 0;
            var fk: i32 = 0;
            var fe: i32 = 0;
            if gs_lstat(cp, fsz, fmt, fct, fk, fe) != 0 || fk != 0 { continue; }
            if fsz <= 0 || fsz > MAX_FILE_BYTES { continue; }
            let ro = sc.cf_relbuf.len;
            if rel_len > 0 {
                for k in 0..rel_len { sc.cf_relbuf.push(sc.relbuf[rel_off + k]); }
                sc.cf_relbuf.push('/');
            }
            for k in 0..nlen { sc.cf_relbuf.push(name[k]); }
            let rl2 = sc.cf_relbuf.len - ro;
            let no = sc.cf_name.len;
            for k in 0..nlen { sc.cf_name.push(name[k]); }
            sc.cf_dir.push(dir_id as i32);
            sc.cf_noff.push(no);
            sc.cf_nlen.push(nlen as i64);
            sc.cf_size.push(fsz);
            sc.cf_mtime.push(fmt);
            sc.cf_ctime.push(fct);
            sc.cf_lang.push(detect_language(name));
            sc.cf_reloff.push(ro);
            sc.cf_rellen.push(rl2);
        }
    }
    gs_dir_close(h);
}

root struct Loaded {
    relbuf: u8[>..] = [],
    dir_off: i64[>..] = [],
    dir_len: i64[>..] = [],
    dir_mtime: i64[>..] = [],
    dir_ctime: i64[>..] = [],
    file_dir: i32[>..] = [],
    file_name: u8[>..] = [],
    file_noff: i64[>..] = [],
    file_nlen: i64[>..] = [],
    file_tokens: i32[>..] = [],
    file_size: i64[>..] = [],
    file_mtime: i64[>..] = [],
    file_ctime: i64[>..] = [],
    file_lang: i32[>..] = [],
    file_fp_off: i64[>..] = [],
    file_fp_len: i32[>..] = [],
    fps_all: u64[>..] = [],
    tkeys: u64[>..] = [],
    theads: i32[>..] = [],
    p_fid: i32[>..] = [],
    p_next: i32[>..] = [],
    cap: i64 = 0,
    n_files: i64 = 0,
    kept_keys: i64 = 0,
    postings: i64 = 0,
    index_bytes: i64 = 0,
}

fn dirs_same(old: Loaded&, st: Idx&) -> bool {
    if old.dir_mtime.len != st.dir_mtime.len { return false; }
    for i in 0..old.dir_mtime.len {
        if old.dir_mtime[i] != st.dir_mtime[i] { return false; }
        if old.dir_ctime[i] != st.dir_ctime[i] { return false; }
        let o1 = old.dir_off[i];
        let l1 = old.dir_len[i];
        let o2 = st.dir_off[i];
        let l2 = st.dir_len[i];
        if l1 != l2 { return false; }
        if old.relbuf[o1..o1 + l1] != st.relbuf[o2..o2 + l2] { return false; }
    }
    return true;
}

fn build_old_path_map(old: Loaded&, old_pathbuf: u8[>..]&,
                      old_by_path: dictionary<const u8[:], i64>&) {
    var offs: i64[>..] = [];
    var lens: i64[>..] = [];
    for i in 0..old.n_files {
        let d = old.file_dir[i] as i64;
        let ro = old.dir_off[d];
        let rl = old.dir_len[d];
        let no = old.file_noff[i];
        let nl = old.file_nlen[i];
        let off = old_pathbuf.len;
        if rl > 0 {
            old_pathbuf.append(old.relbuf[ro..ro + rl]);
            old_pathbuf.push('/');
        }
        old_pathbuf.append(old.file_name[no..no + nl]);
        offs.push(off);
        lens.push(old_pathbuf.len - off);
    }
    for i in 0..old.n_files {
        let o = offs[i];
        let l = lens[i];
        old_by_path.insert(old_pathbuf[o..o + l], i);
    }
}

fn delta_sidecar_path(cache_path: const u8[:]) -> u8[>..] {
    var p: u8[>..] = [];
    p.append(cache_path);
    p.append(".delta");
    return p;
}

fn delta_layout_same(old: Loaded&, st: Idx&) -> bool {
    if old.dir_mtime.len != st.dir_mtime.len { return false; }
    for i in 0..old.dir_mtime.len {
        if old.dir_off[i] != st.dir_off[i] { return false; }
        if old.dir_len[i] != st.dir_len[i] { return false; }
    }
    if old.relbuf.len != st.relbuf.len { return false; }
    for i in 0..old.relbuf.len {
        if old.relbuf[i] != st.relbuf[i] { return false; }
    }
    return true;
}

fn rebuild_loaded_postings(ld: Loaded&) {
    var df = dictionary<u64, i32> {};
    for fi in 0..ld.n_files {
        let off = ld.file_fp_off[fi];
        let flen = ld.file_fp_len[fi] as i64;
        var seen = dictionary<u64, bool> {};
        for k in 0..flen {
            let f = ld.fps_all[off + k];
            if !seen.contains(f) {
                seen.insert(f, true);
                df.update(f, 0) { it += 1; };
            }
        }
    }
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
    for fi in 0..ld.n_files {
        let off = ld.file_fp_off[fi];
        let flen = ld.file_fp_len[fi] as i64;
        var seen2 = dictionary<u64, bool> {};
        for k in 0..flen {
            let f = ld.fps_all[off + k];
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
    }
    ld.tkeys.resize(0);
    ld.theads.resize(0);
    for i in 0..cap {
        ld.tkeys.push(tkeys[i]);
        ld.theads.push(theads[i]);
    }
    ld.p_fid.resize(0);
    ld.p_next.resize(0);
    for i in 0..p_fid.len {
        ld.p_fid.push(p_fid[i]);
        ld.p_next.push(p_next[i]);
    }
    ld.cap = cap;
    ld.kept_keys = kept;
    ld.postings = p_fid.len as i64;
}

fn delta_scan_ops(raw: const u8[:], start: i64, finish: i64,
                  ndirs: i64) -> bool, i64 {
    var p = start;
    var nops: i64 = 0;
    while p < finish {
        if p + 1 > finish { return false, 0; }
        let kind = raw[p] as i32;
        p += 1;
        if kind != 1 && kind != 2 { return false, 0; }
        if p + 4 > finish { return false, 0; }
        let pl = rd_u32(raw, p) as i64;
        p += 4;
        if pl <= 0 || pl > 3000 || p + pl > finish { return false, 0; }
        let rel = raw[p..p + pl];
        if !valid_rel_path(rel) { return false, 0; }
        var slash: i64 = -1;
        for z in 0..pl { if rel[z] == '/' { slash = z; } }
        let nm = rel[slash + 1..pl];
        if !valid_file_name(nm) { return false, 0; }
        p += pl;
        if kind == 1 {
            if p + 40 > finish { return false, 0; }
            let d = rd_i32(raw, p);
            let tok = rd_i32(raw, p + 4);
            let lang = rd_i32(raw, p + 8);
            let sz = rd_i64(raw, p + 12);
            let fl = rd_u32(raw, p + 36) as i64;
            p += 40;
            if d < 0 || (d as i64) >= ndirs { return false, 0; }
            if lang < 0 || lang > LANG_MAX { return false, 0; }
            if tok < MIN_FILE_TOKENS || tok > MAX_FILE_TOKENS { return false, 0; }
            if sz <= 0 || sz > MAX_FILE_BYTES { return false, 0; }
            if tok < MIN_PARTIAL_TOKENS {
                if fl != 0 { return false, 0; }
            } else {
                if fl < 1 || fl > (tok as i64) - 13 { return false, 0; }
            }
            if p + fl * 8 > finish { return false, 0; }
            p += fl * 8;
        }
        nops += 1;
    }
    if p != finish { return false, 0; }
    return true, nops;
}

fn load_delta_into(cache_path: const u8[:], root: const u8[:],
                   base_hash: u64, ld: Loaded&) -> bool {
    let dp = delta_sidecar_path(cache_path);
    var raw: u8[>..] = [];
    if !read_file(dp, raw) { return false; }
    if raw.len < 32 { return false; }
    if raw[..8] != DELTA_MAGIC { return false; }
    let payload = raw.len - 8;
    if fnv64(raw[..payload]) != rd_u64(raw, payload) { return false; }
    var p: i64 = 8;
    let rl = rd_u32(raw, p) as i64;
    p += 4;
    if rl != root.len || p + rl > payload { return false; }
    if raw[p..p + rl] != root { return false; }
    p += rl;
    if p + 8 > payload { return false; }
    if rd_u64(raw, p) != base_hash { return false; }
    p += 8;
    if p + 4 > payload { return false; }
    let nd = rd_u32(raw, p) as i64;
    p += 4;
    if nd != ld.dir_mtime.len || nd > 5000000 { return false; }
    let dir_off = p;
    if p + nd * 16 > payload { return false; }
    let ops_start = p + nd * 16;
    let ok_scan, _nscan = delta_scan_ops(raw, ops_start, payload, nd);
    if !ok_scan { return false; }

    var pathbuf: u8[>..] = [];
    var path_off: i64[>..] = [];
    var path_len: i64[>..] = [];
    var op_kind: i32[>..] = [];
    var op_dir: i32[>..] = [];
    var op_tokens: i32[>..] = [];
    var op_lang: i32[>..] = [];
    var op_size: i64[>..] = [];
    var op_mtime: i64[>..] = [];
    var op_ctime: i64[>..] = [];
    var op_fp_off: i64[>..] = [];
    var op_fp_len: i32[>..] = [];
    var fps: u64[>..] = [];
    var q = ops_start;
    while q < payload {
        let kind = raw[q] as i32;
        q += 1;
        let pl = rd_u32(raw, q) as i64;
        q += 4;
        let po = pathbuf.len;
        pathbuf.append(raw[q..q + pl]);
        q += pl;
        path_off.push(po);
        path_len.push(pl);
        op_kind.push(kind);
        if kind == 2 {
            op_dir.push(-1);
            op_tokens.push(0);
            op_lang.push(0);
            op_size.push(0);
            op_mtime.push(0);
            op_ctime.push(0);
            op_fp_off.push(0);
            op_fp_len.push(0);
        } else {
            op_dir.push(rd_i32(raw, q));
            op_tokens.push(rd_i32(raw, q + 4));
            op_lang.push(rd_i32(raw, q + 8));
            op_size.push(rd_i64(raw, q + 12));
            op_mtime.push(rd_i64(raw, q + 20));
            op_ctime.push(rd_i64(raw, q + 28));
            let fl = rd_u32(raw, q + 36) as i64;
            q += 40;
            let fo = fps.len;
            for k in 0..fl {
                fps.push(rd_u64(raw, q + k * 8));
            }
            q += fl * 8;
            op_fp_off.push(fo);
            op_fp_len.push(fl as i32);
        }
    }

    var old_pathbuf: u8[>..] = [];
    var old_poff: i64[>..] = [];
    var old_plen: i64[>..] = [];
    var old_by_path = dictionary<const u8[:], i64> {};
    for i in 0..ld.n_files {
        let d = ld.file_dir[i] as i64;
        let ro = ld.dir_off[d];
        let rl0 = ld.dir_len[d];
        let no = ld.file_noff[i];
        let nl = ld.file_nlen[i];
        let off = old_pathbuf.len;
        if rl0 > 0 {
            old_pathbuf.append(ld.relbuf[ro..ro + rl0]);
            old_pathbuf.push('/');
        }
        old_pathbuf.append(ld.file_name[no..no + nl]);
        old_poff.push(off);
        old_plen.push(old_pathbuf.len - off);
    }
    for i in 0..ld.n_files {
        let o = old_poff[i];
        let l = old_plen[i];
        old_by_path.insert(old_pathbuf[o..o + l], i);
    }
    var final_op = dictionary<const u8[:], i64> {};
    for oi in 0..path_off.len {
        let o = path_off[oi];
        let l = path_len[oi];
        final_op.insert(pathbuf[o..o + l], oi);
    }

    var new_dir: i32[>..] = [];
    var new_noff: i64[>..] = [];
    var new_nlen: i64[>..] = [];
    var new_tokens: i32[>..] = [];
    var new_lang: i32[>..] = [];
    var new_size: i64[>..] = [];
    var new_mtime: i64[>..] = [];
    var new_ctime: i64[>..] = [];
    var new_fp_off: i64[>..] = [];
    var new_fp_len: i32[>..] = [];
    var new_name: u8[>..] = [];
    var new_fps: u64[>..] = [];

    for k in 0..ld.n_files {
        let oo = old_poff[k];
        let ol = old_plen[k];
        let oopt = final_op.get(old_pathbuf[oo..oo + ol]);
        var handled = false;
        if oopt {
            handled = true;
            let oi = oopt;
            if op_kind[oi] == 1 {
                let po = path_off[oi];
                let pl = path_len[oi];
                var slash: i64 = -1;
                for z in 0..pl { if pathbuf[po + z] == '/' { slash = z; } }
                let no = new_name.len;
                new_name.append(pathbuf[po + slash + 1..po + pl]);
                let nl2 = pl - slash - 1;
                new_dir.push(op_dir[oi]);
                new_noff.push(no);
                new_nlen.push(nl2);
                new_tokens.push(op_tokens[oi]);
                new_lang.push(op_lang[oi]);
                new_size.push(op_size[oi]);
                new_mtime.push(op_mtime[oi]);
                new_ctime.push(op_ctime[oi]);
                let fo = new_fps.len;
                new_fp_off.push(fo);
                let fl = op_fp_len[oi] as i64;
                new_fp_len.push(op_fp_len[oi]);
                let dfo = op_fp_off[oi];
                for z in 0..fl { new_fps.push(fps[dfo + z]); }
            }
        }
        if handled { continue; }
        let no = new_name.len;
        let on = ld.file_noff[k];
        let ol2 = ld.file_nlen[k];
        new_name.append(ld.file_name[on..on + ol2]);
        new_dir.push(ld.file_dir[k]);
        new_noff.push(no);
        new_nlen.push(ol2);
        new_tokens.push(ld.file_tokens[k]);
        new_lang.push(ld.file_lang[k]);
        new_size.push(ld.file_size[k]);
        new_mtime.push(ld.file_mtime[k]);
        new_ctime.push(ld.file_ctime[k]);
        let fo = new_fps.len;
        new_fp_off.push(fo);
        let ofl = ld.file_fp_len[k] as i64;
        new_fp_len.push(ld.file_fp_len[k]);
        let ofo = ld.file_fp_off[k];
        for z in 0..ofl { new_fps.push(ld.fps_all[ofo + z]); }
    }
    for oi in 0..path_off.len {
        let po = path_off[oi];
        let pl = path_len[oi];
        let key = pathbuf[po..po + pl];
        if old_by_path.get(key) { continue; }
        let fopt = final_op.get(key);
        if !fopt { continue; }
        if fopt != oi { continue; }
        if op_kind[oi] != 1 { continue; }
        var slash: i64 = -1;
        for z in 0..pl { if pathbuf[po + z] == '/' { slash = z; } }
        let no = new_name.len;
        new_name.append(pathbuf[po + slash + 1..po + pl]);
        let nl2 = pl - slash - 1;
        new_dir.push(op_dir[oi]);
        new_noff.push(no);
        new_nlen.push(nl2);
        new_tokens.push(op_tokens[oi]);
        new_lang.push(op_lang[oi]);
        new_size.push(op_size[oi]);
        new_mtime.push(op_mtime[oi]);
        new_ctime.push(op_ctime[oi]);
        let fo = new_fps.len;
        new_fp_off.push(fo);
        let fl = op_fp_len[oi] as i64;
        new_fp_len.push(op_fp_len[oi]);
        let dfo = op_fp_off[oi];
        for z in 0..fl { new_fps.push(fps[dfo + z]); }
    }

    ld.file_dir.resize(0);
    ld.file_noff.resize(0);
    ld.file_nlen.resize(0);
    ld.file_tokens.resize(0);
    ld.file_lang.resize(0);
    ld.file_size.resize(0);
    ld.file_mtime.resize(0);
    ld.file_ctime.resize(0);
    ld.file_fp_off.resize(0);
    ld.file_fp_len.resize(0);
    ld.file_name.resize(0);
    ld.fps_all.resize(0);
    for i in 0..new_dir.len {
        ld.file_dir.push(new_dir[i]);
        ld.file_noff.push(new_noff[i]);
        ld.file_nlen.push(new_nlen[i]);
        ld.file_tokens.push(new_tokens[i]);
        ld.file_lang.push(new_lang[i]);
        ld.file_size.push(new_size[i]);
        ld.file_mtime.push(new_mtime[i]);
        ld.file_ctime.push(new_ctime[i]);
        ld.file_fp_off.push(new_fp_off[i]);
        ld.file_fp_len.push(new_fp_len[i]);
    }
    for i in 0..new_name.len { ld.file_name.push(new_name[i]); }
    for i in 0..new_fps.len { ld.fps_all.push(new_fps[i]); }
    for i in 0..nd {
        ld.dir_mtime[i] = rd_i64(raw, dir_off + i * 16);
        ld.dir_ctime[i] = rd_i64(raw, dir_off + i * 16 + 8);
    }
    ld.n_files = new_dir.len;
    rebuild_loaded_postings(ld);
    return true;
}

fn delta_existing_ops(cache_path: const u8[:], root: const u8[:],
                      base_hash: u64, ndirs: i64,
                      ops_out: u8[>..]&) -> i64 {
    let dp = delta_sidecar_path(cache_path);
    var raw: u8[>..] = [];
    if !read_file(dp, raw) { return 0; }
    if raw.len < 32 { return 0; }
    if raw[..8] != DELTA_MAGIC { return 0; }
    let payload = raw.len - 8;
    if fnv64(raw[..payload]) != rd_u64(raw, payload) { return 0; }
    var p: i64 = 8;
    let rl = rd_u32(raw, p) as i64;
    p += 4;
    if rl != root.len || p + rl > payload { return 0; }
    if raw[p..p + rl] != root { return 0; }
    p += rl;
    if p + 8 > payload { return 0; }
    if rd_u64(raw, p) != base_hash { return 0; }
    p += 8;
    if p + 4 > payload { return 0; }
    let nd = rd_u32(raw, p) as i64;
    p += 4;
    if nd != ndirs || p + nd * 16 > payload { return 0; }
    let ops_start = p + nd * 16;
    let ok_scan, nops = delta_scan_ops(raw, ops_start, payload, nd);
    if !ok_scan { return 0; }
    if nops > 0 {
        ops_out.append(raw[ops_start..payload]);
    }
    return nops;
}

fn build_st_path_map(st: Idx&, pathbuf: u8[>..]&,
                     offs: i64[>..]&, lens: i64[>..]&) {
    for i in 0..st.file_dir.len {
        let d = st.file_dir[i] as i64;
        let ro = st.dir_off[d];
        let rl = st.dir_len[d];
        let no = st.file_noff[i];
        let nl = st.file_nlen[i];
        let off = pathbuf.len;
        if rl > 0 {
            pathbuf.append(st.relbuf[ro..ro + rl]);
            pathbuf.push('/');
        }
        pathbuf.append(st.file_name[no..no + nl]);
        offs.push(off);
        lens.push(pathbuf.len - off);
    }
}

fn delta_emit_upsert(ops: u8[>..]&, rel: const u8[:], st: Idx&, fi: i64) {
    ops.push(1);
    append_u32(ops, rel.len as u32);
    ops.append(rel);
    append_i32(ops, st.file_dir[fi]);
    append_i32(ops, st.file_tokens[fi]);
    append_i32(ops, st.file_lang[fi]);
    append_i64(ops, st.file_size[fi]);
    append_i64(ops, st.file_mtime[fi]);
    append_i64(ops, st.file_ctime[fi]);
    let fo = st.file_fp_off[fi];
    let fl = st.file_fp_len[fi] as i64;
    append_u32(ops, fl as u32);
    for k in 0..fl { append_u64(ops, st.fps_all[fo + k]); }
}

fn delta_emit_delete(ops: u8[>..]&, rel: const u8[:]) {
    ops.push(2);
    append_u32(ops, rel.len as u32);
    ops.append(rel);
}

fn delta_write_update(cache_path: const u8[:], root: const u8[:],
                      base_hash: u64, old: Loaded&, st: Idx&) -> bool {
    if !delta_layout_same(old, st) { return false; }
    let nd = old.dir_mtime.len;
    if nd != st.dir_mtime.len { return false; }
    var existing_ops: u8[>..] = [];
    let existing_n = delta_existing_ops(cache_path, root, base_hash, nd,
                                        existing_ops);

    var old_pathbuf: u8[>..] = [];
    var old_poff: i64[>..] = [];
    var old_plen: i64[>..] = [];
    var old_by_path = dictionary<const u8[:], i64> {};
    for i in 0..old.n_files {
        let d = old.file_dir[i] as i64;
        let ro = old.dir_off[d];
        let rl = old.dir_len[d];
        let no = old.file_noff[i];
        let nl = old.file_nlen[i];
        let off = old_pathbuf.len;
        if rl > 0 {
            old_pathbuf.append(old.relbuf[ro..ro + rl]);
            old_pathbuf.push('/');
        }
        old_pathbuf.append(old.file_name[no..no + nl]);
        old_poff.push(off);
        old_plen.push(old_pathbuf.len - off);
    }
    for i in 0..old.n_files {
        let o = old_poff[i];
        let l = old_plen[i];
        old_by_path.insert(old_pathbuf[o..o + l], i);
    }

    var st_pathbuf: u8[>..] = [];
    var st_poff: i64[>..] = [];
    var st_plen: i64[>..] = [];
    var st_by_path = dictionary<const u8[:], i64> {};
    for i in 0..st.file_dir.len {
        let d = st.file_dir[i] as i64;
        let ro = st.dir_off[d];
        let rl = st.dir_len[d];
        let no = st.file_noff[i];
        let nl = st.file_nlen[i];
        let off = st_pathbuf.len;
        if rl > 0 {
            st_pathbuf.append(st.relbuf[ro..ro + rl]);
            st_pathbuf.push('/');
        }
        st_pathbuf.append(st.file_name[no..no + nl]);
        st_poff.push(off);
        st_plen.push(st_pathbuf.len - off);
    }
    for i in 0..st.file_dir.len {
        let o = st_poff[i];
        let l = st_plen[i];
        st_by_path.insert(st_pathbuf[o..o + l], i);
    }

    var new_ops: u8[>..] = [];
    var new_n: i64 = 0;
    // Deletes and upserts of paths that existed in the old state.
    for i in 0..old.n_files {
        let oo = old_poff[i];
        let ol = old_plen[i];
        let key = old_pathbuf[oo..oo + ol];
        let nopt = st_by_path.get(key);
        if !nopt {
            delta_emit_delete(new_ops, key);
            new_n += 1;
            continue;
        }
        let j = nopt;
        var same = old.file_dir[i] == st.file_dir[j] &&
                   old.file_tokens[i] == st.file_tokens[j] &&
                   old.file_lang[i] == st.file_lang[j] &&
                   old.file_size[i] == st.file_size[j] &&
                   old.file_mtime[i] == st.file_mtime[j] &&
                   old.file_ctime[i] == st.file_ctime[j] &&
                   old.file_fp_len[i] == st.file_fp_len[j];
        if same {
            let ofl = old.file_fp_len[i] as i64;
            let ofo = old.file_fp_off[i];
            let sfo = st.file_fp_off[j];
            for k in 0..ofl {
                if old.fps_all[ofo + k] != st.fps_all[sfo + k] {
                    same = false;
                    break;
                }
            }
        }
        if !same {
            delta_emit_upsert(new_ops, key, st, j);
            new_n += 1;
        }
    }
    // New paths (and renames that land on a previously unseen path).
    for i in 0..st.file_dir.len {
        let so = st_poff[i];
        let sl = st_plen[i];
        let key = st_pathbuf[so..so + sl];
        if old_by_path.get(key) { continue; }
        delta_emit_upsert(new_ops, key, st, i);
        new_n += 1;
    }
    if existing_n + new_n > DELTA_MAX_OPS { return false; }
    if existing_ops.len + new_ops.len > DELTA_MAX_BYTES { return false; }

    var out: u8[>..] = [];
    out.append(DELTA_MAGIC);
    append_u32(out, root.len as u32);
    out.append(root);
    append_u64(out, base_hash);
    append_u32(out, nd as u32);
    for i in 0..nd {
        append_i64(out, st.dir_mtime[i]);
        append_i64(out, st.dir_ctime[i]);
    }
    out.append(existing_ops);
    out.append(new_ops);
    append_u64(out, fnv64(out));
    let dp = delta_sidecar_path(cache_path);
    return write_file_atomic(dp, out);
}

fn count_delta_tables(st: Idx&) -> i64, i64 {
    let nfiles = st.file_dir.len;
    var df = dictionary<u64, i32> {};
    for fi in 0..nfiles {
        let off = st.file_fp_off[fi];
        let flen = st.file_fp_len[fi] as i64;
        var seen = dictionary<u64, bool> {};
        for k in 0..flen {
            let f = st.fps_all[off + k];
            if !seen.contains(f) {
                seen.insert(f, true);
                df.update(f, 0) { it += 1; };
            }
        }
    }
    var kept: i64 = 0;
    df.each() { f, c => if c <= DF_CAP { kept++; } };
    var postings: i64 = 0;
    for fi in 0..nfiles {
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
            postings += 1;
        }
    }
    return kept, postings;
}

fn finalize_index(root: const u8[:], st: Idx&, cache_path: const u8[:],
                  reused: i64, updated: i64, added: i64, removed: i64,
                  renamed: i64, changed: bool) -> BuildSummary, bool {
    let ndirs = st.dir_mtime.len;
    let nfiles = st.file_dir.len;
    var tokens_total: i64 = 0;
    for t in st.file_tokens { tokens_total += t; }
    let stored_fps = st.fps_all.len;

    var df = dictionary<u64, i32> {};
    for fi in 0..nfiles {
        let off = st.file_fp_off[fi];
        let flen = st.file_fp_len[fi] as i64;
        var seen = dictionary<u64, bool> {};
        for k in 0..flen {
            let f = st.fps_all[off + k];
            if !seen.contains(f) {
                seen.insert(f, true);
                df.update(f, 0) { it += 1; };
            }
        }
    }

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
    for fi in 0..nfiles {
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
    }

    var out: u8[>..] = [];
    out.append(INDEX_MAGIC);
    append_u32(out, INDEX_VERSION as u32);
    append_u32(out, KGRAM as u32);
    append_u32(out, WINNOW as u32);
    append_u32(out, DF_CAP as u32);
    append_u32(out, root.len as u32);
    out.append(root);
    append_u32(out, ndirs as u32);
    for i in 0..ndirs {
        append_i64(out, st.dir_mtime[i]);
        append_i64(out, st.dir_ctime[i]);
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
        append_i32(out, st.file_lang[i]);
        append_i64(out, st.file_size[i]);
        append_i64(out, st.file_mtime[i]);
        append_i64(out, st.file_ctime[i]);
        append_u32(out, st.file_fp_off[i] as u32);
        append_u32(out, st.file_fp_len[i] as u32);
    }
    append_u32(out, st.file_name.len as u32);
    out.append(st.file_name);
    append_u32(out, st.fps_all.len as u32);
    for f in st.fps_all { append_u64(out, f); }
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
    // Best-effort advisory bloom sidecar, keyed by relative path + metadata.
    // Only publish it alongside a successfully written index so a failed
    // index write cannot leave a newer sidecar beside an older cache.
    if ok {
    var bcount: i64 = 0;
    for i in 0..nfiles {
        if st.file_bloom_ok[i] != 0 { bcount += 1; }
    }
    var bo: u8[>..] = [];
    bo.append(BLOOM_MAGIC);
    append_u32(bo, root.len as u32);
    bo.append(root);
    append_u32(bo, bcount as u32);
    for i in 0..nfiles {
        if st.file_bloom_ok[i] == 0 { continue; }
        let d = st.file_dir[i] as i64;
        let rl = st.dir_len[d];
        let ro = st.dir_off[d];
        let no = st.file_noff[i];
        let nl = st.file_nlen[i];
        var rel: u8[>..] = [];
        if rl > 0 {
            rel.append(st.relbuf[ro..ro + rl]);
            rel.push('/');
        }
        rel.append(st.file_name[no..no + nl]);
        append_u32(bo, rel.len as u32);
        bo.append(rel);
        append_i64(bo, st.file_size[i]);
        append_i64(bo, st.file_mtime[i]);
        append_i64(bo, st.file_ctime[i]);
        let bof = i * BLOOM_BYTES;
        bo.append(st.blooms_all[bof..bof + BLOOM_BYTES]);
    }
    append_u64(bo, fnv64(bo));
    let bp = bloom_sidecar_path(cache_path);
    write_file_atomic(bp, bo);
    let dp = delta_sidecar_path(cache_path);
    delete_file(dp);
    }
    let sum = BuildSummary {
        dirs: ndirs, files: nfiles, tokens: tokens_total, stored_fps: stored_fps,
        kept_keys: kept, postings: p_fid.len as i64, bytes: nbytes,
        reused: reused, updated: updated, added: added, removed: removed,
        renamed: renamed, changed: changed,
    };
    return sum, ok;
}

fn build_from_scan(root: const u8[:], kw: dictionary<const u8[:], u32>&,
                   old: Loaded&, have_old: bool, sc: Scan&,
                   cache_path: const u8[:], base_hash: u64,
                   delta_mode: bool) -> BuildSummary, bool {
    var syn = dictionary<u64, i32> {};
    var syn_alias = SynTable { .. };
    build_synonyms(syn, syn_alias);
    var st = Idx { .. };
    for i in 0..sc.dir_mtime.len {
        st.dir_mtime.push(sc.dir_mtime[i]);
        st.dir_ctime.push(sc.dir_ctime[i]);
        st.dir_off.push(sc.dir_off[i]);
        st.dir_len.push(sc.dir_len[i]);
    }
    st.relbuf.append(sc.relbuf);

    var old_pathbuf: u8[>..] = [];
    var old_by_path = dictionary<const u8[:], i64> {};
    if have_old {
        build_old_path_map(old, old_pathbuf, old_by_path);
    }

    let ncur = sc.cf_dir.len;
    var action: i32[>..] = [];
    var match_old: i64[>..] = [];
    for j in 0..ncur {
        action.push(0);
        match_old.push(-1);
    }
    var old_present: bool[>..] = [];
    var old_reused: bool[>..] = [];
    var old_renamed: bool[>..] = [];
    var old_updated: bool[>..] = [];
    for k in 0..old.n_files {
        old_present.push(false);
        old_reused.push(false);
        old_renamed.push(false);
        old_updated.push(false);
    }

    // Pass 1: match current paths to old records.
    for j in 0..ncur {
        if !have_old { continue; }
        let ro = sc.cf_reloff[j];
        let rl = sc.cf_rellen[j];
        let key = sc.cf_relbuf[ro..ro + rl];
        let ov = old_by_path.get(key);
        if !ov { continue; }
        let fid = ov;
        old_present[fid] = true;
        let meta_same = sc.cf_size[j] == old.file_size[fid] &&
                        sc.cf_mtime[j] == old.file_mtime[fid] &&
                        sc.cf_ctime[j] == old.file_ctime[fid];
        // For unknown extensions the old language may have come from a
        // shebang; only adopt it when the file metadata is unchanged.  A
        // changed unknown-extension file must re-detect its shebang below.
        if meta_same && sc.cf_lang[j] == LANG_UNKNOWN &&
           old.file_lang[fid] != LANG_UNKNOWN {
            sc.cf_lang[j] = old.file_lang[fid];
        }
        if meta_same && sc.cf_lang[j] == old.file_lang[fid] {
            action[j] = 1;
            match_old[j] = fid;
            old_reused[fid] = true;
        } else {
            action[j] = 2;
            match_old[j] = fid;
        }
    }

    // Pass 2: pair new paths with vanished old records having the same
    // size/mtime/language (rename heuristic); reuse their fingerprints.
    if have_old {
        for j in 0..ncur {
            if action[j] != 0 { continue; }
            var found: i64 = -1;
            for k in 0..old.n_files {
                if old_present[k] || old_reused[k] || old_renamed[k] { continue; }
                var lang_ok = old.file_lang[k] == sc.cf_lang[j];
                if sc.cf_lang[j] == LANG_UNKNOWN && old.file_lang[k] != LANG_UNKNOWN {
                    lang_ok = true;
                }
                if old.file_size[k] == sc.cf_size[j] &&
                   old.file_mtime[k] == sc.cf_mtime[j] && lang_ok {
                    found = k;
                    break;
                }
            }
            if found >= 0 {
                old_renamed[found] = true;
                action[j] = 3;
                match_old[j] = found;
                if sc.cf_lang[j] == LANG_UNKNOWN {
                    sc.cf_lang[j] = old.file_lang[found];
                }
            }
        }
    }

    var reused_n: i64 = 0;
    var renamed_n: i64 = 0;
    var updated_n: i64 = 0;
    var added_n: i64 = 0;

    var old_bc = BloomCache { .. };
    load_bloom_cache(cache_path, root, old_bc);
    var old_bc_map = dictionary<const u8[:], i64> {};
    bloom_map_build(old_bc, root, old_bc_map);

    // No-op fast path: if every indexed file and every directory is reused
    // unchanged and the advisory bloom sidecar is intact for exactly those
    // files, the on-disk GPIDX003 cache and sidecar are already current.
    // Skip rebuilding DF/postings tables and skip both atomic rewrites.
    var all_reused = have_old && ncur == old.n_files && dirs_same(old, st);
    if all_reused {
        for j in 0..ncur {
            if action[j] != 1 { all_reused = false; break; }
        }
    }
    if all_reused && old_bc.ok && old_bc.path_off.len == ncur {
        var sidecar_ready = true;
        for j in 0..ncur {
            if !sidecar_ready { break; }
            let fid = match_old[j];
            var rpath: u8[>..] = [];
            rpath.append(root);
            rpath.push('/');
            let ro = sc.cf_reloff[j];
            let rl = sc.cf_rellen[j];
            rpath.append(sc.cf_relbuf[ro..ro + rl]);
            let b_opt = old_bc_map.get(rpath);
            if !b_opt { sidecar_ready = false; break; }
            let bi = b_opt;
            if old_bc.b_size[bi] != old.file_size[fid] ||
               old_bc.b_mtime[bi] != old.file_mtime[fid] ||
               old_bc.b_ctime[bi] != old.file_ctime[fid] {
                sidecar_ready = false;
                break;
            }
        }
        if sidecar_ready {
            var tokens_total: i64 = 0;
            for t in old.file_tokens { tokens_total += t; }
            let sum = BuildSummary {
                dirs: st.dir_mtime.len, files: ncur, tokens: tokens_total,
                stored_fps: old.fps_all.len, kept_keys: old.kept_keys,
                postings: old.postings, bytes: old.index_bytes,
                reused: ncur, updated: 0, added: 0, removed: 0,
                renamed: 0, changed: false,
            };
            return sum, true;
        }
    }

    // Pass 3: reuse fingerprinted records or tokenize changed/new files.
    for j in 0..ncur {
        let act = action[j];
        let no0 = sc.cf_noff[j];
        let nl0 = sc.cf_nlen[j];
        if act == 1 || act == 3 {
            let fid = match_old[j];
            let noff = st.file_name.len;
            st.file_name.append(sc.cf_name[no0..no0 + nl0]);
            st.file_dir.push(sc.cf_dir[j]);
            st.file_noff.push(noff);
            st.file_nlen.push(nl0);
            st.file_tokens.push(old.file_tokens[fid]);
            st.file_lang.push(sc.cf_lang[j]);
            st.file_size.push(sc.cf_size[j]);
            st.file_mtime.push(sc.cf_mtime[j]);
            st.file_ctime.push(sc.cf_ctime[j]);
            st.file_fp_off.push(st.fps_all.len);
            let fo = old.file_fp_off[fid];
            let fl = old.file_fp_len[fid];
            st.file_fp_len.push(fl);
            for k in 0..fl { st.fps_all.push(old.fps_all[fo + k]); }
            var bloombuf: u8[1024] = [0; 1024];
            var bloom_ok: i32 = 0;
            var rpath: u8[>..] = [];
            rpath.append(root);
            rpath.push('/');
            let rbo2 = sc.cf_reloff[j];
            let rbl2 = sc.cf_rellen[j];
            rpath.append(sc.cf_relbuf[rbo2..rbo2 + rbl2]);
            if act == 1 && old_bc.ok {
                let b_opt = old_bc_map.get(rpath);
                if b_opt {
                    let bi = b_opt;
                    if old_bc.b_size[bi] == old.file_size[fid] &&
                       old_bc.b_mtime[bi] == old.file_mtime[fid] &&
                       old_bc.b_ctime[bi] == old.file_ctime[fid] {
                        let boff = old_bc.b_off[bi];
                        for q in 0..BLOOM_BYTES {
                            bloombuf[q] = old_bc.raw[boff + q];
                        }
                        bloom_ok = 1;
                    }
                }
            }
            // One-time migration: an older cache without a matching sidecar
            // still reuses its fingerprints, but the advisory bloom must be
            // rebuilt from the live file so later queries can use it.  The
            // file metadata was already verified unchanged above.
            if bloom_ok == 0 {
                var rtext: u8[>..] = [];
                if read_file(rpath, rtext) && rtext.len > 0 &&
                   rtext.len <= MAX_FILE_BYTES && !binary_like(rtext) {
                    let rlang = sc.cf_lang[j];
                    var rnorm: u32[>..] = [];
                    var rroff: i32[>..] = [];
                    var rrlen: i32[>..] = [];
                    let rnt = tokenize(rtext, rlang, kw, rnorm, rroff, rrlen,
                                       MAX_FILE_TOKENS);
                    if rnt >= 0 && rnorm.len > 0 {
                        var rb: u8[1024] = [0; 1024];
                        bloom_build_file(rtext, rnorm, rroff, rrlen, syn, rb);
                        for q in 0..BLOOM_BYTES { bloombuf[q] = rb[q]; }
                        bloom_ok = 1;
                    }
                }
            }
            st.file_bloom_ok.push(bloom_ok);
            for q in 0..BLOOM_BYTES { st.blooms_all.push(bloombuf[q]); }
            if act == 1 { reused_n += 1; } else { renamed_n += 1; }
            continue;
        }

        var path: u8[>..] = [];
        path.append(root);
        path.push('/');
        let ro = sc.cf_reloff[j];
        let rl = sc.cf_rellen[j];
        path.append(sc.cf_relbuf[ro..ro + rl]);
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        var lang = sc.cf_lang[j];
        if lang == LANG_UNKNOWN { lang = detect_shebang_language(text); }
        var norm: u32[>..] = [];
        var roff: i32[>..] = [];
        var rlen: i32[>..] = [];
        let nt = tokenize(text, lang, kw, norm, roff, rlen, MAX_FILE_TOKENS);
        if nt < 0 || nt < MIN_FILE_TOKENS { continue; }
        var fps: u64[>..] = [];
        fingerprints(norm, fps);
        let noff = st.file_name.len;
        st.file_name.append(sc.cf_name[no0..no0 + nl0]);
        st.file_dir.push(sc.cf_dir[j]);
        st.file_noff.push(noff);
        st.file_nlen.push(nl0);
        st.file_tokens.push(nt as i32);
        st.file_lang.push(lang);
        st.file_size.push(sc.cf_size[j]);
        st.file_mtime.push(sc.cf_mtime[j]);
        st.file_ctime.push(sc.cf_ctime[j]);
        st.file_fp_off.push(st.fps_all.len);
        st.file_fp_len.push(fps.len as i32);
        for f in fps { st.fps_all.push(f); }
        var bloombuf: u8[1024] = [0; 1024];
        bloom_build_file(text, norm, roff, rlen, syn, bloombuf);
        st.file_bloom_ok.push(1);
        for q in 0..BLOOM_BYTES { st.blooms_all.push(bloombuf[q]); }
        if act == 2 {
            updated_n += 1;
            if match_old[j] >= 0 { old_updated[match_old[j]] = true; }
        } else {
            added_n += 1;
        }
    }

    var removed_n: i64 = 0;
    for k in 0..old.n_files {
        if !old_reused[k] && !old_renamed[k] && !old_updated[k] {
            removed_n += 1;
        }
    }

    var changed = true;
    if have_old {
        changed = updated_n + added_n + removed_n + renamed_n > 0 || !dirs_same(old, st);
    }
    if delta_mode && have_old && base_hash != 0 &&
       delta_layout_same(old, st) {
        if delta_write_update(cache_path, root, base_hash, old, st) {
            var tokens_total: i64 = 0;
            for t in st.file_tokens { tokens_total += t; }
            let dkept, dpost = count_delta_tables(st);
            let sum = BuildSummary {
                dirs: st.dir_mtime.len, files: st.file_dir.len,
                tokens: tokens_total, stored_fps: st.fps_all.len,
                kept_keys: dkept, postings: dpost, bytes: old.index_bytes,
                reused: reused_n, updated: updated_n, added: added_n,
                removed: removed_n, renamed: renamed_n, changed: changed,
            };
            return sum, true;
        }
    }
    return finalize_index(root, st, cache_path, reused_n, updated_n, added_n,
                          removed_n, renamed_n, changed);
}

fn build_full(root: const u8[:], kw: dictionary<const u8[:], u32>&,
              cache_path: const u8[:]) -> BuildSummary, bool {
    var sc = Scan { .. };
    sc.pathbuf.append(root);
    walk_scan(sc, 0, root.len, 0, 0, 0);
    var empty = Loaded { .. };
    return build_from_scan(root, kw, empty, false, sc, cache_path, 0, false);
}

fn update_incremental(root: const u8[:], kw: dictionary<const u8[:], u32>&,
                      old: Loaded&, cache_path: const u8[:], base_hash: u64,
                      delta_mode: bool) -> BuildSummary, bool {
    var sc = Scan { .. };
    sc.pathbuf.append(root);
    walk_scan(sc, 0, root.len, 0, 0, 0);
    return build_from_scan(root, kw, old, true, sc, cache_path, base_hash,
                           delta_mode);
}

// ---------------------------------------------------------------------------
// index loading and validation
// ---------------------------------------------------------------------------

fn valid_rel_path(rel: const u8[:]) -> bool {
    if rel.len == 0 { return true; }
    if rel.len > 3000 { return false; }
    if !utf8_valid(rel) { return false; }
    if rel[0] == '/' { return false; }
    var comp_start = 0;
    var i = 0;
    while i <= rel.len {
        if i == rel.len || rel[i] == '/' {
            let clen = i - comp_start;
            if clen == 0 { return false; }
            let comp = rel[comp_start..i];
            if comp.len == 1 && comp[0] == '.' { return false; }
            if comp.len == 2 && comp[0] == '.' && comp[1] == '.' { return false; }
            comp_start = i + 1;
        } else if rel[i] == 0 {
            return false;
        }
        i++;
    }
    return true;
}

fn valid_file_name(nm: const u8[:]) -> bool {
    if nm.len == 0 || nm.len > 512 { return false; }
    if !utf8_valid(nm) { return false; }
    for i in 0..nm.len {
        if nm[i] == 0 || nm[i] == '/' { return false; }
    }
    if nm.len == 1 && nm[0] == '.' { return false; }
    if nm.len == 2 && nm[0] == '.' && nm[1] == '.' { return false; }
    return true;
}

fn rel_file_hash(rel: const u8[:], nm: const u8[:]) -> u64 {
    var h: u64 = 0xCBF29CE484222325;
    for i in 0..rel.len {
        h = (h ^ (rel[i] as u64)) * 0x100000001B3;
    }
    h = (h ^ 0x2F) * 0x100000001B3;
    for i in 0..nm.len {
        h = (h ^ (nm[i] as u64)) * 0x100000001B3;
    }
    return mix64(h);
}

fn parse_index(data: const u8[:], root: const u8[:], ld: Loaded&) -> bool {
    if data.len < 44 { return false; }
    if data[..8] != INDEX_MAGIC { return false; }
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
    if rlen < 0 || p + rlen > data.len || rlen != root.len { return false; }
    if data[p..p + rlen] != root { return false; }
    p += rlen;
    if p + 4 > data.len { return false; }
    let ndirs = rd_u32(data, p) as i64;
    p += 4;
    if ndirs < 1 || ndirs > 5000000 { return false; }
    if p + ndirs * 24 > data.len { return false; }
    for i in 0..ndirs {
        ld.dir_mtime.push(rd_i64(data, p));
        ld.dir_ctime.push(rd_i64(data, p + 8));
        ld.dir_off.push(rd_u32(data, p + 16) as i64);
        ld.dir_len.push(rd_u32(data, p + 20) as i64);
        p += 24;
    }
    if p + 4 > data.len { return false; }
    let rel_len = rd_u32(data, p) as i64;
    p += 4;
    if rel_len < 0 || p + rel_len > data.len { return false; }
    ld.relbuf.append(data[p..p + rel_len]);
    p += rel_len;
    var dir_seen = dictionary<const u8[:], bool> {};
    var root_dirs: i64 = 0;
    for i in 0..ndirs {
        let o = ld.dir_off[i];
        let l = ld.dir_len[i];
        if o < 0 || l < 0 || o + l > rel_len { return false; }
        let rel = ld.relbuf[o..o + l];
        if !valid_rel_path(rel) { return false; }
        if dir_seen.contains(rel) { return false; }
        dir_seen.insert(rel, true);
        if l == 0 { root_dirs += 1; }
    }
    if root_dirs != 1 || ld.dir_len[0] != 0 { return false; }
    if p + 4 > data.len { return false; }
    let nfiles = rd_u32(data, p) as i64;
    p += 4;
    if nfiles < 0 || nfiles > 5000000 { return false; }
    if p + nfiles * 52 > data.len { return false; }
    for i in 0..nfiles {
        ld.file_dir.push(rd_i32(data, p));
        ld.file_noff.push(rd_u32(data, p + 4) as i64);
        ld.file_nlen.push(rd_u32(data, p + 8) as i64);
        ld.file_tokens.push(rd_i32(data, p + 12));
        ld.file_lang.push(rd_i32(data, p + 16));
        ld.file_size.push(rd_i64(data, p + 20));
        ld.file_mtime.push(rd_i64(data, p + 28));
        ld.file_ctime.push(rd_i64(data, p + 36));
        ld.file_fp_off.push(rd_u32(data, p + 44) as i64);
        ld.file_fp_len.push(rd_u32(data, p + 48) as i32);
        p += 52;
    }
    if p + 4 > data.len { return false; }
    let fnlen = rd_u32(data, p) as i64;
    p += 4;
    if fnlen < 0 || p + fnlen > data.len { return false; }
    ld.file_name.append(data[p..p + fnlen]);
    p += fnlen;
    if p + 4 > data.len { return false; }
    let nfps = rd_u32(data, p) as i64;
    p += 4;
    if nfps < 0 || nfps > 100000000 || p + nfps * 8 > data.len { return false; }
    for i in 0..nfps {
        ld.fps_all.push(rd_u64(data, p));
        p += 8;
    }
    var file_seen = dictionary<u64, bool> {};
    for i in 0..nfiles {
        let d = ld.file_dir[i] as i64;
        let o = ld.file_noff[i];
        let l = ld.file_nlen[i];
        if d < 0 || d >= ndirs || o < 0 || l <= 0 || o + l > fnlen { return false; }
        let nm = ld.file_name[o..o + l];
        if !valid_file_name(nm) { return false; }
        let lang = ld.file_lang[i];
        if lang < 0 || lang > LANG_MAX { return false; }
        let tok = ld.file_tokens[i];
        if tok < MIN_FILE_TOKENS || tok > MAX_FILE_TOKENS { return false; }
        let sz = ld.file_size[i];
        if sz <= 0 || sz > MAX_FILE_BYTES { return false; }
        let fo = ld.file_fp_off[i];
        let fl = ld.file_fp_len[i];
        if fo < 0 || fl < 0 || fo + fl > nfps { return false; }
        if tok < MIN_PARTIAL_TOKENS {
            if fl != 0 { return false; }
        } else {
            if fl < 1 || fl > tok - 13 { return false; }
        }
        let dro = ld.dir_off[d];
        let drl = ld.dir_len[d];
        let fh = rel_file_hash(ld.relbuf[dro..dro + drl], nm);
        if file_seen.contains(fh) { return false; }
        file_seen.insert(fh, true);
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
    var seen_keys = dictionary<u64, bool> {};
    for i in 0..cap {
        let hd = ld.theads[i];
        if hd == -2 {
            if ld.tkeys[i] != 0 { return false; }
            continue;
        }
        if hd < 0 || (hd as i64) >= npost { return false; }
        let k = ld.tkeys[i];
        if seen_keys.contains(k) { return false; }
        seen_keys.insert(k, true);
    }
    // Every posting must belong to exactly one acyclic hash chain.  This
    // also rejects cross-linked chains, orphaned postings, and 2+ node cycles
    // that would otherwise loop forever during query traversal.
    var visited: bool[>..] = [];
    for i in 0..npost { visited.push(false); }
    var total_visited: i64 = 0;
    for i in 0..cap {
        let hd = ld.theads[i] as i64;
        if hd < 0 { continue; }
        var cur = hd;
        while cur >= 0 {
            if cur >= npost { return false; }
            if visited[cur] { return false; }
            visited[cur] = true;
            total_visited += 1;
            cur = ld.p_next[cur] as i64;
        }
    }
    if total_visited != npost { return false; }
    var kept_cnt: i64 = 0;
    for i in 0..cap {
        if ld.theads[i] != -2 { kept_cnt += 1; }
    }
    ld.cap = cap;
    ld.n_files = nfiles;
    ld.kept_keys = kept_cnt;
    ld.postings = npost;
    ld.index_bytes = data.len;
    return true;
}

root struct Val {
    pathbuf: u8[>..] = [],
    relbuf: u8[>..] = [],
    seen: i64 = 0,
    ok: bool = true,
}

recursive fn walk_validate(v: Val&, exp: dictionary<const u8[:], i64>&,
                           ld: Loaded&,
                           full_off: i64, full_len: i64,
                           rel_off: i64, rel_len: i64, depth: i64) {
    if !v.ok { return; }
    let full = v.pathbuf[full_off..full_off + full_len];
    let h = gs_dir_open(full);
    if h == 0 { return; }
    var sz: i64 = 0;
    var mt: i64 = 0;
    var ct: i64 = 0;
    var kind: i32 = 0;
    var err: i32 = 0;
    if gs_lstat(full, sz, mt, ct, kind, err) != 0 {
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
    let di = ev as i64;
    if di < 0 || di >= ld.dir_mtime.len || ld.dir_mtime[di] != mt ||
       ld.dir_ctime[di] != ct {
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
        if dt == 0 { is_dir = true; }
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
            var c2: i64 = 0;
            var k2: i32 = 0;
            var e2: i32 = 0;
            if gs_lstat(cp, s2, m2, c2, k2, e2) != 0 || k2 != 1 { continue; }
        }
        let crel_off = v.relbuf.len;
        for k in 0..rel_len { v.relbuf.push(v.relbuf[rel_off + k]); }
        if rel_len > 0 { v.relbuf.push('/'); }
        for k in 0..nlen { v.relbuf.push(name[k]); }
        let crel_len = v.relbuf.len - crel_off;
        if depth < 64 && crel_len <= 3000 && cfull_len <= 3900 {
            walk_validate(v, exp, ld, cfull_off, cfull_len, crel_off, crel_len, depth + 1);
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
        exp.insert(ld.relbuf[o..o + l], i);
    }
    var v = Val { .. };
    v.pathbuf.append(root);
    walk_validate(v, exp, ld, 0, root.len, 0, 0, 0);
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

// ---------------------------------------------------------------------------
// grammar-free block boundaries (braces, Python indentation, Ruby/Shell
// keyword blocks).  These are heuristic spans over tokens, not an AST.
// ---------------------------------------------------------------------------

let BLOCK_NONE = 0;
let BLOCK_BRACE = 1;
let BLOCK_INDENT = 2;
let BLOCK_KEYWORD = 3;

struct BlockSpan {
    kind: i32,
    start: i32,
    end: i32,
}

root struct Blocks {
    spans: BlockSpan[>..] = [],
}

fn tok_raw_eq(text: const u8[:], roff: i32, rlen: i32,
              lit: const u8[:]) -> bool {
    let l = rlen as i64;
    if l != lit.len { return false; }
    let o = roff as i64;
    for k in 0..l {
        if text[o + k] != lit[k] { return false; }
    }
    return true;
}

fn block_raw_in(text: const u8[:], roff: i32, rlen: i32,
                a: const u8[:], b: const u8[:], c: const u8[:],
                d: const u8[:]) -> bool {
    if tok_raw_eq(text, roff, rlen, a) { return true; }
    if b.len > 0 && tok_raw_eq(text, roff, rlen, b) { return true; }
    if c.len > 0 && tok_raw_eq(text, roff, rlen, c) { return true; }
    if d.len > 0 && tok_raw_eq(text, roff, rlen, d) { return true; }
    return false;
}

fn token_lines(data: const u8[:], roff: const i32[:],
               lines: i32[>..]&, inds: i32[>..]&) {
    var line: i64 = 1;
    var pos: i64 = 0;
    var last_nl: i64 = -1;
    for ti in 0..roff.len {
        let off = roff[ti] as i64;
        while pos < off && pos < data.len {
            if data[pos] == '\n' {
                line++;
                last_nl = pos;
            }
            pos++;
        }
        var ind: i64 = 0;
        var p = last_nl + 1;
        while p < data.len {
            let b = data[p];
            if b == ' ' { ind++; p++; }
            else if b == '\t' { ind += 4; p++; }
            else if b == '\r' { p++; }
            else { break; }
        }
        lines.push(line as i32);
        inds.push(ind as i32);
    }
}

fn tok_is_line_first(data: const u8[:], roff: const i32[:],
                     rlen: const i32[:], i: i64) -> bool {
    if i <= 0 { return true; }
    var p = (roff[i - 1] as i64) + (rlen[i - 1] as i64);
    let e = roff[i] as i64;
    while p < e {
        if data[p] == '\n' { return true; }
        p++;
    }
    return false;
}

fn line_first_tok(lines: const i32[:], i: i64) -> i64 {
    var k = i;
    while k > 0 && lines[k - 1] == lines[i] { k--; }
    return k;
}

fn build_ruby_blocks(text: const u8[:], roff: const i32[:],
                     rlen: const i32[:], lines: const i32[:],
                     blocks: Blocks&) {
    var st_start: i64[>..] = [];
    var st_n = 0;
    for i in 0..roff.len {
        let first = tok_is_line_first(text, roff, rlen, i);
        if tok_raw_eq(text, roff[i], rlen[i], "end") {
            if st_n > 0 {
                st_n--;
                let s = st_start[st_n];
                blocks.spans.push(BlockSpan {
                    kind: BLOCK_KEYWORD, start: s as i32, end: (i + 1) as i32,
                });
            }
            continue;
        }
        var opens = false;
        if tok_raw_eq(text, roff[i], rlen[i], "def") ||
           tok_raw_eq(text, roff[i], rlen[i], "class") ||
           tok_raw_eq(text, roff[i], rlen[i], "module") ||
           tok_raw_eq(text, roff[i], rlen[i], "begin") ||
           tok_raw_eq(text, roff[i], rlen[i], "case") {
            opens = true;
        } else if tok_raw_eq(text, roff[i], rlen[i], "if") ||
                  tok_raw_eq(text, roff[i], rlen[i], "unless") ||
                  tok_raw_eq(text, roff[i], rlen[i], "while") ||
                  tok_raw_eq(text, roff[i], rlen[i], "until") ||
                  tok_raw_eq(text, roff[i], rlen[i], "for") {
            opens = first;
        } else if tok_raw_eq(text, roff[i], rlen[i], "do") {
            let lf = line_first_tok(lines, i);
            let lf_for = tok_raw_eq(text, roff[lf], rlen[lf], "for") ||
                         tok_raw_eq(text, roff[lf], rlen[lf], "while") ||
                         tok_raw_eq(text, roff[lf], rlen[lf], "until");
            opens = !lf_for;
        }
        if opens {
            if st_n < st_start.len { st_start[st_n] = i; }
            else { st_start.push(i); }
            st_n++;
        }
    }
}

fn build_shell_blocks(text: const u8[:], roff: const i32[:],
                      rlen: const i32[:], blocks: Blocks&) {
    var st_start: i64[>..] = [];
    var st_close: i32[>..] = [];
    var st_n = 0;
    for i in 0..roff.len {
        let off = roff[i];
        let len = rlen[i];
        if st_n > 0 {
            let want = st_close[st_n - 1];
            var hit = false;
            if want == 1 && tok_raw_eq(text, off, len, "fi") { hit = true; }
            if want == 2 && tok_raw_eq(text, off, len, "done") { hit = true; }
            if want == 3 && tok_raw_eq(text, off, len, "esac") { hit = true; }
            if hit {
                st_n--;
                let s = st_start[st_n];
                blocks.spans.push(BlockSpan {
                    kind: BLOCK_KEYWORD, start: s as i32, end: (i + 1) as i32,
                });
                continue;
            }
        }
        var close: i32 = 0;
        if tok_raw_eq(text, off, len, "if") { close = 1; }
        else if tok_raw_eq(text, off, len, "for") ||
                tok_raw_eq(text, off, len, "while") ||
                tok_raw_eq(text, off, len, "until") { close = 2; }
        else if tok_raw_eq(text, off, len, "case") { close = 3; }
        if close > 0 {
            if st_n < st_start.len {
                st_start[st_n] = i;
                st_close[st_n] = close;
            } else {
                st_start.push(i);
                st_close.push(close);
            }
            st_n++;
        }
    }
}

fn build_blocks(text: const u8[:], lang: i32, norm: const u32[:],
                roff: const i32[:], rlen: const i32[:], blocks: Blocks&) {
    if norm.len == 0 { return; }
    if lang == LANG_PYTHON {
        var lines: i32[>..] = [];
        var inds: i32[>..] = [];
        token_lines(text, roff, lines, inds);
        var st_ind: i64[>..] = [];
        var st_start: i64[>..] = [];
        var st_n = 0;
        var li = 0;
        while li < norm.len {
            var le = li + 1;
            while le < norm.len && lines[le] == lines[li] { le++; }
            let ind = inds[li] as i64;
            while st_n > 0 && ind <= st_ind[st_n - 1] {
                st_n--;
                let s = st_start[st_n];
                blocks.spans.push(BlockSpan {
                    kind: BLOCK_INDENT, start: s as i32, end: li as i32,
                });
            }
            if norm[le - 1] == 512 + ':' {
                if st_n < st_ind.len {
                    st_ind[st_n] = ind;
                    st_start[st_n] = li;
                } else {
                    st_ind.push(ind);
                    st_start.push(li);
                }
                st_n++;
            }
            li = le;
        }
        while st_n > 0 {
            st_n--;
            let s = st_start[st_n];
            blocks.spans.push(BlockSpan {
                kind: BLOCK_INDENT, start: s as i32, end: norm.len as i32,
            });
        }
        return;
    }
    if lang == LANG_RUBY {
        var lines: i32[>..] = [];
        var inds: i32[>..] = [];
        token_lines(text, roff, lines, inds);
        build_ruby_blocks(text, roff, rlen, lines, blocks);
        return;
    }
    if lang == LANG_SHELL {
        build_shell_blocks(text, roff, rlen, blocks);
    }
    if lang == LANG_YAML || lang == LANG_TOML { return; }
    // Brace blocks for C-like languages, Go, Rust and unknown fallback.
    var st_open: i64[>..] = [];
    var st_n = 0;
    for i in 0..norm.len {
        let code = norm[i];
        if code == 512 + '{' {
            if st_n < st_open.len { st_open[st_n] = i; }
            else { st_open.push(i); }
            st_n++;
        } else if code == 512 + '}' && st_n > 0 {
            st_n--;
            let open = st_open[st_n];
            var hs = open;
            while hs > 0 {
                let prev = norm[hs - 1];
                if prev == 512 + ';' || prev == 512 + '}' || prev == 512 + '{' {
                    break;
                }
                hs--;
            }
            blocks.spans.push(BlockSpan {
                kind: BLOCK_BRACE, start: hs as i32, end: (i + 1) as i32,
            });
        }
    }
}

fn find_enclosing_block(blocks: const Blocks&, ts: i64, te: i64) -> i64 {
    var best: i64 = -1;
    var best_len: i64 = 0;
    for bi in 0..blocks.spans.len {
        let b = blocks.spans[bi];
        let bs = b.start as i64;
        let be = b.end as i64;
        if bs <= ts && be >= te {
            let ln = be - bs;
            if best < 0 || ln < best_len ||
               (ln == best_len && bs < (blocks.spans[best].start as i64)) {
                best = bi;
                best_len = ln;
            }
        }
    }
    return best;
}

// True when a gap from `from` to `start` leaves a block that contains `from`.
fn block_gap_crossed(blocks: const Blocks&, from: i64, start: i64) -> bool {
    for bi in 0..blocks.spans.len {
        let b = blocks.spans[bi];
        let bs = b.start as i64;
        let be = b.end as i64;
        if bs < from && from < be && start >= be { return true; }
    }
    return false;
}

fn block_kind_name(k: i32) -> const u8[:] {
    if k == BLOCK_BRACE { return "brace"; }
    if k == BLOCK_INDENT { return "indent"; }
    if k == BLOCK_KEYWORD { return "keyword"; }
    return "none";
}

// ---------------------------------------------------------------------------
// cross-language lexical role shapes (v1.7)
//
// This is an opt-in, audited lexical role map, not a parser or semantic
// equivalence layer.  It collapses language-specific keywords and literal
// classes into stable structural roles while preserving original token shapes
// and raw token bytes for comparison/drift.  Role mapping is intentionally
// small and word-based; tokens outside the table keep their original shape
// (identifiers stay identifiers, punctuation stays punctuation except `=` ->
// ASSIGN).  Identifiers immediately followed by `(` become CALL unless the
// previous token is a declaration keyword/type.  This is a heuristic: e.g.
// K&R-style declarations with an unkeyworded return type are classified by
// their context, and role shapes are not ASTs.
// ---------------------------------------------------------------------------

let ROLE_ID = 1;
let ROLE_LITERAL_NUM = 2;
let ROLE_LITERAL_STR = 3;
let ROLE_LITERAL_BOOL = 4;
let ROLE_LITERAL_NULL = 5;
let ROLE_FUNC_DECL = 20;
let ROLE_TYPE_DECL = 21;
let ROLE_LOOP = 22;
let ROLE_BRANCH = 23;
let ROLE_RETURN = 24;
let ROLE_TRY = 25;
let ROLE_THROW = 26;
let ROLE_ASSIGN = 27;
let ROLE_CALL = 28;

fn role_raw_eq(text: const u8[:], off: i64, len: i64,
               lit: const u8[:]) -> bool {
    return tok_raw_eq(text, off as i32, len as i32, lit);
}

fn role_prev_type_kw(p: u32) -> bool {
    return p == 133 || p == 134 || p == 135 || p == 140 ||
           p == 141 || p == 142 || p == 143 || p == 144 ||
           p == 145 || p == 146 || p == 147;
}

fn role_prev_decl(norm: const u32[:], i: i64) -> bool {
    if i <= 0 { return false; }
    let p = norm[i - 1];
    if p == 100 || p == 109 || p == 120 || p == 121 || p == 127 ||
       p == 128 || p == 163 || p == 164 || p == 170 {
        return true;
    }
    return role_prev_type_kw(p);
}

// Returns 0 when the token has no audited semantic role.
fn role_of_word(text: const u8[:], off: i64, len: i64,
                code: u32, lang: i32) -> u32 {
    // Core keyword vocabulary already recognized by the global lexer.
    if code >= 100 && code <= 183 {
        if role_raw_eq(text, off, len, "function") ||
           role_raw_eq(text, off, len, "def") ||
           role_raw_eq(text, off, len, "fn") ||
           role_raw_eq(text, off, len, "func") ||
           role_raw_eq(text, off, len, "lambda") { return ROLE_FUNC_DECL; }
        if role_raw_eq(text, off, len, "class") ||
           role_raw_eq(text, off, len, "struct") ||
           role_raw_eq(text, off, len, "enum") ||
           role_raw_eq(text, off, len, "interface") ||
           role_raw_eq(text, off, len, "type") { return ROLE_TYPE_DECL; }
        if role_raw_eq(text, off, len, "for") ||
           role_raw_eq(text, off, len, "while") ||
           role_raw_eq(text, off, len, "loop") ||
           role_raw_eq(text, off, len, "do") { return ROLE_LOOP; }
        if role_raw_eq(text, off, len, "if") ||
           role_raw_eq(text, off, len, "else") ||
           role_raw_eq(text, off, len, "elif") ||
           role_raw_eq(text, off, len, "switch") ||
           role_raw_eq(text, off, len, "case") ||
           role_raw_eq(text, off, len, "default") ||
           role_raw_eq(text, off, len, "match") { return ROLE_BRANCH; }
        if role_raw_eq(text, off, len, "return") ||
           role_raw_eq(text, off, len, "yield") { return ROLE_RETURN; }
        if role_raw_eq(text, off, len, "try") ||
           role_raw_eq(text, off, len, "catch") { return ROLE_TRY; }
        if role_raw_eq(text, off, len, "throw") { return ROLE_THROW; }
        if role_raw_eq(text, off, len, "true") ||
           role_raw_eq(text, off, len, "false") ||
           role_raw_eq(text, off, len, "True") ||
           role_raw_eq(text, off, len, "False") { return ROLE_LITERAL_BOOL; }
        if role_raw_eq(text, off, len, "None") ||
           role_raw_eq(text, off, len, "null") ||
           role_raw_eq(text, off, len, "nil") { return ROLE_LITERAL_NULL; }
        return 0;
    }
    // Language-specific keywords not present in the shared keyword table.
    if code == 1 {
        if role_raw_eq(text, off, len, "except") && lang == LANG_PYTHON {
            return ROLE_TRY;
        }
        if role_raw_eq(text, off, len, "finally") &&
           (lang == LANG_PYTHON || lang == LANG_JS || lang == LANG_TS ||
            lang == LANG_JAVA) { return ROLE_TRY; }
        if (role_raw_eq(text, off, len, "rescue") ||
            role_raw_eq(text, off, len, "ensure") ||
            role_raw_eq(text, off, len, "begin")) && lang == LANG_RUBY {
            return ROLE_TRY;
        }
        if (role_raw_eq(text, off, len, "elsif") ||
            role_raw_eq(text, off, len, "unless") ||
            role_raw_eq(text, off, len, "when")) && lang == LANG_RUBY {
            return ROLE_BRANCH;
        }
        if role_raw_eq(text, off, len, "until") &&
           (lang == LANG_RUBY || lang == LANG_SHELL) { return ROLE_LOOP; }
        if role_raw_eq(text, off, len, "raise") &&
           (lang == LANG_PYTHON || lang == LANG_RUBY) { return ROLE_THROW; }
        if role_raw_eq(text, off, len, "fun") && lang == LANG_KOTLIN {
            return ROLE_FUNC_DECL;
        }
        if role_raw_eq(text, off, len, "when") && lang == LANG_KOTLIN {
            return ROLE_BRANCH;
        }
        if role_raw_eq(text, off, len, "foreach") && lang == LANG_CSHARP {
            return ROLE_LOOP;
        }
        if role_raw_eq(text, off, len, "elseif") && lang == LANG_PHP {
            return ROLE_BRANCH;
        }
        if (role_raw_eq(text, off, len, "guard") ||
            role_raw_eq(text, off, len, "defer")) && lang == LANG_SWIFT {
            return ROLE_BRANCH;
        }
        if role_raw_eq(text, off, len, "repeat") && lang == LANG_SWIFT {
            return ROLE_LOOP;
        }
        if role_raw_eq(text, off, len, "NULL") &&
           (lang == LANG_C || lang == LANG_CPP) { return ROLE_LITERAL_NULL; }
    }
    return 0;
}

fn build_roles(text: const u8[:], lang: i32, norm: const u32[:],
               roff: const i32[:], rlen: const i32[:],
               roles: u32[>..]&) {
    let n = norm.len;
    for ti in 0..n {
        let code = norm[ti];
        let off = roff[ti] as i64;
        let len = rlen[ti] as i64;
        var role = code;
        if code == 2 {
            role = ROLE_LITERAL_NUM;
        } else if code == 3 {
            role = ROLE_LITERAL_STR;
        } else if code >= 512 {
            if code == (512 + ('=' as u32)) {
                role = ROLE_ASSIGN;
            } else {
                role = code;
            }
        } else if code == 1 || (code >= 100 && code <= 183) {
            let r = role_of_word(text, off, len, code, lang);
            if r != 0 {
                role = r;
            } else if code == 1 {
                var prev_decl = role_prev_decl(norm, ti);
                if ti > 0 &&
                   (roles[ti - 1] == ROLE_FUNC_DECL ||
                    roles[ti - 1] == ROLE_TYPE_DECL) {
                    prev_decl = true;
                }
                if ti + 1 < n &&
                   norm[ti + 1] == (512 + ('(' as u32)) &&
                   !prev_decl {
                    role = ROLE_CALL;
                } else {
                    role = ROLE_ID;
                }
            } else {
                role = code;
            }
        }
        roles.push(role);
    }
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
    token_shape: f64,
    role_shape: f64,
    chg_off: i32,
    chg_len: i32,
    block_kind: i32,
    block_start_line: i32,
    block_end_line: i32,
    sum_rename: i32,
    sum_literal: i32,
    sum_insert: i32,
    sum_delete: i32,
    sum_gap: i32,
    sum_move: i32,
    sum_unchanged: i32,
    drift_truncated: bool,
    span_start: i32,
    span_end: i32,
    ctx_off: i32,
    ctx_len: i32,
}

struct Cand {
    fid: i32,
    hits: i32,
}

struct RunCand {
    run: i32,
    qs: i32,
    cs: i32,
    kind: i32,
    score: f64,
    exact: f64,
}

let DOP_SAME = 0;
let DOP_RENAME = 1;
let DOP_LITERAL = 2;
let DOP_INSERT = 3;
let DOP_DELETE = 4;
let DOP_GAP = 5;
let DOP_MOVE = 6;

struct DriftChange {
    op: i32,
    tokens: i32,
    qoff: i64,
    qlen: i64,
    coff: i64,
    clen: i64,
    qline: i32,
    cline: i32,
}

struct DriftRun {
    side: i32,
    a0: i64,
    a1: i64,
    t0: i64,
    t1: i64,
}

root struct QOut {
    matches: Match[>..] = [],
    m_rel: u8[>..] = [],
    chg: DriftChange[>..] = [],
    chg_arena: u8[>..] = [],
    ctx_line: i32[>..] = [],
    ctx_off: i64[>..] = [],
    ctx_len: i64[>..] = [],
    ctx_matched: i32[>..] = [],
    ctx_arena: u8[>..] = [],
}

fn partial_floor(qlen: i64) -> i64 {
    if qlen >= MIN_PARTIAL_TOKENS { return MIN_PARTIAL_TOKENS; }
    // For short queries, require at least ceil(0.65 * qlen) contiguous
    // tokens for a partial match (at least 3 at the 4-token floor).
    return (qlen * 65 + 99) / 100;
}

fn span_token_lines(text: const u8[:], roff: const i32[:],
                     start: i64, end: i64, lines: i32[>..]&) {
    var line: i64 = 1;
    var pos: i64 = 0;
    for ti in start..end {
        let off = roff[ti] as i64;
        while pos < off && pos < text.len {
            if text[pos] == '\n' { line++; }
            pos++;
        }
        lines.push(line as i32);
    }
}

fn drift_append_tokens(arena: u8[>..]&, text: const u8[:],
                       roff: const i32[:], rlen: const i32[:],
                       start: i64, end: i64) -> i64, i64 {
    let off = arena.len;
    if end > start {
        for ti in start..end {
            if ti > start { arena.push(' '); }
            let o = roff[ti] as i64;
            let l = rlen[ti] as i64;
            for k in 0..l { arena.push(text[o + k]); }
        }
    }
    return off, arena.len - off;
}

fn drift_add_change(qout: QOut&, op: i32, tokens: i64,
                    qtext: const u8[:], qroff: const i32[:], qrlen: const i32[:],
                    q0: i64, q1: i64,
                    ctext: const u8[:], croff: const i32[:], crlen: const i32[:],
                    c0: i64, c1: i64, qline: i64, cline: i64) {
    let qo, ql = drift_append_tokens(qout.chg_arena, qtext, qroff, qrlen, q0, q1);
    let co, cl = drift_append_tokens(qout.chg_arena, ctext, croff, crlen, c0, c1);
    qout.chg.push(DriftChange {
        op: op, tokens: tokens as i32,
        qoff: qo, qlen: ql, coff: co, clen: cl,
        qline: qline as i32, cline: cline as i32,
    });
}

// Deterministic token alignment and drift classification for one structural
// match.  Context is bounded by grammar-free block spans and a small token cap.
fn drift_shapes_reordered(qnorm: const u32[:], cnorm: const u32[:],
                          q0: i64, c0: i64, len: i64) -> bool {
    var used: i32[>..] = [];
    for t in 0..len { used.push(0); }
    for a in 0..len {
        let sh = qnorm[q0 + a];
        var found = false;
        for b in 0..len {
            if used[b] == 0 && cnorm[c0 + b] == sh {
                used[b] = 1;
                found = true;
                break;
            }
        }
        if !found { return false; }
    }
    return true;
}

fn compute_drift(qout: QOut&, mi: i64, full: bool, is_exact: bool,
                 qtext: const u8[:], qnorm: const u32[:],
                 qroff: const i32[:], qrlen: const i32[:],
                 qblocks: const Blocks&, qs: i64, qe: i64,
                 ctext: const u8[:], cnorm: const u32[:],
                 croff: const i32[:], crlen: const i32[:],
                 cblocks: const Blocks&, cs: i64, ce: i64) {
    let qsline = line_of(qtext, qroff[qs] as i64);
    let qeline = line_of(qtext, qroff[qe - 1] as i64);
    var bkind: i32 = BLOCK_NONE;
    var bsline = qsline;
    var beline = qeline;
    var qb0 = qs;
    var qb1 = qe;
    let qbi = find_enclosing_block(qblocks, qs, qe);
    if qbi >= 0 {
        let b = qblocks.spans[qbi];
        qb0 = b.start as i64;
        qb1 = b.end as i64;
        bkind = b.kind;
        bsline = line_of(qtext, qroff[qb0] as i64);
        beline = line_of(qtext, qroff[qb1 - 1] as i64);
    }
    var cb0 = cs;
    var cb1 = ce;
    let cbi = find_enclosing_block(cblocks, cs, ce);
    if cbi >= 0 {
        let b = cblocks.spans[cbi];
        cb0 = b.start as i64;
        cb1 = b.end as i64;
    }
    qout.matches[mi].block_kind = bkind;
    qout.matches[mi].block_start_line = bsline as i32;
    qout.matches[mi].block_end_line = beline as i32;
    qout.matches[mi].chg_off = qout.chg.len as i32;
    qout.matches[mi].chg_len = 0;
    qout.matches[mi].drift_truncated = false;
    if is_exact {
        qout.matches[mi].sum_unchanged = (qe - qs) as i32;
        qout.matches[mi].sum_rename = 0;
        qout.matches[mi].sum_literal = 0;
        qout.matches[mi].sum_insert = 0;
        qout.matches[mi].sum_delete = 0;
        qout.matches[mi].sum_gap = 0;
        qout.matches[mi].sum_move = 0;
        return;
    }

    let MAXQ = 320;
    let MAXC = 480;
    var q0 = qb0;
    var q1 = qb1;
    var c0 = cb0;
    var c1 = cb1;
    var clipped = false;
    if q1 - q0 > MAXQ {
        q0 = max(qb0, qs - 32);
        q1 = min(qb1, q0 + MAXQ);
        clipped = true;
    }
    if c1 - c0 > MAXC {
        c0 = max(cb0, cs - 48);
        c1 = min(cb1, c0 + MAXC);
        clipped = true;
    }
    if q0 < 0 { q0 = 0; }
    if c0 < 0 { c0 = 0; }
    if q1 > qnorm.len { q1 = qnorm.len; }
    if c1 > cnorm.len { c1 = cnorm.len; }
    if q1 <= q0 || c1 <= c0 {
        qout.matches[mi].drift_truncated = true;
        qout.matches[mi].sum_unchanged = 0;
        qout.matches[mi].sum_rename = 0;
        qout.matches[mi].sum_literal = 0;
        qout.matches[mi].sum_insert = 0;
        qout.matches[mi].sum_delete = 0;
        qout.matches[mi].sum_gap = 0;
        qout.matches[mi].sum_move = 0;
        return;
    }
    let qn = q1 - q0;
    let cn = c1 - c0;
    let w = cn + 1;
    var dp: i32[>..] = [];
    for k in 0..((qn + 1) * w) { dp.push(0); }
    for i in 1..qn + 1 { dp[i * w] = i as i32; }
    for j in 1..cn + 1 { dp[j] = j as i32; }
    for i in 1..qn + 1 {
        let qidx = q0 + i - 1;
        let qcode = qnorm[qidx];
        for j in 1..cn + 1 {
            let cidx = c0 + j - 1;
            let ccode = cnorm[cidx];
            var sub: i64 = 2;
            if qcode == ccode {
                if raw_token_equal(qtext, qroff[qidx], qrlen[qidx],
                                   ctext, croff[cidx], crlen[cidx]) {
                    sub = 0;
                } else {
                    sub = 1;
                }
            }
            let a = (dp[(i - 1) * w + j] as i64) + 1;
            let b = (dp[i * w + j - 1] as i64) + 1;
            let c = (dp[(i - 1) * w + j - 1] as i64) + sub;
            var v = min(a, b);
            if c < v { v = c; }
            dp[i * w + j] = v as i32;
        }
    }
    var rop: i32[>..] = [];
    var rqi: i32[>..] = [];
    var rci: i32[>..] = [];
    var bi = qn;
    var bj = cn;
    while bi > 0 || bj > 0 {
        let cur = dp[bi * w + bj] as i64;
        if bi > 0 && bj > 0 {
            let qidx = q0 + bi - 1;
            let cidx = c0 + bj - 1;
            if qnorm[qidx] == cnorm[cidx] {
                let sub: i64 = if raw_token_equal(qtext, qroff[qidx], qrlen[qidx],
                                                  ctext, croff[cidx], crlen[cidx]) {
                    0
                } else {
                    1
                };
                if cur == (dp[(bi - 1) * w + bj - 1] as i64) + sub {
                    var op: i32 = DOP_SAME;
                    if sub == 1 {
                        if qnorm[qidx] == 1 { op = DOP_RENAME; }
                        else { op = DOP_LITERAL; }
                    }
                    rop.push(op);
                    rqi.push(qidx as i32);
                    rci.push(cidx as i32);
                    bi--;
                    bj--;
                    continue;
                }
            }
        }
        if bi > 0 && cur == (dp[(bi - 1) * w + bj] as i64) + 1 {
            rop.push(DOP_DELETE);
            rqi.push((q0 + bi - 1) as i32);
            rci.push(-1);
            bi--;
        } else if bj > 0 && cur == (dp[bi * w + bj - 1] as i64) + 1 {
            rop.push(DOP_INSERT);
            rqi.push(-1);
            rci.push((c0 + bj - 1) as i32);
            bj--;
        } else if bi > 0 {
            rop.push(DOP_DELETE);
            rqi.push((q0 + bi - 1) as i32);
            rci.push(-1);
            bi--;
        } else {
            rop.push(DOP_INSERT);
            rqi.push(-1);
            rci.push((c0 + bj - 1) as i32);
            bj--;
        }
    }
    let an = rop.len;
    var fop: i32[>..] = [];
    var fqi: i32[>..] = [];
    var fci: i32[>..] = [];
    for k in 0..an {
        let ri = an - 1 - k;
        fop.push(rop[ri]);
        fqi.push(rqi[ri]);
        fci.push(rci[ri]);
    }
    var qlines: i32[>..] = [];
    var clines: i32[>..] = [];
    span_token_lines(qtext, qroff, q0, q1, qlines);
    span_token_lines(ctext, croff, c0, c1, clines);

    // Deletions at the edges of a partial clone are unmatched query context
    // (`gap`); deletions bracketed by aligned tokens are omitted code (`delete`).
    for k in 0..an {
        if fop[k] != DOP_DELETE { continue; }
        var before = false;
        var after = false;
        for p in 0..k {
            if fop[p] == DOP_SAME || fop[p] == DOP_RENAME || fop[p] == DOP_LITERAL {
                before = true;
                break;
            }
        }
        for p in k + 1..an {
            if fop[p] == DOP_SAME || fop[p] == DOP_RENAME || fop[p] == DOP_LITERAL {
                after = true;
                break;
            }
        }
        if !full && !(before && after) { fop[k] = DOP_GAP; }
    }

    // Pair matching query-only and candidate-only runs as moved blocks.
    var runs: DriftRun[>..] = [];
    var rk = 0;
    while rk < an {
        let op = fop[rk];
        if op == DOP_DELETE {
            let a0 = rk;
            var t0 = fqi[rk] as i64;
            var t1 = t0 + 1;
            while rk < an && fop[rk] == DOP_DELETE {
                t1 = (fqi[rk] as i64) + 1;
                rk++;
            }
            runs.push(DriftRun { side: 0, a0: a0, a1: rk, t0: t0, t1: t1 });
        } else if op == DOP_INSERT {
            let a0 = rk;
            var t0 = fci[rk] as i64;
            var t1 = t0 + 1;
            while rk < an && fop[rk] == DOP_INSERT {
                t1 = (fci[rk] as i64) + 1;
                rk++;
            }
            runs.push(DriftRun { side: 1, a0: a0, a1: rk, t0: t0, t1: t1 });
        } else {
            rk++;
        }
    }
    var paired: i32[>..] = [];
    for k in 0..an { paired.push(0); }
    var mv_ds: i64[>..] = [];
    var mv_de: i64[>..] = [];
    var mv_is: i64[>..] = [];
    var mv_ie: i64[>..] = [];
    for r1 in 0..runs.len {
        let d = runs[r1];
        if d.side != 0 { continue; }
        let dlen = d.a1 - d.a0;
        let dtn = d.t1 - d.t0;
        if dlen < 2 || dtn != dlen { continue; }
        for r2 in 0..runs.len {
            let ins = runs[r2];
            if ins.side != 1 { continue; }
            let ilen = ins.a1 - ins.a0;
            if ilen != dlen { continue; }
            var already = false;
            for p in ins.a0..ins.a1 {
                if paired[p] != 0 { already = true; break; }
            }
            if already { continue; }
            if !drift_shapes_reordered(qnorm, cnorm, d.t0, ins.t0, dlen) {
                continue;
            }
            for p in d.a0..d.a1 { paired[p] = 1; }
            for p in ins.a0..ins.a1 { paired[p] = 2; }
            mv_ds.push(d.a0);
            mv_de.push(d.a1);
            mv_is.push(ins.a0);
            mv_ie.push(ins.a1);
            break;
        }
    }

    var s_rename: i64 = 0;
    var s_literal: i64 = 0;
    var s_insert: i64 = 0;
    var s_delete: i64 = 0;
    var s_gap: i64 = 0;
    var s_move: i64 = 0;
    var s_unchanged: i64 = 0;
    let cap_changes = 256;
    var pushed: i64 = 0;
    var dropped = false;
    var k = 0;
    while k < an {
        let op = fop[k];
        if op == DOP_SAME {
            s_unchanged++;
            k++;
            continue;
        }
        if op == DOP_INSERT {
            if paired[k] == 2 { k++; continue; }
            let s = k;
            while k < an && fop[k] == DOP_INSERT && paired[k] == 0 { k++; }
            let cnt = k - s;
            s_insert += cnt;
            if pushed < cap_changes {
                let c0t = fci[s] as i64;
                let c1t = (fci[k - 1] as i64) + 1;
                drift_add_change(qout, DOP_INSERT, cnt,
                                 qtext, qroff, qrlen, 0, 0,
                                 ctext, croff, crlen, c0t, c1t,
                                 0, clines[c0t - c0]);
                pushed++;
            } else { dropped = true; }
            continue;
        }
        if op == DOP_DELETE && paired[k] == 1 {
            var pi: i64 = -1;
            for p in 0..mv_ds.len {
                if mv_ds[p] == k { pi = p; break; }
            }
            if pi >= 0 {
                let a0 = mv_ds[pi];
                let a1 = mv_de[pi];
                let cnt = a1 - a0;
                let q0t = fqi[a0] as i64;
                let q1t = (fqi[a1 - 1] as i64) + 1;
                let is0 = mv_is[pi];
                let is1 = mv_ie[pi];
                let c0t = fci[is0] as i64;
                let c1t = (fci[is1 - 1] as i64) + 1;
                s_move += cnt;
                if pushed < cap_changes {
                    drift_add_change(qout, DOP_MOVE, cnt,
                                     qtext, qroff, qrlen, q0t, q1t,
                                     ctext, croff, crlen, c0t, c1t,
                                     qlines[q0t - q0], clines[c0t - c0]);
                    pushed++;
                } else { dropped = true; }
                k = a1;
                continue;
            }
        }
        if op == DOP_RENAME || op == DOP_LITERAL {
            let s = k;
            while k < an && fop[k] == op { k++; }
            let cnt = k - s;
            if op == DOP_RENAME { s_rename += cnt; } else { s_literal += cnt; }
            if pushed < cap_changes {
                let q0t = fqi[s] as i64;
                let q1t = (fqi[k - 1] as i64) + 1;
                let c0t = fci[s] as i64;
                let c1t = (fci[k - 1] as i64) + 1;
                drift_add_change(qout, op, cnt,
                                 qtext, qroff, qrlen, q0t, q1t,
                                 ctext, croff, crlen, c0t, c1t,
                                 qlines[q0t - q0], clines[c0t - c0]);
                pushed++;
            } else { dropped = true; }
            continue;
        }
        if op == DOP_DELETE || op == DOP_GAP {
            if paired[k] == 1 { k++; continue; }
            let s = k;
            while k < an && fop[k] == op && paired[k] == 0 { k++; }
            let cnt = k - s;
            if op == DOP_DELETE { s_delete += cnt; } else { s_gap += cnt; }
            if pushed < cap_changes {
                let q0t = fqi[s] as i64;
                let q1t = (fqi[k - 1] as i64) + 1;
                drift_add_change(qout, op, cnt,
                                 qtext, qroff, qrlen, q0t, q1t,
                                 ctext, croff, crlen, 0, 0,
                                 qlines[q0t - q0], 0);
                pushed++;
            } else { dropped = true; }
            continue;
        }
        k++;
    }
    // chg_off was captured before this match; compute its stored length.
    qout.matches[mi].chg_len = (qout.chg.len as i64 - (qout.matches[mi].chg_off as i64)) as i32;
    qout.matches[mi].sum_rename = s_rename as i32;
    qout.matches[mi].sum_literal = s_literal as i32;
    qout.matches[mi].sum_insert = s_insert as i32;
    qout.matches[mi].sum_delete = s_delete as i32;
    qout.matches[mi].sum_gap = s_gap as i32;
    qout.matches[mi].sum_move = s_move as i32;
    qout.matches[mi].sum_unchanged = s_unchanged as i32;
    qout.matches[mi].drift_truncated = clipped || dropped;
}

fn ctx_append_line(qout: QOut&, text: const u8[:], line_no: i64,
                   ls: i64, le: i64, matched: bool) {
    var len = le - ls;
    if len > 0 && text[ls + len - 1] == '\r' { len--; }
    var truncated = false;
    if len > MAX_CONTEXT_LINE_BYTES {
        len = MAX_CONTEXT_LINE_BYTES - 3;
        if len < 0 { len = 0; }
        while len > 0 {
            let cut = text[ls + len];
            if cut >= 128 && cut < 192 { len--; } else { break; }
        }
        truncated = true;
    }
    let off = qout.ctx_arena.len;
    for k in 0..len { qout.ctx_arena.push(text[ls + k]); }
    if truncated { qout.ctx_arena.append("..."); }
    qout.ctx_line.push(line_no as i32);
    qout.ctx_off.push(off);
    qout.ctx_len.push(qout.ctx_arena.len - off);
    qout.ctx_matched.push(if matched { 1 } else { 0 });
}

fn collect_match_context(qout: QOut&, text: const u8[:],
                         start_line: i64, end_line: i64,
                         radius: i64) -> i64, i64 {
    var want_s = start_line - radius;
    if want_s < 1 { want_s = 1; }
    let want_e = end_line + radius;
    let base_off = qout.ctx_line.len;
    let n = text.len;
    var line_no: i64 = 1;
    var pos: i64 = 0;
    while pos < n && line_no <= want_e {
        var le = pos;
        while le < n && text[le] != '\n' { le++; }
        if line_no >= want_s {
            let matched = line_no >= start_line && line_no <= end_line;
            ctx_append_line(qout, text, line_no, pos, le, matched);
        }
        if le >= n { break; }
        pos = le + 1;
        line_no++;
    }
    return base_off, qout.ctx_line.len - base_off;
}

fn push_q_match(qout: QOut&, fid: i64, rel: const u8[:],
                qtext: const u8[:], qnorm: const u32[:],
                qroff: const i32[:], qrlen: const i32[:],
                qblocks: const Blocks&,
                ctext: const u8[:], cnorm: const u32[:],
                croff: const i32[:], crlen: const i32[:],
                cblocks: const Blocks&,
                qstart: i64, run: i64, cstart: i64,
                full: bool, want_explain: bool, cross_language: bool,
                context_set: bool, context_lines: i64) {
    let qlen = qnorm.len;
    let cov = (run as f64) / (qlen as f64);
    let agree = raw_agreement(qtext, qroff, qrlen, qstart,
                              ctext, croff, crlen, cstart, run);
    let exact = (agree as f64) / (run as f64);
    var token_agree: i64 = 0;
    for k in 0..run {
        if qnorm[qstart + k] == cnorm[cstart + k] { token_agree++; }
    }
    let token_shape = if cross_language {
        (token_agree as f64) / (qlen as f64)
    } else {
        cov
    };
    let role_shape = cov;
    let score = 0.70 * cov + 0.30 * exact;
    var kind: i32 = 2;
    if full {
        if agree == run { kind = 0; } else { kind = 1; }
    }
    let line = line_of(ctext, croff[cstart] as i64);
    var span_start: i64 = line;
    var span_end: i64 = 0;
    var ctx_off: i64 = 0;
    var ctx_len: i64 = 0;
    let last = cstart + run - 1;
    let end_off = (croff[last] as i64) + (crlen[last] as i64);
    span_end = line_of(ctext, end_off);
    if span_end < span_start { span_end = span_start; }
    if context_set {
        let co, cl = collect_match_context(qout, ctext, span_start, span_end,
                                           context_lines);
        ctx_off = co;
        ctx_len = cl;
    }
    let poff = qout.m_rel.len;
    qout.m_rel.append(rel);
    let plen = qout.m_rel.len - poff;
    let mi = qout.matches.len;
    qout.matches.push(Match {
        fid: fid as i32, kind: kind, line: line as i32, run: run as i32,
        qlen: qlen as i32, poff: poff, plen: plen,
        score: score, shape: token_shape, exact: exact,
        token_shape: token_shape, role_shape: role_shape,
        chg_off: 0, chg_len: 0, block_kind: BLOCK_NONE,
        block_start_line: 0, block_end_line: 0,
        sum_rename: 0, sum_literal: 0, sum_insert: 0, sum_delete: 0,
        sum_gap: 0, sum_move: 0, sum_unchanged: 0, drift_truncated: false,
        span_start: span_start as i32, span_end: span_end as i32,
        ctx_off: ctx_off as i32, ctx_len: ctx_len as i32,
    });
    if want_explain {
        compute_drift(qout, mi, full, full && agree == run,
                      qtext, qnorm, qroff, qrlen, qblocks,
                      qstart, qstart + run,
                      ctext, cnorm, croff, crlen, cblocks,
                      cstart, cstart + run);
    }
}

fn run_verify(ld: Loaded&, root: const u8[:], qtext: const u8[:],
              qnorm: const u32[:], qroff: const i32[:], qrlen: const i32[:],
              kw: dictionary<const u8[:], u32>&, top: i64, min_shape: f64,
              per_file: i64, want_explain: bool, qblocks: const Blocks&,
              qroles: const u32[:], cross_language: bool,
              context_set: bool, context_lines: i64,
              cands: const Cand[:], qout: QOut&, verified_out: i64&) {
    let qlen = qnorm.len;
    let pfloor = partial_floor(qlen);
    var qseq: const u32[:] = qnorm;
    if cross_language { qseq = qroles; }
    var verified: i64 = 0;
    for cand in cands {
        let fid = cand.fid as i64;
        if fid < 0 || fid >= ld.n_files { continue; }
        let dir_id = ld.file_dir[fid] as i64;
        let ro = ld.dir_off[dir_id];
        let rl = ld.dir_len[dir_id];
        let no = ld.file_noff[fid];
        let nl = ld.file_nlen[fid];
        var relbuf: u8[>..] = [];
        if rl > 0 {
            relbuf.append(ld.relbuf[ro..ro + rl]);
            relbuf.push('/');
        }
        relbuf.append(ld.file_name[no..no + nl]);
        var path: u8[>..] = [];
        path.append(root);
        path.push('/');
        path.append(relbuf);
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        var cnorm: u32[>..] = [];
        var croff: i32[>..] = [];
        var crlen: i32[>..] = [];
        let lang = ld.file_lang[fid];
        let cnt = tokenize(text, lang, kw, cnorm, croff, crlen, MAX_FILE_TOKENS);
        if cnt < 0 { continue; }
        verified++;
        if cnorm.len == 0 { continue; }
        var croles: u32[>..] = [];
        var cseq: const u32[:] = cnorm;
        if cross_language {
            build_roles(text, lang, cnorm, croff, crlen, croles);
            cseq = croles;
        }
        var cblocks = Blocks { .. };
        if want_explain || per_file > 1 {
            build_blocks(text, lang, cnorm, croff, crlen, cblocks);
        }

        if per_file <= 1 {
            var run: i64 = 0;
            var qstart: i64 = 0;
            var cstart: i64 = 0;
            var full = false;
            let pos = find_sub(cseq, qseq);
            if pos >= 0 {
                run = qlen;
                qstart = 0;
                cstart = pos;
                full = true;
            } else {
                if qlen == 0 || cseq.len == 0 { continue; }
                var prev: i32[>..] = [];
                var cur: i32[>..] = [];
                for j in 0..cseq.len {
                    prev.push(0);
                    cur.push(0);
                }
                var best: i64 = 0;
                var bi: i64 = 0;
                var bj: i64 = 0;
                var qi = 0;
                while qi < qlen {
                    if qi % 2 == 0 {
                        let b, x, y = dp_row(qseq[qi], cseq, prev, cur, qi);
                        if b > best { best = b; bi = x; bj = y; }
                    } else {
                        let b, x, y = dp_row(qseq[qi], cseq, cur, prev, qi);
                        if b > best { best = b; bi = x; bj = y; }
                    }
                    qi++;
                }
                if best <= 0 { continue; }
                run = best;
                qstart = bi - best + 1;
                cstart = bj - best + 1;
            }
            if !full && run < pfloor { continue; }
            let shape = (run as f64) / (qlen as f64);
            if shape < min_shape { continue; }
            push_q_match(qout, fid, relbuf, qtext, qnorm, qroff, qrlen, qblocks,
                         text, cnorm, croff, crlen, cblocks,
                         qstart, run, cstart, full, want_explain,
                         cross_language, context_set, context_lines);
            continue;
        }

        // Configurable multi-match: collect non-overlapping full occurrences
        // and maximal shape-equal partial runs, rank them, then select up to
        // `per_file` occurrences within this file.
        var rcs: RunCand[>..] = [];
        if qlen > 0 && qlen <= cseq.len {
            var scan: i64 = 0;
            while scan + qlen <= cseq.len {
                let sub = cseq[scan..cseq.len];
                let p = find_sub(sub, qseq);
                if p < 0 { break; }
                let cs = scan + p;
                let agree = raw_agreement(qtext, qroff, qrlen, 0,
                                          text, croff, crlen, cs, qlen);
                let ex = agree as f64 / qlen as f64;
                let sc = 0.70 + 0.30 * ex;
                let kd: i32 = if agree == qlen { 0 } else { 1 };
                rcs.push(RunCand {
                    run: qlen as i32, qs: 0, cs: cs as i32,
                    kind: kd, score: sc, exact: ex,
                });
                scan = cs + qlen;
            }
        }
        if qlen > 0 && cseq.len >= pfloor {
            var prev: i32[>..] = [];
            var cur: i32[>..] = [];
            for j in 0..cseq.len { prev.push(0); cur.push(0); }
            var qi = 0;
            while qi < qlen && rcs.len < 8192 {
                let even = qi % 2 == 0;
                for j in 0..cseq.len {
                    var v: i64 = 0;
                    if qseq[qi] == cseq[j] {
                        v = 1;
                        if j > 0 {
                            let pv = if even { prev[j - 1] } else { cur[j - 1] };
                            v += pv as i64;
                        }
                    }
                    if even { cur[j] = v as i32; } else { prev[j] = v as i32; }
                    if v >= pfloor && v < qlen && rcs.len < 8192 {
                        let no_ext = (qi + 1 >= qlen) || (j + 1 >= cseq.len) ||
                                     (qseq[qi + 1] != cseq[j + 1]);
                        if no_ext {
                            let qs = qi - v + 1;
                            let cs = j - v + 1;
                            let shape = v as f64 / qlen as f64;
                            if shape >= min_shape {
                                let agree = raw_agreement(qtext, qroff, qrlen,
                                                          qs, text, croff, crlen,
                                                          cs, v);
                                let ex = agree as f64 / v as f64;
                                let sc = 0.70 * shape + 0.30 * ex;
                                rcs.push(RunCand {
                                    run: v as i32, qs: qs as i32,
                                    cs: cs as i32, kind: 2,
                                    score: sc, exact: ex,
                                });
                            }
                        }
                    }
                }
                qi++;
            }
        }
        sort(rcs) { a, b =>
            if a.score != b.score { a.score > b.score }
            else if a.exact != b.exact { a.exact > b.exact }
            else { a.cs < b.cs }
        };
        var sel_s: i64[>..] = [];
        var sel_e: i64[>..] = [];
        var chosen: i64 = 0;
        for c in rcs {
            if chosen >= per_file { break; }
            let cs = c.cs as i64;
            let ce = cs + (c.run as i64);
            var overlap = false;
            for s in 0..sel_s.len {
                if cs < sel_e[s] && ce > sel_s[s] { overlap = true; break; }
            }
            if overlap { continue; }
            sel_s.push(cs);
            sel_e.push(ce);
            chosen++;
            push_q_match(qout, fid, relbuf, qtext, qnorm, qroff, qrlen, qblocks,
                         text, cnorm, croff, crlen, cblocks,
                         c.qs as i64, c.run as i64, cs,
                         c.kind != 2, want_explain, cross_language,
                         context_set, context_lines);
        }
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

// ---------------------------------------------------------------------------
// deterministic lexical-semantic mode
//
// This is NOT a neural embedding model.  It splits identifiers into
// camelCase/snake_case words, lowercases them, folds a small documented set
// of synonyms into canonical concepts, weights identifier words 1.0 and
// language keywords 0.15, then scores TF-weight vectors with cosine
// similarity.  It scans every indexed file on each query (no semantic
// postings are stored), in exchange for finding lexically related code even
// when identifiers and token shapes differ.
// ---------------------------------------------------------------------------

fn syn_name(id: i32) -> const u8[:] {
    if id == 1 { return "compute"; }
    if id == 2 { return "retry"; }
    if id == 3 { return "backoff"; }
    if id == 4 { return "window"; }
    if id == 5 { return "get"; }
    if id == 6 { return "set"; }
    if id == 7 { return "create"; }
    if id == 8 { return "delete"; }
    if id == 9 { return "size"; }
    if id == 10 { return "error"; }
    if id == 11 { return "check"; }
    if id == 12 { return "find"; }
    if id == 13 { return "result"; }
    if id == 14 { return "input"; }
    if id == 15 { return "list"; }
    if id == 16 { return "start"; }
    if id == 17 { return "end"; }
    return "unknown";
}

root struct SynTable {
    offs: i64[>..] = [],
    lens: i64[>..] = [],
    ids: i32[>..] = [],
    arena: u8[>..] = [],
}

fn syn_put(syn: dictionary<u64, i32>&, aliases: SynTable&,
           word: const u8[:], id: i32) {
    syn.insert(fnv64(word), id);
    let off = aliases.arena.len;
    aliases.arena.append(word);
    aliases.offs.push(off);
    aliases.lens.push(word.len);
    aliases.ids.push(id);
}

fn build_synonyms(syn: dictionary<u64, i32>&, aliases: SynTable&) {
    syn_put(syn, aliases, "compute", 1); syn_put(syn, aliases, "computes", 1);
    syn_put(syn, aliases, "computed", 1); syn_put(syn, aliases, "computing", 1);
    syn_put(syn, aliases, "calculate", 1); syn_put(syn, aliases, "calculates", 1);
    syn_put(syn, aliases, "calculated", 1); syn_put(syn, aliases, "calculating", 1);
    syn_put(syn, aliases, "calc", 1); syn_put(syn, aliases, "evaluate", 1); syn_put(syn, aliases, "eval", 1);
    syn_put(syn, aliases, "retry", 2); syn_put(syn, aliases, "retries", 2);
    syn_put(syn, aliases, "retried", 2); syn_put(syn, aliases, "retrying", 2);
    syn_put(syn, aliases, "attempt", 2); syn_put(syn, aliases, "attempts", 2);
    syn_put(syn, aliases, "attempted", 2); syn_put(syn, aliases, "tries", 2);
    syn_put(syn, aliases, "backoff", 3); syn_put(syn, aliases, "delay", 3);
    syn_put(syn, aliases, "delays", 3); syn_put(syn, aliases, "delayed", 3);
    syn_put(syn, aliases, "wait", 3); syn_put(syn, aliases, "waits", 3);
    syn_put(syn, aliases, "waiting", 3); syn_put(syn, aliases, "sleep", 3);
    syn_put(syn, aliases, "sleeps", 3); syn_put(syn, aliases, "pause", 3);
    syn_put(syn, aliases, "pauses", 3); syn_put(syn, aliases, "timeout", 3);
    syn_put(syn, aliases, "timeouts", 3);
    syn_put(syn, aliases, "window", 4); syn_put(syn, aliases, "windows", 4);
    syn_put(syn, aliases, "interval", 4); syn_put(syn, aliases, "intervals", 4);
    syn_put(syn, aliases, "span", 4); syn_put(syn, aliases, "period", 4); syn_put(syn, aliases, "duration", 4);
    syn_put(syn, aliases, "get", 5); syn_put(syn, aliases, "gets", 5); syn_put(syn, aliases, "getting", 5);
    syn_put(syn, aliases, "fetch", 5); syn_put(syn, aliases, "fetches", 5);
    syn_put(syn, aliases, "load", 5); syn_put(syn, aliases, "loads", 5);
    syn_put(syn, aliases, "read", 5); syn_put(syn, aliases, "reads", 5);
    syn_put(syn, aliases, "retrieve", 5); syn_put(syn, aliases, "retrieves", 5);
    syn_put(syn, aliases, "set", 6); syn_put(syn, aliases, "sets", 6); syn_put(syn, aliases, "setting", 6);
    syn_put(syn, aliases, "put", 6); syn_put(syn, aliases, "puts", 6);
    syn_put(syn, aliases, "store", 6); syn_put(syn, aliases, "stores", 6);
    syn_put(syn, aliases, "write", 6); syn_put(syn, aliases, "writes", 6);
    syn_put(syn, aliases, "assign", 6); syn_put(syn, aliases, "assigns", 6);
    syn_put(syn, aliases, "create", 7); syn_put(syn, aliases, "creates", 7);
    syn_put(syn, aliases, "created", 7); syn_put(syn, aliases, "make", 7); syn_put(syn, aliases, "makes", 7);
    syn_put(syn, aliases, "build", 7); syn_put(syn, aliases, "builds", 7);
    syn_put(syn, aliases, "construct", 7); syn_put(syn, aliases, "init", 7); syn_put(syn, aliases, "initialize", 7);
    syn_put(syn, aliases, "delete", 8); syn_put(syn, aliases, "deletes", 8);
    syn_put(syn, aliases, "deleted", 8); syn_put(syn, aliases, "remove", 8);
    syn_put(syn, aliases, "removes", 8); syn_put(syn, aliases, "removed", 8);
    syn_put(syn, aliases, "erase", 8); syn_put(syn, aliases, "destroy", 8); syn_put(syn, aliases, "drop", 8);
    syn_put(syn, aliases, "size", 9); syn_put(syn, aliases, "sizes", 9);
    syn_put(syn, aliases, "length", 9); syn_put(syn, aliases, "lengths", 9);
    syn_put(syn, aliases, "len", 9); syn_put(syn, aliases, "count", 9); syn_put(syn, aliases, "counts", 9);
    syn_put(syn, aliases, "capacity", 9);
    syn_put(syn, aliases, "error", 10); syn_put(syn, aliases, "errors", 10); syn_put(syn, aliases, "err", 10);
    syn_put(syn, aliases, "failure", 10); syn_put(syn, aliases, "failures", 10);
    syn_put(syn, aliases, "fault", 10); syn_put(syn, aliases, "exception", 10); syn_put(syn, aliases, "exceptions", 10);
    syn_put(syn, aliases, "check", 11); syn_put(syn, aliases, "checks", 11);
    syn_put(syn, aliases, "validate", 11); syn_put(syn, aliases, "validates", 11);
    syn_put(syn, aliases, "validation", 11); syn_put(syn, aliases, "verify", 11);
    syn_put(syn, aliases, "verifies", 11); syn_put(syn, aliases, "test", 11); syn_put(syn, aliases, "tests", 11);
    syn_put(syn, aliases, "find", 12); syn_put(syn, aliases, "finds", 12);
    syn_put(syn, aliases, "search", 12); syn_put(syn, aliases, "searches", 12);
    syn_put(syn, aliases, "lookup", 12); syn_put(syn, aliases, "locate", 12);
    syn_put(syn, aliases, "result", 13); syn_put(syn, aliases, "results", 13);
    syn_put(syn, aliases, "output", 13); syn_put(syn, aliases, "outputs", 13);
    syn_put(syn, aliases, "input", 14); syn_put(syn, aliases, "inputs", 14);
    syn_put(syn, aliases, "arg", 14); syn_put(syn, aliases, "args", 14);
    syn_put(syn, aliases, "argument", 14); syn_put(syn, aliases, "arguments", 14);
    syn_put(syn, aliases, "param", 14); syn_put(syn, aliases, "params", 14);
    syn_put(syn, aliases, "parameter", 14); syn_put(syn, aliases, "parameters", 14);
    syn_put(syn, aliases, "list", 15); syn_put(syn, aliases, "lists", 15);
    syn_put(syn, aliases, "array", 15); syn_put(syn, aliases, "arrays", 15);
    syn_put(syn, aliases, "item", 15); syn_put(syn, aliases, "items", 15);
    syn_put(syn, aliases, "vector", 15); syn_put(syn, aliases, "collection", 15);
    syn_put(syn, aliases, "start", 16); syn_put(syn, aliases, "starts", 16);
    syn_put(syn, aliases, "begin", 16); syn_put(syn, aliases, "begins", 16);
    syn_put(syn, aliases, "open", 16); syn_put(syn, aliases, "opens", 16);
    syn_put(syn, aliases, "end", 17); syn_put(syn, aliases, "ends", 17);
    syn_put(syn, aliases, "finish", 17); syn_put(syn, aliases, "finishes", 17);
    syn_put(syn, aliases, "stop", 17); syn_put(syn, aliases, "stops", 17);
    syn_put(syn, aliases, "close", 17); syn_put(syn, aliases, "closes", 17);
}

root struct TermBag {
    hashes: u64[>..] = [],
    weights: f64[>..] = [],
    names_off: i64[>..] = [],
    names_len: i64[>..] = [],
    arena: u8[>..] = [],
}

fn is_ascii_alpha(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
}

fn bag_norm(bag: TermBag&) -> f64 {
    var s: f64 = 0.0;
    for w in bag.weights { s += w * w; }
    return sqrt(s);
}

fn add_sem_word(word: const u8[:], syn: dictionary<u64, i32>&,
                bag: TermBag&, idx: dictionary<u64, i32>&,
                wgt: f64, keep_names: bool) {
    if word.len < 2 || word.len > 64 { return; }
    let wh = fnv64(word);
    let cid = syn.get(wh);
    var h = wh;
    if cid {
        let cn0 = syn_name(cid);
        h = fnv64(cn0);
    }
    let existing = idx.get(h);
    if existing {
        let ei = existing as i64;
        bag.weights[ei] = bag.weights[ei] + wgt;
        return;
    }
    let ni = bag.hashes.len;
    bag.hashes.push(h);
    bag.weights.push(wgt);
    idx.insert(h, ni as i32);
    if keep_names {
        let off = bag.arena.len;
        if cid {
            let cn1 = syn_name(cid);
            bag.arena.append(cn1);
        } else {
            bag.arena.append(word);
        }
        bag.names_off.push(off);
        bag.names_len.push(bag.arena.len - off);
    }
}

fn extract_terms(data: const u8[:], norm: const u32[:],
                 roff: const i32[:], rlen: const i32[:],
                 syn: dictionary<u64, i32>&, bag: TermBag&,
                 idx: dictionary<u64, i32>&, keep_names: bool) {
    var wb: u8[64] = [0; 64];
    var wlen: i64 = 0;
    for ti in 0..norm.len {
        let code = norm[ti];
        var wgt: f64 = 0.0;
        if code == 1 { wgt = SEM_ID_WEIGHT; }
        else if code >= 100 && code <= 183 { wgt = SEM_KEYWORD_WEIGHT; }
        else { continue; }
        let off = roff[ti] as i64;
        let len = rlen[ti] as i64;
        var k: i64 = 0;
        while k < len {
            let b = data[off + k];
            if !is_ascii_alpha(b) {
                if wlen > 0 {
                    add_sem_word(wb[..wlen], syn, bag, idx, wgt, keep_names);
                    wlen = 0;
                }
                k++;
                continue;
            }
            if wlen > 0 && b >= 'A' && b <= 'Z' {
                let prev = data[off + k - 1];
                let prev_lower = (prev >= 'a' && prev <= 'z') ||
                                 (prev >= '0' && prev <= '9');
                let prev_upper = prev >= 'A' && prev <= 'Z';
                var next_lower = false;
                if k + 1 < len {
                    let nb = data[off + k + 1];
                    next_lower = nb >= 'a' && nb <= 'z';
                }
                if prev_lower || (prev_upper && next_lower) {
                    add_sem_word(wb[..wlen], syn, bag, idx, wgt, keep_names);
                    wlen = 0;
                }
            }
            if wlen >= 64 {
                add_sem_word(wb[..wlen], syn, bag, idx, wgt, keep_names);
                wlen = 0;
            }
            wb[wlen] = lower_byte(b);
            wlen++;
            k++;
        }
        if wlen > 0 {
            add_sem_word(wb[..wlen], syn, bag, idx, wgt, keep_names);
            wlen = 0;
        }
    }
}

fn bytes_cmp(a: const u8[:], b: const u8[:]) -> i64 {
    let n = min(a.len, b.len);
    var i = 0;
    while i < n {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
        i++;
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

fn sem_term_less(bag: const TermBag&, a: i32, b: i32) -> bool {
    let ai = a as i64;
    let bi = b as i64;
    let ao = bag.names_off[ai];
    let al = bag.names_len[ai];
    let bo = bag.names_off[bi];
    let bl = bag.names_len[bi];
    let c = bytes_cmp(bag.arena[ao..ao + al], bag.arena[bo..bo + bl]);
    if c != 0 { return c < 0; }
    return a < b;
}

struct SemMatch {
    fid: i32,
    poff: i64,
    plen: i64,
    score: f64,
    dot: f64,
    coverage: f64,
    shared_off: i64,
    shared_len: i32,
    doc_terms: i32,
}

root struct SemOut {
    matches: SemMatch[>..] = [],
    m_rel: u8[>..] = [],
    shared_ids: i32[>..] = [],
}

fn sem_anchor_add(anchors: dictionary<u64, bool>&, word: const u8[:]) {
    if word.len < 2 || word.len > 64 { return; }
    anchors.insert(fnv64(word), true);
}

// Build a sound lexical preflight for semantic mode.  Every canonical query
// term is expanded to all raw alias words that map to it, so a file can be
// skipped before tokenization only when none of its ASCII words can possibly
// reach any query term.  Hash collisions only cause extra candidates, never
// false negatives.
fn sem_build_anchors(syn: dictionary<u64, i32>&, aliases: SynTable&,
                     qbag: TermBag&, anchors: dictionary<u64, bool>&) {
    for qi in 0..qbag.hashes.len {
        let off = qbag.names_off[qi];
        let len = qbag.names_len[qi];
        let name = qbag.arena[off..off + len];
        let cid_opt = syn.get(fnv64(name));
        var cid: i32 = 0;
        if cid_opt { cid = cid_opt; }
        if cid > 0 {
            for ai in 0..aliases.ids.len {
                if aliases.ids[ai] == cid {
                    let ao = aliases.offs[ai];
                    let al = aliases.lens[ai];
                    let word = aliases.arena[ao..ao + al];
                    sem_anchor_add(anchors, word);
                }
            }
        } else {
            sem_anchor_add(anchors, name);
        }
    }
}

// Scan raw file bytes with the same ASCII/camelCase word splitting as
// extract_terms, but without building token or term vectors.  Comments and
// strings may produce false positives, which is safe for a preflight gate.
fn sem_file_has_anchor(text: const u8[:], anchors: dictionary<u64, bool>&) -> bool {
    var wb: u8[64] = [0; 64];
    var wlen: i64 = 0;
    for i in 0..text.len {
        let b = text[i];
        if !is_ascii_alpha(b) {
            if wlen > 0 {
                if wlen >= 2 && anchors.contains(fnv64(wb[..wlen])) { return true; }
                wlen = 0;
            }
            continue;
        }
        if wlen > 0 && b >= 'A' && b <= 'Z' {
            let prev = text[i - 1];
            let prev_lower = (prev >= 'a' && prev <= 'z') ||
                             (prev >= '0' && prev <= '9');
            let prev_upper = prev >= 'A' && prev <= 'Z';
            var next_lower = false;
            if i + 1 < text.len {
                let nb = text[i + 1];
                next_lower = nb >= 'a' && nb <= 'z';
            }
            if prev_lower || (prev_upper && next_lower) {
                if wlen >= 2 && anchors.contains(fnv64(wb[..wlen])) { return true; }
                wlen = 0;
            }
        }
        if wlen >= 64 {
            if anchors.contains(fnv64(wb[..wlen])) { return true; }
            wlen = 0;
        }
        wb[wlen] = lower_byte(b);
        wlen++;
    }
    if wlen >= 2 && anchors.contains(fnv64(wb[..wlen])) { return true; }
    return false;
}

fn run_semantic(ld: Loaded&, root: const u8[:],
                kw: dictionary<const u8[:], u32>&,
                syn: dictionary<u64, i32>&, aliases: SynTable&,
                qbag: TermBag&, min_score: f64,
                bc: BloomCache&, bmap: dictionary<const u8[:], i64>&,
                sem: SemOut&, scanned_out: i64&, skipped_out: i64&) {
    let qnormv = bag_norm(qbag);
    var qtotal: f64 = 0.0;
    for w in qbag.weights { qtotal += w; }
    var scanned: i64 = 0;
    var skipped: i64 = 0;
    if qnormv <= 0.0 { scanned_out = 0; skipped_out = 0; return; }
    var anchors = dictionary<u64, bool> {};
    sem_build_anchors(syn, aliases, qbag, anchors);
    for fid in 0..ld.n_files {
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
        // Advisory bloom preflight: skip file contents only when the bloom
        // proves no canonical query term is present and live metadata matches
        // the indexed snapshot.  Anything else falls through to live scan.
        if bc.ok && qbag.hashes.len > 0 {
            if bloom_preflight_skip(bc, bmap, path, fid, ld,
                                    qbag.hashes, false) {
                skipped += 1;
                continue;
            }
        }
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        if anchors.count > 0 && !sem_file_has_anchor(text, anchors) {
            skipped += 1;
            continue;
        }
        let lang = ld.file_lang[fid];
        var cnorm: u32[>..] = [];
        var croff: i32[>..] = [];
        var crlen: i32[>..] = [];
        let cnt = tokenize(text, lang, kw, cnorm, croff, crlen, MAX_FILE_TOKENS);
        if cnt < 0 || cnorm.len == 0 { continue; }
        scanned += 1;
        var dbag = TermBag { .. };
        var didx = dictionary<u64, i32> {};
        extract_terms(text, cnorm, croff, crlen, syn, dbag, didx, false);
        if dbag.hashes.len == 0 { continue; }
        let dnormv = bag_norm(dbag);
        if dnormv <= 0.0 { continue; }

        var dot: f64 = 0.0;
        var qwshared: f64 = 0.0;
        var shared_ids: i32[>..] = [];
        for qi in 0..qbag.hashes.len {
            let di = didx.get(qbag.hashes[qi]);
            if di {
                let dii = di as i64;
                let wq = qbag.weights[qi];
                let wd = dbag.weights[dii];
                dot += wq * wd;
                qwshared += wq;
                shared_ids.push(qi as i32);
            }
        }
        if shared_ids.len == 0 { continue; }
        var score = dot / (qnormv * dnormv);
        // Cosine similarity is mathematically in [0, 1]; snap floating-point
        // rounding near 1.0 so an identical document is not rejected by
        // --min-score 1.0 (and never reports a score above 1.0).
        if score > 0.999999999 { score = 1.0; }
        if score < min_score { continue; }

        // Sort shared canonical terms lexicographically.
        for a in 1..shared_ids.len {
            let key = shared_ids[a];
            var b = a - 1;
            while b >= 0 && sem_term_less(qbag, key, shared_ids[b]) {
                shared_ids[b + 1] = shared_ids[b];
                b--;
            }
            shared_ids[b + 1] = key;
        }
        let soff = sem.shared_ids.len;
        for id in shared_ids { sem.shared_ids.push(id); }
        let poff = sem.m_rel.len;
        if rl > 0 {
            sem.m_rel.append(ld.relbuf[ro..ro + rl]);
            sem.m_rel.push('/');
        }
        sem.m_rel.append(ld.file_name[no..no + nl]);
        let plen = sem.m_rel.len - poff;
        sem.matches.push(SemMatch {
            fid: fid as i32, poff: poff, plen: plen, score: score,
            dot: dot, coverage: qwshared / qtotal, shared_off: soff,
            shared_len: shared_ids.len as i32, doc_terms: dbag.hashes.len as i32,
        });
    }
    scanned_out = scanned;
    skipped_out = skipped;
}

// ---------------------------------------------------------------------------
// relational shape pattern mode
//
// Query files are compiled into token-shape pattern elements.  Literal
// keywords/punctuation match by shape, numbers/strings match by shape,
// literal identifiers match raw bytes, `$name` binds one identifier token
// (repeated names must match the same raw bytes), `$_` matches one arbitrary
// token, and `...` matches any gap of zero or more tokens.  Matching is a
// deterministic token-level search over every indexed file; no AST grammar
// is required, so the same pattern vocabulary works across languages.
// ---------------------------------------------------------------------------

struct PatElem {
    kind: i32,
    code: u32,
    off: i64,
    len: i64,
    var_id: i32,
}

root struct PatPlan {
    elems: PatElem[>..] = [],
    seg_off: i64[>..] = [],
    seg_len: i64[>..] = [],
    var_off: i64[>..] = [],
    var_len: i64[>..] = [],
    var_uses: i32[>..] = [],
    nonwild: i64 = 0,
    wildcards: i64 = 0,
}

struct PatMatch {
    fid: i32,
    line: i32,
    span_end: i32,
    run: i32,
    ptokens: i32,
    poff: i64,
    plen: i64,
    cap_base: i32,
    score: f64,
}

root struct PatOut {
    matches: PatMatch[>..] = [],
    m_rel: u8[>..] = [],
    cap_off: i64[>..] = [],
    cap_len: i64[>..] = [],
    cap_arena: u8[>..] = [],
}

fn bytes_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    let m = needle.len;
    if m == 0 { return true; }
    if m > hay.len { return false; }
    let first = needle[0];
    let last = hay.len - m;
    var i = 0;
    while i <= last {
        if hay[i] == first {
            var j = 1;
            while j < m && hay[i + j] == needle[j] { j++; }
            if j == m { return true; }
        }
        i++;
    }
    return false;
}

// Sound pattern preflight: every literal keyword, identifier or punctuation
// token in the pattern must occur as raw bytes in a matching file.  NUM/STR
// literals match by shape and metavariables/wildcards impose no byte anchor.
fn pat_anchors_present(qtext: const u8[:], text: const u8[:],
                       offs: const i64[:], lens: const i64[:]) -> bool {
    for i in 0..offs.len {
        let o = offs[i];
        let l = lens[i];
        if !bytes_contains(text, qtext[o..o + l]) { return false; }
    }
    return true;
}

// Failed-state memo for the pattern matcher.  Key = (segment index, minimum
// start, bound variable value classes).  Without this, a pattern with several
// wildcard gaps over repeated tokens can backtrack combinatorially.
root struct PatMemo {
    cap: i64 = 0,
    nvars: i64 = 0,
    head: i32[>..] = [],
    next: i32[>..] = [],
    mseg: i32[>..] = [],
    mfrom: i32[>..] = [],
    binds: i32[>..] = [],
}

fn byte_eq(a: const u8[:], aoff: i64, alen: i64,
           b: const u8[:], boff: i64, blen: i64) -> bool {
    if alen != blen { return false; }
    var i: i64 = 0;
    while i < alen {
        if a[aoff + i] != b[boff + i] { return false; }
        i++;
    }
    return true;
}

fn compile_pattern(plan: PatPlan&, qtext: const u8[:], qnorm: const u32[:],
                   qroff: const i32[:], qrlen: const i32[:]) -> i32 {
    var ti: i64 = 0;
    while ti < qnorm.len {
        let off = qroff[ti] as i64;
        let len = qrlen[ti] as i64;
        if len == 1 && qtext[off] == '.' && ti + 2 < qnorm.len &&
           qrlen[ti + 1] == 1 && qtext[qroff[ti + 1] as i64] == '.' &&
           qrlen[ti + 2] == 1 && qtext[qroff[ti + 2] as i64] == '.' {
            plan.elems.push(PatElem { kind: 1, code: 0, off: 0, len: 0, var_id: -1 });
            ti += 3;
            continue;
        }
        if len > 1 && qtext[off] == '$' {
            if len == 2 && qtext[off + 1] == '_' {
                plan.elems.push(PatElem { kind: 3, code: 0, off: off, len: len, var_id: -1 });
                ti += 1;
                continue;
            }
            let noff = off + 1;
            let nlen = len - 1;
            var vid: i32 = -1;
            for vi in 0..plan.var_off.len {
                if byte_eq(qtext, plan.var_off[vi], plan.var_len[vi], qtext, noff, nlen) {
                    vid = vi as i32;
                    break;
                }
            }
            if vid < 0 {
                if plan.var_off.len >= 64 { return 2; }
                vid = plan.var_off.len as i32;
                plan.var_off.push(noff);
                plan.var_len.push(nlen);
                plan.var_uses.push(1);
            } else {
                let vi = vid as i64;
                plan.var_uses[vi] = plan.var_uses[vi] + 1;
            }
            plan.elems.push(PatElem { kind: 2, code: 0, off: noff, len: nlen, var_id: vid });
            ti += 1;
            continue;
        }
        plan.elems.push(PatElem { kind: 0, code: qnorm[ti], off: off, len: len, var_id: -1 });
        ti += 1;
    }

    // Build maximal contiguous token runs (segments).  Leading/trailing `...`
    // are redundant because matches may start/end anywhere; consecutive
    // wildcards collapse into one gap.
    var i: i64 = 0;
    while i < plan.elems.len && plan.elems[i].kind == 1 { i++; }
    var saw_wild = false;
    while i < plan.elems.len {
        let e = plan.elems[i];
        if e.kind == 1 {
            saw_wild = true;
            i++;
            continue;
        }
        if saw_wild {
            if plan.seg_off.len > 0 { plan.wildcards += 1; }
            saw_wild = false;
        }
        let start = i;
        while i < plan.elems.len {
            let x = plan.elems[i];
            if x.kind == 1 { break; }
            i++;
        }
        plan.seg_off.push(start);
        plan.seg_len.push(i - start);
        plan.nonwild += i - start;
    }
    if plan.seg_off.len == 0 { return 1; }
    if plan.wildcards > 32 { return 3; }
    return 0;
}

fn depth_delta(code: u32) -> i64 {
    if code == 512 + 40 || code == 512 + 91 || code == 512 + 123 { return 1; }
    if code == 512 + 41 || code == 512 + 93 || code == 512 + 125 { return -1; }
    return 0;
}

fn pat_memo_init(m: PatMemo&, nvars: i64, ntokens: i64) {
    m.nvars = nvars;
    var cap: i64 = 256;
    let want = ntokens * 2;
    while cap < want && cap < 65536 { cap = cap * 2; }
    m.cap = cap;
    for i in 0..cap { m.head.push(-1); }
}

fn pat_memo_hash(seg_i: i64, from: i64, b_cls: const i32[:], nvars: i64) -> u64 {
    var h: u64 = mix64((seg_i as u64) * 0x9E3779B97F4A7C15 + (from as u64));
    for vi in 0..nvars {
        let v = (b_cls[vi] as i64 + 1) as u64;
        h = mix64(h ^ (v * 0xBF58476D1CE4E5B9 + (vi as u64)));
    }
    return h;
}

fn pat_memo_has(m: PatMemo&, seg_i: i64, from: i64,
                b_cls: const i32[:], nvars: i64) -> bool {
    if m.cap <= 0 { return false; }
    let h = pat_memo_hash(seg_i, from, b_cls, nvars);
    var e = m.head[(h & ((m.cap - 1) as u64)) as i64];
    while e >= 0 {
        let ei = e as i64;
        if (m.mseg[ei] as i64) == seg_i && (m.mfrom[ei] as i64) == from {
            var same = true;
            let base = ei * nvars;
            for vi in 0..nvars {
                if m.binds[base + vi] != b_cls[vi] {
                    same = false;
                    break;
                }
            }
            if same { return true; }
        }
        e = m.next[ei];
    }
    return false;
}

fn pat_memo_add(m: PatMemo&, seg_i: i64, from: i64,
                b_cls: const i32[:], nvars: i64) {
    if m.cap <= 0 || m.mseg.len >= 131072 { return; }
    let h = pat_memo_hash(seg_i, from, b_cls, nvars);
    let bi = (h & ((m.cap - 1) as u64)) as i64;
    let idx = m.mseg.len as i32;
    m.mseg.push(seg_i as i32);
    m.mfrom.push(from as i32);
    for vi in 0..nvars { m.binds.push(b_cls[vi]); }
    m.next.push(m.head[bi]);
    m.head[bi] = idx;
}

fn pat_elem_matches(e: PatElem, qtext: const u8[:], ctext: const u8[:],
                    cnorm: const u32[:], croff: const i32[:], crlen: const i32[:],
                    ci: i64, use_classes: bool, id_class: const i32[:],
                    var_uses: const i32[:],
                    b_off: i64[>..]&, b_len: i64[>..]&,
                    b_cls: i32[>..]&, new_ids: i32[64]&, nnew: i64&) -> bool {
    if e.kind == 3 { return true; }
    let ccode = cnorm[ci];
    if e.kind == 2 {
        if ccode != 1 { return false; }
        let vid = e.var_id as i64;
        let co = croff[ci] as i64;
        let cl = crlen[ci] as i64;
        if b_cls[vid] != 0 {
            return byte_eq(ctext, b_off[vid], b_len[vid], ctext, co, cl);
        }
        var ckey: i32 = 1;
        if use_classes {
            if var_uses[e.var_id as i64] > 1 {
                let cid = id_class[ci];
                if cid < 0 { return false; }
                ckey = cid + 1;
            }
        }
        b_cls[vid] = ckey;
        b_off[vid] = co;
        b_len[vid] = cl;
        if nnew < 64 {
            new_ids[nnew] = e.var_id;
            nnew += 1;
        }
        return true;
    }
    if e.code == 1 {
        if ccode != 1 { return false; }
        return byte_eq(qtext, e.off, e.len, ctext, croff[ci] as i64, crlen[ci] as i64);
    }
    return ccode == e.code;
}

fn pat_segment_at(plan: PatPlan&, seg_i: i64, start: i64,
                  qtext: const u8[:], ctext: const u8[:],
                  cnorm: const u32[:], croff: const i32[:], crlen: const i32[:],
                  use_classes: bool, id_class: const i32[:],
                  b_off: i64[>..]&, b_len: i64[>..]&, b_cls: i32[>..]&,
                  new_ids: i32[64]&, nnew: i64&) -> bool {
    let eo = plan.seg_off[seg_i];
    let el = plan.seg_len[seg_i];
    if start < 0 || start + el > cnorm.len { return false; }
    for k in 0..el {
        let e = plan.elems[eo + k];
        if !pat_elem_matches(e, qtext, ctext, cnorm, croff, crlen, start + k,
                             use_classes, id_class, plan.var_uses,
                             b_off, b_len, b_cls, new_ids, nnew) {
            var r: i64 = 0;
            while r < nnew {
                b_cls[new_ids[r] as i64] = 0;
                r++;
            }
            return false;
        }
    }
    return true;
}

recursive fn pat_try_from(plan: PatPlan&, seg_i: i64, from: i64,
                          suffix_min: const i64[:],
                          qtext: const u8[:], ctext: const u8[:],
                          cnorm: const u32[:], croff: const i32[:], crlen: const i32[:],
                          pref: const i64[:], blocks: const Blocks&, use_classes: bool,
                          id_class: const i32[:],
                          b_off: i64[>..]&, b_len: i64[>..]&, b_cls: i32[>..]&,
                          memo: PatMemo&, nvars: i64,
                          out_start: i64&, out_end: i64&) -> bool {
    let nseg = plan.seg_off.len;
    let seg_len = plan.seg_len[seg_i];
    let max_start = cnorm.len - suffix_min[seg_i];
    if max_start < from { return false; }
    if pat_memo_has(memo, seg_i, from, b_cls, nvars) { return false; }
    var new_ids: i32[64] = [0; 64];
    var base: i64 = 0;
    if seg_i > 0 { base = pref[from]; }
    var start = from;
    while start <= max_start {
        // For gaps after the first run, `...` is scope-aware: it cannot
        // consume a token that drops delimiter depth below the depth at the
        // start of the gap.  A closing delimiter can still be matched by the
        // next pattern segment at `start`.
        if seg_i > 0 {
            if pref[start] < base { break; }
            if block_gap_crossed(blocks, from, start) { break; }
        }
        var nnew: i64 = 0;
        if pat_segment_at(plan, seg_i, start, qtext, ctext, cnorm, croff, crlen,
                          use_classes, id_class, b_off, b_len, b_cls,
                          new_ids, nnew) {
            let next = start + seg_len;
            if seg_i + 1 >= nseg {
                if seg_i == 0 { out_start = start; }
                out_end = next;
                return true;
            }
            if pat_try_from(plan, seg_i + 1, next, suffix_min, qtext, ctext,
                            cnorm, croff, crlen, pref, blocks, use_classes, id_class,
                            b_off, b_len, b_cls, memo, nvars,
                            out_start, out_end) {
                if seg_i == 0 { out_start = start; }
                return true;
            }
            var r: i64 = 0;
            while r < nnew {
                b_cls[new_ids[r] as i64] = 0;
                r++;
            }
        }
        start++;
    }
    pat_memo_add(memo, seg_i, from, b_cls, nvars);
    return false;
}

fn run_pattern(ld: Loaded&, root: const u8[:],
               kw: dictionary<const u8[:], u32>&, plan: PatPlan&,
               qtext: const u8[:], bc: BloomCache&,
               bmap: dictionary<const u8[:], i64>&,
               pat: PatOut&, scanned_out: i64&, skipped_out: i64&) {
    var suffix_min: i64[>..] = [];
    for i in 0..plan.seg_off.len { suffix_min.push(0); }
    var acc: i64 = 0;
    var si = plan.seg_off.len;
    while si > 0 {
        si--;
        acc += plan.seg_len[si];
        suffix_min[si] = acc;
    }
    let nvars = plan.var_off.len;
    let nseg = plan.seg_off.len;
    var has_repeat = false;
    for vi in 0..nvars {
        if plan.var_uses[vi] > 1 { has_repeat = true; }
    }
    let use_classes = nseg > 1 && has_repeat;
    // Deduplicated raw-byte anchors for the preflight gate.
    var anchor_off: i64[>..] = [];
    var anchor_len: i64[>..] = [];
    var anchor_hashes: u64[>..] = [];
    for ei in 0..plan.elems.len {
        let e = plan.elems[ei];
        if e.kind != 0 { continue; }
        if !(e.code == 1 || e.code >= 100) { continue; }
        var dup = false;
        for ai in 0..anchor_off.len {
            if anchor_len[ai] == e.len &&
               byte_eq(qtext, anchor_off[ai], anchor_len[ai],
                       qtext, e.off, e.len) {
                dup = true;
                break;
            }
        }
        if !dup {
            anchor_off.push(e.off);
            anchor_len.push(e.len);
            anchor_hashes.push(fnv64(qtext[e.off..e.off + e.len]));
        }
    }
    var scanned: i64 = 0;
    var skipped: i64 = 0;
    for fid in 0..ld.n_files {
        if (ld.file_tokens[fid] as i64) < plan.nonwild {
            skipped += 1;
            continue;
        }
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
        // Advisory bloom preflight over raw token bytes.  Definite misses
        // are skipped only after live metadata confirms the indexed snapshot;
        // edits, missing sidecars and metadata changes fall through live.
        if bc.ok && anchor_hashes.len > 0 {
            if bloom_preflight_skip(bc, bmap, path, fid, ld,
                                    anchor_hashes, true) {
                skipped += 1;
                continue;
            }
        }
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        if anchor_off.len > 0 &&
           !pat_anchors_present(qtext, text, anchor_off, anchor_len) {
            skipped += 1;
            continue;
        }
        let lang = ld.file_lang[fid];
        var cnorm: u32[>..] = [];
        var croff: i32[>..] = [];
        var crlen: i32[>..] = [];
        let cnt = tokenize(text, lang, kw, cnorm, croff, crlen, MAX_FILE_TOKENS);
        if cnt < 0 || cnorm.len == 0 { continue; }
        scanned += 1;
        if (cnorm.len as i64) < plan.nonwild { continue; }

        var pref: i64[>..] = [];
        if nseg > 1 {
            pref.push(0);
            for ci in 0..cnorm.len {
                pref.push(pref[ci] + depth_delta(cnorm[ci]));
            }
        }
        // Canonical exact equality classes for ID tokens are needed only when
        // failed-state memoization must distinguish repeated metavariable
        // bindings.  Patterns with no gaps, no variables, or only single-use
        // variables skip this clustering pass entirely.  Hash collisions are
        // resolved with byte comparison against the chain representative.
        var id_class: i32[>..] = [];
        if use_classes {
            for ci in 0..cnorm.len { id_class.push(-1); }
            var cls_head = dictionary<u64, i32> {};
            var cls_pos: i32[>..] = [];
            var cls_next: i32[>..] = [];
            for ci in 0..cnorm.len {
                if cnorm[ci] != 1 { continue; }
                let tokoff = croff[ci] as i64;
                let toklen = crlen[ci] as i64;
                let th = fnv64(text[tokoff..tokoff + toklen]);
                let oh = cls_head.get(th);
                var old_head: i32 = 0;
                if oh { old_head = oh; }
                var cur = old_head;
                var found: i32 = -1;
                while cur != 0 {
                    let ki = (cur - 1) as i64;
                    let ppos = cls_pos[ki] as i64;
                    if byte_eq(text, croff[ppos] as i64, crlen[ppos] as i64,
                               text, tokoff, toklen) {
                        found = (cur - 1) as i32;
                        break;
                    }
                    cur = cls_next[ki];
                }
                if found < 0 {
                    found = cls_pos.len as i32;
                    cls_pos.push(ci as i32);
                    cls_next.push(old_head);
                    cls_head.insert(th, found + 1);
                }
                id_class[ci] = found;
            }
        }
        var b_off: i64[>..] = [];
        var b_len: i64[>..] = [];
        var b_cls: i32[>..] = [];
        for vi in 0..nvars {
            b_off.push(0);
            b_len.push(0);
            b_cls.push(0);
        }
        var memo = PatMemo { .. };
        if nseg > 1 { pat_memo_init(memo, nvars, cnorm.len); }
        var cblocks = Blocks { .. };
        if nseg > 1 {
            build_blocks(text, lang, cnorm, croff, crlen, cblocks);
        }
        var out_start: i64 = 0;
        var out_end: i64 = 0;
        if !pat_try_from(plan, 0, 0, suffix_min, qtext, text, cnorm, croff, crlen,
                         pref, cblocks, use_classes, id_class, b_off, b_len, b_cls,
                         memo, nvars, out_start, out_end) {
            continue;
        }
        let span = out_end - out_start;
        if span <= 0 { continue; }
        let line = line_of(text, croff[out_start] as i64);
        let p_end_off = (croff[out_end - 1] as i64) + (crlen[out_end - 1] as i64);
        let span_end = line_of(text, p_end_off);
        let poff = pat.m_rel.len;
        if rl > 0 {
            pat.m_rel.append(ld.relbuf[ro..ro + rl]);
            pat.m_rel.push('/');
        }
        pat.m_rel.append(ld.file_name[no..no + nl]);
        let plen = pat.m_rel.len - poff;
        let cap_base = pat.cap_off.len as i32;
        for vi in 0..nvars {
            let bo = b_off[vi];
            let bl = b_len[vi];
            pat.cap_off.push(pat.cap_arena.len);
            pat.cap_len.push(bl);
            pat.cap_arena.append(text[bo..bo + bl]);
        }
        let score = (plan.nonwild as f64) / (span as f64);
        pat.matches.push(PatMatch {
            fid: fid as i32, line: line as i32, span_end: span_end as i32,
            run: span as i32,
            ptokens: plan.nonwild as i32, poff: poff, plen: plen,
            cap_base: cap_base, score: score,
        });
    }
    scanned_out = scanned;
    skipped_out = skipped;
}

// ---------------------------------------------------------------------------
// patch-sibling / change-by-example mode
//
// Accepts a unified diff hunk or a before/after pair, derives the pre-fix
// token shape and the fixed signature, and live-scans indexed files for
// unfixed structural siblings.  This is a review assistant: it finds shapes
// that still resemble the pre-fix code and do not contain the fix shape; it
// is not a dataflow/taint analyzer and does not patch files.
// ---------------------------------------------------------------------------

struct PatchMatch {
    fid: i32,
    line: i32,
    span_end: i32,
    run: i32,
    qlen: i32,
    poff: i64,
    plen: i64,
    score: f64,
    shape: f64,
    raw: f64,
}

root struct PatchOut {
    matches: PatchMatch[>..] = [],
    m_rel: u8[>..] = [],
}

fn patch_line_end(data: const u8[:], i: i64) -> i64 {
    var p = i;
    while p < data.len && data[p] != '\n' { p++; }
    return p;
}

fn patch_starts(data: const u8[:], s: i64, e: i64,
                prefix: const u8[:]) -> bool {
    if e - s < prefix.len { return false; }
    for k in 0..prefix.len {
        if data[s + k] != prefix[k] { return false; }
    }
    return true;
}

fn patch_dec(data: const u8[:], pos: i64, e: i64) -> i64, i64 {
    var p = pos;
    var v: i64 = 0;
    var any = false;
    while p < e && data[p] >= '0' && data[p] <= '9' {
        any = true;
        v = v * 10 + ((data[p] - '0') as i64);
        p++;
    }
    if !any { return 0, -1; }
    return v, p;
}

// Parse `@@ -old_start[,old_count] +new_start[,new_count] @@`.
fn patch_hunk_counts(data: const u8[:], s: i64, e: i64) -> i64, i64 {
    var p = s;
    while p < e && data[p] != '-' { p++; }
    if p >= e { return -1, -1; }
    p++;
    let os, p1 = patch_dec(data, p, e);
    if p1 < 0 { return -1, -1; }
    p = p1;
    var oc: i64 = 1;
    if p < e && data[p] == ',' {
        let c, p2 = patch_dec(data, p + 1, e);
        if p2 < 0 { return -1, -1; }
        oc = c;
        p = p2;
    }
    while p < e && data[p] != '+' { p++; }
    if p >= e { return -1, -1; }
    p++;
    let ns, p3 = patch_dec(data, p, e);
    if p3 < 0 { return -1, -1; }
    p = p3;
    var nc: i64 = 1;
    if p < e && data[p] == ',' {
        let c, p4 = patch_dec(data, p + 1, e);
        if p4 < 0 { return -1, -1; }
        nc = c;
    }
    return oc, nc;
}

// Find the changed hunk with the largest number of +/- lines.  Returns
// 0 on failure or 1 with hunk [start,end) and the +++ path slice offsets.
fn patch_find_hunk(data: const u8[:]) -> i64, i64, i64, i64, i64 {
    var i: i64 = 0;
    var in_h = false;
    var hstart: i64 = 0;
    var old_left: i64 = 0;
    var new_left: i64 = 0;
    var hchanged: i64 = 0;
    var cur_path_off: i64 = -1;
    var cur_path_len: i64 = 0;
    var best_changed: i64 = 0;
    var best_start: i64 = 0;
    var best_end: i64 = 0;
    var best_path_off: i64 = -1;
    var best_path_len: i64 = 0;
    while i < data.len {
        let s = i;
        let e = patch_line_end(data, i);
        let next = if e < data.len { e + 1 } else { e };
        if !in_h {
            if patch_starts(data, s, e, "@@ ") {
                let oc, nc = patch_hunk_counts(data, s + 3, e);
                if oc >= 0 && nc >= 0 {
                    in_h = true;
                    hstart = next;
                    old_left = oc;
                    new_left = nc;
                    hchanged = 0;
                }
                i = next;
                continue;
            }
            if patch_starts(data, s, e, "+++ ") {
                var po = s + 4;
                var pe = e;
                while po < pe && (data[po] == ' ' || data[po] == '\t') { po++; }
                while pe > po && (data[pe - 1] == '\r' || data[pe - 1] == '\n') { pe--; }
                var path_end = po;
                while path_end < pe && data[path_end] != '\t' { path_end++; }
                if path_end - po > 2 && data[po] == 'b' && data[po + 1] == '/' {
                    po += 2;
                }
                if !(path_end - po == 9 && data[po..path_end] == "/dev/null") {
                    if path_end > po {
                        cur_path_off = po;
                        cur_path_len = path_end - po;
                    }
                }
                i = next;
                continue;
            }
            i = next;
            continue;
        }
        if s == e {
            if hchanged > best_changed {
                best_changed = hchanged; best_start = hstart; best_end = s;
                best_path_off = cur_path_off; best_path_len = cur_path_len;
            }
            in_h = false;
            i = next;
            continue;
        }
        let c = data[s];
        if c == '\\' {
            i = next;
            continue;
        }
        if c == ' ' {
            if old_left <= 0 || new_left <= 0 {
                if hchanged > best_changed {
                    best_changed = hchanged; best_start = hstart; best_end = s;
                    best_path_off = cur_path_off; best_path_len = cur_path_len;
                }
                in_h = false;
                continue;
            }
            old_left--; new_left--;
        } else if c == '-' {
            if old_left <= 0 {
                if hchanged > best_changed {
                    best_changed = hchanged; best_start = hstart; best_end = s;
                    best_path_off = cur_path_off; best_path_len = cur_path_len;
                }
                in_h = false;
                continue;
            }
            old_left--; hchanged++;
        } else if c == '+' {
            if new_left <= 0 {
                if hchanged > best_changed {
                    best_changed = hchanged; best_start = hstart; best_end = s;
                    best_path_off = cur_path_off; best_path_len = cur_path_len;
                }
                in_h = false;
                continue;
            }
            new_left--; hchanged++;
        } else {
            // Unexpected line (for example a malformed/truncated hunk or a
            // new file header): close the current hunk and reprocess it.
            if hchanged > best_changed {
                best_changed = hchanged; best_start = hstart; best_end = s;
                best_path_off = cur_path_off; best_path_len = cur_path_len;
            }
            in_h = false;
            continue;
        }
        i = next;
        if in_h && old_left == 0 && new_left == 0 {
            if hchanged > best_changed {
                best_changed = hchanged; best_start = hstart; best_end = next;
                best_path_off = cur_path_off; best_path_len = cur_path_len;
            }
            in_h = false;
        }
    }
    if in_h && hchanged > best_changed {
        best_changed = hchanged; best_start = hstart; best_end = data.len;
        best_path_off = cur_path_off; best_path_len = cur_path_len;
    }
    if best_changed <= 0 { return 0, 0, 0, 0, 0; }
    return 1, best_start, best_end, best_path_off, best_path_len;
}

fn patch_fill_hunk(data: const u8[:], start: i64, end: i64,
                   before: u8[>..]&, after: u8[>..]&) -> bool {
    var i = start;
    while i < end && i < data.len {
        let s = i;
        let e = patch_line_end(data, i);
        let next = if e < data.len { e + 1 } else { e };
        if s < e {
            let c = data[s];
            if c == ' ' {
                before.append(data[s + 1..e]);
                before.push('\n');
                after.append(data[s + 1..e]);
                after.push('\n');
            } else if c == '-' {
                before.append(data[s + 1..e]);
                before.push('\n');
            } else if c == '+' {
                after.append(data[s + 1..e]);
                after.push('\n');
            }
        }
        i = next;
    }
    return before.len > 0 && after.len > 0;
}

fn patch_tok_equal(a: const u8[:], aoff: i32, alen: i32,
                   b: const u8[:], boff: i32, blen: i32) -> bool {
    return raw_token_equal(a, aoff, alen, b, boff, blen);
}

fn patch_norm_equal(a: const u32[:], b: const u32[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn patch_anchors_present_any(text: const u8[:], qtext: const u8[:],
                             offs: const i64[:], lens: const i64[:]) -> bool {
    for ai in 0..offs.len {
        let o = offs[ai];
        let l = lens[ai];
        if bytes_contains(text, qtext[o..o + l]) { return true; }
    }
    return false;
}

fn best_sub_match(qnorm: const u32[:], cnorm: const u32[:],
                  prev: i32[:], cur: i32[:]) -> i64, i64, i64 {
    var best: i64 = 0;
    var qstart: i64 = 0;
    var cstart: i64 = 0;
    var qi: i64 = 0;
    while qi < qnorm.len {
        if qi % 2 == 0 {
            let b, x, y = dp_row(qnorm[qi], cnorm, prev, cur, qi);
            if b > best { best = b; qstart = x - b + 1; cstart = y - b + 1; }
        } else {
            let b, x, y = dp_row(qnorm[qi], cnorm, cur, prev, qi);
            if b > best { best = b; qstart = x - b + 1; cstart = y - b + 1; }
        }
        qi++;
    }
    return best, qstart, cstart;
}

fn patch_shape_occurs(hay: const u32[:], needle: const u32[:]) -> bool {
    if needle.len == 0 { return false; }
    if needle.len > hay.len { return false; }
    var i = 0;
    while i + needle.len <= hay.len {
        var j = 0;
        while j < needle.len && hay[i + j] == needle[j] { j++; }
        if j == needle.len { return true; }
        i++;
    }
    return false;
}

fn run_patch(ld: Loaded&, root: const u8[:],
             kw: dictionary<const u8[:], u32>&,
             btext: const u8[:], bnorm: const u32[:],
             broff: const i32[:], brlen: const i32[:],
             atext: const u8[:], anorm: const u32[:],
             aroff: const i32[:], arlen: const i32[:],
             bch_start: i64, bch_end: i64,
             ach_start: i64, ach_end: i64,
             bc: BloomCache&, bmap: dictionary<const u8[:], i64>&,
             min_shape: f64, min_score: f64, exclude: const u8[:],
             out: PatchOut&, scanned_out: i64&, skipped_out: i64&,
             excluded_out: i64&, anchors_out: i64&) {
    let bn = bnorm.len;
    let bfloor = partial_floor(bn);
    let shapes_same = patch_norm_equal(bnorm, anorm);
    // Stable anchors from the changed pre-fix span only.  An accepted match
    // span must cover that span, so each keyword/punctuation token inside it
    // is guaranteed to occur in the candidate file.  Identifier/literal-only
    // changes yield no anchor and fall back to unskipped live scanning.
    var anchor_off: i64[>..] = [];
    var anchor_len: i64[>..] = [];
    var anchor_hashes: u64[>..] = [];
    for ti in bch_start..bch_end {
        let code = bnorm[ti];
        let stable = (code >= 100 && code <= 183) || code >= 512;
        if !stable { continue; }
        let o = broff[ti] as i64;
        let l = brlen[ti] as i64;
        var dup = false;
        for ai in 0..anchor_off.len {
            if anchor_len[ai] == l &&
               byte_eq(btext, anchor_off[ai], anchor_len[ai], btext, o, l) {
                dup = true;
                break;
            }
        }
        if !dup {
            anchor_off.push(o);
            anchor_len.push(l);
            anchor_hashes.push(fnv64(btext[o..o + l]));
        }
    }
    var scanned: i64 = 0;
    var skipped: i64 = 0;
    var excluded: i64 = 0;
    for fid in 0..ld.n_files {
        if (ld.file_tokens[fid] as i64) < bfloor { continue; }
        let dir_id = ld.file_dir[fid] as i64;
        let ro = ld.dir_off[dir_id];
        let rl = ld.dir_len[dir_id];
        let no = ld.file_noff[fid];
        let nl = ld.file_nlen[fid];
        var rel: u8[>..] = [];
        if rl > 0 {
            rel.append(ld.relbuf[ro..ro + rl]);
            rel.push('/');
        }
        rel.append(ld.file_name[no..no + nl]);
        if exclude.len > 0 && rel == exclude {
            excluded += 1;
            continue;
        }
        var path: u8[>..] = [];
        path.append(root);
        path.push('/');
        path.append(rel);
        if bc.ok && anchor_hashes.len > 0 {
            if bloom_preflight_skip_any(bc, bmap, path, fid, ld, anchor_hashes) {
                skipped += 1;
                continue;
            }
        }
        var text: u8[>..] = [];
        if !read_file(path, text) { continue; }
        if text.len == 0 || text.len > MAX_FILE_BYTES { continue; }
        if binary_like(text) { continue; }
        if anchor_off.len > 0 &&
           !patch_anchors_present_any(text, btext, anchor_off, anchor_len) {
            skipped += 1;
            continue;
        }
        let lang = ld.file_lang[fid];
        var cnorm: u32[>..] = [];
        var croff: i32[>..] = [];
        var crlen: i32[>..] = [];
        let cnt = tokenize(text, lang, kw, cnorm, croff, crlen, MAX_FILE_TOKENS);
        if cnt < 0 || cnorm.len == 0 { continue; }
        scanned += 1;
        if (cnorm.len as i64) < bfloor { continue; }

        var run: i64 = 0;
        var qstart: i64 = 0;
        var cstart: i64 = 0;
        let fullpos = find_sub(cnorm, bnorm);
        if fullpos >= 0 {
            run = bn;
            qstart = 0;
            cstart = fullpos;
        } else {
            var prev: i32[>..] = [];
            var cur: i32[>..] = [];
            for j in 0..cnorm.len { prev.push(0); cur.push(0); }
            let r, qs, cs = best_sub_match(bnorm, cnorm, prev, cur);
            run = r; qstart = qs; cstart = cs;
        }
        if run < bfloor { continue; }
        let coverage = (run as f64) / (bn as f64);
        if coverage < min_shape { continue; }

        // The matched span must cover the changed region (for pure insertion,
        // the insertion boundary), so unchanged context alone is not enough.
        if bch_start == bch_end {
            if !(qstart <= bch_start && qstart + run >= bch_start) { continue; }
        } else {
            if !(qstart <= bch_start && qstart + run >= bch_end) { continue; }
        }

        // Already-fixed copies are excluded.  Raw-only changes (same token
        // shape) compare the changed span against post-fix raw tokens at the
        // same alignment.  Structural changes look for the post-fix changed
        // shape near the matched site.
        var fixed = false;
        if shapes_same {
            let blen_mid = bch_end - bch_start;
            let alen_mid = ach_end - ach_start;
            if blen_mid == alen_mid && blen_mid > 0 {
                var same_after = true;
                for off in 0..blen_mid {
                    let qi = bch_start + off;
                    let ci = cstart + (qi - qstart);
                    if ci < 0 || ci >= cnorm.len { same_after = false; break; }
                    let ai = ach_start + off;
                    if !patch_tok_equal(text, croff[ci], crlen[ci],
                                        atext, aroff[ai], arlen[ai]) {
                        same_after = false;
                        break;
                    }
                }
                if same_after { fixed = true; }
            }
        } else if ach_end > ach_start {
            let amid_len = ach_end - ach_start;
            let blen_mid = bch_end - bch_start;
            let cmid = cstart + (bch_start - qstart);
            let ws = max(0, cmid - amid_len - 2);
            let we = min(cnorm.len, cmid + blen_mid + amid_len + 2);
            if we - ws >= amid_len &&
               patch_shape_occurs(cnorm[ws..we], anorm[ach_start..ach_end]) {
                fixed = true;
            }
        }
        if fixed { continue; }

        let raw_agree = raw_agreement(btext, broff, brlen, qstart,
                                      text, croff, crlen, cstart, run);
        let raw_ratio = raw_agree as f64 / run as f64;
        let score = 0.70 * coverage + 0.30 * raw_ratio;
        if score < min_score { continue; }
        let line = line_of(text, croff[cstart] as i64);
        let p_end_off = (croff[cstart + run - 1] as i64) +
                        (crlen[cstart + run - 1] as i64);
        let span_end = line_of(text, p_end_off);
        let poff = out.m_rel.len;
        out.m_rel.append(rel);
        let plen = out.m_rel.len - poff;
        out.matches.push(PatchMatch {
            fid: fid as i32, line: line as i32, span_end: span_end as i32,
            run: run as i32,
            qlen: bn as i32, poff: poff, plen: plen, score: score,
            shape: coverage, raw: raw_ratio,
        });
    }
    scanned_out = scanned;
    skipped_out = skipped;
    excluded_out = excluded;
    anchors_out = anchor_hashes.len;
}

// ---------------------------------------------------------------------------
// HGC: headless proof-carrying cross-domain evidence graph (gprobe.graph.v1)
// ---------------------------------------------------------------------------
// Nodes: source_snapshot | source_region | binary | binary_function |
//        artifact | query | space
// Edges: matches | clone_of | corresponds_to | called_by | calls |
//        references_string | contained_in | changed_in | same_as | supports |
//        contradicts | stale | no_evidence
// Every edge carries a bounded receipt; storage is an append-only JSONL event
// log with locked append, byte/event/field caps and compaction.

fn gs_set_str(dst: u8[>..]&, src: const u8[:]) {
    dst.clear();
    for b in src { dst.push(b); }
}

fn graph_slice_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn graph_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    let hexd = "0123456789abcdef";
    for b in s {
        if b == '"' { out.push('\\'); out.push('"'); }
        else if b == '\\' { out.push('\\'); out.push('\\'); }
        else if b == '\n' { out.push('\\'); out.push('n'); }
        else if b == '\r' { out.push('\\'); out.push('r'); }
        else if b == '\t' { out.push('\\'); out.push('t'); }
        else if b < 0x20 {
            out.push('\\'); out.push('u'); out.push('0'); out.push('0');
            out.push(hexd[((b >> 4) & 15) as i64] as u8);
            out.push(hexd[(b & 15) as i64] as u8);
        } else {
            out.push(b);
        }
    }
    out.push('"');
}

fn graph_space_valid(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 32 { return false; }
    if graph_slice_eq(s, ".") || graph_slice_eq(s, "..") { return false; }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
                 (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.';
        if !ok { return false; }
    }
    return true;
}

fn graph_node_type_valid(s: const u8[:]) -> bool {
    return graph_slice_eq(s, "source_snapshot") ||
           graph_slice_eq(s, "source_region") ||
           graph_slice_eq(s, "binary") ||
           graph_slice_eq(s, "binary_function") ||
           graph_slice_eq(s, "artifact") ||
           graph_slice_eq(s, "query") ||
           graph_slice_eq(s, "space");
}

fn graph_relation_valid(s: const u8[:]) -> bool {
    return graph_slice_eq(s, "matches") ||
           graph_slice_eq(s, "clone_of") ||
           graph_slice_eq(s, "corresponds_to") ||
           graph_slice_eq(s, "called_by") ||
           graph_slice_eq(s, "calls") ||
           graph_slice_eq(s, "references_string") ||
           graph_slice_eq(s, "contained_in") ||
           graph_slice_eq(s, "changed_in") ||
           graph_slice_eq(s, "same_as") ||
           graph_slice_eq(s, "supports") ||
           graph_slice_eq(s, "contradicts") ||
           graph_slice_eq(s, "stale") ||
           graph_slice_eq(s, "no_evidence");
}

fn graph_positive_relation(s: const u8[:]) -> bool {
    return graph_slice_eq(s, "matches") || graph_slice_eq(s, "clone_of") ||
           graph_slice_eq(s, "corresponds_to") || graph_slice_eq(s, "called_by") ||
           graph_slice_eq(s, "calls") || graph_slice_eq(s, "references_string") ||
           graph_slice_eq(s, "same_as") || graph_slice_eq(s, "supports");
}

root struct SrcInfo {
    ok: bool = false,
    file_hash: u8[>..] = [],
    quote_hash: u8[>..] = [],
    span_start: i64 = 0,
    span_end: i64 = 0,
}

root struct GInput {
    kind: i32 = 0,
    rel: u8[>..] = [],
    subj: u8[>..] = [],
    skey: u8[>..] = [],
    stype: u8[>..] = [],
    obj: u8[>..] = [],
    okey: u8[>..] = [],
    otype: u8[>..] = [],
    tool: u8[>..] = [],
    tool_version: u8[>..] = [],
    engine: u8[>..] = [],
    engine_version: u8[>..] = [],
    status: u8[>..] = [],
    confidence: u8[>..] = [],
    evidence_class: u8[>..] = [],
    source_root: u8[>..] = [],
    source_path: u8[>..] = [],
    snapshot: u8[>..] = [],
    root_hash: u8[>..] = [],
    file_hash: u8[>..] = [],
    quote_hash: u8[>..] = [],
    span_start: i64 = 0,
    span_end: i64 = 0,
    binary_id: u8[>..] = [],
    binary_path: u8[>..] = [],
    artifact_id: u8[>..] = [],
    function: u8[>..] = [],
    address: u8[>..] = [],
    pseudocode_line: i64 = 0,
    instruction_address: u8[>..] = [],
    instruction_bytes: u8[>..] = [],
    binary_file_hash: u8[>..] = [],
    evidence_hash: u8[>..] = [],
    score: f64 = 0.0,
    shape: f64 = 0.0,
    exact: f64 = 0.0,
    expires_at: i64 = 0,
}

struct GEvent {
    kind: i32,
    observed_at: i64,
    expires_at: i64,
    span_start: i64,
    span_end: i64,
    pseudocode_line: i64,
    receipt_ts: i64,
    score: f64,
    shape: f64,
    exact: f64,
    id_o: i32, id_l: i32,
    obs_o: i32, obs_l: i32,
    rel_o: i32, rel_l: i32,
    subj_o: i32, subj_l: i32,
    skey_o: i32, skey_l: i32,
    stype_o: i32, stype_l: i32,
    obj_o: i32, obj_l: i32,
    okey_o: i32, okey_l: i32,
    otype_o: i32, otype_l: i32,
    tool_o: i32, tool_l: i32,
    toolv_o: i32, toolv_l: i32,
    engine_o: i32, engine_l: i32,
    enginev_o: i32, enginev_l: i32,
    status_o: i32, status_l: i32,
    conf_o: i32, conf_l: i32,
    evc_o: i32, evc_l: i32,
    sroot_o: i32, sroot_l: i32,
    spath_o: i32, spath_l: i32,
    snap_o: i32, snap_l: i32,
    rooth_o: i32, rooth_l: i32,
    fhash_o: i32, fhash_l: i32,
    qhash_o: i32, qhash_l: i32,
    bid_o: i32, bid_l: i32,
    bpath_o: i32, bpath_l: i32,
    art_o: i32, art_l: i32,
    func_o: i32, func_l: i32,
    addr_o: i32, addr_l: i32,
    iaddr_o: i32, iaddr_l: i32,
    ibytes_o: i32, ibytes_l: i32,
    bfh_o: i32, bfh_l: i32,
    evh_o: i32, evh_l: i32,
}

root struct Graph {
    blob: u8[>..] = [],
    events: GEvent[>..] = [],
    path: u8[>..] = [],
    space: u8[>..] = [],
    added: i64 = 0,
    corrupt: i64 = 0,
}

fn graph_cache_base() -> u8[>..] {
    var out: u8[>..] = [];
    var dir: u8[>..] = [];
    if env("GPROBE_CACHE_DIR", dir) && dir.len > 0 {
        gs_set_str(out, dir);
        return out;
    }
    var home: u8[>..] = [];
    if env("HOME", home) && home.len > 0 {
        for b in home { out.push(b); }
        out.append("/.cache/gprobe");
        return out;
    }
    out.append("/tmp/gprobe-cache");
    return out;
}

fn graph_space_path(space: const u8[:]) -> u8[>..] {
    var out = graph_cache_base();
    out.append("/graph/");
    for b in space { out.push(b); }
    return out;
}

fn graph_file_path(space: const u8[:]) -> u8[>..] {
    var out = graph_space_path(space);
    out.append("/events.jsonl");
    return out;
}

fn graph_ensure_dirs(space: const u8[:]) {
    let base = graph_cache_base();
    if !is_dir(base) { make_dir(base); }
    var root: u8[>..] = [];
    for b in base { root.push(b); }
    root.append("/graph");
    if !is_dir(root) { make_dir(root); }
    let sp = graph_space_path(space);
    if !is_dir(sp) { make_dir(sp); }
}

fn graph_append_hex16(out: u8[>..]&, v: u64) {
    append_hex64(out, mix64(v));
}

fn graph_blobs_eq(g: Graph&, a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for k in 0..a.len {
        if a[k] != b[k] { return false; }
    }
    return true;
}

fn gblob_put(g: Graph&, s: const u8[:], cap: i64) -> i32, i32 {
    var n = s.len;
    if n > cap {
        n = cap;
        while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    }
    let o = g.blob.len as i32;
    for k in 0..n { g.blob.push(s[k]); }
    return o, n as i32;
}

fn gblob_get(g: Graph&, o: i32, l: i32) -> const u8[:] {
    let a = o as i64;
    let b = a + (l as i64);
    return g.blob[a..b];
}

fn gtake(g: Graph&, root: json::Node?, key: const u8[:], cap: i64) -> i32, i32 {
    let s, ok = json::as_string(json::member(root, key));
    if !ok || s.len == 0 { return 0, 0; }
    return gblob_put(g, s, cap);
}

fn graph_key_eq_ev(g: Graph&, ao: i32, al: i32, bo: i32, bl: i32) -> bool {
    return graph_blobs_eq(g, gblob_get(g, ao, al), gblob_get(g, bo, bl));
}

fn graph_receipt_json(g: Graph&, ev: GEvent, out: u8[>..]&) {
    out.append("{\"tool\":");
    graph_json_str(out, gblob_get(g, ev.tool_o, ev.tool_l));
    out.append(",\"tool_version\":");
    graph_json_str(out, gblob_get(g, ev.toolv_o, ev.toolv_l));
    out.append(",\"engine\":");
    graph_json_str(out, gblob_get(g, ev.engine_o, ev.engine_l));
    out.append(",\"engine_version\":");
    graph_json_str(out, gblob_get(g, ev.enginev_o, ev.enginev_l));
    out.append(",\"status\":");
    graph_json_str(out, gblob_get(g, ev.status_o, ev.status_l));
    out.append(",\"confidence\":");
    graph_json_str(out, gblob_get(g, ev.conf_o, ev.conf_l));
    out.append(",\"evidence_class\":");
    graph_json_str(out, gblob_get(g, ev.evc_o, ev.evc_l));
    out.append(",\"source\":{\"root\":");
    graph_json_str(out, gblob_get(g, ev.sroot_o, ev.sroot_l));
    out.append(",\"path\":");
    graph_json_str(out, gblob_get(g, ev.spath_o, ev.spath_l));
    out.append(",\"snapshot\":");
    graph_json_str(out, gblob_get(g, ev.snap_o, ev.snap_l));
    out.append(",\"root_hash\":");
    graph_json_str(out, gblob_get(g, ev.rooth_o, ev.rooth_l));
    out.append(",\"file_hash\":");
    graph_json_str(out, gblob_get(g, ev.fhash_o, ev.fhash_l));
    out.append(",\"span\":{\"start_line\":");
    format_int(out, ev.span_start);
    out.append(",\"end_line\":");
    format_int(out, ev.span_end);
    out.append("},\"quote_hash\":");
    graph_json_str(out, gblob_get(g, ev.qhash_o, ev.qhash_l));
    out.append("},\"binary\":{\"binary_id\":");
    graph_json_str(out, gblob_get(g, ev.bid_o, ev.bid_l));
    out.append(",\"path\":");
    graph_json_str(out, gblob_get(g, ev.bpath_o, ev.bpath_l));
    out.append(",\"artifact_id\":");
    graph_json_str(out, gblob_get(g, ev.art_o, ev.art_l));
    out.append(",\"function\":");
    graph_json_str(out, gblob_get(g, ev.func_o, ev.func_l));
    out.append(",\"address\":");
    graph_json_str(out, gblob_get(g, ev.addr_o, ev.addr_l));
    out.append(",\"pseudocode_line\":");
    format_int(out, ev.pseudocode_line);
    out.append(",\"instruction_address\":");
    graph_json_str(out, gblob_get(g, ev.iaddr_o, ev.iaddr_l));
    out.append(",\"instruction_bytes\":");
    graph_json_str(out, gblob_get(g, ev.ibytes_o, ev.ibytes_l));
    if ev.bfh_l > 0 {
        out.append(",\"binary_file_hash\":");
        graph_json_str(out, gblob_get(g, ev.bfh_o, ev.bfh_l));
    }
    if ev.evh_l > 0 {
        out.append(",\"evidence_hash\":");
        graph_json_str(out, gblob_get(g, ev.evh_o, ev.evh_l));
    }
    out.append("},\"scores\":{\"score\":");
    append_fixed4(out, ev.score);
    out.append(",\"shape\":");
    append_fixed4(out, ev.shape);
    out.append(",\"exact\":");
    append_fixed4(out, ev.exact);
    out.append("},\"timestamp\":");
    format_int(out, ev.receipt_ts);
    out.push('}');
}

fn graph_ev_json(g: Graph&, ev: GEvent, out: u8[>..]&) {
    out.append("{\"schema\":");
    graph_json_str(out, GRAPH_SCHEMA);
    out.append(",\"id\":");
    graph_json_str(out, gblob_get(g, ev.id_o, ev.id_l));
    out.append(",\"obs\":");
    graph_json_str(out, gblob_get(g, ev.obs_o, ev.obs_l));
    out.append(",\"kind\":");
    graph_json_str(out, if ev.kind == 1 { "no_evidence" } else { "relation" });
    out.append(",\"relation\":");
    graph_json_str(out, gblob_get(g, ev.rel_o, ev.rel_l));
    out.append(",\"subject\":");
    graph_json_str(out, gblob_get(g, ev.subj_o, ev.subj_l));
    out.append(",\"subject_key\":");
    graph_json_str(out, gblob_get(g, ev.skey_o, ev.skey_l));
    out.append(",\"subject_type\":");
    graph_json_str(out, gblob_get(g, ev.stype_o, ev.stype_l));
    out.append(",\"object\":");
    graph_json_str(out, gblob_get(g, ev.obj_o, ev.obj_l));
    out.append(",\"object_key\":");
    graph_json_str(out, gblob_get(g, ev.okey_o, ev.okey_l));
    out.append(",\"object_type\":");
    graph_json_str(out, gblob_get(g, ev.otype_o, ev.otype_l));
    out.append(",\"receipt\":");
    graph_receipt_json(g, ev, out);
    out.append(",\"observed_at\":");
    format_int(out, ev.observed_at);
    out.append(",\"expires_at\":");
    format_int(out, ev.expires_at);
    out.push('}');
}

fn graph_parse_line(g: Graph&, lv: const u8[:]) -> bool {
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(lv, doc, dec);
    if !root { return false; }
    let schema, sok = json::as_string(json::member(root, "schema"));
    if !sok || !graph_slice_eq(schema, GRAPH_SCHEMA) { return false; }
    let ks, kok = json::as_string(json::member(root, "kind"));
    if !kok { return false; }
    var kind: i32 = 0;
    if graph_slice_eq(ks, "no_evidence") { kind = 1; }
    else if graph_slice_eq(ks, "relation") { kind = 0; }
    else { return false; }
    let rel, rok = json::as_string(json::member(root, "relation"));
    if !rok || !graph_relation_valid(rel) { return false; }
    if kind == 1 && !graph_slice_eq(rel, "no_evidence") { return false; }
    if kind == 0 && graph_slice_eq(rel, "no_evidence") { return false; }
    let id, iok = json::as_string(json::member(root, "id"));
    let obs, ook = json::as_string(json::member(root, "obs"));
    let subj, sjok = json::as_string(json::member(root, "subject"));
    let skey, skok = json::as_string(json::member(root, "subject_key"));
    let stype, stok = json::as_string(json::member(root, "subject_type"));
    let obj, ojok = json::as_string(json::member(root, "object"));
    let okey, okok = json::as_string(json::member(root, "object_key"));
    let otype, otok = json::as_string(json::member(root, "object_type"));
    if !iok || id.len == 0 || !ook || obs.len == 0 || !sjok || !skok || skey.len == 0 ||
       !stok || !graph_node_type_valid(stype) || !ojok || !okok || okey.len == 0 ||
       !otok || !graph_node_type_valid(otype) {
        return false;
    }
    let rc = json::member(root, "receipt");
    if !rc { return false; }
    let tool, tok = json::as_string(json::member(rc, "tool"));
    let toolv, tvok = json::as_string(json::member(rc, "tool_version"));
    let eng, eok = json::as_string(json::member(rc, "engine"));
    let engv, evok = json::as_string(json::member(rc, "engine_version"));
    let st, stsok = json::as_string(json::member(rc, "status"));
    let cf, cfok = json::as_string(json::member(rc, "confidence"));
    let evc, evcok = json::as_string(json::member(rc, "evidence_class"));
    let ts, tsok = json::as_i64(json::member(rc, "timestamp"));
    if !tok || tool.len == 0 || !tvok || toolv.len == 0 || !eok || eng.len == 0 ||
       !evok || engv.len == 0 || !stsok || st.len == 0 || !cfok || cf.len == 0 ||
       !evcok || evc.len == 0 || !tsok || ts <= 0 {
        return false;
    }
    let src = json::member(rc, "source");
    let bin = json::member(rc, "binary");
    let spn = json::member(src, "span");
    let sc = json::member(rc, "scores");
    let observed_at, _oa = json::as_i64(json::member(root, "observed_at"));
    let expires_at, _ea = json::as_i64(json::member(root, "expires_at"));
    let span_s, _ss = json::as_i64(json::member(spn, "start_line"));
    let span_e, _se = json::as_i64(json::member(spn, "end_line"));
    let pl, _pl = json::as_i64(json::member(bin, "pseudocode_line"));
    let score, _s1 = json::as_f64(json::member(sc, "score"));
    let shape, _s2 = json::as_f64(json::member(sc, "shape"));
    let exact, _s3 = json::as_f64(json::member(sc, "exact"));

    let id_o, id_l = gblob_put(g, id, 48);
    let obs_o, obs_l = gblob_put(g, obs, 64);
    let rel_o, rel_l = gblob_put(g, rel, 32);
    let subj_o, subj_l = gblob_put(g, subj, 160);
    let skey_o, skey_l = gblob_put(g, skey, 160);
    let stype_o, stype_l = gblob_put(g, stype, 24);
    let obj_o, obj_l = gblob_put(g, obj, 160);
    let okey_o, okey_l = gblob_put(g, okey, 160);
    let otype_o, otype_l = gblob_put(g, otype, 24);
    let tool_o, tool_l = gblob_put(g, tool, 32);
    let toolv_o, toolv_l = gblob_put(g, toolv, 24);
    let eng_o, eng_l = gblob_put(g, eng, 32);
    let engv_o, engv_l = gblob_put(g, engv, 32);
    let st_o, st_l = gblob_put(g, st, 32);
    let cf_o, cf_l = gblob_put(g, cf, 32);
    let evc_o, evc_l = gblob_put(g, evc, 24);
    let sroot_o, sroot_l = gtake(g, src, "root", 420);
    let spath_o, spath_l = gtake(g, src, "path", 260);
    let snap_o, snap_l = gtake(g, src, "snapshot", 80);
    let rooth_o, rooth_l = gtake(g, src, "root_hash", 80);
    let fhash_o, fhash_l = gtake(g, src, "file_hash", 80);
    let qhash_o, qhash_l = gtake(g, src, "quote_hash", 80);
    let bid_o, bid_l = gtake(g, bin, "binary_id", 80);
    let bpath_o, bpath_l = gtake(g, bin, "path", 420);
    let art_o, art_l = gtake(g, bin, "artifact_id", 80);
    let func_o, func_l = gtake(g, bin, "function", 160);
    let addr_o, addr_l = gtake(g, bin, "address", 32);
    let iaddr_o, iaddr_l = gtake(g, bin, "instruction_address", 32);
    let ibytes_o, ibytes_l = gtake(g, bin, "instruction_bytes", 80);
    let bfh_o, bfh_l = gtake(g, bin, "binary_file_hash", 80);
    let evh_o, evh_l = gtake(g, bin, "evidence_hash", 80);
    g.events.push(GEvent {
        kind: kind, observed_at: observed_at, expires_at: expires_at,
        span_start: span_s, span_end: span_e, pseudocode_line: pl,
        receipt_ts: ts, score: score, shape: shape, exact: exact,
        id_o: id_o, id_l: id_l, obs_o: obs_o, obs_l: obs_l,
        rel_o: rel_o, rel_l: rel_l,
        subj_o: subj_o, subj_l: subj_l, skey_o: skey_o, skey_l: skey_l,
        stype_o: stype_o, stype_l: stype_l,
        obj_o: obj_o, obj_l: obj_l, okey_o: okey_o, okey_l: okey_l,
        otype_o: otype_o, otype_l: otype_l,
        tool_o: tool_o, tool_l: tool_l, toolv_o: toolv_o, toolv_l: toolv_l,
        engine_o: eng_o, engine_l: eng_l, enginev_o: engv_o, enginev_l: engv_l,
        status_o: st_o, status_l: st_l, conf_o: cf_o, conf_l: cf_l,
        evc_o: evc_o, evc_l: evc_l,
        sroot_o: sroot_o, sroot_l: sroot_l, spath_o: spath_o, spath_l: spath_l,
        snap_o: snap_o, snap_l: snap_l, rooth_o: rooth_o, rooth_l: rooth_l,
        fhash_o: fhash_o, fhash_l: fhash_l, qhash_o: qhash_o, qhash_l: qhash_l,
        bid_o: bid_o, bid_l: bid_l, bpath_o: bpath_o, bpath_l: bpath_l,
        art_o: art_o, art_l: art_l, func_o: func_o, func_l: func_l,
        addr_o: addr_o, addr_l: addr_l, iaddr_o: iaddr_o, iaddr_l: iaddr_l,
        ibytes_o: ibytes_o, ibytes_l: ibytes_l,
        bfh_o: bfh_o, bfh_l: bfh_l, evh_o: evh_o, evh_l: evh_l,
    });
    return true;
}

fn graph_load(g: Graph&, space: const u8[:]) {
    g.blob.clear();
    g.events.clear();
    g.added = 0;
    g.corrupt = 0;
    g.space.clear();
    for b in space { g.space.push(b); }
    let p = graph_file_path(space);
    g.path.clear();
    for b in p { g.path.push(b); }
    if !file_exists(g.path) { return; }
    var data: u8[>..] = [];
    if !read_file(g.path, data) { g.corrupt++; return; }
    var st: i64 = 0;
    while st < data.len {
        var en = st;
        while en < data.len && data[en] != '\n' { en++; }
        if en > st {
            let lv = data[st..en];
            if !graph_parse_line(g, lv) { g.corrupt++; }
        }
        st = en + 1;
    }
}

fn graph_compact(g: Graph&) {
    if g.path.len == 0 || g.events.len == 0 { return; }
    let keep_bytes = GRAPH_MAX_BYTES / 2;
    let keep_events = GRAPH_MAX_EVENTS / 2;
    var st = g.events.len;
    var total: i64 = 0;
    while st > 0 && (g.events.len - st) < keep_events {
        var tmp: u8[>..] = [];
        graph_ev_json(g, g.events[st - 1], tmp);
        let add = tmp.len + 1;
        if st < g.events.len && total + add > keep_bytes { break; }
        total += add;
        st--;
    }
    if st >= g.events.len { st = g.events.len - 1; }
    var out: u8[>..] = [];
    for i in st..g.events.len {
        graph_ev_json(g, g.events[i], out);
        out.push('\n');
    }
    let rc = gs_graph_write(g.path, out);
    if rc == 0 {
        let kept = g.events.len - st;
        for i in 0..kept { g.events[i] = g.events[st + i]; }
        g.events.resize(kept);
    }
}

fn graph_append_raw(g: Graph&, line: const u8[:]) -> bool {
    if g.path.len == 0 || line.len == 0 { return false; }
    if g.space.len > 0 { graph_ensure_dirs(g.space[0..g.space.len]); }
    if g.events.len >= GRAPH_MAX_EVENTS { graph_compact(g); }
    var rc = gs_graph_append(g.path, line, GRAPH_MAX_BYTES);
    if rc == 1 {
        graph_compact(g);
        rc = gs_graph_append(g.path, line, GRAPH_MAX_BYTES);
    }
    if rc != 0 { return false; }
    g.added++;
    return true;
}

fn graph_contains_obs(g: Graph&, id: const u8[:], obs: const u8[:], now: i64) -> bool {
    for i in 0..g.events.len {
        let e = g.events[i];
        if graph_blobs_eq(g, gblob_get(g, e.id_o, e.id_l), id) &&
           graph_blobs_eq(g, gblob_get(g, e.obs_o, e.obs_l), obs) {
            if e.kind != 1 || e.expires_at > now { return true; }
        }
    }
    return false;
}

fn graph_or(s: const u8[:], fallback: const u8[:]) -> const u8[:] {
    if s.len == 0 { return fallback; }
    return s;
}

fn graph_add_event(g: Graph&, inp: GInput&) -> bool {
    if g.path.len == 0 { return false; }
    if g.added >= GRAPH_MAX_QUERY_EVENTS { return false; }
    if inp.rel.len == 0 && inp.kind != 1 { return false; }
    let rel: const u8[:] = if inp.rel.len > 0 { inp.rel } else { "no_evidence" };
    if !graph_relation_valid(rel) { return false; }
    var kind: i32 = inp.kind;
    if graph_slice_eq(rel, "no_evidence") { kind = 1; } else { kind = 0; }
    if !graph_node_type_valid(inp.stype) || !graph_node_type_valid(inp.otype) { return false; }
    let skey: const u8[:] = inp.skey;
    let okey: const u8[:] = inp.okey;
    if skey.len == 0 || okey.len == 0 || inp.subj.len == 0 || inp.obj.len == 0 { return false; }
    let now = time() as i64;
    var id: u8[>..] = [];
    id.append("e_");
    var idb: u8[>..] = [];
    for x in skey { idb.push(x); }
    idb.push(31);
    for x in rel { idb.push(x); }
    idb.push(31);
    for x in okey { idb.push(x); }
    graph_append_hex16(id, fnv64(idb));
    // observation id: deterministic over the evidence payload, excluding time.
    var ob: u8[>..] = [];
    for x in id { ob.push(x); }
    ob.push(31); for x in rel { ob.push(x); } ob.push(31);
    for x in skey { ob.push(x); } ob.push(31);
    for x in okey { ob.push(x); } ob.push(31);
    for x in inp.stype { ob.push(x); } ob.push(31);
    for x in inp.otype { ob.push(x); } ob.push(31);
    for x in inp.source_root { ob.push(x); } ob.push(31);
    for x in inp.source_path { ob.push(x); } ob.push(31);
    for x in inp.snapshot { ob.push(x); } ob.push(31);
    for x in inp.root_hash { ob.push(x); } ob.push(31);
    for x in inp.file_hash { ob.push(x); } ob.push(31);
    for x in inp.quote_hash { ob.push(x); } ob.push(31);
    for x in inp.binary_id { ob.push(x); } ob.push(31);
    for x in inp.function { ob.push(x); } ob.push(31);
    for x in inp.address { ob.push(x); } ob.push(31);
    for x in inp.instruction_address { ob.push(x); } ob.push(31);
    for x in inp.instruction_bytes { ob.push(x); } ob.push(31);
    for x in inp.binary_file_hash { ob.push(x); } ob.push(31);
    for x in inp.evidence_hash { ob.push(x); } ob.push(31);
    for x in inp.binary_path { ob.push(x); } ob.push(31);
    for x in inp.artifact_id { ob.push(x); } ob.push(31);
    var num: u8[>..] = [];
    format_int(num, inp.span_start); ob.append(num); ob.push(31);
    num.clear(); format_int(num, inp.span_end); ob.append(num); ob.push(31);
    num.clear(); format_int(num, inp.pseudocode_line); ob.append(num); ob.push(31);
    if inp.status.len > 0 { ob.append(inp.status); }
    ob.push(31);
    if inp.confidence.len > 0 { ob.append(inp.confidence); }
    ob.push(31);
    if inp.evidence_class.len > 0 { ob.append(inp.evidence_class); }
    ob.push(31);
    if inp.engine_version.len > 0 { ob.append(inp.engine_version); }
    var obs: u8[>..] = [];
    graph_append_hex16(obs, fnv64(ob));
    let obs_s = obs[0..obs.len];
    if graph_contains_obs(g, id[0..id.len], obs_s, now) { return false; }

    let tool_s = graph_or(inp.tool, "gprobe");
    let toolv_s = graph_or(inp.tool_version, GPROBE_VERSION);
    let engine_s = graph_or(inp.engine, "gprobe");
    let enginev_s = graph_or(inp.engine_version, GPROBE_VERSION);
    let status_s = graph_or(inp.status, "candidate");
    let conf_s = graph_or(inp.confidence, "candidate");
    let evc_s = graph_or(inp.evidence_class, "observed");
    let rel_s = rel;

    let id_o, id_l = gblob_put(g, id[0..id.len], 48);
    let obs_o, obs_l = gblob_put(g, obs_s, 64);
    let rel_o, rel_l = gblob_put(g, rel_s, 32);
    let subj_o, subj_l = gblob_put(g, inp.subj, 160);
    let skey_o, skey_l = gblob_put(g, skey, 160);
    let stype_o, stype_l = gblob_put(g, inp.stype, 24);
    let obj_o, obj_l = gblob_put(g, inp.obj, 160);
    let okey_o, okey_l = gblob_put(g, okey, 160);
    let otype_o, otype_l = gblob_put(g, inp.otype, 24);
    let tool_o, tool_l = gblob_put(g, tool_s, 32);
    let toolv_o, toolv_l = gblob_put(g, toolv_s, 24);
    let eng_o, eng_l = gblob_put(g, engine_s, 32);
    let engv_o, engv_l = gblob_put(g, enginev_s, 32);
    let st_o, st_l = gblob_put(g, status_s, 32);
    let cf_o, cf_l = gblob_put(g, conf_s, 32);
    let evc_o, evc_l = gblob_put(g, evc_s, 24);
    let sroot_o, sroot_l = gblob_put(g, inp.source_root, 420);
    let spath_o, spath_l = gblob_put(g, inp.source_path, 260);
    let snap_o, snap_l = gblob_put(g, inp.snapshot, 80);
    let rooth_o, rooth_l = gblob_put(g, inp.root_hash, 80);
    let fhash_o, fhash_l = gblob_put(g, inp.file_hash, 80);
    let qhash_o, qhash_l = gblob_put(g, inp.quote_hash, 80);
    let bid_o, bid_l = gblob_put(g, inp.binary_id, 80);
    let bpath_o, bpath_l = gblob_put(g, inp.binary_path, 420);
    let art_o, art_l = gblob_put(g, inp.artifact_id, 80);
    let func_o, func_l = gblob_put(g, inp.function, 160);
    let addr_o, addr_l = gblob_put(g, inp.address, 32);
    let iaddr_o, iaddr_l = gblob_put(g, inp.instruction_address, 32);
    let ibytes_o, ibytes_l = gblob_put(g, inp.instruction_bytes, 80);
    let bfh_o, bfh_l = gblob_put(g, inp.binary_file_hash, 80);
    let evh_o, evh_l = gblob_put(g, inp.evidence_hash, 80);
    var ev = GEvent {
        kind: kind, observed_at: now, expires_at: inp.expires_at,
        span_start: inp.span_start, span_end: inp.span_end,
        pseudocode_line: inp.pseudocode_line, receipt_ts: now,
        score: inp.score, shape: inp.shape, exact: inp.exact,
        id_o: id_o, id_l: id_l, obs_o: obs_o, obs_l: obs_l,
        rel_o: rel_o, rel_l: rel_l,
        subj_o: subj_o, subj_l: subj_l, skey_o: skey_o, skey_l: skey_l,
        stype_o: stype_o, stype_l: stype_l,
        obj_o: obj_o, obj_l: obj_l, okey_o: okey_o, okey_l: okey_l,
        otype_o: otype_o, otype_l: otype_l,
        tool_o: tool_o, tool_l: tool_l, toolv_o: toolv_o, toolv_l: toolv_l,
        engine_o: eng_o, engine_l: eng_l, enginev_o: engv_o, enginev_l: engv_l,
        status_o: st_o, status_l: st_l, conf_o: cf_o, conf_l: cf_l,
        evc_o: evc_o, evc_l: evc_l,
        sroot_o: sroot_o, sroot_l: sroot_l,
        spath_o: spath_o, spath_l: spath_l,
        snap_o: snap_o, snap_l: snap_l,
        rooth_o: rooth_o, rooth_l: rooth_l,
        fhash_o: fhash_o, fhash_l: fhash_l,
        qhash_o: qhash_o, qhash_l: qhash_l,
        bid_o: bid_o, bid_l: bid_l,
        bpath_o: bpath_o, bpath_l: bpath_l,
        art_o: art_o, art_l: art_l,
        func_o: func_o, func_l: func_l,
        addr_o: addr_o, addr_l: addr_l,
        iaddr_o: iaddr_o, iaddr_l: iaddr_l,
        ibytes_o: ibytes_o, ibytes_l: ibytes_l,
        bfh_o: bfh_o, bfh_l: bfh_l, evh_o: evh_o, evh_l: evh_l,
    };
    var line: u8[>..] = [];
    graph_ev_json(g, ev, line);
    line.push('\n');
    if !graph_append_raw(g, line) { return false; }
    g.events.push(ev);
    return true;
}

fn graph_hash_str(out: u8[>..]&, v: u64) {
    out.append("fnv64:");
    append_hex64(out, v);
}

fn graph_root_hash(root: const u8[:], idx_hash: u64) -> u8[>..] {
    var out: u8[>..] = [];
    graph_hash_str(out, mix64(fnv64(root) ^ idx_hash));
    return out;
}

fn graph_region_key(relpath: const u8[:], file_hash: const u8[:],
                    quote_hash: const u8[:], sl: i64, el: i64) -> u8[>..] {
    var b: u8[>..] = [];
    for x in relpath { b.push(x); } b.push(31);
    for x in file_hash { b.push(x); } b.push(31);
    for x in quote_hash { b.push(x); } b.push(31);
    var num: u8[>..] = [];
    format_int(num, sl); b.append(num); b.push(31);
    num.clear(); format_int(num, el); b.append(num);
    var out: u8[>..] = [];
    out.append("region:");
    append_hex64(out, mix64(fnv64(b)));
    return out;
}

fn graph_query_key(kind: const u8[:], p1: const u8[:], p2: const u8[:],
                   text: const u8[:]) -> u8[>..] {
    var b: u8[>..] = [];
    for x in kind { b.push(x); } b.push(31);
    for x in p1 { b.push(x); } b.push(31);
    for x in p2 { b.push(x); } b.push(31);
    for x in text { b.push(x); }
    var out: u8[>..] = [];
    out.append("query:");
    append_hex64(out, mix64(fnv64(b)));
    return out;
}

fn graph_line_count(text: const u8[:]) -> i64 {
    var n: i64 = 1;
    var i = 0;
    while i < text.len {
        if text[i] == '\n' { n++; }
        i++;
    }
    if text.len > 0 && text[text.len - 1] == '\n' { n--; }
    if n < 1 { n = 1; }
    return n;
}

fn graph_line_start(text: const u8[:], ln: i64) -> i64 {
    if ln <= 1 { return 0; }
    var cur: i64 = 1;
    var i = 0;
    while i < text.len {
        if text[i] == '\n' {
            cur++;
            i++;
            if cur == ln { return i; }
        } else {
            i++;
        }
    }
    return text.len;
}

fn graph_line_end(text: const u8[:], ln: i64) -> i64 {
    let s = graph_line_start(text, ln);
    var i = s;
    while i < text.len && text[i] != '\n' { i++; }
    return i;
}

fn graph_span_hash(text: const u8[:], sl: i64, el: i64) -> u64 {
    let s = graph_line_start(text, sl);
    let e = graph_line_end(text, el);
    if e < s { return fnv64(text[0..0]); }
    return fnv64(text[s..e]);
}

fn graph_source_info(root: const u8[:], relpath: const u8[:],
                     span_start: i64, span_end: i64, si: SrcInfo&) {
    si.ok = false;
    si.file_hash.clear();
    si.quote_hash.clear();
    si.span_start = span_start;
    si.span_end = span_end;
    var full: u8[>..] = [];
    for b in root { full.push(b); }
    if root.len > 0 && root[root.len - 1] != '/' { full.push('/'); }
    for b in relpath { full.push(b); }
    var text: u8[>..] = [];
    if !read_file(full, text) { return; }
    si.ok = true;
    var fh: u8[>..] = [];
    graph_hash_str(fh, fnv64(text));
    gs_set_str(si.file_hash, fh);
    var sl = span_start;
    var el = span_end;
    if sl < 1 { sl = 1; }
    let maxl = graph_line_count(text);
    if el < sl { el = maxl; }
    if el > maxl { el = maxl; }
    if el < sl { el = sl; }
    si.span_start = sl;
    si.span_end = el;
    var ph: u8[>..] = [];
    graph_hash_str(ph, graph_span_hash(text, sl, el));
    gs_set_str(si.quote_hash, ph);
}

fn graph_set_source_receipt(inp: GInput&, root: const u8[:], relpath: const u8[:],
                            snapshot: const u8[:], root_hash: const u8[:],
                            si: SrcInfo&) {
    gs_set_str(inp.source_root, root);
    gs_set_str(inp.source_path, relpath);
    gs_set_str(inp.snapshot, snapshot);
    gs_set_str(inp.root_hash, root_hash);
    gs_set_str(inp.file_hash, si.file_hash);
    gs_set_str(inp.quote_hash, si.quote_hash);
    inp.span_start = si.span_start;
    inp.span_end = si.span_end;
}

fn graph_ingest_region(g: Graph&, root: const u8[:], root_hash: const u8[:],
                       snapshot: const u8[:], qkey: const u8[:],
                       qname: const u8[:], relpath: const u8[:],
                       span_start: i64, span_end: i64, score: f64,
                       shape: f64, exact: f64, add_clone: bool) {
    var si = SrcInfo { .. };
    graph_source_info(root, relpath, span_start, span_end, si);
    if !si.ok { return; }
    let rkey = graph_region_key(relpath, si.file_hash, si.quote_hash,
                                si.span_start, si.span_end);
    var rdisp: u8[>..] = [];
    for b in relpath { rdisp.push(b); }
    rdisp.push(':');
    format_int(rdisp, si.span_start);
    rdisp.push('-');
    format_int(rdisp, si.span_end);

    // source region contained_in source snapshot
    var inside = GInput { .. };
    inside.rel.append("contained_in");
    gs_set_str(inside.subj, rdisp);
    gs_set_str(inside.skey, rkey);
    inside.stype.append("source_region");
    gs_set_str(inside.obj, root);
    gs_set_str(inside.okey, root_hash);
    inside.otype.append("source_snapshot");
    graph_set_source_receipt(inside, root, relpath, snapshot, root_hash, si);
    inside.status.append("observed");
    inside.confidence.append("observed");
    inside.evidence_class.append("observed");
    graph_add_event(g, inside);

    // query matches source region (always a candidate correspondence)
    var m = GInput { .. };
    m.rel.append("matches");
    gs_set_str(m.subj, qname);
    gs_set_str(m.skey, qkey);
    m.stype.append("query");
    gs_set_str(m.obj, rdisp);
    gs_set_str(m.okey, rkey);
    m.otype.append("source_region");
    graph_set_source_receipt(m, root, relpath, snapshot, root_hash, si);
    m.score = score; m.shape = shape; m.exact = exact;
    m.status.append("candidate");
    m.confidence.append("candidate");
    m.evidence_class.append("observed");
    graph_add_event(g, m);

    if add_clone {
        var c = GInput { .. };
        c.rel.append("clone_of");
        gs_set_str(c.subj, qname);
        gs_set_str(c.skey, qkey);
        c.stype.append("query");
        gs_set_str(c.obj, rdisp);
        gs_set_str(c.okey, rkey);
        c.otype.append("source_region");
        graph_set_source_receipt(c, root, relpath, snapshot, root_hash, si);
        c.score = score; c.shape = shape; c.exact = exact;
        c.status.append("candidate");
        c.confidence.append("candidate");
        c.evidence_class.append("observed");
        graph_add_event(g, c);
    }
}

fn graph_query_identity(kind: const u8[:], path: const u8[:],
                        extra: const u8[:], text: const u8[:]) -> u8[>..] {
    var hs: u8[>..] = [];
    graph_hash_str(hs, fnv64(text));
    return graph_query_key(kind, path, extra, hs);
}

fn graph_slice_less(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn graph_csv_match(csv: const u8[:], item: const u8[:]) -> bool {
    if csv.len == 0 { return true; }
    var st: i64 = 0;
    while st <= csv.len {
        var en = st;
        while en < csv.len && csv[en] != ',' { en++; }
        var s = st;
        var e = en;
        while s < e && csv[s] == ' ' { s++; }
        while e > s && csv[e - 1] == ' ' { e--; }
        if graph_slice_eq(csv[s..e], item) { return true; }
        st = en + 1;
    }
    return false;
}

fn graph_event_live(ev: GEvent, now: i64) -> bool {
    if ev.kind == 1 && ev.expires_at > 0 && ev.expires_at <= now { return false; }
    return true;
}

fn graph_event_stale(g: Graph&, ev: GEvent) -> bool {
    let spath = gblob_get(g, ev.spath_o, ev.spath_l);
    let fhash = gblob_get(g, ev.fhash_o, ev.fhash_l);
    if spath.len > 0 && fhash.len > 0 {
        let sroot = gblob_get(g, ev.sroot_o, ev.sroot_l);
        var si = SrcInfo { .. };
        graph_source_info(sroot, spath, ev.span_start, ev.span_end, si);
        if !si.ok { return true; }
        if !graph_blobs_eq(g, si.file_hash, fhash) { return true; }
    }
    let bpath = gblob_get(g, ev.bpath_o, ev.bpath_l);
    let bfh = gblob_get(g, ev.bfh_o, ev.bfh_l);
    if bpath.len > 0 && bfh.len > 0 {
        if !file_exists(bpath) { return true; }
        let h = gs_file_hash(bpath);
        if h == 0 { return true; }
        var hb: u8[>..] = [];
        graph_hash_str(hb, h);
        if !graph_blobs_eq(g, hb[0..hb.len], bfh) { return true; }
    }
    return false;
}

fn graph_path_bytes(path: const u8[:]) -> i64 {
    var sz: i64 = 0;
    var mt: i64 = 0;
    var ct: i64 = 0;
    var kind: i32 = 0;
    var err: i32 = 0;
    let rc = gs_lstat(path, sz, mt, ct, kind, err);
    if rc == 0 { return sz; }
    return 0;
}

struct GNodeRec {
    key_o: i64,
    key_l: i64,
    label_o: i64,
    label_l: i64,
    type_o: i64,
    type_l: i64,
    indeg: i64 = 0,
    outdeg: i64 = 0,
    latest: i64 = 0,
    stale: bool = false,
}

root struct GNodeList {
    blob: u8[>..] = [],
    nodes: GNodeRec[>..] = [],
}

fn gnode_put(nl: GNodeList&, s: const u8[:]) -> i64, i64 {
    let o = nl.blob.len;
    for b in s { nl.blob.push(b); }
    return o, s.len;
}

fn gnode_key(nl: const GNodeList&, n: GNodeRec) -> const u8[:] {
    return nl.blob[n.key_o..n.key_o + n.key_l];
}

fn gnode_label(nl: const GNodeList&, n: GNodeRec) -> const u8[:] {
    return nl.blob[n.label_o..n.label_o + n.label_l];
}

fn gnode_type(nl: const GNodeList&, n: GNodeRec) -> const u8[:] {
    return nl.blob[n.type_o..n.type_o + n.type_l];
}

fn graph_nodes_add(nodes: GNodeList&, idx: dictionary<const u8[:], i64>&,
                   g: Graph&, k_o: i32, k_l: i32, l_o: i32, l_l: i32,
                   t_o: i32, t_l: i32, is_out: bool, stale: bool, ts: i64) {
    let key = gblob_get(g, k_o, k_l);
    var ni: i64 = -1;
    let found = idx.get(key);
    if found {
        ni = found;
    } else {
        var n = GNodeRec { .. };
        let ko, kl = gnode_put(nodes, key);
        let lo, ll = gnode_put(nodes, gblob_get(g, l_o, l_l));
        let to, tl = gnode_put(nodes, gblob_get(g, t_o, t_l));
        n.key_o = ko; n.key_l = kl;
        n.label_o = lo; n.label_l = ll;
        n.type_o = to; n.type_l = tl;
        n.latest = ts;
        ni = nodes.nodes.len;
        nodes.nodes.push(n);
        idx.insert(gnode_key(nodes, nodes.nodes[ni]), ni);
    }
    if is_out { nodes.nodes[ni].outdeg++; } else { nodes.nodes[ni].indeg++; }
    if stale { nodes.nodes[ni].stale = true; }
    if ts > nodes.nodes[ni].latest { nodes.nodes[ni].latest = ts; }
}

fn graph_collect_nodes(g: Graph&, now: i64, rel_filter: const u8[:],
                       type_filter: const u8[:], use_since: bool, since: i64,
                       nodes: GNodeList&) {
    var idx = dictionary<const u8[:], i64> {};
    for i in 0..g.events.len {
        let ev = g.events[i];
        if ev.kind == 1 { continue; }
        if !graph_event_live(ev, now) { continue; }
        let rel = gblob_get(g, ev.rel_o, ev.rel_l);
        if !graph_csv_match(rel_filter, rel) { continue; }
        if use_since && ev.observed_at < since { continue; }
        let stale = graph_event_stale(g, ev);
        if type_filter.len == 0 ||
           graph_blobs_eq(g, gblob_get(g, ev.stype_o, ev.stype_l), type_filter) {
            graph_nodes_add(nodes, idx, g, ev.skey_o, ev.skey_l,
                            ev.subj_o, ev.subj_l, ev.stype_o, ev.stype_l,
                            true, stale, ev.observed_at);
        }
        if type_filter.len == 0 ||
           graph_blobs_eq(g, gblob_get(g, ev.otype_o, ev.otype_l), type_filter) {
            graph_nodes_add(nodes, idx, g, ev.okey_o, ev.okey_l,
                            ev.obj_o, ev.obj_l, ev.otype_o, ev.otype_l,
                            false, stale, ev.observed_at);
        }
    }
}

fn graph_node_find(nodes: const GNodeList&, q: const u8[:]) -> i64 {
    for i in 0..nodes.nodes.len {
        if graph_slice_eq(gnode_key(nodes, nodes.nodes[i]), q) { return i as i64; }
    }
    for i in 0..nodes.nodes.len {
        if graph_slice_eq(gnode_label(nodes, nodes.nodes[i]), q) { return i as i64; }
    }
    return -1;
}

fn graph_nodes_find_key(nodes: const GNodeList&, key: const u8[:]) -> i64 {
    for i in 0..nodes.nodes.len {
        if graph_slice_eq(gnode_key(nodes, nodes.nodes[i]), key) { return i as i64; }
    }
    return -1;
}

fn graph_write_receipt(w: json::Writer&, g: Graph&, ev: GEvent) {
    w.write_key("tool"); w.write_string(gblob_get(g, ev.tool_o, ev.tool_l));
    w.write_key("tool_version"); w.write_string(gblob_get(g, ev.toolv_o, ev.toolv_l));
    w.write_key("engine"); w.write_string(gblob_get(g, ev.engine_o, ev.engine_l));
    w.write_key("engine_version"); w.write_string(gblob_get(g, ev.enginev_o, ev.enginev_l));
    w.write_key("status"); w.write_string(gblob_get(g, ev.status_o, ev.status_l));
    w.write_key("confidence"); w.write_string(gblob_get(g, ev.conf_o, ev.conf_l));
    w.write_key("evidence_class"); w.write_string(gblob_get(g, ev.evc_o, ev.evc_l));
    w.write_key("source"); w.write_object() {
        w.write_key("root"); w.write_string(gblob_get(g, ev.sroot_o, ev.sroot_l));
        w.write_key("path"); w.write_string(gblob_get(g, ev.spath_o, ev.spath_l));
        w.write_key("snapshot"); w.write_string(gblob_get(g, ev.snap_o, ev.snap_l));
        w.write_key("root_hash"); w.write_string(gblob_get(g, ev.rooth_o, ev.rooth_l));
        w.write_key("file_hash"); w.write_string(gblob_get(g, ev.fhash_o, ev.fhash_l));
        w.write_key("span"); w.write_object() {
            w.write_key("start_line"); w.write_int(ev.span_start);
            w.write_key("end_line"); w.write_int(ev.span_end);
        };
        w.write_key("quote_hash"); w.write_string(gblob_get(g, ev.qhash_o, ev.qhash_l));
    };
    w.write_key("binary"); w.write_object() {
        w.write_key("binary_id"); w.write_string(gblob_get(g, ev.bid_o, ev.bid_l));
        w.write_key("path"); w.write_string(gblob_get(g, ev.bpath_o, ev.bpath_l));
        w.write_key("artifact_id"); w.write_string(gblob_get(g, ev.art_o, ev.art_l));
        w.write_key("function"); w.write_string(gblob_get(g, ev.func_o, ev.func_l));
        w.write_key("address"); w.write_string(gblob_get(g, ev.addr_o, ev.addr_l));
        w.write_key("pseudocode_line"); w.write_int(ev.pseudocode_line);
        w.write_key("instruction_address");
        w.write_string(gblob_get(g, ev.iaddr_o, ev.iaddr_l));
        w.write_key("instruction_bytes");
        w.write_string(gblob_get(g, ev.ibytes_o, ev.ibytes_l));
        if ev.bfh_l > 0 {
            w.write_key("binary_file_hash");
            w.write_string(gblob_get(g, ev.bfh_o, ev.bfh_l));
        }
        if ev.evh_l > 0 {
            w.write_key("evidence_hash");
            w.write_string(gblob_get(g, ev.evh_o, ev.evh_l));
        }
    };
    w.write_key("scores"); w.write_object() {
        w.write_key("score"); w.write_number(round4(ev.score));
        w.write_key("shape"); w.write_number(round4(ev.shape));
        w.write_key("exact"); w.write_number(round4(ev.exact));
    };
    w.write_key("timestamp"); w.write_int(ev.receipt_ts);
}

fn graph_write_event(w: json::Writer&, g: Graph&, ev: GEvent, stale: bool) {
    w.write_object() {
        w.write_key("id"); w.write_string(gblob_get(g, ev.id_o, ev.id_l));
        w.write_key("kind");
        w.write_string(if ev.kind == 1 { "no_evidence" } else { "relation" });
        w.write_key("relation"); w.write_string(gblob_get(g, ev.rel_o, ev.rel_l));
        w.write_key("subject"); w.write_object() {
            w.write_key("key"); w.write_string(gblob_get(g, ev.skey_o, ev.skey_l));
            w.write_key("type"); w.write_string(gblob_get(g, ev.stype_o, ev.stype_l));
            w.write_key("label"); w.write_string(gblob_get(g, ev.subj_o, ev.subj_l));
        };
        w.write_key("subject_key"); w.write_string(gblob_get(g, ev.skey_o, ev.skey_l));
        w.write_key("subject_type"); w.write_string(gblob_get(g, ev.stype_o, ev.stype_l));
        w.write_key("object"); w.write_object() {
            w.write_key("key"); w.write_string(gblob_get(g, ev.okey_o, ev.okey_l));
            w.write_key("type"); w.write_string(gblob_get(g, ev.otype_o, ev.otype_l));
            w.write_key("label"); w.write_string(gblob_get(g, ev.obj_o, ev.obj_l));
        };
        w.write_key("object_key"); w.write_string(gblob_get(g, ev.okey_o, ev.okey_l));
        w.write_key("object_type"); w.write_string(gblob_get(g, ev.otype_o, ev.otype_l));
        w.write_key("receipt"); w.write_object() {
            graph_write_receipt(w, g, ev);
        };
        w.write_key("observed_at"); w.write_int(ev.observed_at);
        w.write_key("expires_at"); w.write_int(ev.expires_at);
        w.write_key("stale"); w.write_bool(stale);
    };
}

fn graph_write_node(w: json::Writer&, nodes: const GNodeList&, n: GNodeRec,
                    has_depth: bool, depth: i64) {
    w.write_object() {
        w.write_key("key"); w.write_string(gnode_key(nodes, n));
        w.write_key("type"); w.write_string(gnode_type(nodes, n));
        w.write_key("label"); w.write_string(gnode_label(nodes, n));
        w.write_key("in"); w.write_int(n.indeg);
        w.write_key("out"); w.write_int(n.outdeg);
        w.write_key("degree"); w.write_int(n.indeg + n.outdeg);
        w.write_key("latest_at"); w.write_int(n.latest);
        w.write_key("stale"); w.write_bool(n.stale);
        if has_depth { w.write_key("depth"); w.write_int(depth); }
    };
}

fn graph_write_summary(w: json::Writer&, g: Graph&, space: const u8[:],
                       ingested: i64, ok: bool) {
    w.write_object() {
        w.write_key("schema"); w.write_string(GRAPH_SCHEMA);
        w.write_key("ok"); w.write_bool(ok);
        w.write_key("space"); w.write_string(space);
        w.write_key("path"); w.write_string(g.path[0..g.path.len]);
        w.write_key("matches_ingested"); w.write_int(ingested);
        w.write_key("events_added"); w.write_int(g.added);
        w.write_key("events_total"); w.write_int(g.events.len);
        w.write_key("corrupt_lines"); w.write_int(g.corrupt);
    };
}

fn graph_ingest_structural(g: Graph&, root: const u8[:], root_hash: const u8[:],
                           snapshot: const u8[:], qkey: const u8[:],
                           qname: const u8[:], qout: const QOut&, limit: i64) -> i64 {
    var n: i64 = 0;
    for mi in 0..limit {
        let m = qout.matches[mi];
        let relpath = qout.m_rel[m.poff..m.poff + m.plen];
        let sl = m.span_start as i64;
        var el = m.span_end as i64;
        if el < sl { el = sl; }
        let add_clone = m.kind == 0 || m.kind == 1;
        graph_ingest_region(g, root, root_hash, snapshot, qkey, qname,
                            relpath, sl, el, m.score, m.shape, m.exact,
                            add_clone);
        n++;
    }
    return n;
}

fn graph_ingest_pattern(g: Graph&, root: const u8[:], root_hash: const u8[:],
                        snapshot: const u8[:], qkey: const u8[:],
                        qname: const u8[:], pat: const PatOut&, limit: i64) -> i64 {
    var n: i64 = 0;
    for mi in 0..limit {
        let m = pat.matches[mi];
        let relpath = pat.m_rel[m.poff..m.poff + m.plen];
        let sl = m.line as i64;
        var el = m.span_end as i64;
        if el < sl { el = sl; }
        graph_ingest_region(g, root, root_hash, snapshot, qkey, qname,
                            relpath, sl, el, m.score, 0.0, 0.0, false);
        n++;
    }
    return n;
}

fn graph_ingest_semantic(g: Graph&, root: const u8[:], root_hash: const u8[:],
                         snapshot: const u8[:], qkey: const u8[:],
                         qname: const u8[:], sem: const SemOut&, limit: i64) -> i64 {
    var n: i64 = 0;
    for mi in 0..limit {
        let m = sem.matches[mi];
        let relpath = sem.m_rel[m.poff..m.poff + m.plen];
        graph_ingest_region(g, root, root_hash, snapshot, qkey, qname,
                            relpath, 1, 0, m.score, 0.0, 0.0, false);
        n++;
    }
    return n;
}

fn graph_ingest_patch(g: Graph&, root: const u8[:], root_hash: const u8[:],
                      snapshot: const u8[:], qkey: const u8[:],
                      qname: const u8[:], pout: const PatchOut&, limit: i64) -> i64 {
    var n: i64 = 0;
    for mi in 0..limit {
        let m = pout.matches[mi];
        let relpath = pout.m_rel[m.poff..m.poff + m.plen];
        let sl = m.line as i64;
        var el = m.span_end as i64;
        if el < sl { el = sl; }
        graph_ingest_region(g, root, root_hash, snapshot, qkey, qname,
                            relpath, sl, el, m.score, m.shape, m.raw, false);
        n++;
    }
    return n;
}

fn graph_error(code: const u8[:], msg: const u8[:]) {
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string(GRAPH_SCHEMA);
        w.write_key("ok"); w.write_bool(false);
        w.write_key("error"); w.write_object() {
            w.write_key("code"); w.write_string(code);
            w.write_key("message"); w.write_string(msg);
        };
    };
    out.push('\n');
    write_stdout(out);
    exit(2);
}

fn graph_emit_action<F>(action: const u8[:], space: const u8[:]) {
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string(GRAPH_SCHEMA);
        w.write_key("ok"); w.write_bool(true);
        w.write_key("action"); w.write_string(action);
        w.write_key("space"); w.write_string(space);
        F(w);
    };
    out.push('\n');
    write_stdout(out);
}

fn graph_count_relation(g: Graph&, rel_name: const u8[:], now: i64) -> i64 {
    var n: i64 = 0;
    for i in 0..g.events.len {
        let ev = g.events[i];
        if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
        if graph_slice_eq(gblob_get(g, ev.rel_o, ev.rel_l), rel_name) { n++; }
    }
    return n;
}

// ---------------------------------------------------------------------------
// Phase 2: optional zword binary-lens bridge (process adapter + compatibility)
// ---------------------------------------------------------------------------
// zword stays external and optional.  This bridge only discovers an installed
// executable (ZWORD_BIN, else PATH), checks an explicit version/capability
// contract, and invokes an argv-only allowlist of read/analysis commands with
// an isolated store under the gprobe cache.  It never uses a shell and never
// records graph negative evidence from partial/preparing/unsupported/failed/
// busy responses.

root struct ZWCmd {
    blob: u8[>..] = [],
    argc: i64 = 0,
    ok: bool = true,
}

root struct ZWordInfo {
    checked: bool = false,
    available: bool = false,
    compatible: bool = false,
    caps_probed: bool = false,
    binary: u8[>..] = [],
    discovered_via: u8[>..] = [],
    version: u8[>..] = [],
    version_major: i64 = 0,
    version_minor: i64 = 0,
    version_patch: i64 = 0,
    store: u8[>..] = [],
    status: u8[>..] = [],
    reason: u8[>..] = [],
    caps: i64 = 0,
    probe_ms: f64 = 0.0,
}

root struct ZWordRun {
    status: u8[>..] = [],
    reason: u8[>..] = [],
    command: u8[>..] = [],
    stdout: u8[>..] = [],
    stderr: u8[>..] = [],
    engine_status: u8[>..] = [],
    exit_code: i32 = -1,
    proc_rc: i32 = 2,
    timed_out: bool = false,
    out_truncated: bool = false,
    err_truncated: bool = false,
    has_json: bool = false,
}

fn zw_is_ws(c: u8) -> bool {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

fn zw_trim_bounds(s: const u8[:]) -> i64, i64 {
    var a = 0;
    var b = s.len;
    while a < b && zw_is_ws(s[a]) { a++; }
    while b > a && zw_is_ws(s[b - 1]) { b--; }
    return a, b;
}

fn zw_copy_trimmed_cap(dst: u8[>..]&, src: const u8[:], cap: i64) {
    dst.clear();
    let a, b = zw_trim_bounds(src);
    var n = b - a;
    if n > cap { n = cap; }
    for i in 0..n { dst.push(src[a + i]); }
}

fn zw_reset_run(run: ZWordRun&) {
    run.status.clear();
    run.reason.clear();
    run.command.clear();
    run.stdout.clear();
    run.stderr.clear();
    run.engine_status.clear();
    run.exit_code = -1;
    run.proc_rc = 2;
    run.timed_out = false;
    run.out_truncated = false;
    run.err_truncated = false;
    run.has_json = false;
}

fn zw_cmd_start(c: ZWCmd&, first: const u8[:]) {
    c.blob.clear();
    c.argc = 0;
    c.ok = true;
    zw_cmd_push(c, first);
}

fn zw_cmd_push(c: ZWCmd&, arg: const u8[:]) {
    if !c.ok { return; }
    if arg.len == 0 || arg.len > ZWORD_MAX_ARG_BYTES ||
       c.argc >= ZWORD_MAX_ARGS - 1 ||
       c.blob.len + arg.len + 1 > ZWORD_MAX_ARGV_BYTES {
        c.ok = false;
        return;
    }
    for b in arg { c.blob.push(b); }
    c.blob.push(0);
    c.argc++;
}

fn zword_store_dir() -> u8[>..] {
    var out = graph_cache_base();
    out.append("/zword");
    return out;
}

fn zword_ensure_store() {
    let base = graph_cache_base();
    if !is_dir(base) { make_dir(base); }
    let store = zword_store_dir();
    if !is_dir(store) { make_dir(store); }
}

fn zw_exec_cmd(bin: const u8[:], c: const ZWCmd&, timeout_ms: i64,
               max_out: i64, max_err: i64, run: ZWordRun&) {
    zw_reset_run(run);
    if bin.len == 0 || c.blob.len == 0 || !c.ok ||
       bin.len + 1 + c.blob.len > ZWORD_MAX_ARGV_BYTES {
        gs_set_str(run.status, "zword_failed");
        gs_set_str(run.reason, "invalid zword command or argument");
        run.proc_rc = 2;
        return;
    }
    var argv: u8[>..] = [];
    for b in bin { argv.push(b); }
    argv.push(0);
    for b in c.blob { argv.push(b); }
    var ex: i32 = -1;
    var timed: i32 = 0;
    var otr: i32 = 0;
    var etr: i32 = 0;
    let rc = gs_proc_run(argv, "", timeout_ms, max_out, max_err,
                         run.stdout, run.stderr, ex, timed, otr, etr);
    run.proc_rc = rc;
    run.exit_code = ex;
    run.timed_out = timed != 0;
    run.out_truncated = otr != 0;
    run.err_truncated = etr != 0;
    if rc == 1 || timed != 0 {
        gs_set_str(run.status, "zword_timeout");
        gs_set_str(run.reason, "zword command timed out");
    } else if rc != 0 {
        gs_set_str(run.status, "zword_failed");
        if run.stderr.len > 0 { zw_copy_trimmed_cap(run.reason, run.stderr, 512); }
        if run.reason.len == 0 { gs_set_str(run.reason, "could not launch zword"); }
    } else if otr != 0 || etr != 0 {
        gs_set_str(run.status, "zword_output_capped");
        gs_set_str(run.reason, "zword output exceeded the bridge cap");
    } else if ex == 127 && run.stdout.len == 0 {
        gs_set_str(run.status, "zword_unavailable");
        gs_set_str(run.reason, "zword executable not found or could not be launched");
    } else if ex != 0 {
        gs_set_str(run.status, "zword_failed");
        if run.stderr.len > 0 { zw_copy_trimmed_cap(run.reason, run.stderr, 512); }
        if run.reason.len == 0 { gs_set_str(run.reason, "zword exited with a non-zero status"); }
    } else {
        gs_set_str(run.status, "ok");
        gs_set_str(run.reason, "");
    }
}

fn zw_parse_uint_part(s: const u8[:], at: i64, limit: i64) -> i64, i64, bool {
    if at >= limit || s[at] < '0' || s[at] > '9' { return 0, at, false; }
    var v: i64 = 0;
    var pos = at;
    var digits = 0;
    while pos < limit && s[pos] >= '0' && s[pos] <= '9' {
        if digits >= 6 { return 0, pos, false; }
        v = v * 10 + (s[pos] - '0');
        pos++;
        digits++;
    }
    return v, pos, true;
}

fn zw_version_parse(raw: const u8[:], ver: u8[>..]&,
                    maj_out: i64&, min_out: i64&, pat_out: i64&) -> bool {
    ver.clear();
    maj_out = 0;
    min_out = 0;
    pat_out = 0;
    var a, b = zw_trim_bounds(raw);
    if a >= b { return false; }
    if b - a >= 5 && graph_slice_eq(raw[a..a + 5], "zword") {
        if a + 5 >= b || zw_is_ws(raw[a + 5]) {
            a += 5;
            while a < b && (raw[a] == ' ' || raw[a] == '\t') { a++; }
        }
    }
    let start = a;
    let v1, p1, ok1 = zw_parse_uint_part(raw, a, b);
    if !ok1 || p1 >= b || raw[p1] != '.' { return false; }
    let v2, p2, ok2 = zw_parse_uint_part(raw, p1 + 1, b);
    if !ok2 || p2 >= b || raw[p2] != '.' { return false; }
    let v3, p3, ok3 = zw_parse_uint_part(raw, p2 + 1, b);
    if !ok3 { return false; }
    // zword 0.2.7 prints "0.2.7 (commit <hash>, <target>)".  Accept a
    // parenthesized build-detail suffix, while still rejecting pre-release
    // suffixes such as "-rc1" and trailing unrelated text.
    if p3 != b {
        if raw[p3] != ' ' && raw[p3] != '\t' { return false; }
        var q = p3;
        while q < b && (raw[q] == ' ' || raw[q] == '\t') { q++; }
        if q >= b || raw[q] != '(' || raw[b - 1] != ')' { return false; }
    }
    maj_out = v1;
    min_out = v2;
    pat_out = v3;
    for i in start..p3 { ver.push(raw[i]); }
    return true;
}

fn zw_help_has_command(help: const u8[:], name: const u8[:]) -> bool {
    var i = 0;
    while i < help.len {
        var j = i;
        while j < help.len && (help[j] == ' ' || help[j] == '\t') { j++; }
        var k = j;
        while k < help.len && !zw_is_ws(help[k]) { k++; }
        if k - j == name.len && graph_slice_eq(help[j..k], name) {
            return true;
        }
        i = k;
        while i < help.len && help[i] != '\n' { i++; }
        if i < help.len { i++; }
    }
    return false;
}

fn zw_command_bit(name: const u8[:]) -> i64 {
    if graph_slice_eq(name, "import") { return ZW_CAP_IMPORT; }
    if graph_slice_eq(name, "functions") { return ZW_CAP_FUNCTIONS; }
    if graph_slice_eq(name, "preview-function-inventory") { return ZW_CAP_PREVIEW_FUNCTION_INVENTORY; }
    if graph_slice_eq(name, "decompile") { return ZW_CAP_DECOMPILE; }
    if graph_slice_eq(name, "callers") { return ZW_CAP_CALLERS; }
    if graph_slice_eq(name, "callees") { return ZW_CAP_CALLEES; }
    if graph_slice_eq(name, "xrefs") { return ZW_CAP_XREFS; }
    if graph_slice_eq(name, "find-string") { return ZW_CAP_FIND_STRING; }
    if graph_slice_eq(name, "find-function") { return ZW_CAP_FIND_FUNCTION; }
    if graph_slice_eq(name, "function-at") { return ZW_CAP_FUNCTION_AT; }
    if graph_slice_eq(name, "diff") { return ZW_CAP_DIFF; }
    if graph_slice_eq(name, "source-import") { return ZW_CAP_SOURCE_IMPORT; }
    if graph_slice_eq(name, "source-inventory") { return ZW_CAP_SOURCE_INVENTORY; }
    if graph_slice_eq(name, "source-search") { return ZW_CAP_SOURCE_SEARCH; }
    if graph_slice_eq(name, "source-read") { return ZW_CAP_SOURCE_READ; }
    if graph_slice_eq(name, "source-build-symbols") { return ZW_CAP_SOURCE_BUILD_SYMBOLS; }
    if graph_slice_eq(name, "source-symbols") { return ZW_CAP_SOURCE_SYMBOLS; }
    return 0;
}

fn zw_command_allowed(name: const u8[:]) -> bool {
    return zw_command_bit(name) != 0;
}

fn zw_arg_is_store_override(arg: const u8[:]) -> bool {
    if graph_slice_eq(arg, "--store") { return true; }
    if arg.len >= 8 && graph_slice_eq(arg[0..8], "--store=") { return true; }
    return false;
}

fn zw_blob_has_store_override(blob: const u8[:]) -> bool {
    var pos = 0;
    while pos < blob.len {
        var end = pos;
        while end < blob.len && blob[end] != 0 { end++; }
        if end > pos && zw_arg_is_store_override(blob[pos..end]) { return true; }
        pos = end + 1;
    }
    return false;
}

fn zw_append_missing_caps(out: u8[>..]&, caps: i64) {
    if (caps & ZW_CAP_IMPORT) == 0 { if out.len > 0 { out.push(','); } out.append("import"); }
    if (caps & ZW_CAP_FUNCTIONS) == 0 { if out.len > 0 { out.push(','); } out.append("functions"); }
    if (caps & ZW_CAP_DECOMPILE) == 0 { if out.len > 0 { out.push(','); } out.append("decompile"); }
    if (caps & ZW_CAP_CALLERS) == 0 { if out.len > 0 { out.push(','); } out.append("callers"); }
    if (caps & ZW_CAP_CALLEES) == 0 { if out.len > 0 { out.push(','); } out.append("callees"); }
    if (caps & ZW_CAP_XREFS) == 0 { if out.len > 0 { out.push(','); } out.append("xrefs"); }
    if (caps & ZW_CAP_FIND_STRING) == 0 { if out.len > 0 { out.push(','); } out.append("find-string"); }
    if (caps & ZW_CAP_FIND_FUNCTION) == 0 { if out.len > 0 { out.push(','); } out.append("find-function"); }
    if (caps & ZW_CAP_FUNCTION_AT) == 0 { if out.len > 0 { out.push(','); } out.append("function-at"); }
    if (caps & ZW_CAP_DIFF) == 0 { if out.len > 0 { out.push(','); } out.append("diff"); }
}

fn zword_info_load(info: ZWordInfo&, probe_timeout_ms: i64) {
    if info.checked { return; }
    var pto = probe_timeout_ms;
    if pto <= 0 { pto = 1000; }
    if pto > 60000 { pto = 60000; }
    let t0 = clock_ns();
    let store = zword_store_dir();
    gs_set_str(info.store, store);
    info.available = false;
    info.compatible = false;
    info.caps = 0;
    var bin: u8[>..] = [];
    if env("ZWORD_BIN", bin) && bin.len > 0 {
        gs_set_str(info.binary, bin);
        gs_set_str(info.discovered_via, "ZWORD_BIN");
    } else {
        gs_set_str(info.binary, "zword");
        gs_set_str(info.discovered_via, "PATH");
    }

    var vc = ZWCmd { .. };
    zw_cmd_start(vc, "--version");
    var vr = ZWordRun { .. };
    zw_exec_cmd(info.binary, vc, pto, 16384, 4096, vr);
    if !graph_slice_eq(vr.status, "ok") {
        gs_set_str(info.status, vr.status);
        gs_set_str(info.reason, vr.reason);
        info.available = false;
        info.compatible = false;
        info.checked = true;
        info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        return;
    }
    info.available = true;
    info.caps_probed = false;
    var ver: u8[>..] = [];
    var mj: i64 = 0;
    var mn: i64 = 0;
    var pt: i64 = 0;
    let vok = zw_version_parse(vr.stdout, ver, mj, mn, pt);
    if !vok {
        gs_set_str(info.status, "zword_incompatible");
        gs_set_str(info.reason, "unrecognized zword version output; requires zword 0.2.x >= 0.2.6");
        info.checked = true;
        info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        return;
    }
    gs_set_str(info.version, ver);
    info.version_major = mj;
    info.version_minor = mn;
    info.version_patch = pt;
    if !(mj == 0 && mn == 2 && pt >= 6) {
        var rsn: u8[>..] = [];
        rsn.append("requires zword 0.2.x >= 0.2.6; found ");
        rsn.append(ver);
        gs_set_str(info.reason, rsn);
        gs_set_str(info.status, "zword_incompatible");
        info.checked = true;
        info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        return;
    }

    var hc = ZWCmd { .. };
    zw_cmd_start(hc, "--help");
    var hr = ZWordRun { .. };
    zw_exec_cmd(info.binary, hc, pto, ZWORD_MAX_STDOUT,
                ZWORD_MAX_STDERR, hr);
    if !graph_slice_eq(hr.status, "ok") {
        gs_set_str(info.status, hr.status);
        gs_set_str(info.reason, hr.reason);
        info.compatible = false;
        info.checked = true;
        info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        return;
    }
    var caps: i64 = 0;
    if zw_help_has_command(hr.stdout, "import") { caps = caps | ZW_CAP_IMPORT; }
    if zw_help_has_command(hr.stdout, "functions") { caps = caps | ZW_CAP_FUNCTIONS; }
    if zw_help_has_command(hr.stdout, "preview-function-inventory") { caps = caps | ZW_CAP_PREVIEW_FUNCTION_INVENTORY; }
    if zw_help_has_command(hr.stdout, "decompile") { caps = caps | ZW_CAP_DECOMPILE; }
    if zw_help_has_command(hr.stdout, "callers") { caps = caps | ZW_CAP_CALLERS; }
    if zw_help_has_command(hr.stdout, "callees") { caps = caps | ZW_CAP_CALLEES; }
    if zw_help_has_command(hr.stdout, "xrefs") { caps = caps | ZW_CAP_XREFS; }
    if zw_help_has_command(hr.stdout, "find-string") { caps = caps | ZW_CAP_FIND_STRING; }
    if zw_help_has_command(hr.stdout, "find-function") { caps = caps | ZW_CAP_FIND_FUNCTION; }
    if zw_help_has_command(hr.stdout, "function-at") { caps = caps | ZW_CAP_FUNCTION_AT; }
    if zw_help_has_command(hr.stdout, "diff") { caps = caps | ZW_CAP_DIFF; }
    if zw_help_has_command(hr.stdout, "source-import") { caps = caps | ZW_CAP_SOURCE_IMPORT; }
    if zw_help_has_command(hr.stdout, "source-inventory") { caps = caps | ZW_CAP_SOURCE_INVENTORY; }
    if zw_help_has_command(hr.stdout, "source-search") { caps = caps | ZW_CAP_SOURCE_SEARCH; }
    if zw_help_has_command(hr.stdout, "source-read") { caps = caps | ZW_CAP_SOURCE_READ; }
    if zw_help_has_command(hr.stdout, "source-build-symbols") { caps = caps | ZW_CAP_SOURCE_BUILD_SYMBOLS; }
    if zw_help_has_command(hr.stdout, "source-symbols") { caps = caps | ZW_CAP_SOURCE_SYMBOLS; }
    info.caps = caps;
    info.caps_probed = true;
    if (caps & ZW_CAP_REQUIRED_MASK) != ZW_CAP_REQUIRED_MASK {
        var missing: u8[>..] = [];
        zw_append_missing_caps(missing, caps);
        var rsn: u8[>..] = [];
        rsn.append("missing required zword CLI capabilities: ");
        rsn.append(missing);
        gs_set_str(info.reason, rsn);
        gs_set_str(info.status, "zword_incompatible");
        info.compatible = false;
        info.checked = true;
        info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        return;
    }
    info.compatible = true;
    gs_set_str(info.status, "ready");
    gs_set_str(info.reason, "");
    info.checked = true;
    info.probe_ms = ((clock_ns() - t0) as f64) / 1000000.0;
}

fn zw_parse_response(run: ZWordRun&) {
    if !graph_slice_eq(run.status, "ok") { return; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root {
        gs_set_str(run.status, "zword_invalid_json");
        gs_set_str(run.reason, "zword returned non-JSON output");
        run.has_json = false;
        return;
    }
    run.has_json = true;
    let st, sok = json::as_string(json::member(root, "status"));
    if sok && st.len > 0 {
        var stv: u8[>..] = [];
        zw_copy_trimmed_cap(stv, st, 256);
        gs_set_str(run.engine_status, stv);
    } else if graph_slice_eq(run.command, "import") {
        // zword 0.2.7 import returns {source,path,binary_id,size} without a
        // status field; a successful JSON import with a binary_id is complete.
        let bid, bok = json::as_string(json::member(root, "binary_id"));
        if bok && bid.len > 0 {
            gs_set_str(run.engine_status, "ok");
        } else {
            gs_set_str(run.engine_status, "unspecified");
        }
    } else {
        gs_set_str(run.engine_status, "unspecified");
    }
}

fn zw_bridge_run(info: ZWordInfo&, c: ZWCmd&, timeout_ms: i64, run: ZWordRun&) {
    zw_reset_run(run);
    if !info.checked {
        var probe_to = timeout_ms;
        if probe_to > ZWORD_PROBE_TIMEOUT_MS { probe_to = ZWORD_PROBE_TIMEOUT_MS; }
        zword_info_load(info, probe_to);
    }
    if !graph_slice_eq(info.status, "ready") || !info.compatible || !info.available {
        if info.status.len > 0 { gs_set_str(run.status, info.status); }
        else { gs_set_str(run.status, "zword_unavailable"); }
        gs_set_str(run.reason, info.reason);
        run.proc_rc = 2;
        return;
    }
    if !c.ok || c.blob.len == 0 {
        gs_set_str(run.status, "zword_failed");
        gs_set_str(run.reason, "invalid zword command or argument");
        run.proc_rc = 2;
        return;
    }
    var end = 0;
    while end < c.blob.len && c.blob[end] != 0 { end++; }
    let cname = c.blob[0..end];
    if !zw_command_allowed(cname) {
        gs_set_str(run.status, "zword_command_denied");
        gs_set_str(run.reason, "command is not in gprobe's read-only zword allowlist");
        run.proc_rc = 2;
        return;
    }
    if zw_blob_has_store_override(c.blob) {
        gs_set_str(run.status, "zword_command_denied");
        gs_set_str(run.reason, "zword --store override is not allowed; gprobe owns the isolated store");
        run.proc_rc = 2;
        return;
    }
    let cap_bit = zw_command_bit(cname);
    if cap_bit == 0 || (info.caps & cap_bit) == 0 {
        var rsn: u8[>..] = [];
        rsn.append("zword does not report the CLI capability required for ");
        rsn.append(cname);
        gs_set_str(run.reason, rsn);
        gs_set_str(run.status, "zword_capability_unavailable");
        run.proc_rc = 2;
        return;
    }
    zw_cmd_push(c, "--store");
    zw_cmd_push(c, info.store);
    if !c.ok {
        gs_set_str(run.status, "zword_failed");
        gs_set_str(run.reason, "zword arguments exceed bridge limits");
        run.proc_rc = 2;
        return;
    }
    zword_ensure_store();
    if !is_dir(info.store) {
        gs_set_str(run.status, "zword_failed");
        gs_set_str(run.reason, "could not create isolated zword store");
        run.proc_rc = 2;
        return;
    }
    zw_exec_cmd(info.binary, c, timeout_ms, ZWORD_MAX_STDOUT, ZWORD_MAX_STDERR, run);
    gs_set_str(run.command, cname);
    if graph_slice_eq(run.status, "ok") { zw_parse_response(run); }
}

fn zword_error(code: const u8[:], msg: const u8[:]) {
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string(ZWORD_SCHEMA);
        w.write_key("ok"); w.write_bool(false);
        w.write_key("error"); w.write_object() {
            w.write_key("code"); w.write_string(code);
            w.write_key("message"); w.write_string(msg);
        };
    };
    out.push('\n');
    write_stdout(out);
    exit(2);
}

fn zw_write_caps_obj(w: json::Writer&, caps: i64) {
    w.write_key("import"); w.write_bool((caps & ZW_CAP_IMPORT) != 0);
    w.write_key("functions"); w.write_bool((caps & ZW_CAP_FUNCTIONS) != 0);
    w.write_key("preview-function-inventory"); w.write_bool((caps & ZW_CAP_PREVIEW_FUNCTION_INVENTORY) != 0);
    w.write_key("decompile"); w.write_bool((caps & ZW_CAP_DECOMPILE) != 0);
    w.write_key("callers"); w.write_bool((caps & ZW_CAP_CALLERS) != 0);
    w.write_key("callees"); w.write_bool((caps & ZW_CAP_CALLEES) != 0);
    w.write_key("xrefs"); w.write_bool((caps & ZW_CAP_XREFS) != 0);
    w.write_key("find-string"); w.write_bool((caps & ZW_CAP_FIND_STRING) != 0);
    w.write_key("find-function"); w.write_bool((caps & ZW_CAP_FIND_FUNCTION) != 0);
    w.write_key("function-at"); w.write_bool((caps & ZW_CAP_FUNCTION_AT) != 0);
    w.write_key("diff"); w.write_bool((caps & ZW_CAP_DIFF) != 0);
    w.write_key("source-import"); w.write_bool((caps & ZW_CAP_SOURCE_IMPORT) != 0);
    w.write_key("source-inventory"); w.write_bool((caps & ZW_CAP_SOURCE_INVENTORY) != 0);
    w.write_key("source-search"); w.write_bool((caps & ZW_CAP_SOURCE_SEARCH) != 0);
    w.write_key("source-read"); w.write_bool((caps & ZW_CAP_SOURCE_READ) != 0);
    w.write_key("source-build-symbols"); w.write_bool((caps & ZW_CAP_SOURCE_BUILD_SYMBOLS) != 0);
    w.write_key("source-symbols"); w.write_bool((caps & ZW_CAP_SOURCE_SYMBOLS) != 0);
}

fn zw_write_allowed_commands(w: json::Writer&) {
    w.write_array() {
        w.write_string("import");
        w.write_string("functions");
        w.write_string("preview-function-inventory");
        w.write_string("decompile");
        w.write_string("callers");
        w.write_string("callees");
        w.write_string("xrefs");
        w.write_string("find-string");
        w.write_string("find-function");
        w.write_string("function-at");
        w.write_string("diff");
        w.write_string("source-import");
        w.write_string("source-inventory");
        w.write_string("source-search");
        w.write_string("source-read");
        w.write_string("source-build-symbols");
        w.write_string("source-symbols");
    };
}

fn zword_emit_status(info: const ZWordInfo&) {
    let ready = info.checked && info.available && info.compatible &&
                graph_slice_eq(info.status, "ready");
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string(ZWORD_SCHEMA);
        w.write_key("ok"); w.write_bool(true);
        w.write_key("action"); w.write_string("status");
        w.write_key("engine"); w.write_string("zword");
        w.write_key("status");
        if info.status.len > 0 { w.write_string(info.status); }
        else { w.write_string("zword_unavailable"); }
        w.write_key("ready"); w.write_bool(ready);
        w.write_key("available"); w.write_bool(info.available);
        w.write_key("compatible"); w.write_bool(info.compatible);
        if info.reason.len > 0 {
            w.write_key("reason"); w.write_string(info.reason);
        }
        w.write_key("binary"); w.write_string(info.binary);
        w.write_key("discovered_via"); w.write_string(info.discovered_via);
        if info.version.len > 0 {
            w.write_key("version"); w.write_string(info.version);
        }
        w.write_key("min_version"); w.write_string(ZWORD_MIN_VERSION);
        w.write_key("version_range"); w.write_string("0.2.x >= 0.2.6");
        w.write_key("store"); w.write_string(info.store);
        w.write_key("isolated_store"); w.write_bool(true);
        w.write_key("store_exists"); w.write_bool(is_dir(info.store));
        w.write_key("read_only"); w.write_bool(true);
        w.write_key("shell"); w.write_bool(false);
        w.write_key("probe_ms"); w.write_number(round4(info.probe_ms));
        w.write_key("capabilities_probed"); w.write_bool(info.caps_probed);
        w.write_key("capabilities"); w.write_object() {
            zw_write_caps_obj(w, info.caps);
        };
        w.write_key("required_capabilities"); w.write_array() {
            w.write_string("import"); w.write_string("functions");
            w.write_string("decompile"); w.write_string("callers");
            w.write_string("callees"); w.write_string("xrefs");
            w.write_string("find-string"); w.write_string("find-function");
            w.write_string("function-at"); w.write_string("diff");
        };
        w.write_key("missing_capabilities"); w.write_array() {
            if info.caps_probed {
                if (info.caps & ZW_CAP_IMPORT) == 0 { w.write_string("import"); }
                if (info.caps & ZW_CAP_FUNCTIONS) == 0 { w.write_string("functions"); }
                if (info.caps & ZW_CAP_DECOMPILE) == 0 { w.write_string("decompile"); }
                if (info.caps & ZW_CAP_CALLERS) == 0 { w.write_string("callers"); }
                if (info.caps & ZW_CAP_CALLEES) == 0 { w.write_string("callees"); }
                if (info.caps & ZW_CAP_XREFS) == 0 { w.write_string("xrefs"); }
                if (info.caps & ZW_CAP_FIND_STRING) == 0 { w.write_string("find-string"); }
                if (info.caps & ZW_CAP_FIND_FUNCTION) == 0 { w.write_string("find-function"); }
                if (info.caps & ZW_CAP_FUNCTION_AT) == 0 { w.write_string("function-at"); }
                if (info.caps & ZW_CAP_DIFF) == 0 { w.write_string("diff"); }
            }
        };
        w.write_key("allowed_commands"); zw_write_allowed_commands(w);
        w.write_key("denied_command_classes"); w.write_array() {
            w.write_string("debugger");
            w.write_string("emulation");
            w.write_string("patch_write");
            w.write_string("annotation_mutation");
            w.write_string("type_mutation");
            w.write_string("materialization");
            w.write_string("firmware_decryption");
        };
        w.write_key("negative_evidence_policy");
        w.write_string("bridge responses never become graph no_evidence; partial/preparing/unsupported/failed/busy are non-negative states");
    };
    out.push('\n');
    write_stdout(out);
}

fn zw_response_analysis_complete(run: const ZWordRun&) -> bool {
    let st = run.engine_status;
    if !zw_text_complete(st) { return false; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root { return false; }
    let as_s = zj_str(root, "analysis_status");
    if as_s.len > 0 && !zw_text_complete(as_s) { return false; }
    let deco = json::member(root, "decompilation");
    if deco {
        let ds = zj_str(deco, "status");
        if ds.len > 0 && !zw_text_complete(ds) { return false; }
    }
    let sw = json::member(root, "sweep");
    if sw {
        let ss = zj_str(sw, "status");
        if ss.len > 0 && !zw_text_complete(ss) { return false; }
    }
    let idx = json::member(root, "index");
    if idx {
        let is = zj_str(idx, "status");
        if is.len > 0 && !zw_text_complete(is) { return false; }
    }
    return true;
}

fn zword_emit_call(info: const ZWordInfo&, run: const ZWordRun&) {
    let st = run.engine_status;
    let complete = zw_response_analysis_complete(run);
    let retry = graph_slice_eq(st, "preparing") || graph_slice_eq(st, "busy");
    let a, b = zw_trim_bounds(run.stdout);
    var out: u8[>..] = [];
    out.append("{\"schema\":"); graph_json_str(out, ZWORD_SCHEMA);
    out.append(",\"ok\":true,\"action\":\"call\",\"engine\":\"zword\",\"engine_version\":");
    graph_json_str(out, info.version);
    out.append(",\"command\":"); graph_json_str(out, run.command);
    out.append(",\"store\":"); graph_json_str(out, info.store);
    out.append(",\"transport_status\":\"ok\",\"engine_status\":");
    if st.len > 0 { graph_json_str(out, st); }
    else { graph_json_str(out, "unspecified"); }
    out.append(",\"retryable\":");
    if retry { out.append("true"); } else { out.append("false"); }
    out.append(",\"analysis_complete\":");
    if complete { out.append("true"); } else { out.append("false"); }
    out.append(",\"negative_evidence_eligible\":false");
    out.append(",\"negative_evidence_recorded\":false");
    out.append(",\"exit_code\":"); append_dec(out, run.exit_code);
    out.append(",\"response\":");
    for i in a..b { out.push(run.stdout[i]); }
    out.append("}\n");
    write_stdout(out);
}

fn zword_main(a: u8[:][>..]) {
    if a.len < 3 {
        zword_error("usage", "missing zword action; expected status or call");
    }
    let action = a[2];
    if graph_slice_eq(action, "status") {
        var timeout_ms = ZWORD_PROBE_TIMEOUT_MS;
        var i = 3;
        while i < a.len {
            let arg = a[i];
            if arg == "--timeout-ms" && i + 1 < a.len {
                let n, ok = parse_int(a[i + 1]);
                if !ok || n < 1 || n > 60000 {
                    zword_error("usage", "--timeout-ms expects 1..60000");
                }
                timeout_ms = n;
                i += 2;
            } else if arg == "--timeout-ms" {
                zword_error("usage", "option requires a value");
            } else if arg.len > 0 && arg[0] == '-' {
                zword_error("usage", "unknown option");
            } else {
                zword_error("usage", "unexpected positional argument");
            }
        }
        var info = ZWordInfo { .. };
        zword_info_load(info, timeout_ms);
        zword_emit_status(info);
        return;
    }
    if graph_slice_eq(action, "call") {
        var timeout_ms = ZWORD_CALL_TIMEOUT_MS;
        var i = 3;
        while i < a.len {
            let arg = a[i];
            if arg == "--timeout-ms" && i + 1 < a.len {
                let n, ok = parse_int(a[i + 1]);
                if !ok || n < 1 || n > 60000 {
                    zword_error("usage", "--timeout-ms expects 1..60000");
                }
                timeout_ms = n;
                i += 2;
            } else if arg == "--timeout-ms" {
                zword_error("usage", "option requires a value");
            } else if arg.len > 0 && arg[0] == '-' {
                zword_error("usage", "unknown option before command");
            } else {
                break;
            }
        }
        if i >= a.len {
            zword_error("usage", "zword call requires a read-only command name");
        }
        let cmdname = a[i];
        i++;
        if !zw_command_allowed(cmdname) {
            zword_error("zword_command_denied",
                        "command is not in gprobe's read-only zword allowlist");
        }
        var c = ZWCmd { .. };
        zw_cmd_start(c, cmdname);
        while i < a.len {
            let arg = a[i];
            if zw_arg_is_store_override(arg) {
                zword_error("zword_command_denied",
                            "zword --store override is not allowed; gprobe owns the isolated store");
            }
            zw_cmd_push(c, arg);
            if !c.ok {
                zword_error("usage", "zword call arguments exceed the bridge limits");
            }
            i++;
        }
        var info = ZWordInfo { .. };
        var probe_to = timeout_ms;
        if probe_to > ZWORD_PROBE_TIMEOUT_MS { probe_to = ZWORD_PROBE_TIMEOUT_MS; }
        zword_info_load(info, probe_to);
        if !graph_slice_eq(info.status, "ready") || !info.compatible || !info.available {
            var msg: u8[>..] = [];
            if info.reason.len > 0 {
                for b in info.reason { msg.push(b); }
            } else {
                msg.append("zword is unavailable or incompatible");
            }
            if info.status.len > 0 { zword_error(info.status, msg); }
            zword_error("zword_unavailable", msg);
        }
        var run = ZWordRun { .. };
        zw_bridge_run(info, c, timeout_ms, run);
        if !graph_slice_eq(run.status, "ok") {
            var msg: u8[>..] = [];
            if run.reason.len > 0 {
                for b in run.reason { msg.push(b); }
            } else {
                msg.append("zword bridge call failed");
            }
            if run.status.len > 0 { zword_error(run.status, msg); }
            zword_error("zword_failed", msg);
        }
        zword_emit_call(info, run);
        return;
    }
    zword_error("usage", "unknown zword action; expected status or call");
}


// ===== Phase 3 helpers: p3_core =====
// ---------------------------------------------------------------------------
// Phase 3: cross-domain source <-> binary retrieval over the optional lens
// ---------------------------------------------------------------------------
// zword symbols/bytes are observed, pseudocode is inferred, and every
// source<->binary correspondence is a candidate heuristic, never equivalence.

fn zset_str(dst: u8[>..]&, src: const u8[:]) {
    var tmp: u8[>..] = [];
    for b in src { tmp.push(b); }
    gs_set_str(dst, tmp[0..tmp.len]);
}

fn zj_str(n: json::Node?, key: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(n, key));
    if !ok { return ""; }
    return s;
}

// Address fields are hex strings in most zword answers, but functions[] rows
// in zword 0.2.7 carry the address as a JSON integer.  Normalize either form
// to a lowercase 0x... address accepted by decompile/xrefs/callers.
fn zj_addr_into(n: json::Node?, key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let m = json::member(n, key);
    if !m { return false; }
    let s, sok = json::as_string(m);
    if sok {
        if s.len == 0 { return false; }
        for b in s { out.push(b); }
        return true;
    }
    let v, iok = json::as_i64(m);
    if !iok { return false; }
    out.append("0x");
    if v == 0 { out.push('0'); return true; }
    let hexd = "0123456789abcdef";
    var digits: u8[>..] = [];
    var x = v;
    while x > 0 {
        let d = x % 16;
        digits.push(hexd[d]);
        x = x / 16;
    }
    for i in 0..digits.len {
        out.push(digits[digits.len - 1 - i]);
    }
    return true;
}

// The decompile reply names the function in an object in zword 0.2.7
// ({"name":"..."}), while older contract replies used a bare string.
fn zj_fn_name_field(n: json::Node?, key: const u8[:]) -> const u8[:] {
    let m = json::member(n, key);
    if !m { return ""; }
    let s, sok = json::as_string(m);
    if sok { return s; }
    let s2, sok2 = json::as_string(json::member(m, "name"));
    if sok2 { return s2; }
    return "";
}

fn zj_i64_or(n: json::Node?, key: const u8[:], def: i64) -> i64 {
    let m = json::member(n, key);
    if !m { return def; }
    let v, ok = json::as_i64(m);
    if !ok { return def; }
    return v;
}

fn zj_bool_or(n: json::Node?, key: const u8[:], def: bool) -> bool {
    let m = json::member(n, key);
    if !m { return def; }
    let v, ok = json::as_bool(m);
    if !ok { return def; }
    return v;
}

fn zj_is_null(n: json::Node?, key: const u8[:]) -> bool {
    let m = json::member(n, key);
    if !m { return true; }
    match m.val {
        Null => { return true; },
        _ => { return false; },
    }
}

fn zj_opt_i64(n: json::Node?, key: const u8[:]) -> i64 {
    let m = json::member(n, key);
    if !m { return -1; }
    let v, ok = json::as_i64(m);
    if !ok { return -1; }
    return v;
}

fn zw_text_complete(st: const u8[:]) -> bool {
    return graph_slice_eq(st, "complete") || graph_slice_eq(st, "ok");
}

fn zw_import_complete(st: const u8[:]) -> bool {
    return zw_text_complete(st) || graph_slice_eq(st, "imported");
}

fn zci_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || hay.len < needle.len { return false; }
    let h = hay.len - needle.len;
    for i in 0..h + 1 {
        var ok = true;
        for j in 0..needle.len {
            let a = hay[i + j];
            let b = needle[j];
            let la = if a >= 'A' && a <= 'Z' { a + 32 } else { a };
            let lb = if b >= 'A' && b <= 'Z' { b + 32 } else { b };
            if la != lb { ok = false; }
        }
        if ok { return true; }
    }
    return false;
}

fn zshape_score(qnorm: const u32[:], pnorm: const u32[:]) -> f64 {
    if qnorm.len == 0 || pnorm.len == 0 { return 0.0; }
    var c = dictionary<u32, i64> {};
    for t in pnorm { c.update(t, 0) { it += 1; }; }
    var m: i64 = 0;
    for t in qnorm {
        let v = c.get(t);
        if v {
            if v > 0 {
                m++;
                c.insert(t, v - 1);
            }
        }
    }
    return (m as f64) / (qnorm.len as f64);
}

fn zlex_score_syn(syn: dictionary<u64, i32>&,
                  qtext: const u8[:], qnorm: const u32[:],
                  qroff: const i32[:], qrlen: const i32[:],
                  ptext: const u8[:], pnorm: const u32[:],
                  proff: const i32[:], prlen: const i32[:]) -> f64 {
    var qbag = TermBag { .. };
    var qidx = dictionary<u64, i32> {};
    extract_terms(qtext, qnorm, qroff, qrlen, syn, qbag, qidx, false);
    var pbag = TermBag { .. };
    var pidx = dictionary<u64, i32> {};
    extract_terms(ptext, pnorm, proff, prlen, syn, pbag, pidx, false);
    let qn = bag_norm(qbag);
    let pn = bag_norm(pbag);
    if qn <= 0.0 || pn <= 0.0 { return 0.0; }
    var dot: f64 = 0.0;
    for i in 0..pbag.hashes.len {
        let qi = qidx.get(pbag.hashes[i]);
        if qi {
            let qii = qi as i64;
            dot += pbag.weights[i] * qbag.weights[qii];
        }
    }
    var v = dot / (qn * pn);
    if v < 0.0 { v = 0.0; }
    if v > 1.0 { v = 1.0; }
    return v;
}

fn gprobe_init_kw(kw: dictionary<const u8[:], u32>&) {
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
}

struct ZFnRec {
    addr_o: i64, addr_l: i64,
    name_o: i64, name_l: i64,
    kind_o: i64, kind_l: i64,
    status_o: i64, status_l: i64,
}

root struct ZFnList {
    blob: u8[>..] = [],
    fns: ZFnRec[>..] = [],
    total: i64 = 0,
    next_offset: i64 = -1,
    complete: bool = false,
    status: u8[>..] = [],
    sweep_id: u8[>..] = [],
    sweep_status: u8[>..] = [],
}

fn zfn_put_fn(fl: ZFnList&, s: const u8[:], cap: i64) -> i64, i64 {
    var n = s.len;
    if n > cap { n = cap; }
    while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    let o = fl.blob.len;
    for i in 0..n { fl.blob.push(s[i]); }
    return o, n;
}

fn zfn_addr(fl: const ZFnList&, f: ZFnRec) -> const u8[:] {
    return fl.blob[f.addr_o..f.addr_o + f.addr_l];
}

fn zfn_name(fl: const ZFnList&, f: ZFnRec) -> const u8[:] {
    return fl.blob[f.name_o..f.name_o + f.name_l];
}

fn zfn_kind(fl: const ZFnList&, f: ZFnRec) -> const u8[:] {
    return fl.blob[f.kind_o..f.kind_o + f.kind_l];
}

fn zfn_status(fl: const ZFnList&, f: ZFnRec) -> const u8[:] {
    return fl.blob[f.status_o..f.status_o + f.status_l];
}

fn zfn_add(fl: ZFnList&, addr: const u8[:], name: const u8[:],
           kind: const u8[:], st: const u8[:]) {
    let ao, al = zfn_put_fn(fl, addr, 32);
    let no, nl = zfn_put_fn(fl, name, 160);
    let ko, kl = zfn_put_fn(fl, kind, 32);
    let so, sl = zfn_put_fn(fl, st, 32);
    fl.fns.push(ZFnRec {
        addr_o: ao, addr_l: al, name_o: no, name_l: nl,
        kind_o: ko, kind_l: kl, status_o: so, status_l: sl,
    });
}

fn zfn_reset(fl: ZFnList&) {
    fl.blob.clear();
    fl.fns.clear();
    fl.total = 0;
    fl.next_offset = -1;
    fl.complete = false;
    fl.status.clear();
    fl.sweep_id.clear();
    fl.sweep_status.clear();
}

root struct ZCtx {
    binary_path: u8[>..] = [],
    binary_id: u8[>..] = [],
    binary_file_hash: u8[>..] = [],
    binary_key: u8[>..] = [],
    engine_version: u8[>..] = [],
    retrieval_status: u8[>..] = [],
    import_status: u8[>..] = [],
    reason: u8[>..] = [],
    engine_calls: i64 = 0,
    analysis_complete: bool = false,
    functions_total: i64 = 0,
    functions_seen: i64 = 0,
    functions_returned: i64 = 0,
    next_offset: i64 = -1,
    sweep_status: u8[>..] = [],
    sweep_id: u8[>..] = [],
    sweep_complete: bool = false,
    imported: bool = false,
    bounded: bool = false,
    max_functions: i64 = ZWORD_DEFAULT_MAX_FUNCTIONS,
    start_offset: i64 = 0,
    decompiles: i64 = 0,
    decompiles_incomplete: i64 = 0,
}

root struct ZDec {
    status: u8[>..] = [],
    analysis_status: u8[>..] = [],
    binary_id: u8[>..] = [],
    artifact_id: u8[>..] = [],
    artifact_status: u8[>..] = [],
    address: u8[>..] = [],
    function: u8[>..] = [],
    pseudocode: u8[>..] = [],
    instr_addr: u8[>..] = [],
    instr_bytes: u8[>..] = [],
    evidence_hash: u8[>..] = [],
    engine_status: u8[>..] = [],
    complete: bool = false,
    capped: bool = false,
}

fn zdec_reset(d: ZDec&) {
    d.status.clear(); d.analysis_status.clear(); d.binary_id.clear();
    d.artifact_id.clear(); d.artifact_status.clear(); d.address.clear();
    d.function.clear(); d.pseudocode.clear(); d.instr_addr.clear();
    d.instr_bytes.clear(); d.evidence_hash.clear(); d.engine_status.clear();
    d.complete = false; d.capped = false;
}

struct ZLinkRec {
    fn_idx: i64 = -1,
    src_idx: i64 = -1,
    fname_o: i64 = 0, fname_l: i64 = 0,
    faddr_o: i64 = 0, faddr_l: i64 = 0,
    art_o: i64 = 0, art_l: i64 = 0,
    evh_o: i64 = 0, evh_l: i64 = 0,
    iaddr_o: i64 = 0, iaddr_l: i64 = 0,
    ibytes_o: i64 = 0, ibytes_l: i64 = 0,
    status_o: i64 = 0, status_l: i64 = 0,
    score: f64 = 0.0,
    shape: f64 = 0.0,
    lexical: f64 = 0.0,
    symbol_name: bool = false,
    complete: bool = false,
}

root struct ZLinkList {
    blob: u8[>..] = [],
    links: ZLinkRec[>..] = [],
}

fn zlink_put(ll: ZLinkList&, s: const u8[:], cap: i64) -> i64, i64 {
    var n = s.len;
    if n > cap { n = cap; }
    while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    let o = ll.blob.len;
    for i in 0..n { ll.blob.push(s[i]); }
    return o, n;
}

fn zlink_fname(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.fname_o..l.fname_o + l.fname_l];
}
fn zlink_faddr(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.faddr_o..l.faddr_o + l.faddr_l];
}
fn zlink_art(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.art_o..l.art_o + l.art_l];
}
fn zlink_evh(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.evh_o..l.evh_o + l.evh_l];
}
fn zlink_iaddr(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.iaddr_o..l.iaddr_o + l.iaddr_l];
}
fn zlink_ibytes(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.ibytes_o..l.ibytes_o + l.ibytes_l];
}
fn zlink_status(ll: const ZLinkList&, l: ZLinkRec) -> const u8[:] {
    return ll.blob[l.status_o..l.status_o + l.status_l];
}

fn zlink_add(ll: ZLinkList&, fn_idx: i64, src_idx: i64,
             fname: const u8[:], faddr: const u8[:], art: const u8[:],
             evh: const u8[:], iaddr: const u8[:], ibytes: const u8[:],
             st: const u8[:], score: f64, shape: f64, lexical: f64,
             symbol_name: bool, complete: bool) {
    let no, nl = zlink_put(ll, fname, 160);
    let ao, al = zlink_put(ll, faddr, 32);
    let ro, rl = zlink_put(ll, art, 80);
    let eo, el = zlink_put(ll, evh, 80);
    let io, il = zlink_put(ll, iaddr, 32);
    let bo, bl = zlink_put(ll, ibytes, 80);
    let so, sl = zlink_put(ll, st, 32);
    ll.links.push(ZLinkRec {
        fn_idx: fn_idx, src_idx: src_idx,
        fname_o: no, fname_l: nl, faddr_o: ao, faddr_l: al,
        art_o: ro, art_l: rl, evh_o: eo, evh_l: el,
        iaddr_o: io, iaddr_l: il, ibytes_o: bo, ibytes_l: bl,
        status_o: so, status_l: sl,
        score: score, shape: shape, lexical: lexical,
        symbol_name: symbol_name, complete: complete,
    });
}

fn zlink_sort(ll: ZLinkList&) {
    sort(ll.links) { a, b =>
        if a.score != b.score { a.score > b.score }
        else if a.shape != b.shape { a.shape > b.shape }
        else if a.symbol_name != b.symbol_name { a.symbol_name }
        else if a.fn_idx != b.fn_idx { a.fn_idx < b.fn_idx }
        else { a.src_idx < b.src_idx }
    };
}

root struct ZSrcList {
    blob: u8[>..] = [],
    path_o: i64[>..] = [],
    path_l: i64[>..] = [],
    span_s: i64[>..] = [],
    span_e: i64[>..] = [],
    text_o: i64[>..] = [],
    text_l: i64[>..] = [],
}

fn zsrc_put(sl: ZSrcList&, s: const u8[:], cap: i64) -> i64, i64 {
    var n = s.len;
    if n > cap { n = cap; }
    while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    let o = sl.blob.len;
    for i in 0..n { sl.blob.push(s[i]); }
    return o, n;
}

fn zsrc_reset(sl: ZSrcList&) {
    sl.blob.clear();
    sl.path_o.clear(); sl.path_l.clear();
    sl.span_s.clear(); sl.span_e.clear();
    sl.text_o.clear(); sl.text_l.clear();
}

fn zsrc_add(sl: ZSrcList&, root: const u8[:], relpath: const u8[:],
            sln: i64, eln: i64) {
    var full: u8[>..] = [];
    for b in root { full.push(b); }
    if root.len > 0 && root[root.len - 1] != '/' { full.push('/'); }
    for b in relpath { full.push(b); }
    var text: u8[>..] = [];
    if !read_file(full, text) { return; }
    var s = sln;
    var e = eln;
    let maxl = graph_line_count(text);
    if s < 1 { s = 1; }
    if e < s { e = maxl; }
    if e > maxl { e = maxl; }
    if e < s { e = s; }
    let b0 = graph_line_start(text, s);
    let b1 = graph_line_end(text, e);
    var region: u8[>..] = [];
    var p = b0;
    while p < b1 && p < text.len {
        if p < b1 && p < text.len { region.push(text[p]); }
        p++;
    }
    let po, pl = zsrc_put(sl, relpath, 260);
    let to, tl = zsrc_put(sl, region[0..region.len], 262144);
    sl.path_o.push(po); sl.path_l.push(pl);
    sl.span_s.push(s); sl.span_e.push(e);
    sl.text_o.push(to); sl.text_l.push(tl);
}

fn zsrc_path(sl: const ZSrcList&, i: i64) -> const u8[:] {
    return sl.blob[sl.path_o[i]..sl.path_o[i] + sl.path_l[i]];
}

fn zsrc_text(sl: const ZSrcList&, i: i64) -> const u8[:] {
    return sl.blob[sl.text_o[i]..sl.text_o[i] + sl.text_l[i]];
}

fn zsrc_from_qout(sl: ZSrcList&, root: const u8[:], qout: const QOut&,
                  limit: i64) {
    let n = min(limit, qout.matches.len);
    for mi in 0..n {
        let m = qout.matches[mi];
        let relpath = qout.m_rel[m.poff..m.poff + m.plen];
        var e = m.span_end as i64;
        if e < m.span_start as i64 { e = m.span_start as i64; }
        zsrc_add(sl, root, relpath, m.span_start as i64, e);
    }
}

fn zsrc_from_patchout(sl: ZSrcList&, root: const u8[:], pout: const PatchOut&,
                      limit: i64) {
    let n = min(limit, pout.matches.len);
    for mi in 0..n {
        let m = pout.matches[mi];
        let relpath = pout.m_rel[m.poff..m.poff + m.plen];
        zsrc_add(sl, root, relpath, m.line as i64, m.span_end as i64);
    }
}

fn zg_stem(path: const u8[:], out: u8[>..]&) {
    out.clear();
    var start: i64 = 0;
    for i in 0..path.len {
        if path[i] == '/' { start = i + 1; }
    }
    var end = path.len;
    for i in start..path.len {
        if path[i] == '.' { end = i; break; }
    }
    for i in start..end { out.push(path[i]); }
}

fn zg_tokenize_text(text: const u8[:], lang: i32,
                    kw: dictionary<const u8[:], u32>&,
                    norm: u32[>..]&, roff: i32[>..]&, rlen: i32[>..]&) -> i64 {
    norm.clear(); roff.clear(); rlen.clear();
    let n = tokenize(text, lang, kw, norm, roff, rlen, MAX_FILE_TOKENS);
    if n < 0 { norm.clear(); roff.clear(); rlen.clear(); return 0; }
    return n;
}

fn zg_score_pair(qtext: const u8[:], qnorm: const u32[:],
                 qroff: const i32[:], qrlen: const i32[:],
                 ptext: const u8[:], pnorm: const u32[:],
                 proff: const i32[:], prlen: const i32[:],
                 syn: dictionary<u64, i32>&,
                 shape_out: f64&, lex_out: f64&) -> f64 {
    var sh = zshape_score(qnorm, pnorm);
    var lx = zlex_score_syn(syn, qtext, qnorm, qroff, qrlen,
                            ptext, pnorm, proff, prlen);
    if lx < 0.0 { lx = 0.0; }
    if lx > 1.0 { lx = 1.0; }
    var sc = 0.7 * sh + 0.3 * lx;
    if sc > 1.0 { sc = 1.0; }
    shape_out = sh;
    lex_out = lx;
    return sc;
}

fn zg_source_query(root: const u8[:], cache_path: const u8[:],
                   qtext: const u8[:], qlang: i32, top: i64,
                   min_shape: f64, qout: QOut&,
                   verified_out: i64&) -> bool {
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    var cpath: u8[>..] = [];
    if cache_path.len > 0 {
        for b in cache_path { cpath.push(b); }
    } else {
        cpath = default_cache_path(root);
    }
    var ld = Loaded { .. };
    var have = false;
    var data: u8[>..] = [];
    if read_file(cpath, data) {
        if parse_index(data, root, ld) { have = true; }
    }
    if !have {
        var sum, ok = build_full(root, kw, cpath);
        if !ok { return false; }
        var data2: u8[>..] = [];
        if !read_file(cpath, data2) { return false; }
        if !parse_index(data2, root, ld) { return false; }
    }
    var qnorm: u32[>..] = [];
    var qroff: i32[>..] = [];
    var qrlen: i32[>..] = [];
    let nt = zg_tokenize_text(qtext, qlang, kw, qnorm, qroff, qrlen);
    if nt <= 0 || qnorm.len == 0 { return false; }
    var cands: Cand[>..] = [];
    for fid in 0..ld.n_files {
        cands.push(Cand { fid: fid as i32, hits: 0 });
    }
    var qblocks = Blocks { .. };
    var qroles: u32[>..] = [];
    var verified: i64 = 0;
    run_verify(ld, root, qtext, qnorm, qroff, qrlen, kw, top, min_shape,
               1, false, qblocks, qroles, false, false, 0,
               cands, qout, verified);
    sort(qout.matches) { a, b =>
        if a.score != b.score { a.score > b.score }
        else if a.exact != b.exact { a.exact > b.exact }
        else if a.fid != b.fid { a.fid < b.fid }
        else { a.line < b.line }
    };
    verified_out = verified;
    return true;
}

// ===== Phase 3 helpers: p3_zword =====

fn zw_ctx_set_binary_identity(ctx: ZCtx&) {
    ctx.binary_key.clear();
    ctx.binary_key.append("binary:");
    ctx.binary_key.append(ctx.binary_id);
}

fn zw_run_ctx(info: ZWordInfo&, ctx: ZCtx&, c: ZWCmd&, run: ZWordRun&) -> bool {
    zw_bridge_run(info, c, ZWORD_CALL_TIMEOUT_MS, run);
    if run.command.len > 0 { ctx.engine_calls++; ctx.decompiles = ctx.decompiles; }
    return graph_slice_eq(run.status, "ok");
}

fn zw_import_binary(info: ZWordInfo&, path: const u8[:], ctx: ZCtx&) {
    if !info.checked {
        zword_info_load(info, ZWORD_PROBE_TIMEOUT_MS);
    }
    zset_str(ctx.binary_path, path);
    zset_str(ctx.engine_version, info.version);
    let fh = gs_file_hash(path);
    if fh != 0 {
        var hb: u8[>..] = [];
        graph_hash_str(hb, fh);
        zset_str(ctx.binary_file_hash, hb);
    }
    ctx.analysis_complete = false;
    ctx.imported = false;
    ctx.retrieval_status.clear();
    ctx.reason.clear();
    if !(info.checked && info.available && info.compatible &&
         graph_slice_eq(info.status, "ready")) {
        if info.status.len > 0 { zset_str(ctx.retrieval_status, info.status); }
        else { zset_str(ctx.retrieval_status, "zword_unavailable"); }
        zset_str(ctx.reason, info.reason);
        return;
    }
    if path.len == 0 || !file_exists(path) {
        zset_str(ctx.retrieval_status, "binary_missing");
        zset_str(ctx.reason, "binary path does not exist");
        return;
    }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "import");
    zw_cmd_push(c, path);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) {
        zset_str(ctx.retrieval_status, run.status);
        zset_str(ctx.reason, run.reason);
        return;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root {
        zset_str(ctx.retrieval_status, "zword_invalid_json");
        return;
    }
    let st_a = zj_str(root, "status");
    let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
    let st_c: const u8[:] = if st_b.len > 0 && !graph_slice_eq(st_b, "unspecified") {
        st_b
    } else if zj_str(root, "binary_id").len > 0 {
        "ok"
    } else {
        "ok"
    };
    var st: u8[>..] = [];
    for b in st_c { st.push(b); }
    zset_str(ctx.import_status, st[0..st.len]);
    let bid = zj_str(root, "binary_id");
    if bid.len == 0 {
        zset_str(ctx.retrieval_status, "zword_invalid_response");
        zset_str(ctx.reason, "zword import response has no binary_id");
        return;
    }
    zset_str(ctx.binary_id, bid);
    zw_ctx_set_binary_identity(ctx);
    if !zw_import_complete(st[0..st.len]) {
        zset_str(ctx.retrieval_status, st[0..st.len]);
        ctx.analysis_complete = false;
        return;
    }
    ctx.imported = true;
    ctx.analysis_complete = true;
    zset_str(ctx.retrieval_status, "ok");
}

fn zw_functions_finalize(ctx: ZCtx&, out: ZFnList&) {
    if !out.complete { ctx.analysis_complete = false; }
    ctx.functions_total = out.total;
    ctx.functions_seen = out.fns.len;
    ctx.functions_returned = out.fns.len;
    ctx.next_offset = out.next_offset;
    zset_str(ctx.sweep_status, out.sweep_status);
    zset_str(ctx.sweep_id, out.sweep_id);
    ctx.sweep_complete = out.complete;
    if out.complete && ctx.analysis_complete {
        zset_str(ctx.retrieval_status, "complete");
    } else if graph_slice_eq(ctx.retrieval_status, "ok") ||
              graph_slice_eq(ctx.retrieval_status, "complete") {
        if out.status.len > 0 && !zw_text_complete(out.status) {
            zset_str(ctx.retrieval_status, out.status);
        } else if !out.complete {
            zset_str(ctx.retrieval_status, "incomplete");
        } else if out.sweep_status.len > 0 && !zw_text_complete(out.sweep_status) {
            zset_str(ctx.retrieval_status, out.sweep_status);
        } else {
            zset_str(ctx.retrieval_status, "incomplete");
        }
    }
}

// zword 0.2.7 keeps function discovery behind a prepared sweep.  When a
// fresh store has no sweep yet, fall back to the read-only, transient
// preview-function-inventory command for positive function rows.  Preview is
// always treated as incomplete: a missing row is not evidence of absence.
fn zw_preview_functions(info: ZWordInfo&, ctx: ZCtx&, start_offset: i64,
                        cap_fns: i64, out: ZFnList&) {
    var offset = start_offset;
    if offset < 0 { offset = 0; }
    var pages: i64 = 0;
    var total_known = false;
    out.complete = false;
    zset_str(out.sweep_status, "transient");
    while pages < 8 && out.fns.len < cap_fns {
        var c = ZWCmd { .. };
        zw_cmd_start(c, "preview-function-inventory");
        zw_cmd_push(c, ctx.binary_path);
        zw_cmd_push(c, "--offset");
        var tmp: u8[>..] = [];
        append_dec(tmp, offset);
        zw_cmd_push(c, tmp[0..tmp.len]);
        var lim = cap_fns - out.fns.len;
        if lim < 1 { lim = 1; }
        if lim > ZWORD_DEFAULT_MAX_FUNCTIONS { lim = ZWORD_DEFAULT_MAX_FUNCTIONS; }
        zw_cmd_push(c, "--limit");
        tmp.clear(); append_dec(tmp, lim);
        zw_cmd_push(c, tmp[0..tmp.len]);
        var run = ZWordRun { .. };
        if !zw_run_ctx(info, ctx, c, run) {
            zset_str(out.status, run.status);
            out.next_offset = offset;
            return;
        }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, perr = json::parse(run.stdout, doc, dec);
        if !root {
            zset_str(out.status, "zword_invalid_json");
            out.next_offset = offset;
            return;
        }
        let st_a = zj_str(root, "status");
        let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
        let st_c: const u8[:] = if st_b.len > 0 { st_b } else { "unspecified" };
        zset_str(out.status, st_c);
        let storage = zj_str(root, "storage");
        if storage.len > 0 { zset_str(out.sweep_status, storage); }
        let total = zj_i64_or(root, "total", -1);
        if total >= 0 { out.total = total; total_known = true; }
        let next_off = zj_opt_i64(root, "next_offset");
        let arr = json::member(root, "functions");
        var cnt: i64 = 0;
        if arr {
            json::each(arr) { item =>
                if out.fns.len < cap_fns {
                    var abuf: u8[>..] = [];
                    let has_a = zj_addr_into(item, "address", abuf);
                    let a: const u8[:] = if has_a { abuf[0..abuf.len] } else { "" };
                    let n = zj_str(item, "name");
                    let k = zj_str(item, "kind");
                    let fs = zj_str(item, "status");
                    if a.len > 0 || n.len > 0 {
                        zfn_add(out, a, n, k, fs);
                        cnt++;
                    }
                }
            };
        }
        pages++;
        let seen_abs = offset + cnt;
        if next_off >= 0 {
            if out.fns.len >= cap_fns {
                out.next_offset = next_off;
                return;
            }
            if next_off <= offset && cnt == 0 {
                out.next_offset = next_off;
                return;
            }
            offset = next_off;
            continue;
        }
        if total_known && seen_abs < out.total {
            if out.fns.len >= cap_fns {
                out.next_offset = seen_abs;
                return;
            }
            if cnt == 0 {
                out.next_offset = seen_abs;
                return;
            }
            offset = seen_abs;
            continue;
        }
        if total_known && seen_abs >= out.total {
            out.next_offset = -1;
            return;
        }
        if !total_known && cnt == 0 {
            out.next_offset = offset;
            return;
        }
        out.next_offset = -1;
        return;
    }
    if out.next_offset < 0 { out.next_offset = offset; }
}

fn zw_functions_load(info: ZWordInfo&, ctx: ZCtx&, start_offset: i64,
                     max_fns: i64, out: ZFnList&) {
    zfn_reset(out);
    if !ctx.imported || ctx.binary_id.len == 0 { return; }
    var cap_fns = max_fns;
    if cap_fns < 1 { cap_fns = 1; }
    if cap_fns > ZWORD_MAX_FUNCTIONS { cap_fns = ZWORD_MAX_FUNCTIONS; }
    var offset = start_offset;
    if offset < 0 { offset = 0; }
    var saw_next = false;
    var pages: i64 = 0;
    var total_known = false;
    var resp_complete = true;
    while pages < 8 && out.fns.len < cap_fns {
        var c = ZWCmd { .. };
        zw_cmd_start(c, "functions");
        zw_cmd_push(c, ctx.binary_id);
        zw_cmd_push(c, "--offset");
        var tmp: u8[>..] = [];
        append_dec(tmp, offset);
        zw_cmd_push(c, tmp[0..tmp.len]);
        var lim = cap_fns - out.fns.len;
        if lim < 1 { lim = 1; }
        if lim > ZWORD_DEFAULT_MAX_FUNCTIONS { lim = ZWORD_DEFAULT_MAX_FUNCTIONS; }
        zw_cmd_push(c, "--limit");
        tmp.clear(); append_dec(tmp, lim);
        zw_cmd_push(c, tmp[0..tmp.len]);
        var run = ZWordRun { .. };
        if !zw_run_ctx(info, ctx, c, run) {
            zset_str(out.status, run.status);
            ctx.analysis_complete = false;
            out.next_offset = offset;
            break;
        }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, perr = json::parse(run.stdout, doc, dec);
        if !root {
            zset_str(out.status, "zword_invalid_json");
            ctx.analysis_complete = false;
            out.next_offset = offset;
            break;
        }
        let st_a = zj_str(root, "status");
        let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
        let st_c: const u8[:] = if st_b.len > 0 { st_b } else { "ok" };
        var stv: u8[>..] = [];
        for b in st_c { stv.push(b); }
        zset_str(out.status, stv[0..stv.len]);
        let st: const u8[:] = stv[0..stv.len];
        if graph_slice_eq(st, "sweep_not_prepared") &&
           (info.caps & ZW_CAP_PREVIEW_FUNCTION_INVENTORY) != 0 &&
           ctx.binary_path.len > 0 {
            zw_preview_functions(info, ctx, start_offset, cap_fns, out);
            zw_functions_finalize(ctx, out);
            return;
        }
        let sid = zj_str(root, "sweep_id");
        if sid.len > 0 { zset_str(out.sweep_id, sid); }
        let sw = json::member(root, "sweep");
        if sw {
            let sws = zj_str(sw, "status");
            if sws.len > 0 { zset_str(out.sweep_status, sws); }
        }
        let total = zj_i64_or(root, "total", -1);
        if total >= 0 { out.total = total; total_known = true; }
        let next_off = zj_opt_i64(root, "next_offset");
        if !zw_text_complete(st) { resp_complete = false; }
        if out.sweep_status.len > 0 &&
           !zw_text_complete(out.sweep_status) { resp_complete = false; }
        // zword 0.2.7 marks its function index "partial" whenever executable
        // bytes were not reached, then still lists every indexed function.
        // Those rows are positive evidence with an incomplete analysis; do
        // not discard them, and keep paging while next_offset advances.
        let arr = json::member(root, "functions");
        var cnt: i64 = 0;
        if arr {
            json::each(arr) { item =>
                if out.fns.len < cap_fns {
                    var abuf: u8[>..] = [];
                    let has_a = zj_addr_into(item, "address", abuf);
                    let a: const u8[:] = if has_a { abuf[0..abuf.len] } else { "" };
                    let n = zj_str(item, "name");
                    let k = zj_str(item, "kind");
                    let fs = zj_str(item, "status");
                    if a.len > 0 || n.len > 0 {
                        zfn_add(out, a, n, k, fs);
                        cnt++;
                    }
                }
            };
        }
        pages++;
        let seen_abs = offset + cnt;
        if next_off >= 0 {
            if out.fns.len >= cap_fns {
                out.next_offset = next_off;
                saw_next = true;
                break;
            }
            if next_off <= offset && cnt == 0 {
                out.next_offset = next_off;
                saw_next = true;
                ctx.analysis_complete = false;
                break;
            }
            offset = next_off;
            continue;
        }
        if total_known && seen_abs < out.total {
            if out.fns.len >= cap_fns {
                out.next_offset = seen_abs;
                saw_next = true;
                break;
            }
            if cnt == 0 {
                out.next_offset = seen_abs;
                saw_next = true;
                ctx.analysis_complete = false;
                break;
            }
            offset = seen_abs;
            continue;
        }
        if !total_known && cnt == 0 {
            // Only a complete empty page terminates the sweep.
            if resp_complete {
                out.complete = true;
            } else {
                out.next_offset = offset;
            }
            break;
        }
        if total_known && seen_abs >= out.total {
            if resp_complete { out.complete = true; }
            else { out.next_offset = -1; }
            offset = seen_abs;
            break;
        }
        if resp_complete { out.complete = true; }
        break;
    }
    if out.fns.len >= cap_fns && !out.complete && !saw_next && out.next_offset < 0 {
        out.next_offset = start_offset + out.fns.len;
    }
    zw_functions_finalize(ctx, out);
}

fn zw_decompile_fn(info: ZWordInfo&, ctx: ZCtx&, target: const u8[:],
                   d: ZDec&) {
    zdec_reset(d);
    if target.len == 0 || ctx.binary_id.len == 0 {
        zset_str(d.status, "invalid_target");
        return;
    }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "decompile");
    zw_cmd_push(c, ctx.binary_id);
    zw_cmd_push(c, target);
    var tmp: u8[>..] = [];
    append_dec(tmp, ZWORD_DECOMPILE_MAX_BYTES);
    zw_cmd_push(c, "--max-bytes");
    zw_cmd_push(c, tmp[0..tmp.len]);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) {
        zset_str(d.status, run.status);
        return;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root {
        zset_str(d.status, "zword_invalid_json");
        return;
    }
    let st_a = zj_str(root, "status");
    let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
    let disp = json::member(root, "decompilation");
    let b_status: u8[>..] = if st_b.len > 0 { [] } else { [] };
    var v_status: u8[>..] = [];
    for b in st_b { v_status.push(b); }
    var v_as: u8[>..] = [];
    let as_s = zj_str(root, "analysis_status");
    for b in as_s { v_as.push(b); }
    var v_bid: u8[>..] = [];
    let bid_s = zj_str(root, "binary_id");
    for b in bid_s { v_bid.push(b); }
    var v_aid: u8[>..] = [];
    let aid_s = zj_str(disp, "artifact_id");
    for b in aid_s { v_aid.push(b); }
    var v_astat: u8[>..] = [];
    let astat_s = zj_str(disp, "status");
    for b in astat_s { v_astat.push(b); }
    var v_addr: u8[>..] = [];
    let addr_s = zj_str(root, "address");
    for b in addr_s { v_addr.push(b); }
    var v_fn: u8[>..] = [];
    let fn_s = zj_fn_name_field(root, "function");
    for b in fn_s { v_fn.push(b); }
    var v_ia: u8[>..] = [];
    let ia_s = zj_str(root, "instruction_address");
    for b in ia_s { v_ia.push(b); }
    var v_ib: u8[>..] = [];
    let ib_s = zj_str(root, "instruction_bytes");
    for b in ib_s { v_ib.push(b); }
    let pc = zj_str(root, "pseudocode");
    let has_next_call = !zj_is_null(root, "next_call");
    let es_s = if run.engine_status.len > 0 { run.engine_status } else { "unspecified" };
    var v_es: u8[>..] = [];
    for b in es_s { v_es.push(b); }
    let st_complete = zw_text_complete(v_status[0..v_status.len]);
    let as_complete = v_as.len == 0 || zw_text_complete(v_as[0..v_as.len]);
    let astat_complete = v_astat.len == 0 || zw_text_complete(v_astat[0..v_astat.len]);
    let maxb = ZWORD_DECOMPILE_MAX_BYTES;
    var capped = false;
    if pc.len > maxb {
        capped = true;
        var n = maxb;
        while n > 0 && (pc[n - 1] & 0xC0) == 0x80 { n--; }
        for i in 0..n { d.pseudocode.push(pc[i]); }
    } else {
        for b in pc { d.pseudocode.push(b); }
    }
    zset_str(d.engine_status, v_es[0..v_es.len]);
    zset_str(d.status, v_status[0..v_status.len]);
    if v_as.len > 0 { zset_str(d.analysis_status, v_as[0..v_as.len]); }
    if v_bid.len > 0 { zset_str(d.binary_id, v_bid[0..v_bid.len]); }
    if v_aid.len > 0 { zset_str(d.artifact_id, v_aid[0..v_aid.len]); }
    if v_astat.len > 0 { zset_str(d.artifact_status, v_astat[0..v_astat.len]); }
    if v_addr.len > 0 { zset_str(d.address, v_addr[0..v_addr.len]); }
    if v_fn.len > 0 { zset_str(d.function, v_fn[0..v_fn.len]); }
    if v_ia.len > 0 { zset_str(d.instr_addr, v_ia[0..v_ia.len]); }
    if v_ib.len > 0 { zset_str(d.instr_bytes, v_ib[0..v_ib.len]); }
    d.capped = capped;
    var eh: u8[>..] = [];
    graph_hash_str(eh, fnv64(d.pseudocode[0..d.pseudocode.len]));
    zset_str(d.evidence_hash, eh);
    var ok = st_complete && as_complete && astat_complete && !has_next_call;
    if d.capped { ok = false; }
    d.complete = ok && d.pseudocode.len > 0;
    ctx.decompiles++;
    if !d.complete { ctx.decompiles_incomplete++; ctx.analysis_complete = false; }
}

fn zw_parse_fn_matches(root: json::Node?, out: ZFnList&) {
    var st = zj_str(root, "status");
    if st.len > 0 { zset_str(out.status, st); }
    let total = zj_i64_or(root, "total", -1);
    if total >= 0 { out.total = total; }
    out.next_offset = zj_opt_i64(root, "next_offset");
    let arr = json::member(root, "matches");
    if arr {
        json::each(arr) { item =>
            var abuf: u8[>..] = [];
            let has_a = zj_addr_into(item, "address", abuf);
            let a: const u8[:] = if has_a { abuf[0..abuf.len] } else { "" };
            var n: const u8[:] = zj_str(item, "name");
            if n.len == 0 { n = zj_str(item, "function"); }
            if a.len > 0 || n.len > 0 {
                zfn_add(out, a, n, zj_str(item, "kind"), zj_str(item, "status"));
            }
        };
    }
}

fn zw_find_function(info: ZWordInfo&, ctx: ZCtx&, query: const u8[:],
                    out: ZFnList&) {
    zfn_reset(out);
    if !ctx.imported || query.len == 0 { return; }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "find-function");
    zw_cmd_push(c, ctx.binary_id);
    zw_cmd_push(c, query);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) {
        zset_str(out.status, run.status);
        return;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root { zset_str(out.status, "zword_invalid_json"); return; }
    zw_parse_fn_matches(root, out);
    let st_a = zj_str(root, "status");
    let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
    var st: u8[>..] = [];
    for b in st_b { st.push(b); }
    zset_str(out.status, st[0..st.len]);
    out.complete = zw_text_complete(st[0..st.len]) || st.len == 0;
}

fn zfn_add_from_node(fnode: json::Node?, out: ZFnList&) {
    if fnode {
        var abuf: u8[>..] = [];
        let has_a = zj_addr_into(fnode, "address", abuf);
        let a: const u8[:] = if has_a { abuf[0..abuf.len] } else { "" };
        let n = zj_str(fnode, "name");
        if a.len > 0 || n.len > 0 {
            zfn_add(out, a, n, zj_str(fnode, "kind"), zj_str(fnode, "status"));
        }
    }
}

fn zw_function_at(info: ZWordInfo&, ctx: ZCtx&, addr: const u8[:],
                  out: ZFnList&) {
    zfn_reset(out);
    if !ctx.imported || addr.len == 0 { return; }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "function-at");
    zw_cmd_push(c, ctx.binary_id);
    zw_cmd_push(c, addr);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) {
        zset_str(out.status, run.status);
        return;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root { zset_str(out.status, "zword_invalid_json"); return; }
    let st_a = zj_str(root, "status");
    let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
    let st_compl = zw_text_complete(st_b) || st_b.len == 0;
    zset_str(out.status, st_b);
    out.complete = st_compl;
    let fn1 = json::member(root, "function");
    let fn2 = json::member(root, "candidate_function");
    let fn3 = json::member(root, "preceding_function");
    if fn1 { zfn_add_from_node(fn1, out); }
    else if fn2 { zfn_add_from_node(fn2, out); }
    else if fn3 { zfn_add_from_node(fn3, out); }
    out.total = out.fns.len;
}

fn zw_decompile_by_addr(info: ZWordInfo&, ctx: ZCtx&, addr: const u8[:],
                        name: const u8[:], d: ZDec&) {
    if addr.len > 0 {
        zw_decompile_fn(info, ctx, addr, d);
        if d.complete || d.pseudocode.len > 0 { return; }
    }
    if name.len > 0 && !graph_slice_eq(name, addr) {
        zw_decompile_fn(info, ctx, name, d);
    }
}

fn zfn_is_unresolved(fl: const ZFnList&, f: ZFnRec) -> bool {
    let a = zfn_addr(fl, f);
    if a.len == 0 { return true; }
    let st = zfn_status(fl, f);
    return graph_slice_eq(st, "unresolved") || graph_slice_eq(st, "not_found");
}

fn zw_resolve_target(info: ZWordInfo&, ctx: ZCtx&, target: const u8[:],
                     fl: ZFnList&) {
    zfn_reset(fl);
    if target.len == 0 { return; }
    let is_addr = target.len >= 2 && target[0] == '0' &&
                  (target[1] == 'x' || target[1] == 'X');
    if is_addr {
        zw_function_at(info, ctx, target, fl);
    } else {
        zw_find_function(info, ctx, target, fl);
    }
    if fl.fns.len == 0 { return; }
    if zfn_is_unresolved(fl, fl.fns[0]) {
        let st = zfn_status(fl, fl.fns[0]);
        var stb: u8[>..] = [];
        for b in st { stb.push(b); }
        zfn_reset(fl);
        // Preserve unresolved status for diagnostics but expose no resolvable target.
        zset_str(fl.status, stb[0..stb.len]);
        return;
    }
}

fn zg_ref_row_name(item: json::Node?) -> const u8[:] {
    let n = zj_str(item, "name");
    if n.len > 0 { return n; }
    let n2 = zj_fn_name_field(item, "function");
    if n2.len > 0 { return n2; }
    return "";
}

fn zw_call_rows(root: json::Node?, cmdname: const u8[:]) -> json::Node? {
    if graph_slice_eq(cmdname, "callers") {
        let a = json::member(root, "callers");
        if a { return a; }
    } else if graph_slice_eq(cmdname, "callees") {
        let a = json::member(root, "callees");
        if a { return a; }
    }
    return json::member(root, "references");
}

fn zw_call_edges(info: ZWordInfo&, ctx: ZCtx&, g: Graph&,
                 fname: const u8[:], faddr: const u8[:],
                 art: const u8[:], evh: const u8[:],
                 iaddr: const u8[:], ibytes: const u8[:],
                 cmdname: const u8[:], relation: const u8[:]) {
    if fname.len == 0 && faddr.len == 0 { return; }
    var c = ZWCmd { .. };
    zw_cmd_start(c, cmdname);
    zw_cmd_push(c, ctx.binary_id);
    var subj_arg: const u8[:] = faddr;
    if subj_arg.len == 0 { subj_arg = fname; }
    zw_cmd_push(c, subj_arg);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) { return; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root { return; }
    let est = run.engine_status;
    if est.len > 0 && !zw_text_complete(est) && !graph_slice_eq(est, "unspecified") {
        // A partial reference index still lists observed rows; keep them as
        // positive evidence while marking the analysis incomplete.
        ctx.analysis_complete = false;
    }
    var fkey: u8[>..] = [];
    fkey.append("bf:");
    fkey.append(ctx.binary_id);
    fkey.push(':');
    if faddr.len > 0 { fkey.append(faddr); } else { fkey.append(fname); }
    var flabel: u8[>..] = [];
    if fname.len > 0 { flabel.append(fname); }
    if faddr.len > 0 {
        if fname.len > 0 { flabel.push('@'); }
        flabel.append(faddr);
    }
    if flabel.len == 0 { flabel.append("function"); }
    // zword 0.2.7 answers callers/callees under their own key; older
    // contract responses used a generic "references" array.
    let arr = zw_call_rows(root, cmdname);
    var count: i64 = 0;
    if arr {
        json::each(arr) { item =>
            if count < 6 {
                let rname = zg_ref_row_name(item);
                let raddr0 = zj_str(item, "address");
                let raddr: const u8[:] = if raddr0.len > 0 {
                    raddr0
                } else {
                    zj_str(item, "slot_address")
                };
                if raddr.len > 0 || rname.len > 0 {
                    var rkey: u8[>..] = [];
                    rkey.append("bf:");
                    rkey.append(ctx.binary_id);
                    rkey.push(':');
                    if raddr.len > 0 { rkey.append(raddr); } else { rkey.append(rname); }
                    var rlabel: u8[>..] = [];
                    if rname.len > 0 { rlabel.append(rname); }
                    if raddr.len > 0 {
                        if rname.len > 0 { rlabel.push('@'); }
                        rlabel.append(raddr);
                    }
                    if rlabel.len == 0 { rlabel.append("function"); }
                    var inp = GInput { .. };
                    inp.rel.append(relation);
                    zset_str(inp.subj, flabel[0..flabel.len]);
                    zset_str(inp.skey, fkey[0..fkey.len]);
                    inp.stype.append("binary_function");
                    zset_str(inp.obj, rlabel[0..rlabel.len]);
                    zset_str(inp.okey, rkey[0..rkey.len]);
                    inp.otype.append("binary_function");
                    zset_str(inp.tool, "gprobe");
                    zset_str(inp.tool_version, GPROBE_VERSION);
                    zset_str(inp.engine, "zword");
                    zset_str(inp.engine_version, ctx.engine_version);
                    zset_str(inp.binary_id, ctx.binary_id);
                    zset_str(inp.binary_path, ctx.binary_path);
                    zset_str(inp.artifact_id, art);
                    zset_str(inp.function, fname);
                    zset_str(inp.address, faddr);
                    zset_str(inp.instruction_address, iaddr);
                    zset_str(inp.instruction_bytes, ibytes);
                    zset_str(inp.binary_file_hash, ctx.binary_file_hash);
                    zset_str(inp.evidence_hash, evh);
                    inp.status.append("observed");
                    inp.confidence.append("candidate");
                    inp.evidence_class.append("observed");
                    graph_add_event(g, inp);
                    count++;
                }
            }
        };
    }
}

fn zw_string_edge(ctx: ZCtx&, g: Graph&, fname: const u8[:],
                  faddr: const u8[:], art: const u8[:], evh: const u8[:],
                  iaddr: const u8[:], ibytes: const u8[:],
                  rstr: const u8[:]) {
    var fkey: u8[>..] = [];
    fkey.append("bf:");
    fkey.append(ctx.binary_id);
    fkey.push(':');
    if faddr.len > 0 { fkey.append(faddr); } else { fkey.append(fname); }
    var flabel: u8[>..] = [];
    if fname.len > 0 { flabel.append(fname); }
    if faddr.len > 0 {
        if fname.len > 0 { flabel.push('@'); }
        flabel.append(faddr);
    }
    if flabel.len == 0 { flabel.append("function"); }
    var hb: u8[>..] = [];
    append_hex64(hb, fnv64(rstr));
    var akey: u8[>..] = [];
    akey.append("string:");
    akey.append(hb);
    var alabel: u8[>..] = [];
    alabel.append("string:");
    alabel.append(rstr);
    var inp = GInput { .. };
    inp.rel.append("references_string");
    zset_str(inp.subj, flabel[0..flabel.len]);
    zset_str(inp.skey, fkey[0..fkey.len]);
    inp.stype.append("binary_function");
    zset_str(inp.obj, alabel[0..alabel.len]);
    zset_str(inp.okey, akey[0..akey.len]);
    inp.otype.append("artifact");
    zset_str(inp.tool, "gprobe");
    zset_str(inp.tool_version, GPROBE_VERSION);
    zset_str(inp.engine, "zword");
    zset_str(inp.engine_version, ctx.engine_version);
    zset_str(inp.binary_id, ctx.binary_id);
    zset_str(inp.binary_path, ctx.binary_path);
    zset_str(inp.artifact_id, art);
    zset_str(inp.function, fname);
    zset_str(inp.address, faddr);
    zset_str(inp.instruction_address, iaddr);
    zset_str(inp.instruction_bytes, ibytes);
    zset_str(inp.binary_file_hash, ctx.binary_file_hash);
    zset_str(inp.evidence_hash, evh);
    inp.status.append("observed");
    inp.confidence.append("candidate");
    inp.evidence_class.append("observed");
    graph_add_event(g, inp);
}

fn zw_string_refs(info: ZWordInfo&, ctx: ZCtx&, g: Graph&,
                  fname: const u8[:], faddr: const u8[:],
                  art: const u8[:], evh: const u8[:],
                  iaddr: const u8[:], ibytes: const u8[:],
                  needle: const u8[:]) {
    if needle.len < 2 || needle.len > 120 { return; }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "find-string");
    zw_cmd_push(c, ctx.binary_id);
    zw_cmd_push(c, needle);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx, c, run) { return; }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root { return; }
    let est = run.engine_status;
    if est.len > 0 && !zw_text_complete(est) && !graph_slice_eq(est, "unspecified") {
        // A partial reference index still lists observed rows; keep them as
        // positive evidence while marking the analysis incomplete.
        ctx.analysis_complete = false;
    }
    let sarr = json::member(root, "strings");
    var count: i64 = 0;
    if sarr {
        json::each(sarr) { item =>
            if count < 4 {
                let t0 = zj_str(item, "text");
                let text: const u8[:] = if t0.len > 0 { t0 } else { needle };
                var matched = fname.len == 0 && faddr.len == 0;
                let fns = json::member(item, "functions");
                if fns {
                    json::each(fns) { fitem =>
                        if !matched {
                            let fa = zj_str(fitem, "address");
                            let fnm = zj_str(fitem, "name");
                            if (faddr.len > 0 && fa.len > 0 &&
                                graph_slice_eq(fa, faddr)) ||
                               (fname.len > 0 && fnm.len > 0 &&
                                graph_slice_eq(fnm, fname)) {
                                matched = true;
                            }
                        }
                    };
                }
                if matched {
                    zw_string_edge(ctx, g, fname, faddr, art, evh,
                                   iaddr, ibytes, text);
                    count++;
                }
            }
        };
    } else {
        // Older contract replies used a generic references[].string array.
        let arr = json::member(root, "references");
        if arr {
            json::each(arr) { item =>
                if count < 4 {
                    let rstr0 = zj_str(item, "string");
                    let rstr: const u8[:] = if rstr0.len == 0 { needle } else { rstr0 };
                    zw_string_edge(ctx, g, fname, faddr, art, evh,
                                   iaddr, ibytes, rstr);
                    count++;
                }
            };
        }
    }
}

struct ZDiffRec {
    name_o: i64, name_l: i64,
    old_o: i64, old_l: i64,
    new_o: i64, new_l: i64,
    change_o: i64, change_l: i64,
}

root struct ZDiffList {
    blob: u8[>..] = [],
    rows: ZDiffRec[>..] = [],
    total: i64 = 0,
    next_offset: i64 = -1,
    complete: bool = false,
    status: u8[>..] = [],
    summary_status: u8[>..] = [],
    cnt_changed: i64 = -1,
    cnt_identical: i64 = -1,
    cnt_added: i64 = -1,
    cnt_removed: i64 = -1,
    cnt_unmatched: i64 = -1,
    cnt_total: i64 = -1,
}

fn zdiff_put(dl: ZDiffList&, s: const u8[:], cap: i64) -> i64, i64 {
    var n = s.len;
    if n > cap { n = cap; }
    while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    let o = dl.blob.len;
    for i in 0..n { dl.blob.push(s[i]); }
    return o, n;
}

fn zdiff_add(dl: ZDiffList&, name: const u8[:], old_a: const u8[:],
             new_a: const u8[:], change: const u8[:]) {
    let no, nl = zdiff_put(dl, name, 160);
    let oo, ol = zdiff_put(dl, old_a, 32);
    let ao, al = zdiff_put(dl, new_a, 32);
    let co, cl = zdiff_put(dl, change, 48);
    dl.rows.push(ZDiffRec { name_o: no, name_l: nl, old_o: oo, old_l: ol,
                            new_o: ao, new_l: al, change_o: co, change_l: cl });
}

fn zdiff_name(dl: const ZDiffList&, r: ZDiffRec) -> const u8[:] {
    return dl.blob[r.name_o..r.name_o + r.name_l];
}
fn zdiff_old(dl: const ZDiffList&, r: ZDiffRec) -> const u8[:] {
    return dl.blob[r.old_o..r.old_o + r.old_l];
}
fn zdiff_new(dl: const ZDiffList&, r: ZDiffRec) -> const u8[:] {
    return dl.blob[r.new_o..r.new_o + r.new_l];
}
fn zdiff_change(dl: const ZDiffList&, r: ZDiffRec) -> const u8[:] {
    return dl.blob[r.change_o..r.change_o + r.change_l];
}

fn zw_diff_load(info: ZWordInfo&, ctx_a: ZCtx&, ctx_b: ZCtx&,
                start_offset: i64, limit: i64, dl: ZDiffList&) {
    dl.blob.clear(); dl.rows.clear();
    dl.total = 0; dl.next_offset = -1; dl.complete = false;
    dl.status.clear(); dl.summary_status.clear();
    dl.cnt_changed = -1; dl.cnt_identical = -1; dl.cnt_added = -1;
    dl.cnt_removed = -1; dl.cnt_unmatched = -1; dl.cnt_total = -1;
    if !ctx_a.imported || !ctx_b.imported ||
       ctx_a.binary_id.len == 0 || ctx_b.binary_id.len == 0 { return; }
    var sc = ZWCmd { .. };
    zw_cmd_start(sc, "diff");
    zw_cmd_push(sc, ctx_a.binary_id);
    zw_cmd_push(sc, ctx_b.binary_id);
    zw_cmd_push(sc, "--view");
    zw_cmd_push(sc, "summary");
    var srun = ZWordRun { .. };
    if !zw_run_ctx(info, ctx_b, sc, srun) {
        zset_str(dl.summary_status, srun.status);
        ctx_b.analysis_complete = false;
        return;
    }
    var sdoc: json::Node[>..] = [];
    var sdec: u8[>..] = [];
    let sroot, sperr = json::parse(srun.stdout, sdoc, sdec);
    if !sroot {
        zset_str(dl.summary_status, "zword_invalid_json");
        ctx_b.analysis_complete = false;
        return;
    }
    let sst_a = zj_str(sroot, "status");
    let sst_b: const u8[:] = if sst_a.len > 0 { sst_a } else { srun.engine_status };
    var sst: u8[>..] = [];
    for b in sst_b { sst.push(b); }
    zset_str(dl.summary_status, sst[0..sst.len]);
    let counts = json::member(sroot, "counts");
    if counts {
        dl.cnt_changed = zj_i64_or(counts, "changed", dl.cnt_changed);
        dl.cnt_identical = zj_i64_or(counts, "identical", dl.cnt_identical);
        dl.cnt_added = zj_i64_or(counts, "added", dl.cnt_added);
        dl.cnt_removed = zj_i64_or(counts, "removed", dl.cnt_removed);
        let um = zj_i64_or(counts, "unmatched", -1);
        let uo = zj_i64_or(counts, "unmatched_old", 0);
        let un = zj_i64_or(counts, "unmatched_new", 0);
        if um >= 0 { dl.cnt_unmatched = um + uo + un; }
        else { dl.cnt_unmatched = uo + un; }
        dl.cnt_total = zj_i64_or(counts, "total",
                                 zj_i64_or(counts, "matched", dl.cnt_total));
    }
    if !zw_text_complete(sst[0..sst.len]) {
        ctx_b.analysis_complete = false;
        // zword 0.2.7 reports the summary as "partial" when either function
        // index is partial, yet still serves observed changed rows.  Keep
        // fetching them as positive evidence marked incomplete; other
        // non-complete states (preparing/busy/unsupported/failed) stop here.
        if !graph_slice_eq(sst[0..sst.len], "partial") { return; }
    }
    var off = start_offset;
    if off < 0 { off = 0; }
    var lim = limit;
    if lim < 1 { lim = 1; }
    if lim > 256 { lim = 256; }
    var c = ZWCmd { .. };
    zw_cmd_start(c, "diff");
    zw_cmd_push(c, ctx_a.binary_id);
    zw_cmd_push(c, ctx_b.binary_id);
    zw_cmd_push(c, "--view");
    zw_cmd_push(c, "changed");
    zw_cmd_push(c, "--offset");
    var tmp: u8[>..] = [];
    append_dec(tmp, off);
    zw_cmd_push(c, tmp[0..tmp.len]);
    zw_cmd_push(c, "--limit");
    tmp.clear(); append_dec(tmp, lim);
    zw_cmd_push(c, tmp[0..tmp.len]);
    var run = ZWordRun { .. };
    if !zw_run_ctx(info, ctx_b, c, run) {
        zset_str(dl.status, run.status);
        ctx_b.analysis_complete = false;
        return;
    }
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, perr = json::parse(run.stdout, doc, dec);
    if !root {
        zset_str(dl.status, "zword_invalid_json");
        ctx_b.analysis_complete = false;
        return;
    }
    let st_a = zj_str(root, "status");
    let st_b: const u8[:] = if st_a.len > 0 { st_a } else { run.engine_status };
    let st_c: const u8[:] = if st_b.len > 0 { st_b } else { "ok" };
    let st_complete = zw_text_complete(st_c);
    zset_str(dl.status, st_c);
    dl.total = zj_i64_or(root, "total", 0);
    dl.next_offset = zj_opt_i64(root, "next_offset");
    let rows = json::member(root, "rows");
    var cnt: i64 = 0;
    if rows {
        json::each(rows) { item =>
            if cnt < lim {
                var nm = zj_str(item, "name");
                if nm.len == 0 { nm = zj_str(item, "function"); }
                let old_obj = json::member(item, "old");
                let new_obj = json::member(item, "new");
                var oa = zj_str(item, "old_address");
                if oa.len == 0 { oa = zj_str(old_obj, "address"); }
                var na = zj_str(item, "new_address");
                if na.len == 0 { na = zj_str(new_obj, "address"); }
                if nm.len == 0 { nm = zj_str(old_obj, "name"); }
                if nm.len == 0 { nm = zj_str(new_obj, "name"); }
                if nm.len == 0 { nm = zj_str(old_obj, "function"); }
                if nm.len == 0 { nm = zj_str(new_obj, "function"); }
                var ch = zj_str(item, "change");
                if ch.len == 0 { ch = zj_str(item, "class"); }
                if ch.len == 0 { ch = zj_str(item, "status"); }
                if ch.len == 0 { ch = zj_str(item, "kind"); }
                // zword 0.2.7 names the diff row classification "changed";
                // keep gprobe's public change label stable as "modified".
                if graph_slice_eq(ch, "changed") { ch = "modified"; }
                if nm.len > 0 || oa.len > 0 || na.len > 0 {
                    zdiff_add(dl, nm, oa, na, ch);
                    cnt++;
                }
            }
        };
    }
    dl.complete = st_complete && (dl.next_offset < 0) &&
                  (dl.total <= 0 || off + cnt >= dl.total);
    if !dl.complete { ctx_b.analysis_complete = false; }
}

// ===== Phase 3 helpers: p3_linkhelpers =====
fn zg_link_scan(info: ZWordInfo&, ctx: ZCtx&, max_fns: i64,
                start_offset: i64, qtext: const u8[:],
                qnorm: const u32[:], qroff: const i32[:], qrlen: const i32[:],
                stem: const u8[:], sl: const ZSrcList&,
                fl: ZFnList&, links: ZLinkList&) {
    links.blob.clear();
    links.links.clear();
    zw_functions_load(info, ctx, start_offset, max_fns, fl);
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    var syn = dictionary<u64, i32> {};
    var syn_alias = SynTable { .. };
    build_synonyms(syn, syn_alias);
    var dec_left = ZWORD_MAX_DECOMPILES;
    if max_fns < dec_left { dec_left = max_fns; }
    if dec_left < 1 { dec_left = 1; }
    var order: i64[>..] = [];
    for fi in 0..fl.fns.len {
        let f = fl.fns[fi];
        let nm = zfn_name(fl, f);
        if stem.len > 0 && zci_contains(nm, stem) { order.push(fi); }
    }
    for fi in 0..fl.fns.len {
        let f = fl.fns[fi];
        let nm = zfn_name(fl, f);
        var sel = false;
        if stem.len > 0 && zci_contains(nm, stem) { sel = true; }
        if !sel { order.push(fi); }
    }
    var used: i64 = 0;
    for oi in 0..order.len {
        if used >= dec_left { break; }
        let fi = order[oi];
        let f = fl.fns[fi];
        let addr = zfn_addr(fl, f);
        let name = zfn_name(fl, f);
        var d = ZDec { .. };
        zw_decompile_by_addr(info, ctx, addr, name, d);
        if !d.complete { ctx.analysis_complete = false; }
        if d.pseudocode.len == 0 { used++; continue; }
        var pnorm: u32[>..] = [];
        var proff: i32[>..] = [];
        var prlen: i32[>..] = [];
        let pnt = zg_tokenize_text(d.pseudocode[0..d.pseudocode.len], LANG_C,
                                   kw, pnorm, proff, prlen);
        if pnt <= 0 || pnorm.len == 0 { used++; continue; }
        let fname: const u8[:] = if d.function.len > 0 { d.function } else { name };
        let faddr: const u8[:] = if d.address.len > 0 { d.address } else { addr };
        var best_si: i64 = -1;
        var best_score: f64 = 0.0;
        var best_shape: f64 = 0.0;
        var best_lex: f64 = 0.0;
        // Score against source query text first.
        let qscore = zg_score_pair(qtext, qnorm, qroff, qrlen,
                                   d.pseudocode[0..d.pseudocode.len],
                                   pnorm, proff, prlen, syn,
                                   best_shape, best_lex);
        best_score = qscore;
        let reg_n = min(8, sl.path_o.len);
        for si in 0..reg_n {
            let rtext = zsrc_text(sl, si);
            var rnorm: u32[>..] = [];
            var roff: i32[>..] = [];
            var rlen: i32[>..] = [];
            let rnt = zg_tokenize_text(rtext, LANG_C, kw, rnorm, roff, rlen);
            if rnt <= 0 || rnorm.len == 0 { continue; }
            var rsh: f64 = 0.0;
            var rlx: f64 = 0.0;
            let rsc = zg_score_pair(rtext, rnorm, roff, rlen,
                                    d.pseudocode[0..d.pseudocode.len],
                                    pnorm, proff, prlen, syn, rsh, rlx);
            if rsc > best_score || best_si < 0 {
                best_score = rsc; best_shape = rsh; best_lex = rlx;
                best_si = si;
            }
        }
        let sym = stem.len > 0 && zci_contains(fname, stem);
        let dst0: const u8[:] = if d.status.len > 0 { d.status } else { d.engine_status };
        let ast0: const u8[:] = d.analysis_status[0..d.analysis_status.len];
        let ast_partial = ast0.len > 0 && !zw_text_complete(ast0);
        let need_ast = !d.complete && zw_text_complete(dst0) && ast_partial;
        let need_partial = !d.complete && zw_text_complete(dst0) && !ast_partial;
        let fst: const u8[:] = if need_ast { ast0 } else if need_partial { "partial" } else { dst0 };
        zlink_add(links, fi, best_si, fname, faddr, d.artifact_id[0..d.artifact_id.len],
                  d.evidence_hash[0..d.evidence_hash.len],
                  d.instr_addr[0..d.instr_addr.len],
                  d.instr_bytes[0..d.instr_bytes.len], fst,
                  best_score, best_shape, best_lex, sym, d.complete);
        used++;
    }
    zlink_sort(links);
    if fl.complete && ctx.analysis_complete {
        gs_set_str(ctx.retrieval_status, "complete");
    } else if graph_slice_eq(ctx.retrieval_status, "ok") ||
              graph_slice_eq(ctx.retrieval_status, "complete") {
        if fl.status.len > 0 && !zw_text_complete(fl.status) {
            gs_set_str(ctx.retrieval_status, fl.status);
        } else {
            gs_set_str(ctx.retrieval_status, "incomplete");
        }
    }
}

fn zg_match_pseudocode_source(info: ZWordInfo&, ctx: ZCtx&,
                              root: const u8[:], cache_path: const u8[:],
                              fname: const u8[:], faddr: const u8[:],
                              art: const u8[:], evh: const u8[:],
                              iaddr: const u8[:], ibytes: const u8[:],
                              ptext: const u8[:], complete: bool,
                              top: i64, sl: ZSrcList&, qout: QOut&,
                              links: ZLinkList&) -> bool {
    links.blob.clear();
    links.links.clear();
    sl.blob.clear();
    sl.path_o.clear(); sl.path_l.clear();
    sl.span_s.clear(); sl.span_e.clear();
    sl.text_o.clear(); sl.text_l.clear();
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    var qnorm: u32[>..] = [];
    var qroff: i32[>..] = [];
    var qrlen: i32[>..] = [];
    let pnt = zg_tokenize_text(ptext, LANG_C, kw, qnorm, qroff, qrlen);
    if pnt <= 0 || qnorm.len == 0 { return false; }
    var verified: i64 = 0;
    if !zg_source_query(root, cache_path, ptext, LANG_C, top, 0.65,
                        qout, verified) { return false; }
    zsrc_from_qout(sl, root, qout, min(top, qout.matches.len));
    var syn = dictionary<u64, i32> {};
    var syn_alias = SynTable { .. };
    build_synonyms(syn, syn_alias);
    let n = min(top, sl.path_o.len);
    for si in 0..n {
        let rtext = zsrc_text(sl, si);
        var rnorm: u32[>..] = [];
        var roff: i32[>..] = [];
        var rlen: i32[>..] = [];
        let rnt = zg_tokenize_text(rtext, LANG_C, kw, rnorm, roff, rlen);
        if rnt <= 0 || rnorm.len == 0 { continue; }
        var sh: f64 = 0.0;
        var lx: f64 = 0.0;
        let sc = zg_score_pair(pseudocode_slice(ptext), qnorm, qroff, qrlen,
                               rtext, rnorm, roff, rlen, syn, sh, lx);
        let sym = fname.len >= 3 && zci_contains(rtext, fname);
        var st: const u8[:] = "complete";
        if !complete { st = "partial"; }
        zlink_add(links, 0, si, fname, faddr, art, evh, iaddr, ibytes,
                  st, sc, sh, lx, sym, complete);
    }
    zlink_sort(links);
    return links.links.len > 0;
}

fn pseudocode_slice(text: const u8[:]) -> const u8[:] {
    return text;
}

// ===== Phase 3 helpers: p3_graph =====

// ---------------------------------------------------------------------------
// Phase 3 graph ingestion for binary evidence and source<->binary candidates
// ---------------------------------------------------------------------------

let ZWORD_MAX_DECOMPILES = 8;
let ZWORD_LINK_MIN_SCORE = 0.45;
let ZWORD_LENS_MIN_SCORE = 0.36;
let ZWORD_LINK_LIMIT = 12;

fn zg_bf_key(out: u8[>..]&, bid: const u8[:], faddr: const u8[:], fname: const u8[:]) {
    out.clear();
    out.append("bf:");
    out.append(bid);
    out.push(':');
    if faddr.len > 0 { out.append(faddr); } else { out.append(fname); }
}

fn zg_bf_label(out: u8[>..]&, faddr: const u8[:], fname: const u8[:]) {
    out.clear();
    if fname.len > 0 { out.append(fname); }
    if faddr.len > 0 {
        if fname.len > 0 { out.push('@'); }
        out.append(faddr);
    }
    if out.len == 0 { out.append("function"); }
}

fn zg_binary_label(ctx: const ZCtx&) -> const u8[:] {
    if ctx.binary_path.len > 0 { return ctx.binary_path; }
    return ctx.binary_id;
}

fn zg_add_contained_fn(g: Graph&, ctx: ZCtx&, fname: const u8[:],
                       faddr: const u8[:], art: const u8[:],
                       evh: const u8[:], iaddr: const u8[:],
                       ibytes: const u8[:], fstatus: const u8[:]) {
    if fname.len == 0 && faddr.len == 0 { return; }
    var fkey: u8[>..] = []; zg_bf_key(fkey, ctx.binary_id, faddr, fname);
    var flabel: u8[>..] = []; zg_bf_label(flabel, faddr, fname);
    var inp = GInput { .. };
    inp.rel.append("contained_in");
    zset_str(inp.subj, flabel[0..flabel.len]);
    zset_str(inp.skey, fkey[0..fkey.len]);
    inp.stype.append("binary_function");
    zset_str(inp.obj, zg_binary_label(ctx));
    zset_str(inp.okey, ctx.binary_key);
    inp.otype.append("binary");
    inp.tool.append("gprobe");
    inp.tool_version.append(GPROBE_VERSION);
    inp.engine.append("zword");
    zset_str(inp.engine_version, ctx.engine_version);
    zset_str(inp.binary_id, ctx.binary_id);
    zset_str(inp.binary_path, ctx.binary_path);
    zset_str(inp.artifact_id, art);
    zset_str(inp.function, fname);
    zset_str(inp.address, faddr);
    zset_str(inp.instruction_address, iaddr);
    zset_str(inp.instruction_bytes, ibytes);
    zset_str(inp.binary_file_hash, ctx.binary_file_hash);
    zset_str(inp.evidence_hash, evh);
    inp.status.append("observed");
    inp.confidence.append("observed");
    inp.evidence_class.append("observed");
    graph_add_event(g, inp);
    if art.len > 0 {
        var akey: u8[>..] = [];
        akey.append("artifact:");
        akey.append(ctx.binary_id);
        akey.push(':');
        akey.append(art);
        var alabel: u8[>..] = [];
        alabel.append("artifact:");
        alabel.append(art);
        var ainp = GInput { .. };
        ainp.rel.append("contained_in");
        zset_str(ainp.subj, alabel[0..alabel.len]);
        zset_str(ainp.skey, akey[0..akey.len]);
        ainp.stype.append("artifact");
        zset_str(ainp.obj, zg_binary_label(ctx));
        zset_str(ainp.okey, ctx.binary_key);
        ainp.otype.append("binary");
        ainp.tool.append("gprobe");
        ainp.tool_version.append(GPROBE_VERSION);
        ainp.engine.append("zword");
        zset_str(ainp.engine_version, ctx.engine_version);
        zset_str(ainp.binary_id, ctx.binary_id);
        zset_str(ainp.binary_path, ctx.binary_path);
        zset_str(ainp.artifact_id, art);
        zset_str(ainp.function, fname);
        zset_str(ainp.address, faddr);
        zset_str(ainp.instruction_address, iaddr);
        zset_str(ainp.instruction_bytes, ibytes);
        zset_str(ainp.binary_file_hash, ctx.binary_file_hash);
        zset_str(ainp.evidence_hash, evh);
        ainp.status.append("observed");
        ainp.confidence.append("observed");
        ainp.evidence_class.append("observed");
        graph_add_event(g, ainp);
    }
}

fn zg_add_artifact_contained(g: Graph&, ctx: ZCtx&, art: const u8[:],
                             fname: const u8[:], faddr: const u8[:],
                             evh: const u8[:], iaddr: const u8[:],
                             ibytes: const u8[:], astat: const u8[:]) {
    if art.len == 0 { return; }
    var akey: u8[>..] = [];
    akey.append("artifact:");
    akey.append(ctx.binary_id);
    akey.push(':');
    akey.append(art);
    var alabel: u8[>..] = [];
    alabel.append("artifact:");
    alabel.append(art);
    var ainp = GInput { .. };
    ainp.rel.append("contained_in");
    zset_str(ainp.subj, alabel[0..alabel.len]);
    zset_str(ainp.skey, akey[0..akey.len]);
    ainp.stype.append("artifact");
    zset_str(ainp.obj, zg_binary_label(ctx));
    zset_str(ainp.okey, ctx.binary_key);
    ainp.otype.append("binary");
    ainp.tool.append("gprobe");
    ainp.tool_version.append(GPROBE_VERSION);
    ainp.engine.append("zword");
    zset_str(ainp.engine_version, ctx.engine_version);
    zset_str(ainp.binary_id, ctx.binary_id);
    zset_str(ainp.binary_path, ctx.binary_path);
    zset_str(ainp.artifact_id, art);
    zset_str(ainp.function, fname);
    zset_str(ainp.address, faddr);
    zset_str(ainp.instruction_address, iaddr);
    zset_str(ainp.instruction_bytes, ibytes);
    zset_str(ainp.binary_file_hash, ctx.binary_file_hash);
    zset_str(ainp.evidence_hash, evh);
    if astat.len > 0 { zset_str(ainp.status, astat); }
    else { ainp.status.append("observed"); }
    ainp.confidence.append("observed");
    ainp.evidence_class.append("observed");
    graph_add_event(g, ainp);
}

fn zg_add_correspondence(g: Graph&, root: const u8[:], root_hash: const u8[:],
                         snapshot: const u8[:], ctx: ZCtx&,
                         sl: const ZSrcList&, ll: const ZLinkList&,
                         link: ZLinkRec) -> bool {
    if link.src_idx < 0 || link.src_idx >= sl.path_o.len { return false; }
    let relpath = zsrc_path(sl, link.src_idx);
    let sspan = sl.span_s[link.src_idx];
    let espan = sl.span_e[link.src_idx];
    var si = SrcInfo { .. };
    graph_source_info(root, relpath, sspan, espan, si);
    if !si.ok { return false; }
    let rkey = graph_region_key(relpath, si.file_hash, si.quote_hash,
                                si.span_start, si.span_end);
    var rdisp: u8[>..] = [];
    rdisp.append(relpath);
    rdisp.push(':');
    format_int(rdisp, si.span_start);
    rdisp.push('-');
    format_int(rdisp, si.span_end);
    let fname = zlink_fname(ll, link);
    let faddr = zlink_faddr(ll, link);
    var fkey: u8[>..] = []; zg_bf_key(fkey, ctx.binary_id, faddr, fname);
    var flabel: u8[>..] = []; zg_bf_label(flabel, faddr, fname);
    var inp = GInput { .. };
    inp.rel.append("corresponds_to");
    zset_str(inp.subj, rdisp[0..rdisp.len]);
    zset_str(inp.skey, rkey[0..rkey.len]);
    inp.stype.append("source_region");
    zset_str(inp.obj, flabel[0..flabel.len]);
    zset_str(inp.okey, fkey[0..fkey.len]);
    inp.otype.append("binary_function");
    inp.tool.append("gprobe");
    inp.tool_version.append(GPROBE_VERSION);
    inp.engine.append("zword");
    zset_str(inp.engine_version, ctx.engine_version);
    zset_str(inp.source_root, root);
    zset_str(inp.source_path, relpath);
    zset_str(inp.snapshot, snapshot);
    zset_str(inp.root_hash, root_hash);
    zset_str(inp.file_hash, si.file_hash);
    zset_str(inp.quote_hash, si.quote_hash);
    inp.span_start = si.span_start;
    inp.span_end = si.span_end;
    zset_str(inp.binary_id, ctx.binary_id);
    zset_str(inp.binary_path, ctx.binary_path);
    zset_str(inp.artifact_id, zlink_art(ll, link));
    zset_str(inp.function, fname);
    zset_str(inp.address, faddr);
    zset_str(inp.instruction_address, zlink_iaddr(ll, link));
    zset_str(inp.instruction_bytes, zlink_ibytes(ll, link));
    zset_str(inp.binary_file_hash, ctx.binary_file_hash);
    zset_str(inp.evidence_hash, zlink_evh(ll, link));
    inp.score = link.score;
    inp.shape = link.shape;
    inp.exact = link.lexical;
    inp.status.append("candidate");
    inp.confidence.append("candidate");
    inp.evidence_class.append("inferred");
    return graph_add_event(g, inp);
}

fn zg_filter_links(src: const ZLinkList&, dst: ZLinkList&,
                   min_score: f64, max_n: i64) {
    dst.blob.clear();
    dst.links.clear();
    if max_n < 1 { return; }
    var any_sym = false;
    for l in src.links {
        if l.symbol_name { any_sym = true; }
    }
    for l in src.links {
        if dst.links.len >= max_n { break; }
        if l.score < min_score && !l.symbol_name { continue; }
        if any_sym && !l.symbol_name { continue; }
        let fst = zlink_status(src, l);
        zlink_add(dst, l.fn_idx, l.src_idx,
                  zlink_fname(src, l), zlink_faddr(src, l),
                  zlink_art(src, l), zlink_evh(src, l),
                  zlink_iaddr(src, l), zlink_ibytes(src, l),
                  fst, l.score, l.shape, l.lexical,
                  l.symbol_name, l.complete);
    }
}

fn zg_ingest_links(info: ZWordInfo&, g: Graph&, root: const u8[:],
                   root_hash: const u8[:], snapshot: const u8[:], ctx: ZCtx&,
                   sl: const ZSrcList&, ll: const ZLinkList&,
                   limit: i64, with_calls: bool) -> i64 {
    var n: i64 = 0;
    let maxn = min(limit, ll.links.len);
    for li in 0..maxn {
        let l = ll.links[li];
        let fname = zlink_fname(ll, l);
        let faddr = zlink_faddr(ll, l);
        let art = zlink_art(ll, l);
        let evh = zlink_evh(ll, l);
        let iaddr = zlink_iaddr(ll, l);
        let ibytes = zlink_ibytes(ll, l);
        let st = zlink_status(ll, l);
        zg_add_contained_fn(g, ctx, fname, faddr, art, evh, iaddr, ibytes, st);
        if zg_add_correspondence(g, root, root_hash, snapshot, ctx,
                                 sl, ll, l) {
            n++;
        }
        if with_calls && li < 3 {
            zw_call_edges(info, ctx, g, fname, faddr, art, evh,
                          iaddr, ibytes, "callers", "called_by");
            zw_call_edges(info, ctx, g, fname, faddr, art, evh,
                          iaddr, ibytes, "callees", "calls");
        }
    }
    return n;
}

fn zg_write_link_item(w: json::Writer&, sl: const ZSrcList&,
                      ll: const ZLinkList&, l: ZLinkRec) {
    let fst = zlink_status(ll, l);
    w.write_object() {
        w.write_key("candidate"); w.write_bool(true);
        w.write_key("confidence"); w.write_string("candidate");
        w.write_key("evidence_class"); w.write_string("inferred");
        w.write_key("function"); w.write_string(zlink_fname(ll, l));
        w.write_key("address"); w.write_string(zlink_faddr(ll, l));
        w.write_key("artifact_id"); w.write_string(zlink_art(ll, l));
        w.write_key("evidence_hash"); w.write_string(zlink_evh(ll, l));
        w.write_key("instruction_address"); w.write_string(zlink_iaddr(ll, l));
        w.write_key("instruction_bytes"); w.write_string(zlink_ibytes(ll, l));
        w.write_key("status"); w.write_string(fst);
        w.write_key("analysis_complete"); w.write_bool(l.complete);
        w.write_key("score"); w.write_number(round4(l.score));
        w.write_key("shape"); w.write_number(round4(l.shape));
        w.write_key("lexical"); w.write_number(round4(l.lexical));
        w.write_key("symbol_name_evidence"); w.write_bool(l.symbol_name);
        if l.src_idx >= 0 && l.src_idx < sl.path_o.len {
            w.write_key("source"); w.write_object() {
                w.write_key("path"); w.write_string(zsrc_path(sl, l.src_idx));
                w.write_key("span"); w.write_object() {
                    w.write_key("start_line"); w.write_int(sl.span_s[l.src_idx]);
                    w.write_key("end_line"); w.write_int(sl.span_e[l.src_idx]);
                };
            };
        } else {
            w.write_key("source"); w.write_null();
        }
    };
}

fn zg_write_links_array(w: json::Writer&, sl: const ZSrcList&,
                        ll: const ZLinkList&, limit: i64) {
    let n = min(limit, ll.links.len);
    w.write_array() {
        for i in 0..n {
            zg_write_link_item(w, sl, ll, ll.links[i]);
        }
    };
}

fn zg_write_patch_matches(w: json::Writer&, pout: const PatchOut&, limit: i64) {
    let n = min(limit, pout.matches.len);
    w.write_array() {
        for mi in 0..n {
            let m = pout.matches[mi];
            w.write_object() {
                w.write_key("path");
                w.write_string(pout.m_rel[m.poff..m.poff + m.plen]);
                w.write_key("line"); w.write_int(m.line);
                w.write_key("span"); w.write_object() {
                    w.write_key("start_line"); w.write_int(m.line);
                    w.write_key("end_line"); w.write_int(m.span_end);
                };
                w.write_key("kind"); w.write_string("patch_sibling");
                w.write_key("candidate"); w.write_bool(true);
                w.write_key("score"); w.write_number(round4(m.score));
                w.write_key("shape"); w.write_number(round4(m.shape));
                w.write_key("raw"); w.write_number(round4(m.raw));
                w.write_key("evidence_class"); w.write_string("inferred");
                w.write_key("explanation");
                w.write_string("pre-fix sibling shape lacking the post-fix signature; manual review required");
            };
        }
    };
}

fn zg_run_patch_text(root: const u8[:], cache_path: const u8[:],
                     before: const u8[:], after: const u8[:],
                     pout: PatchOut&) -> bool {
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    var ld = Loaded { .. };
    var have = false;
    var data: u8[>..] = [];
    if read_file(cache_path, data) {
        if parse_index(data, root, ld) { have = true; }
    }
    if !have {
        var sum, ok = build_full(root, kw, cache_path);
        if !ok { return false; }
        var data2: u8[>..] = [];
        if !read_file(cache_path, data2) { return false; }
        if !parse_index(data2, root, ld) { return false; }
    }
    var bnorm: u32[>..] = [];
    var broff: i32[>..] = [];
    var brlen: i32[>..] = [];
    var anorm: u32[>..] = [];
    var aroff: i32[>..] = [];
    var arlen: i32[>..] = [];
    let bnt = tokenize(before, LANG_C, kw, bnorm, broff, brlen, MAX_PATCH_TOKENS);
    let ant = tokenize(after, LANG_C, kw, anorm, aroff, arlen, MAX_PATCH_TOKENS);
    if bnt < MIN_PATCH_TOKENS || ant < MIN_PATCH_TOKENS { return false; }
    let minlen = min(bnorm.len, anorm.len);
    var pfx: i64 = 0;
    while pfx < minlen &&
          patch_tok_equal(before, broff[pfx], brlen[pfx],
                          after, aroff[pfx], arlen[pfx]) {
        pfx++;
    }
    var sfx: i64 = 0;
    while sfx < minlen - pfx {
        let bi = bnorm.len - 1 - sfx;
        let ai = anorm.len - 1 - sfx;
        if !patch_tok_equal(before, broff[bi], brlen[bi],
                            after, aroff[ai], arlen[ai]) { break; }
        sfx++;
    }
    let bch_start = pfx;
    let bch_end = bnorm.len - sfx;
    let ach_start = pfx;
    let ach_end = anorm.len - sfx;
    if bch_start == bch_end && ach_start == ach_end { return false; }
    var bc = BloomCache { .. };
    var bmap = dictionary<const u8[:], i64> {};
    var scanned: i64 = 0;
    var skipped: i64 = 0;
    var excluded: i64 = 0;
    var anchors: i64 = 0;
    run_patch(ld, root, kw, before, bnorm[0..bnorm.len], broff[0..broff.len],
              brlen[0..brlen.len], after, anorm[0..anorm.len],
              aroff[0..aroff.len], arlen[0..arlen.len],
              bch_start, bch_end, ach_start, ach_end,
              bc, bmap, 0.65, MIN_SCORE, before[0..0],
              pout, scanned, skipped, excluded, anchors);
    sort(pout.matches) { a, b =>
        if a.score != b.score { a.score > b.score }
        else if a.run != b.run { a.run > b.run }
        else if a.fid != b.fid { a.fid < b.fid }
        else { a.line < b.line }
    };
    return true;
}

// ===== Phase 3 helpers: p3_bin =====

// ---------------------------------------------------------------------------
// Phase 3 binary lens workflows: query/patch --binary, link, binary diff
// ---------------------------------------------------------------------------

fn zg_snapshot_for_root(root: const u8[:], cache_path: const u8[:],
                        snap_out: u8[>..]&, hash_out: u8[>..]&) {
    var ih: u64 = 0;
    var data: u8[>..] = [];
    if read_file(cache_path, data) { ih = fnv64(data); }
    snap_out.clear();
    snap_out.append("fnv64:");
    append_hex64(snap_out, ih);
    let rh = graph_root_hash(root, ih);
    zset_str(hash_out, rh[0..rh.len]);
}

fn zg_stem_from(qpath: const u8[:], out: u8[>..]&) {
    out.clear();
    if qpath.len > 0 { zg_stem(qpath, out); }
}

fn zg_write_binary_lens(w: json::Writer&, info: const ZWordInfo&,
                        ctx: const ZCtx&, sl: const ZSrcList&,
                        ll: const ZLinkList&, max_fn: i64,
                        offset: i64, bounded: bool, max_n: i64,
                        link_total: i64) {
    let ready = info.checked && info.available && info.compatible &&
                graph_slice_eq(info.status, "ready");
    w.write_object() {
        w.write_key("schema"); w.write_string("gprobe.binary_lens.v1");
        w.write_key("engine"); w.write_string("zword");
        w.write_key("candidate"); w.write_bool(true);
        w.write_key("confidence"); w.write_string("candidate");
        w.write_key("evidence_class"); w.write_string("inferred");
        w.write_key("uniqueness");
        w.write_string("limited to this exact source/binary/query combination; not general binary-to-source proof");
        w.write_key("status");
        if ctx.retrieval_status.len > 0 { w.write_string(ctx.retrieval_status); }
        else if info.status.len > 0 { w.write_string(info.status); }
        else { w.write_string("zword_unavailable"); }
        w.write_key("available"); w.write_bool(ctx.imported || info.available);
        w.write_key("ready"); w.write_bool(ready);
        if ctx.reason.len > 0 { w.write_key("reason"); w.write_string(ctx.reason); }
        else if info.reason.len > 0 { w.write_key("reason"); w.write_string(info.reason); }
        w.write_key("analysis_complete"); w.write_bool(ctx.analysis_complete && ctx.imported);
        w.write_key("negative_evidence_recorded"); w.write_bool(false);
        w.write_key("negative_evidence_eligible"); w.write_bool(false);
        w.write_key("engine_calls"); w.write_int(ctx.engine_calls);
        if info.version.len > 0 {
            w.write_key("engine_version"); w.write_string(info.version);
        }
        w.write_key("bounded"); w.write_bool(bounded);
        w.write_key("max_functions"); w.write_int(max_fn);
        w.write_key("offset"); w.write_int(offset);
        w.write_key("binary"); w.write_object() {
            w.write_key("path"); w.write_string(ctx.binary_path);
            w.write_key("binary_id"); w.write_string(ctx.binary_id);
            w.write_key("file_hash"); w.write_string(ctx.binary_file_hash);
            w.write_key("import_status"); w.write_string(ctx.import_status);
        };
        w.write_key("functions"); w.write_object() {
            w.write_key("total"); w.write_int(ctx.functions_total);
            w.write_key("seen"); w.write_int(ctx.functions_seen);
            w.write_key("returned"); w.write_int(ctx.functions_returned);
            w.write_key("next_offset"); w.write_int(ctx.next_offset);
            w.write_key("sweep_id"); w.write_string(ctx.sweep_id);
            w.write_key("sweep_status"); w.write_string(ctx.sweep_status);
            w.write_key("complete"); w.write_bool(ctx.sweep_complete);
        };
        w.write_key("decompiles"); w.write_object() {
            w.write_key("attempted"); w.write_int(ctx.decompiles);
            w.write_key("incomplete"); w.write_int(ctx.decompiles_incomplete);
        };
        w.write_key("link_total"); w.write_int(link_total);
        let ret = min(max_n, ll.links.len);
        w.write_key("returned"); w.write_int(ret);
        w.write_key("truncated"); w.write_bool(link_total > ret);
        w.write_key("caps"); w.write_object() {
            w.write_key("max_functions"); w.write_int(ZWORD_MAX_FUNCTIONS);
            w.write_key("max_functions_default"); w.write_int(ZWORD_DEFAULT_MAX_FUNCTIONS);
            w.write_key("decompile_max_bytes"); w.write_int(ZWORD_DECOMPILE_MAX_BYTES);
            w.write_key("links"); w.write_int(max_n);
        };
        w.write_key("links"); zg_write_links_array(w, sl, ll, max_n);
    };
}

fn zg_write_recent_events(w: json::Writer&, g: Graph&, before_len: i64,
                          max_n: i64) {
    let start = if before_len < g.events.len { before_len } else { g.events.len };
    let total = g.events.len - start;
    let lim = min(max_n, total);
    w.write_array() {
        for i in 0..lim {
            let ev = g.events[start + i];
            graph_write_event(w, g, ev, graph_event_stale(g, ev));
        }
    };
}

fn zg_query_tokens(text: const u8[:], lang: i32,
                   norm: u32[>..]&, roff: i32[>..]&,
                   rlen: i32[>..]&) -> i64 {
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    return zg_tokenize_text(text, lang, kw, norm, roff, rlen);
}

fn link_main(a: u8[:][>..]) {
    var root: const u8[:] = "";
    var binary_path: const u8[:] = "";
    var qpath: const u8[:] = "";
    var func_arg: const u8[:] = "";
    var cache_arg: const u8[:] = "";
    var space: const u8[:] = "";
    var fmt_arg: const u8[:] = "json";
    var top: i64 = 20;
    var min_score: f64 = ZWORD_LINK_MIN_SCORE;
    var min_shape: f64 = 0.55;
    var max_fns: i64 = ZWORD_DEFAULT_MAX_FUNCTIONS;
    var offset: i64 = 0;
    var bounded = false;
    var i = 2;
    while i < a.len {
        let arg = a[i];
        if arg == "--root" && i + 1 < a.len {
            root = a[i + 1]; i += 2;
        } else if arg == "--binary" && i + 1 < a.len {
            binary_path = a[i + 1]; i += 2;
        } else if arg == "--query" && i + 1 < a.len {
            qpath = a[i + 1]; i += 2;
        } else if arg == "--function" && i + 1 < a.len {
            func_arg = a[i + 1]; i += 2;
        } else if arg == "--cache" && i + 1 < a.len {
            cache_arg = a[i + 1]; i += 2;
        } else if (arg == "--graph-space" || arg == "--space") && i + 1 < a.len {
            space = a[i + 1]; i += 2;
        } else if arg == "--format" && i + 1 < a.len {
            fmt_arg = a[i + 1]; i += 2;
        } else if arg == "--top" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > 1000 { graph_error("usage", "--top expects 1..1000"); }
            top = n; i += 2;
        } else if arg == "--min-shape" && i + 1 < a.len {
            let r, ok = parse_ratio(a[i + 1]);
            if !ok || r < 0.0 || r > 1.0 { graph_error("usage", "--min-shape expects 0.0..1.0"); }
            min_shape = r; i += 2;
        } else if arg == "--min-score" && i + 1 < a.len {
            let r, ok = parse_ratio(a[i + 1]);
            if !ok || r < 0.0 || r > 1.0 { graph_error("usage", "--min-score expects 0.0..1.0"); }
            min_score = r; i += 2;
        } else if arg == "--max-functions" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > ZWORD_MAX_FUNCTIONS {
                graph_error("usage", "--max-functions expects 1..256");
            }
            max_fns = n; bounded = true; i += 2;
        } else if arg == "--offset" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 0 { graph_error("usage", "--offset expects a non-negative integer"); }
            offset = n; i += 2;
        } else if arg == "--bounded-engine" {
            bounded = true; i++;
        } else if arg == "--root" || arg == "--binary" || arg == "--query" ||
                  arg == "--function" || arg == "--cache" || arg == "--graph-space" ||
                  arg == "--space" || arg == "--format" || arg == "--top" ||
                  arg == "--min-shape" || arg == "--min-score" ||
                  arg == "--max-functions" || arg == "--offset" {
            graph_error("usage", "option requires a value");
        } else if arg.len > 0 && arg[0] == '-' {
            graph_error("usage", "unknown option");
        } else if root.len == 0 {
            root = arg; i++;
        } else {
            graph_error("usage", "unexpected positional argument");
        }
    }
    if root.len == 0 { graph_error("usage", "link requires --root <dir>"); }
    if binary_path.len == 0 { graph_error("usage", "link requires --binary <path>"); }
    if qpath.len == 0 && func_arg.len == 0 {
        graph_error("usage", "link requires --query <file> or --function <name-or-address>");
    }
    if qpath.len > 0 && func_arg.len > 0 {
        graph_error("usage", "link accepts either --query <file> or --function <name-or-address>, not both");
    }
    if !graph_slice_eq(fmt_arg, "json") {
        graph_error("usage", "--format expects json");
    }
    while root.len > 1 && root[root.len - 1] == '/' { root = root[..root.len - 1]; }
    if !is_dir(root) { graph_error("root_missing", "root is not a directory"); }
    var space_buf: u8[>..] = [];
    if space.len > 0 {
        for b in space { space_buf.push(b); }
    } else {
        var es: u8[>..] = [];
        if env("GPROBE_GRAPH_SPACE", es) && es.len > 0 {
            for b in es { space_buf.push(b); }
        } else {
            space_buf.append("default");
        }
    }
    if !graph_space_valid(space_buf[0..space_buf.len]) { graph_error("invalid_space", "invalid graph space"); }
    var cache_path: u8[>..] = [];
    if cache_arg.len > 0 { cache_path.append(cache_arg); }
    else { cache_path = default_cache_path(root); }
    var qtext: u8[>..] = [];
    var qlang: i32 = LANG_C;
    var qpath_stem: u8[>..] = [];
    if qpath.len > 0 {
        if !read_file(qpath, qtext) { graph_error("query_read_failed", "cannot read query file"); }
        if qtext.len == 0 || qtext.len > 4194304 { graph_error("query_too_large", "query file is empty or larger than 4 MiB"); }
        qlang = detect_language(qpath);
        if qlang == LANG_UNKNOWN { qlang = detect_shebang_language(qtext); }
        if qlang == LANG_UNKNOWN { qlang = LANG_C; }
        zg_stem_from(qpath, qpath_stem);
    }
    graph_ensure_dirs(space_buf[0..space_buf.len]);
    var g = Graph { .. };
    graph_load(g, space_buf[0..space_buf.len]);
    let g_before = g.events.len;
    var info = ZWordInfo { .. };
    var ctx = ZCtx { .. };
    ctx.max_functions = max_fns;
    ctx.start_offset = offset;
    ctx.bounded = bounded;
    zw_import_binary(info, binary_path, ctx);
    var sl = ZSrcList { .. };
    var flo = ZFnList { .. };
    var rawll = ZLinkList { .. };
    var ll = ZLinkList { .. };
    var link_total: i64 = 0;
    var snap: u8[>..] = [];
    var rhash: u8[>..] = [];
    var have_index = false;
    var dstatus_buf: u8[>..] = [];
    if ctx.imported {
        if func_arg.len > 0 {
            var tfns = ZFnList { .. };
            zw_resolve_target(info, ctx, func_arg, tfns);
            if tfns.fns.len == 0 {
                gs_set_str(ctx.retrieval_status, "function_not_found");
                ctx.analysis_complete = false;
            } else {
                let f0 = tfns.fns[0];
                let fname0 = zfn_name(tfns, f0);
                let faddr0 = zfn_addr(tfns, f0);
                var fname_buf: u8[>..] = [];
                for b in fname0 { fname_buf.push(b); }
                var faddr_buf: u8[>..] = [];
                for b in faddr0 { faddr_buf.push(b); }
                var dec = ZDec { .. };
                zw_decompile_by_addr(info, ctx, faddr_buf[0..faddr_buf.len],
                                     fname_buf[0..fname_buf.len], dec);
                if dec.function.len > 0 {
                    fname_buf.clear();
                    for b in dec.function { fname_buf.push(b); }
                }
                if dec.address.len > 0 {
                    faddr_buf.clear();
                    for b in dec.address { faddr_buf.push(b); }
                }
                let fname = fname_buf[0..fname_buf.len];
                let faddr = faddr_buf[0..faddr_buf.len];
                let dls0: const u8[:] = if dec.status.len > 0 { dec.status[0..dec.status.len] } else { dec.engine_status[0..dec.engine_status.len] };
                let dlas: const u8[:] = dec.analysis_status[0..dec.analysis_status.len];
                let dls_disp: const u8[:] = if dec.complete || !zw_text_complete(dls0) {
                    dls0
                } else if dlas.len > 0 && !zw_text_complete(dlas) {
                    dlas
                } else {
                    "partial"
                };
                for b in dls_disp { dstatus_buf.push(b); }
                zg_add_contained_fn(g, ctx, fname, faddr, dec.artifact_id[0..dec.artifact_id.len],
                                    dec.evidence_hash[0..dec.evidence_hash.len],
                                    dec.instr_addr[0..dec.instr_addr.len],
                                    dec.instr_bytes[0..dec.instr_bytes.len], dec.status[0..dec.status.len]);
                if dec.pseudocode.len > 0 {
                    zg_snapshot_for_root(root, cache_path, snap, rhash);
                    var qout = QOut { .. };
                    zg_match_pseudocode_source(info, ctx, root, cache_path,
                                               fname, faddr,
                                               dec.artifact_id[0..dec.artifact_id.len],
                                               dec.evidence_hash[0..dec.evidence_hash.len],
                                               dec.instr_addr[0..dec.instr_addr.len],
                                               dec.instr_bytes[0..dec.instr_bytes.len],
                                               dec.pseudocode[0..dec.pseudocode.len],
                                               dec.complete, top, sl, qout, rawll);
                    link_total = rawll.links.len;
                    zg_filter_links(rawll, ll, min_score, min(top, ZWORD_LINK_LIMIT));
                    have_index = true;
                } else {
                    ctx.analysis_complete = false;
                }
                if dec.complete && ctx.analysis_complete {
                    gs_set_str(ctx.retrieval_status, "complete");
                } else if graph_slice_eq(ctx.retrieval_status, "ok") ||
                          graph_slice_eq(ctx.retrieval_status, "complete") {
                    gs_set_str(ctx.retrieval_status, "incomplete");
                }
            }
        } else {
            var qnorm: u32[>..] = [];
            var qroff: i32[>..] = [];
            var qrlen: i32[>..] = [];
            let qnt = zg_query_tokens(qtext, qlang, qnorm, qroff, qrlen);
            if qnt < MIN_QUERY_TOKENS {
                graph_error("query_too_short", "link query needs at least 4 tokens");
            }
            var qout = QOut { .. };
            var verified: i64 = 0;
            if !zg_source_query(root, cache_path, qtext, qlang, top, min_shape,
                                qout, verified) {
                graph_error("link_source_failed", "could not query the source index");
            }
            zsrc_from_qout(sl, root, qout, min(top, qout.matches.len));
            zg_link_scan(info, ctx, max_fns, offset, qtext, qnorm, qroff, qrlen,
                         qpath_stem, sl, flo, rawll);
            link_total = rawll.links.len;
            zg_filter_links(rawll, ll, min_score, min(top, ZWORD_LINK_LIMIT));
            zg_snapshot_for_root(root, cache_path, snap, rhash);
            have_index = true;
        }
        if have_index && ll.links.len > 0 {
            let added_links = zg_ingest_links(info, g, root, rhash[0..rhash.len],
                                              snap[0..snap.len], ctx, sl, ll,
                                              ll.links.len, false);
            if added_links > 0 && graph_slice_eq(ctx.retrieval_status, "complete") {
                // keep retrieval status; graph events are candidate evidence
            }
        }
    }
    var eligible_ll = ZLinkList { .. };
    zg_filter_links(rawll, eligible_ll, min_score, rawll.links.len);
    link_total = eligible_ll.links.len;
    let ready = info.checked && info.available && info.compatible &&
                graph_slice_eq(info.status, "ready");
    let g_delta = g.events.len - g_before;
    var edge_start = g_before;
    if g_delta == 0 && g.events.len > 0 {
        edge_start = if g.events.len > GRAPH_AGENT_MAX_EDGES { g.events.len - GRAPH_AGENT_MAX_EDGES } else { 0 };
    }
    let edges_truncated = g_delta > GRAPH_AGENT_MAX_EDGES ||
                          (g_delta == 0 && g.events.len > GRAPH_AGENT_MAX_EDGES);
    graph_emit_action("link", space_buf[0..space_buf.len]) { w =>
        w.write_key("root"); w.write_string(root);
        w.write_key("binary_path"); w.write_string(binary_path);
        if qpath.len > 0 { w.write_key("query_path"); w.write_string(qpath); }
        if func_arg.len > 0 { w.write_key("function"); w.write_string(func_arg); }
        w.write_key("mode"); w.write_string(if func_arg.len > 0 { "binary_function_to_source" } else { "source_to_binary" });
        w.write_key("candidate"); w.write_bool(true);
        w.write_key("confidence"); w.write_string("candidate");
        w.write_key("evidence_class"); w.write_string("inferred");
        w.write_key("uniqueness");
        w.write_string("source<->binary links are candidate correspondences for this exact query/binary pair, not proof of equivalence");
        w.write_key("retrieval"); w.write_object() {
            w.write_key("engine"); w.write_string("zword");
            w.write_key("status");
            if ctx.retrieval_status.len > 0 { w.write_string(ctx.retrieval_status); }
            else if info.status.len > 0 { w.write_string(info.status); }
            else { w.write_string("zword_unavailable"); }
            w.write_key("available"); w.write_bool(ctx.imported || ready);
            w.write_key("ready"); w.write_bool(ready);
            if ctx.reason.len > 0 { w.write_key("reason"); w.write_string(ctx.reason); }
            else if info.reason.len > 0 { w.write_key("reason"); w.write_string(info.reason); }
            w.write_key("engine_calls"); w.write_int(ctx.engine_calls);
            w.write_key("analysis_complete"); w.write_bool(ctx.analysis_complete && ctx.imported);
            w.write_key("negative_evidence_recorded"); w.write_bool(false);
            w.write_key("bounded"); w.write_bool(bounded);
            w.write_key("max_functions"); w.write_int(max_fns);
            w.write_key("offset"); w.write_int(offset);
            w.write_key("binary_id"); w.write_string(ctx.binary_id);
            w.write_key("binary_file_hash"); w.write_string(ctx.binary_file_hash);
            w.write_key("decompile_status"); w.write_string(if dstatus_buf.len > 0 { dstatus_buf[0..dstatus_buf.len] } else { "not_started" });
            w.write_key("functions_total"); w.write_int(ctx.functions_total);
            w.write_key("functions_returned"); w.write_int(ctx.functions_returned);
            w.write_key("next_offset"); w.write_int(ctx.next_offset);
            w.write_key("sweep_status"); w.write_string(ctx.sweep_status);
            if info.version.len > 0 { w.write_key("engine_version"); w.write_string(info.version); }
        };
        w.write_key("link_total"); w.write_int(link_total);
        w.write_key("returned"); w.write_int(ll.links.len);
        w.write_key("truncated"); w.write_bool(link_total > ll.links.len);
        w.write_key("links"); zg_write_links_array(w, sl, ll, top);
        w.write_key("graph"); graph_write_summary(w, g, space_buf[0..space_buf.len], ll.links.len, true);
        w.write_key("edges"); zg_write_recent_events(w, g, edge_start, GRAPH_AGENT_MAX_EDGES);
        w.write_key("edges_truncated"); w.write_bool(edges_truncated);
        w.write_key("caps"); w.write_object() {
            w.write_key("max_nodes"); w.write_int(GRAPH_AGENT_MAX_NODES);
            w.write_key("max_edges"); w.write_int(GRAPH_AGENT_MAX_EDGES);
            w.write_key("max_bytes"); w.write_int(GRAPH_AGENT_MAX_BYTES);
        };
    };
}

// ===== Phase 3 helpers: p3_workflows =====

// ---------------------------------------------------------------------------
// Phase 3 diff -> changed function -> source region -> patch-impact workflow
// ---------------------------------------------------------------------------

struct ZImpFn {
    name_o: i64, name_l: i64,
    oa_o: i64, oa_l: i64,
    na_o: i64, na_l: i64,
    ch_o: i64, ch_l: i64,
    dold_o: i64, dold_l: i64,
    dnew_o: i64, dnew_l: i64,
    n_src: i64 = 0,
    n_sib: i64 = 0,
    patch_complete: bool = false,
}

root struct ZImpFnList {
    blob: u8[>..] = [],
    fns: ZImpFn[>..] = [],
}

struct ZImpSrc {
    fn_i: i64 = 0,
    path_o: i64, path_l: i64,
    sl: i64 = 0,
    el: i64 = 0,
    score: f64 = 0.0,
    shape: f64 = 0.0,
    lexical: f64 = 0.0,
    sym: bool = false,
}

root struct ZImpSrcList {
    blob: u8[>..] = [],
    rows: ZImpSrc[>..] = [],
}

struct ZImpSib {
    fn_i: i64 = 0,
    path_o: i64, path_l: i64,
    line: i64 = 0,
    el: i64 = 0,
    score: f64 = 0.0,
    shape: f64 = 0.0,
    raw: f64 = 0.0,
}

root struct ZImpSibList {
    blob: u8[>..] = [],
    rows: ZImpSib[>..] = [],
}

fn zimp_put(blob: u8[>..]&, s: const u8[:], cap: i64) -> i64, i64 {
    var n = s.len;
    if n > cap { n = cap; }
    while n > 0 && (s[n - 1] & 0xC0) == 0x80 { n--; }
    let o = blob.len;
    for i in 0..n { blob.push(s[i]); }
    return o, n;
}

fn zimp_fn_add(fl: ZImpFnList&, name: const u8[:], oa: const u8[:],
               na: const u8[:], ch: const u8[:]) {
    let no, nl = zimp_put(fl.blob, name, 160);
    let oo, ol = zimp_put(fl.blob, oa, 32);
    let ao, al = zimp_put(fl.blob, na, 32);
    let co, cl = zimp_put(fl.blob, ch, 48);
    fl.fns.push(ZImpFn {
        name_o: no, name_l: nl, oa_o: oo, oa_l: ol,
        na_o: ao, na_l: al, ch_o: co, ch_l: cl,
        dold_o: 0, dold_l: 0, dnew_o: 0, dnew_l: 0,
    });
}

fn zimp_fn_set_decomp(fl: ZImpFnList&, fi: i64,
                      dold: const u8[:], dnew: const u8[:]) {
    let do, dl = zimp_put(fl.blob, dold, 48);
    let no, nl = zimp_put(fl.blob, dnew, 48);
    fl.fns[fi].dold_o = do; fl.fns[fi].dold_l = dl;
    fl.fns[fi].dnew_o = no; fl.fns[fi].dnew_l = nl;
}

fn zimp_src_add(sl: ZImpSrcList&, fn_i: i64, path: const u8[:],
                s0: i64, s1: i64, score: f64, shape: f64,
                lexical: f64, sym: bool) {
    let po, pl = zimp_put(sl.blob, path, 260);
    sl.rows.push(ZImpSrc {
        fn_i: fn_i, path_o: po, path_l: pl, sl: s0, el: s1,
        score: score, shape: shape, lexical: lexical, sym: sym,
    });
}

fn zimp_sib_add(sl: ZImpSibList&, fn_i: i64, path: const u8[:],
                line: i64, el: i64, score: f64, shape: f64, raw: f64) {
    let po, pl = zimp_put(sl.blob, path, 260);
    sl.rows.push(ZImpSib {
        fn_i: fn_i, path_o: po, path_l: pl, line: line, el: el,
        score: score, shape: shape, raw: raw,
    });
}

fn zg_add_changed_edge(g: Graph&, ctx: ZCtx&, fname: const u8[:],
                       faddr: const u8[:], change: const u8[:]) {
    if fname.len == 0 && faddr.len == 0 { return; }
    var fkey: u8[>..] = []; zg_bf_key(fkey, ctx.binary_id, faddr, fname);
    var flabel: u8[>..] = []; zg_bf_label(flabel, faddr, fname);
    var inp = GInput { .. };
    inp.rel.append("changed_in");
    zset_str(inp.subj, flabel[0..flabel.len]);
    zset_str(inp.skey, fkey[0..fkey.len]);
    inp.stype.append("binary_function");
    zset_str(inp.obj, zg_binary_label(ctx));
    zset_str(inp.okey, ctx.binary_key);
    inp.otype.append("binary");
    inp.tool.append("gprobe");
    inp.tool_version.append(GPROBE_VERSION);
    inp.engine.append("zword");
    zset_str(inp.engine_version, ctx.engine_version);
    zset_str(inp.binary_id, ctx.binary_id);
    zset_str(inp.binary_path, ctx.binary_path);
    zset_str(inp.function, fname);
    zset_str(inp.address, faddr);
    zset_str(inp.binary_file_hash, ctx.binary_file_hash);
    if change.len > 0 { zset_str(inp.status, change); }
    else { inp.status.append("changed"); }
    inp.confidence.append("candidate");
    inp.evidence_class.append("observed");
    graph_add_event(g, inp);
}

fn zg_graph_diff_impact(space: const u8[:], root: const u8[:],
                        cache_path: const u8[:], old_path: const u8[:],
                        new_path: const u8[:], start_offset: i64,
                        limit: i64, max_fns: i64, bounded: bool,
                        g: Graph&) {
    let g_before = g.events.len;
    var info = ZWordInfo { .. };
    var ctx_a = ZCtx { .. };
    var ctx_b = ZCtx { .. };
    ctx_a.max_functions = max_fns; ctx_a.start_offset = start_offset;
    ctx_a.bounded = bounded;
    ctx_b.max_functions = max_fns; ctx_b.start_offset = start_offset;
    ctx_b.bounded = bounded;
    zw_import_binary(info, old_path, ctx_a);
    zw_import_binary(info, new_path, ctx_b);
    var dl = ZDiffList { .. };
    var fl = ZImpFnList { .. };
    var srcs = ZImpSrcList { .. };
    var sibs = ZImpSibList { .. };
    var snap: u8[>..] = [];
    var rhash: u8[>..] = [];
    var have_key = false;
    var all_decomp_complete = true;
    if ctx_a.imported && ctx_b.imported {
        zw_diff_load(info, ctx_a, ctx_b, start_offset, limit, dl);
        if dl.rows.len > 0 {
            zg_snapshot_for_root(root, cache_path, snap, rhash);
            have_key = true;
        }
        let nrows = dl.rows.len;
        for ri in 0..nrows {
            let r = dl.rows[ri];
            let fname = zdiff_name(dl, r);
            let oa = zdiff_old(dl, r);
            let na = zdiff_new(dl, r);
            let ch = zdiff_change(dl, r);
            zimp_fn_add(fl, fname, oa, na, ch);
            let fi = fl.fns.len - 1;
            // Persisted binary/function evidence for the changed function.
            zg_add_contained_fn(g, ctx_b, fname, na, "", "", "", "", "changed");
            if oa.len > 0 {
                zg_add_contained_fn(g, ctx_a, fname, oa, "", "", "", "", "changed");
            }
            zg_add_changed_edge(g, ctx_b, fname, na, ch);
            var dec_old = ZDec { .. };
            var dec_new = ZDec { .. };
            if oa.len > 0 || fname.len > 0 {
                zw_decompile_by_addr(info, ctx_a, oa, fname, dec_old);
            }
            if na.len > 0 || fname.len > 0 {
                zw_decompile_by_addr(info, ctx_b, na, fname, dec_new);
            }
            let old_ok = zw_text_complete(dec_old.status[0..dec_old.status.len]) &&
                         dec_old.complete;
            let new_ok = zw_text_complete(dec_new.status[0..dec_new.status.len]) &&
                         dec_new.complete;
            if !old_ok || !new_ok { all_decomp_complete = false; }
            let dlo0: const u8[:] = if dec_old.status.len > 0 { dec_old.status[0..dec_old.status.len] } else { "incomplete" };
            let dloa: const u8[:] = dec_old.analysis_status[0..dec_old.analysis_status.len];
            let dlo_disp: const u8[:] = if old_ok || !zw_text_complete(dlo0) {
                dlo0
            } else if dloa.len > 0 && !zw_text_complete(dloa) {
                dloa
            } else {
                "partial"
            };
            let dln0: const u8[:] = if dec_new.status.len > 0 { dec_new.status[0..dec_new.status.len] } else { "incomplete" };
            let dlna: const u8[:] = dec_new.analysis_status[0..dec_new.analysis_status.len];
            let dln_disp: const u8[:] = if new_ok || !zw_text_complete(dln0) {
                dln0
            } else if dlna.len > 0 && !zw_text_complete(dlna) {
                dlna
            } else {
                "partial"
            };
            zimp_fn_set_decomp(fl, fi, dlo_disp, dln_disp);
            let ptext_for_source: const u8[:] = if dec_old.pseudocode.len > 0 {
                dec_old.pseudocode[0..dec_old.pseudocode.len]
            } else {
                dec_new.pseudocode[0..dec_new.pseudocode.len]
            };
            let use_fname: const u8[:] = if dec_new.function.len > 0 { dec_new.function } else { fname };
            let use_addr: const u8[:] = if na.len > 0 { na } else { oa };
            if ptext_for_source.len > 0 && have_key {
                var qout = QOut { .. };
                var sl = ZSrcList { .. };
                var llist = ZLinkList { .. };
                zg_match_pseudocode_source(info, ctx_b, root, cache_path,
                                           use_fname, use_addr,
                                           dec_new.artifact_id[0..dec_new.artifact_id.len],
                                           dec_new.evidence_hash[0..dec_new.evidence_hash.len],
                                           dec_new.instr_addr[0..dec_new.instr_addr.len],
                                           dec_new.instr_bytes[0..dec_new.instr_bytes.len],
                                           ptext_for_source, old_ok && new_ok,
                                           5, sl, qout, llist);
                let nl = llist.links.len;
                for li in 0..nl {
                    let l = llist.links[li];
                    if l.src_idx < 0 || l.src_idx >= sl.path_o.len { continue; }
                    zimp_src_add(srcs, fi, zsrc_path(sl, l.src_idx),
                                 sl.span_s[l.src_idx], sl.span_e[l.src_idx],
                                 l.score, l.shape, l.lexical, l.symbol_name);
                    fl.fns[fi].n_src++;
                }
                if nl > 0 {
                    zg_ingest_links(info, g, root, rhash[0..rhash.len],
                                    snap[0..snap.len], ctx_b, sl, llist,
                                    nl, false);
                }
            }
            if dec_old.pseudocode.len > 0 && dec_new.pseudocode.len > 0 {
                var pout = PatchOut { .. };
                let pok = zg_run_patch_text(root, cache_path,
                                            dec_old.pseudocode[0..dec_old.pseudocode.len],
                                            dec_new.pseudocode[0..dec_new.pseudocode.len],
                                            pout);
                fl.fns[fi].patch_complete = pok;
                if pok {
                    let nm = min(10, pout.matches.len);
                    for mi in 0..nm {
                        let m = pout.matches[mi];
                        zimp_sib_add(sibs, fi,
                                     pout.m_rel[m.poff..m.poff + m.plen],
                                     m.line, m.span_end, m.score,
                                     m.shape, m.raw);
                        fl.fns[fi].n_sib++;
                    }
                }
            }
            if !old_ok || !new_ok { ctx_b.analysis_complete = false; }
        }
    }
    let ready = info.checked && info.available && info.compatible &&
                graph_slice_eq(info.status, "ready");
    let engine_calls = ctx_a.engine_calls + ctx_b.engine_calls;
    let complete = ctx_a.imported && ctx_b.imported && dl.complete &&
                   all_decomp_complete && ctx_a.analysis_complete &&
                   ctx_b.analysis_complete;
    var retrieval_st: const u8[:] = if !ctx_a.imported {
        if ctx_a.retrieval_status.len > 0 { ctx_a.retrieval_status[0..ctx_a.retrieval_status.len] }
        else { "zword_unavailable" }
    } else if !ctx_b.imported {
        if ctx_b.retrieval_status.len > 0 { ctx_b.retrieval_status[0..ctx_b.retrieval_status.len] }
        else { "zword_unavailable" }
    } else if dl.status.len > 0 { dl.status[0..dl.status.len] }
    else if dl.summary_status.len > 0 { dl.summary_status[0..dl.summary_status.len] }
    else if complete { "complete" }
    else { "incomplete" };
    if (graph_slice_eq(retrieval_st, "complete") || graph_slice_eq(retrieval_st, "ok")) &&
       !complete {
        retrieval_st = "incomplete";
    }
    let g_delta = g.events.len - g_before;
    let fn_n = fl.fns.len;
    graph_emit_action("diff", space) { w =>
        w.write_key("binary_diff"); w.write_bool(true);
        w.write_key("root"); w.write_string(root);
        w.write_key("engine"); w.write_string("zword");
        w.write_key("candidate"); w.write_bool(true);
        w.write_key("confidence"); w.write_string("candidate");
        w.write_key("evidence_class"); w.write_string("inferred");
        w.write_key("uniqueness");
        w.write_string("diff-impact links are candidate correspondences for this exact binary pair and source root, not proof of equivalence");
        w.write_key("retrieval"); w.write_object() {
            w.write_key("status"); w.write_string(retrieval_st);
            w.write_key("available"); w.write_bool(ctx_a.imported || ctx_b.imported || ready);
            w.write_key("ready"); w.write_bool(ready);
            if info.reason.len > 0 { w.write_key("reason"); w.write_string(info.reason); }
            else if ctx_a.reason.len > 0 { w.write_key("reason"); w.write_string(ctx_a.reason); }
            else if ctx_b.reason.len > 0 { w.write_key("reason"); w.write_string(ctx_b.reason); }
            w.write_key("engine_calls"); w.write_int(engine_calls);
            w.write_key("analysis_complete"); w.write_bool(complete);
            w.write_key("negative_evidence_recorded"); w.write_bool(false);
            w.write_key("negative_evidence_eligible"); w.write_bool(false);
            w.write_key("bounded"); w.write_bool(bounded);
            w.write_key("max_functions"); w.write_int(max_fns);
            w.write_key("offset"); w.write_int(start_offset);
            if info.version.len > 0 { w.write_key("engine_version"); w.write_string(info.version); }
        };
        w.write_key("old"); w.write_object() {
            w.write_key("path"); w.write_string(old_path);
            w.write_key("binary_id"); w.write_string(ctx_a.binary_id);
            w.write_key("file_hash"); w.write_string(ctx_a.binary_file_hash);
            w.write_key("import_status"); w.write_string(ctx_a.import_status);
        };
        w.write_key("new"); w.write_object() {
            w.write_key("path"); w.write_string(new_path);
            w.write_key("binary_id"); w.write_string(ctx_b.binary_id);
            w.write_key("file_hash"); w.write_string(ctx_b.binary_file_hash);
            w.write_key("import_status"); w.write_string(ctx_b.import_status);
        };
        w.write_key("summary"); w.write_object() {
            w.write_key("status"); w.write_string(dl.summary_status[0..dl.summary_status.len]);
            w.write_key("changed_count"); w.write_int(if dl.cnt_changed >= 0 { dl.cnt_changed } else { dl.total });
            w.write_key("identical_count"); w.write_int(dl.cnt_identical);
            w.write_key("added_count"); w.write_int(dl.cnt_added);
            w.write_key("removed_count"); w.write_int(dl.cnt_removed);
            w.write_key("unmatched_count"); w.write_int(dl.cnt_unmatched);
        };
        w.write_key("changed_total"); w.write_int(dl.total);
        w.write_key("returned"); w.write_int(fn_n);
        w.write_key("next_offset"); w.write_int(dl.next_offset);
        w.write_key("complete"); w.write_bool(complete);
        w.write_key("truncated"); w.write_bool(dl.next_offset >= 0);
        w.write_key("changed_functions"); w.write_array() {
            for fi in 0..fn_n {
                let f = fl.fns[fi];
                w.write_object() {
                    w.write_key("function");
                    w.write_string(fl.blob[f.name_o..f.name_o + f.name_l]);
                    w.write_key("old_address");
                    w.write_string(fl.blob[f.oa_o..f.oa_o + f.oa_l]);
                    w.write_key("new_address");
                    w.write_string(fl.blob[f.na_o..f.na_o + f.na_l]);
                    w.write_key("change");
                    w.write_string(fl.blob[f.ch_o..f.ch_o + f.ch_l]);
                    w.write_key("decompile_old");
                    w.write_string(fl.blob[f.dold_o..f.dold_o + f.dold_l]);
                    w.write_key("decompile_new");
                    w.write_string(fl.blob[f.dnew_o..f.dnew_o + f.dnew_l]);
                    w.write_key("source_candidate_total"); w.write_int(f.n_src);
                    w.write_key("source_candidates"); w.write_array() {
                        for si in 0..srcs.rows.len {
                            let srow = srcs.rows[si];
                            if srow.fn_i == fi {
                                w.write_object() {
                                    w.write_key("path");
                                    w.write_string(srcs.blob[srow.path_o..srow.path_o + srow.path_l]);
                                    w.write_key("span"); w.write_object() {
                                        w.write_key("start_line"); w.write_int(srow.sl);
                                        w.write_key("end_line"); w.write_int(srow.el);
                                    };
                                    w.write_key("score"); w.write_number(round4(srow.score));
                                    w.write_key("shape"); w.write_number(round4(srow.shape));
                                    w.write_key("lexical"); w.write_number(round4(srow.lexical));
                                    w.write_key("symbol_name_evidence"); w.write_bool(srow.sym);
                                    w.write_key("candidate"); w.write_bool(true);
                                    w.write_key("evidence_class"); w.write_string("inferred");
                                };
                            }
                        }
                    };
                    w.write_key("patch_impact"); w.write_object() {
                        w.write_key("patch_search_complete"); w.write_bool(f.patch_complete);
                        w.write_key("fix_sibling_total"); w.write_int(f.n_sib);
                        w.write_key("fix_siblings"); w.write_array() {
                            for si in 0..sibs.rows.len {
                                let srow = sibs.rows[si];
                                if srow.fn_i == fi {
                                    w.write_object() {
                                        w.write_key("path");
                                        w.write_string(sibs.blob[srow.path_o..srow.path_o + srow.path_l]);
                                        w.write_key("line"); w.write_int(srow.line);
                                        w.write_key("span"); w.write_object() {
                                            w.write_key("start_line"); w.write_int(srow.line);
                                            w.write_key("end_line"); w.write_int(srow.el);
                                        };
                                        w.write_key("kind"); w.write_string("patch_sibling");
                                        w.write_key("score"); w.write_number(round4(srow.score));
                                        w.write_key("shape"); w.write_number(round4(srow.shape));
                                        w.write_key("raw"); w.write_number(round4(srow.raw));
                                        w.write_key("candidate"); w.write_bool(true);
                                        w.write_key("evidence_class"); w.write_string("inferred");
                                        w.write_key("explanation");
                                        w.write_string("source sibling matching changed binary function pre-fix pseudocode shape; manual review required");
                                    };
                                }
                            }
                        };
                    };
                };
            }
        };
        w.write_key("negative_evidence_recorded"); w.write_bool(false);
        w.write_key("graph"); graph_write_summary(w, g, space, srcs.rows.len, true);
        w.write_key("edges"); zg_write_recent_events(w, g, g_before, GRAPH_AGENT_MAX_EDGES);
        w.write_key("edges_truncated"); w.write_bool(g_delta > GRAPH_AGENT_MAX_EDGES);
        w.write_key("caps"); w.write_object() {
            w.write_key("max_nodes"); w.write_int(GRAPH_AGENT_MAX_NODES);
            w.write_key("max_edges"); w.write_int(GRAPH_AGENT_MAX_EDGES);
            w.write_key("max_bytes"); w.write_int(GRAPH_AGENT_MAX_BYTES);
            w.write_key("changed_functions"); w.write_int(limit);
            w.write_key("source_candidates_per_function"); w.write_int(5);
            w.write_key("fix_siblings_per_function"); w.write_int(10);
        };
    };
}

// ---------------------------------------------------------------------------
// Graph connect: local-first, then bounded real zword retrieval on cache miss
// ---------------------------------------------------------------------------

fn zg_graph_connect_retrieve(g: Graph&, space: const u8[:], root: const u8[:],
                             cache_path: const u8[:], binary_path: const u8[:],
                             qpath: const u8[:], from_arg: const u8[:],
                             to_arg: const u8[:], target_fn: const u8[:],
                             max_fns: i64, offset: i64, bounded: bool,
                             limit: i64, ttl: i64, record_negative: bool,
                             user_complete: bool, now: i64) {
    if record_negative && !user_complete {
        graph_error("analysis_incomplete", "no_evidence is only recorded after complete analysis; pass --complete");
    }
    let g_before = g.events.len;
    var info = ZWordInfo { .. };
    var ctx = ZCtx { .. };
    ctx.max_functions = max_fns; ctx.start_offset = offset;
    ctx.bounded = bounded;
    zw_import_binary(info, binary_path, ctx);
    let ready = info.checked && info.available && info.compatible &&
                graph_slice_eq(info.status, "ready");
    var sl = ZSrcList { .. };
    var ll = ZLinkList { .. };
    var rawll = ZLinkList { .. };
    var fl = ZFnList { .. };
    var link_total: i64 = 0;
    var dstatus_buf: u8[>..] = [];
    var func_used: u8[>..] = [];
    if ctx.imported {
        var qtext: u8[>..] = [];
        var qlang: i32 = LANG_C;
        var qpath_stem: u8[>..] = [];
        var have_q = false;
        if qpath.len > 0 {
            if read_file(qpath, qtext) {
                qlang = detect_language(qpath);
                if qlang == LANG_UNKNOWN { qlang = detect_shebang_language(qtext); }
                if qlang == LANG_UNKNOWN { qlang = LANG_C; }
                zg_stem(qpath, qpath_stem);
                have_q = qtext.len > 0;
            }
        }
        if !have_q && qpath.len == 0 && to_arg.len > 0 && root.len > 0 {
            // Function -> source mode: resolve and decompile the binary function,
            // then match its pseudocode against source regions.
            var tfns = ZFnList { .. };
            zw_resolve_target(info, ctx, to_arg, tfns);
            if tfns.fns.len > 0 {
                let f0 = tfns.fns[0];
                var fnm_buf: u8[>..] = [];
                let fnm0 = zfn_name(tfns, f0);
                for b in fnm0 { fnm_buf.push(b); }
                var fad_buf: u8[>..] = [];
                let fad0 = zfn_addr(tfns, f0);
                for b in fad0 { fad_buf.push(b); }
                var dec = ZDec { .. };
                zw_decompile_by_addr(info, ctx, fad_buf[0..fad_buf.len],
                                     fnm_buf[0..fnm_buf.len], dec);
                if dec.function.len > 0 {
                    fnm_buf.clear();
                    for b in dec.function { fnm_buf.push(b); }
                }
                if dec.address.len > 0 {
                    fad_buf.clear();
                    for b in dec.address { fad_buf.push(b); }
                }
                for b in fnm_buf { func_used.push(b); }
                if dec.status.len > 0 {
                    for b in dec.status { dstatus_buf.push(b); }
                }
                zg_add_contained_fn(g, ctx, fnm_buf[0..fnm_buf.len],
                                    fad_buf[0..fad_buf.len],
                                    dec.artifact_id[0..dec.artifact_id.len],
                                    dec.evidence_hash[0..dec.evidence_hash.len],
                                    dec.instr_addr[0..dec.instr_addr.len],
                                    dec.instr_bytes[0..dec.instr_bytes.len],
                                    dec.status[0..dec.status.len]);
                if dec.pseudocode.len > 0 {
                    var snap: u8[>..] = [];
                    var rhash: u8[>..] = [];
                    zg_snapshot_for_root(root, cache_path, snap, rhash);
                    var qout = QOut { .. };
                    zg_match_pseudocode_source(info, ctx, root, cache_path,
                                               fnm_buf[0..fnm_buf.len],
                                               fad_buf[0..fad_buf.len],
                                               dec.artifact_id[0..dec.artifact_id.len],
                                               dec.evidence_hash[0..dec.evidence_hash.len],
                                               dec.instr_addr[0..dec.instr_addr.len],
                                               dec.instr_bytes[0..dec.instr_bytes.len],
                                               dec.pseudocode[0..dec.pseudocode.len],
                                               dec.complete, min(limit, 12), sl, qout, rawll);
                    link_total = rawll.links.len;
                    zg_filter_links(rawll, ll, ZWORD_LINK_MIN_SCORE, min(limit, ZWORD_LINK_LIMIT));
                    if ll.links.len > 0 {
                        zg_ingest_links(info, g, root, rhash[0..rhash.len],
                                        snap[0..snap.len], ctx, sl, ll,
                                        ll.links.len, false);
                    }
                } else {
                    ctx.analysis_complete = false;
                }
                if dec.complete && ctx.analysis_complete {
                    gs_set_str(ctx.retrieval_status, "complete");
                } else if graph_slice_eq(ctx.retrieval_status, "ok") ||
                          graph_slice_eq(ctx.retrieval_status, "complete") {
                    gs_set_str(ctx.retrieval_status, "incomplete");
                }
            } else {
                gs_set_str(ctx.retrieval_status, "function_not_found");
                ctx.analysis_complete = false;
            }
        } else if have_q && root.len > 0 {
            var qnorm: u32[>..] = [];
            var qroff: i32[>..] = [];
            var qrlen: i32[>..] = [];
            let qnt = zg_query_tokens(qtext, qlang, qnorm, qroff, qrlen);
            if qnt > 0 {
                var qout = QOut { .. };
                var verified: i64 = 0;
                if zg_source_query(root, cache_path, qtext, qlang, min(limit, 12),
                                   0.55, qout, verified) {
                    zsrc_from_qout(sl, root, qout, min(limit, qout.matches.len));
                }
                zg_link_scan(info, ctx, max_fns, offset, qtext, qnorm,
                             qroff, qrlen, qpath_stem, sl, fl, rawll);
                link_total = rawll.links.len;
                zg_filter_links(rawll, ll, ZWORD_LINK_MIN_SCORE,
                                min(limit, ZWORD_LINK_LIMIT));
                if ll.links.len > 0 {
                    var snap: u8[>..] = [];
                    var rhash: u8[>..] = [];
                    zg_snapshot_for_root(root, cache_path, snap, rhash);
                    zg_ingest_links(info, g, root, rhash[0..rhash.len],
                                    snap[0..snap.len], ctx, sl, ll,
                                    ll.links.len, true);
                }
            } else {
                ctx.analysis_complete = false;
            }
        } else {
            // Without source context the binary can still be imported and its
            // function sweep bounded, but no candidate correspondence is invented.
            zw_functions_load(info, ctx, offset, max_fns, fl);
        }
    }
    var eligible_ll = ZLinkList { .. };
    zg_filter_links(rawll, eligible_ll, ZWORD_LINK_MIN_SCORE, rawll.links.len);
    link_total = eligible_ll.links.len;
    let found = ll.links.len > 0;
    var neg_recorded = false;
    var neg_idx: i64 = -1;
    if !found && record_negative && user_complete {
        let analysis_ok = ctx.imported && ctx.analysis_complete &&
                          graph_slice_eq(ctx.retrieval_status, "complete") == true;
        // If the sweep was bounded, it is not complete and cannot be negative evidence.
        if bounded { /* not eligible */ }
        else if analysis_ok {
            var nodes = GNodeList { .. };
            graph_collect_nodes(g, now, "", "", false, 0, nodes);
            let si = graph_node_find(nodes, from_arg);
            let ti = graph_node_find(nodes, to_arg);
            if si >= 0 && ti >= 0 && to_arg.len > 0 {
                var inp = GInput { .. };
                inp.kind = 1;
                inp.rel.append("no_evidence");
                gs_set_str(inp.subj, gnode_label(nodes, nodes.nodes[si]));
                gs_set_str(inp.skey, gnode_key(nodes, nodes.nodes[si]));
                gs_set_str(inp.stype, gnode_type(nodes, nodes.nodes[si]));
                gs_set_str(inp.obj, gnode_label(nodes, nodes.nodes[ti]));
                gs_set_str(inp.okey, gnode_key(nodes, nodes.nodes[ti]));
                gs_set_str(inp.otype, gnode_type(nodes, nodes.nodes[ti]));
                inp.expires_at = now + ttl;
                let b4 = g.events.len;
                let ok = graph_add_event(g, inp);
                if ok && g.events.len > b4 { neg_recorded = true; neg_idx = g.events.len - 1; }
            }
        }
    }
    let g_delta = g.events.len - g_before;
    var nodes_out = GNodeList { .. };
    graph_collect_nodes(g, now, "", "", false, 0, nodes_out);
    let edge_limit = min(limit, GRAPH_AGENT_MAX_EDGES);
    let node_limit = min(limit, GRAPH_AGENT_MAX_NODES);
    graph_emit_action("connect", space) { w =>
        w.write_key("status");
        w.write_string(if found { "evidence_found" } else if neg_recorded { "no_evidence_recorded" } else { "no_evidence" });
        w.write_key("connected"); w.write_bool(found);
        w.write_key("local_first"); w.write_bool(true);
        w.write_key("engine_calls"); w.write_int(ctx.engine_calls);
        w.write_key("from"); w.write_string(from_arg);
        if to_arg.len > 0 { w.write_key("to"); w.write_string(to_arg); }
        w.write_key("candidate"); w.write_bool(true);
        w.write_key("confidence"); w.write_string("candidate");
        w.write_key("evidence_class"); w.write_string("inferred");
        w.write_key("uniqueness");
        w.write_string("candidate retrieval for this exact query/binary/space context; not proof of equivalence");
        w.write_key("retrieval"); w.write_object() {
            w.write_key("engine"); w.write_string("zword");
            w.write_key("status");
            if ctx.retrieval_status.len > 0 { w.write_string(ctx.retrieval_status); }
            else if info.status.len > 0 { w.write_string(info.status); }
            else { w.write_string("zword_unavailable"); }
            w.write_key("available"); w.write_bool(ctx.imported || ready);
            w.write_key("ready"); w.write_bool(ready);
            w.write_key("skipped"); w.write_bool(false);
            if ctx.reason.len > 0 { w.write_key("reason"); w.write_string(ctx.reason); }
            else if info.reason.len > 0 { w.write_key("reason"); w.write_string(info.reason); }
            w.write_key("analysis_complete"); w.write_bool(ctx.analysis_complete && ctx.imported);
            w.write_key("negative_evidence_eligible"); w.write_bool(false);
            w.write_key("negative_evidence_recorded"); w.write_bool(neg_recorded);
            w.write_key("bounded"); w.write_bool(bounded);
            w.write_key("max_functions"); w.write_int(max_fns);
            w.write_key("offset"); w.write_int(offset);
            w.write_key("binary_id"); w.write_string(ctx.binary_id);
            w.write_key("binary_path"); w.write_string(binary_path);
            w.write_key("binary_file_hash"); w.write_string(ctx.binary_file_hash);
            w.write_key("decompile_status"); w.write_string(if dstatus_buf.len > 0 { dstatus_buf[0..dstatus_buf.len] } else { "not_started" });
            w.write_key("functions_total"); w.write_int(ctx.functions_total);
            w.write_key("functions_returned"); w.write_int(ctx.functions_returned);
            w.write_key("next_offset"); w.write_int(ctx.next_offset);
            w.write_key("sweep_status"); w.write_string(ctx.sweep_status);
            if info.version.len > 0 { w.write_key("engine_version"); w.write_string(info.version); }
        };
        w.write_key("retrieval_mode");
        w.write_string(if qpath.len > 0 { "source_query_to_binary" }
                       else if to_arg.len > 0 { "binary_function_to_source" }
                       else { "binary_sweep_only" });
        w.write_key("link_total"); w.write_int(link_total);
        w.write_key("returned"); w.write_int(ll.links.len);
        w.write_key("links"); zg_write_links_array(w, sl, ll, min(limit, ZWORD_LINK_LIMIT));
        w.write_key("negative_evidence_recorded"); w.write_bool(neg_recorded);
        w.write_key("negative_ttl"); w.write_int(ttl);
        if neg_idx >= 0 {
            w.write_key("negative_evidence");
            graph_write_event(w, g, g.events[neg_idx], false);
            w.write_key("expires_at"); w.write_int(g.events[neg_idx].expires_at);
        }
        w.write_key("graph"); graph_write_summary(w, g, space, ll.links.len, true);
        w.write_key("nodes"); w.write_array() {
            let lim = min(node_limit, nodes_out.nodes.len);
            for ni in 0..lim {
                graph_write_node(w, nodes_out, nodes_out.nodes[ni], false, 0);
            }
        };
        w.write_key("edges"); zg_write_recent_events(w, g, g_before, edge_limit);
        w.write_key("node_total"); w.write_int(nodes_out.nodes.len);
        w.write_key("edge_total"); w.write_int(g.events.len);
        w.write_key("truncated"); w.write_bool(nodes_out.nodes.len > node_limit || g_delta > edge_limit || link_total > ll.links.len);
        w.write_key("caps"); w.write_object() {
            w.write_key("max_nodes"); w.write_int(GRAPH_AGENT_MAX_NODES);
            w.write_key("max_edges"); w.write_int(GRAPH_AGENT_MAX_EDGES);
            w.write_key("max_bytes"); w.write_int(GRAPH_AGENT_MAX_BYTES);
        };
    };
}

// ===== graph subcommand (Phase 1 + Phase 3 wiring) =====
fn graph_main(a: u8[:][>..]) {
    if a.len < 3 { graph_error("usage", "missing graph action; expected stats, entities, nodes, expand, path, connect, explain, contradictions, diff, export, or forget"); }
    let action = a[2];
    let valid = graph_slice_eq(action, "stats") ||
                graph_slice_eq(action, "entities") ||
                graph_slice_eq(action, "nodes") ||
                graph_slice_eq(action, "expand") ||
                graph_slice_eq(action, "path") ||
                graph_slice_eq(action, "connect") ||
                graph_slice_eq(action, "explain") ||
                graph_slice_eq(action, "contradictions") ||
                graph_slice_eq(action, "diff") ||
                graph_slice_eq(action, "export") ||
                graph_slice_eq(action, "forget");
    if !valid { graph_error("usage", "unknown graph action"); }

    var space_arg: const u8[:] = "";
    var env_space: u8[>..] = [];
    if env("GPROBE_GRAPH_SPACE", env_space) && env_space.len > 0 { } else { env_space.clear(); }
    var node_arg: const u8[:] = "";
    var from_arg: const u8[:] = "";
    var to_arg: const u8[:] = "";
    var edge_arg: const u8[:] = "";
    var type_filter: const u8[:] = "";
    var rel_filter: const u8[:] = "";
    var fmt_arg: const u8[:] = "json";
    var cache_arg: const u8[:] = "";
    var cache_dir_arg: const u8[:] = "";
    var root_arg: const u8[:] = "";
    var binary_arg: const u8[:] = "";
    var old_binary_arg: const u8[:] = "";
    var new_binary_arg: const u8[:] = "";
    var query_arg: const u8[:] = "";
    var bounded_engine = false;
    var max_functions: i64 = ZWORD_DEFAULT_MAX_FUNCTIONS;
    var offset: i64 = 0;
    var depth: i64 = 1;
    var max_hops: i64 = 3;
    var limit: i64 = 100;
    var since: i64 = 0;
    var use_since = false;
    var ttl: i64 = GRAPH_DEFAULT_NEG_TTL;
    var record_negative = false;
    var analysis_complete = false;
    var pos1: const u8[:] = "";
    var pos2: const u8[:] = "";
    var posn: i64 = 0;
    var i: i64 = 3;
    while i < a.len {
        let arg = a[i];
        if (arg == "--space" || arg == "--graph-space") && i + 1 < a.len {
            space_arg = a[i + 1]; i += 2;
        } else if arg == "--cache" && i + 1 < a.len {
            cache_arg = a[i + 1]; i += 2;
        } else if arg == "--cache-dir" && i + 1 < a.len {
            cache_dir_arg = a[i + 1]; i += 2;
        } else if arg == "--root" && i + 1 < a.len {
            root_arg = a[i + 1]; i += 2;
        } else if arg == "--binary" && i + 1 < a.len {
            binary_arg = a[i + 1]; i += 2;
        } else if arg == "--binary-old" && i + 1 < a.len {
            old_binary_arg = a[i + 1]; i += 2;
        } else if arg == "--binary-new" && i + 1 < a.len {
            new_binary_arg = a[i + 1]; i += 2;
        } else if arg == "--query" && i + 1 < a.len {
            query_arg = a[i + 1]; i += 2;
        } else if arg == "--max-functions" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > ZWORD_MAX_FUNCTIONS { graph_error("usage", "--max-functions expects 1..256"); }
            max_functions = n; bounded_engine = true; i += 2;
        } else if arg == "--offset" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 0 { graph_error("usage", "--offset expects a non-negative integer"); }
            offset = n; i += 2;
        } else if arg == "--bounded-engine" {
            bounded_engine = true; i++;
        } else if arg == "--node" && i + 1 < a.len {
            node_arg = a[i + 1]; i += 2;
        } else if arg == "--from" && i + 1 < a.len {
            from_arg = a[i + 1]; i += 2;
        } else if arg == "--to" && i + 1 < a.len {
            to_arg = a[i + 1]; i += 2;
        } else if arg == "--edge" && i + 1 < a.len {
            edge_arg = a[i + 1]; i += 2;
        } else if arg == "--type" && i + 1 < a.len {
            type_filter = a[i + 1]; i += 2;
        } else if arg == "--relations" && i + 1 < a.len {
            rel_filter = a[i + 1]; i += 2;
        } else if arg == "--format" && i + 1 < a.len {
            fmt_arg = a[i + 1]; i += 2;
        } else if arg == "--depth" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 0 || n > 5 { graph_error("usage", "--depth expects 0..5"); }
            depth = n; i += 2;
        } else if arg == "--max-hops" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > 8 { graph_error("usage", "--max-hops expects 1..8"); }
            max_hops = n; i += 2;
        } else if arg == "--limit" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > 1000 { graph_error("usage", "--limit expects 1..1000"); }
            limit = n; i += 2;
        } else if arg == "--since" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 0 { graph_error("usage", "--since expects a non-negative timestamp"); }
            since = n; use_since = true; i += 2;
        } else if arg == "--ttl" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > 2592000 { graph_error("usage", "--ttl expects 1..2592000 seconds"); }
            ttl = n; i += 2;
        } else if arg == "--record-negative" {
            record_negative = true; i++;
        } else if arg == "--complete" {
            analysis_complete = true; i++;
        } else if arg == "--space" || arg == "--graph-space" || arg == "--cache" ||
                  arg == "--cache-dir" ||
                  arg == "--root" || arg == "--binary" || arg == "--binary-old" ||
                  arg == "--binary-new" || arg == "--query" ||
                  arg == "--max-functions" || arg == "--offset" ||
                  arg == "--node" || arg == "--from" || arg == "--to" ||
                  arg == "--edge" || arg == "--type" || arg == "--relations" ||
                  arg == "--format" || arg == "--depth" || arg == "--max-hops" ||
                  arg == "--limit" || arg == "--since" || arg == "--ttl" {
            graph_error("usage", "option requires a value");
        } else if arg.len > 0 && arg[0] == '-' {
            graph_error("usage", "unknown option");
        } else {
            if posn == 0 { pos1 = arg; } else if posn == 1 { pos2 = arg; }
            else { graph_error("usage", "too many positional arguments"); }
            posn++; i++;
        }
    }
    if cache_dir_arg.len > 0 {
        if gs_env_set("GPROBE_CACHE_DIR", cache_dir_arg) == 0 {
            graph_error("usage", "--cache-dir path is too long");
        }
    }
    var space_buf: u8[>..] = [];
    if space_arg.len > 0 {
        for b in space_arg { space_buf.push(b); }
    } else if env_space.len > 0 {
        for b in env_space { space_buf.push(b); }
    } else {
        space_buf.append("default");
    }
    let space: const u8[:] = space_buf[0..space_buf.len];
    if !graph_space_valid(space) {
        graph_error("invalid_space", "graph space must be 1..32 chars from letters, digits, dot, underscore or hyphen");
    }
    if pos1.len > 0 && node_arg.len == 0 { node_arg = pos1; }
    if pos1.len > 0 && from_arg.len == 0 { from_arg = pos1; }
    if pos2.len > 0 && to_arg.len == 0 { to_arg = pos2; }
    if pos1.len > 0 && edge_arg.len == 0 { edge_arg = pos1; }

    if graph_slice_eq(action, "forget") {
        let p = graph_file_path(space);
        var existed = file_exists(p);
        var n: i64 = 0;
        if existed {
            var g = Graph { .. };
            graph_load(g, space);
            n = g.events.len;
            let ok = delete_file(p);
            if !ok { graph_error("forget_failed", "could not delete graph log"); }
        }
        graph_emit_action(action, space) { w =>
            w.write_key("path"); w.write_string(p);
            w.write_key("existed"); w.write_bool(existed);
            w.write_key("removed"); w.write_bool(existed);
            w.write_key("events_forgotten"); w.write_int(n);
        };
        return;
    }

    var g = Graph { .. };
    graph_load(g, space);
    let now = time() as i64;

    if graph_slice_eq(action, "stats") {
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, "", "", false, 0, nodes);
        var edges_n: i64 = 0;
        var neg_active: i64 = 0;
        var neg_expired: i64 = 0;
        var stale_n: i64 = 0;
        var latest: i64 = 0;
        for i in 0..g.events.len {
            let ev = g.events[i];
            if ev.observed_at > latest { latest = ev.observed_at; }
            if ev.kind == 1 {
                if graph_event_live(ev, now) { neg_active++; } else { neg_expired++; }
            } else {
                edges_n++;
                if graph_event_stale(g, ev) { stale_n++; }
            }
        }
        let bytes = graph_path_bytes(g.path);
        graph_emit_action(action, space) { w =>
            w.write_key("path"); w.write_string(g.path[0..g.path.len]);
            w.write_key("file_bytes"); w.write_int(bytes);
            w.write_key("events"); w.write_int(g.events.len);
            w.write_key("edges"); w.write_int(edges_n);
            w.write_key("nodes"); w.write_int(nodes.nodes.len);
            w.write_key("no_evidence_active"); w.write_int(neg_active);
            w.write_key("no_evidence_expired"); w.write_int(neg_expired);
            w.write_key("stale_edges"); w.write_int(stale_n);
            w.write_key("corrupt_lines"); w.write_int(g.corrupt);
            w.write_key("latest_at"); w.write_int(latest);
            w.write_key("max_events"); w.write_int(GRAPH_MAX_EVENTS);
            w.write_key("max_bytes"); w.write_int(GRAPH_MAX_BYTES);
            w.write_key("by_relation"); w.write_object() {
                let rels = ["matches", "clone_of", "corresponds_to", "called_by",
                            "calls", "references_string", "contained_in",
                            "changed_in", "same_as", "supports", "contradicts",
                            "stale"];
                for r in rels {
                    w.write_key(r); w.write_int(graph_count_relation(g, r, now));
                }
            };
        };
        return;
    }

    if graph_slice_eq(action, "entities") || graph_slice_eq(action, "nodes") {
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, rel_filter, type_filter, use_since, since, nodes);
        sort(nodes.nodes) { a, b =>
            let da = a.indeg + a.outdeg;
            let db = b.indeg + b.outdeg;
            if da != db { da > db }
            else { graph_slice_less(gnode_key(nodes, a), gnode_key(nodes, b)) }
        };
        let total = nodes.nodes.len;
        let lim = min(limit, total);
        graph_emit_action(action, space) { w =>
            w.write_key("nodes"); w.write_array() {
                for i in 0..lim {
                    graph_write_node(w, nodes, nodes.nodes[i], false, 0);
                }
            };
            w.write_key("total"); w.write_int(total);
            w.write_key("returned"); w.write_int(lim);
            w.write_key("truncated"); w.write_bool(total > lim);
        };
        return;
    }

    if graph_slice_eq(action, "explain") {
        if edge_arg.len == 0 { graph_error("usage", "explain requires --edge <id>"); }
        var found = false;
        for i in 0..g.events.len {
            let ev = g.events[i];
            if graph_blobs_eq(g, gblob_get(g, ev.id_o, ev.id_l), edge_arg) {
                found = true;
                let stale = ev.kind == 0 && graph_event_stale(g, ev);
                graph_emit_action(action, space) { w =>
                    w.write_key("edge");
                    graph_write_event(w, g, ev, stale);
                };
                return;
            }
        }
        if !found { graph_error("edge_not_found", "no graph edge has that id"); }
        return;
    }

    if graph_slice_eq(action, "expand") {
        if node_arg.len == 0 { graph_error("usage", "expand requires --node <key-or-label>"); }
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, "", "", false, 0, nodes);
        let start = graph_node_find(nodes, node_arg);
        if start < 0 { graph_error("node_not_found", "no graph node matches that key or label"); }
        var visited = dictionary<i64, bool> {};
        var selected = dictionary<i64, bool> {};
        var frontier: i64[>..] = [];
        visited.insert(start, true);
        frontier.push(start);
        var layer: i64 = 0;
        while frontier.len > 0 && layer <= depth {
            if layer == depth {
                break;
            }
            var next: i64[>..] = [];
            for ei in 0..g.events.len {
                let ev = g.events[ei];
                if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
                if !graph_csv_match(rel_filter, gblob_get(g, ev.rel_o, ev.rel_l)) { continue; }
                let si = graph_nodes_find_key(nodes, gblob_get(g, ev.skey_o, ev.skey_l));
                let oi = graph_nodes_find_key(nodes, gblob_get(g, ev.okey_o, ev.okey_l));
                if si < 0 || oi < 0 { continue; }
                var touch = false;
                for fi in 0..frontier.len {
                    if frontier[fi] == si || frontier[fi] == oi { touch = true; }
                }
                if !touch { continue; }
                selected.insert(ei, true);
                if !visited.contains(si) {
                    visited.insert(si, true);
                    next.push(si);
                }
                if !visited.contains(oi) {
                    visited.insert(oi, true);
                    next.push(oi);
                }
            }
            frontier.clear(); for x in next { frontier.push(x); }
            layer++;
        }
        var out_nodes: i64[>..] = [];
        for ni in 0..nodes.nodes.len {
            if visited.contains(ni) { out_nodes.push(ni); }
        }
        var out_edges: i64[>..] = [];
        for ei in 0..g.events.len {
            if selected.contains(ei) { out_edges.push(ei); }
        }
        let total_n = out_nodes.len;
        let total_e = out_edges.len;
        let lim_n = min(limit, total_n);
        let lim_e = min(limit, total_e);
        graph_emit_action(action, space) { w =>
            w.write_key("start"); w.write_string(gnode_key(nodes, nodes.nodes[start]));
            w.write_key("depth"); w.write_int(depth);
            w.write_key("nodes"); w.write_array() {
                for i in 0..lim_n { graph_write_node(w, nodes, nodes.nodes[out_nodes[i]], false, 0); }
            };
            w.write_key("edges"); w.write_array() {
                for i in 0..lim_e {
                    let ev = g.events[out_edges[i]];
                    graph_write_event(w, g, ev, graph_event_stale(g, ev));
                }
            };
            w.write_key("node_total"); w.write_int(total_n);
            w.write_key("edge_total"); w.write_int(total_e);
            w.write_key("truncated"); w.write_bool(total_n > lim_n || total_e > lim_e);
        };
        return;
    }

    if graph_slice_eq(action, "path") {
        if from_arg.len == 0 || to_arg.len == 0 {
            graph_error("usage", "path requires --from <key-or-label> --to <key-or-label>");
        }
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, "", "", false, 0, nodes);
        let start = graph_node_find(nodes, from_arg);
        if start < 0 { graph_error("node_not_found", "no graph node matches --from"); }
        let target = graph_node_find(nodes, to_arg);
        if target < 0 { graph_error("node_not_found", "no graph node matches --to"); }
        var visited = dictionary<i64, bool> {};
        var parent = dictionary<i64, i64> {};
        var pedge = dictionary<i64, i64> {};
        var frontier: i64[>..] = [];
        visited.insert(start, true);
        frontier.push(start);
        var hops: i64 = 0;
        var found = start == target;
        while frontier.len > 0 && !found && hops < max_hops {
            var next: i64[>..] = [];
            for ei in 0..g.events.len {
                let ev = g.events[ei];
                if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
                if !graph_csv_match(rel_filter, gblob_get(g, ev.rel_o, ev.rel_l)) { continue; }
                let si = graph_nodes_find_key(nodes, gblob_get(g, ev.skey_o, ev.skey_l));
                let oi = graph_nodes_find_key(nodes, gblob_get(g, ev.okey_o, ev.okey_l));
                if si < 0 || oi < 0 { continue; }
                var touch = -1;
                var other = -1;
                for fi in 0..frontier.len {
                    if frontier[fi] == si { touch = si; other = oi; }
                    else if frontier[fi] == oi { touch = oi; other = si; }
                }
                if touch < 0 || visited.contains(other) { continue; }
                visited.insert(other, true);
                parent.insert(other, touch);
                pedge.insert(other, ei);
                next.push(other);
                if other == target { found = true; }
            }
            frontier.clear(); for x in next { frontier.push(x); }
            hops++;
        }
        if !found {
            graph_emit_action(action, space) { w =>
                w.write_key("from"); w.write_string(gnode_key(nodes, nodes.nodes[start]));
                w.write_key("to"); w.write_string(gnode_key(nodes, nodes.nodes[target]));
                w.write_key("found"); w.write_bool(false);
                w.write_key("status"); w.write_string("no_evidence");
                w.write_key("hops"); w.write_int(0);
                w.write_key("nodes"); w.write_array() {};
                w.write_key("edges"); w.write_array() {};
                w.write_key("max_hops"); w.write_int(max_hops);
            };
            return;
        }
        var rnodes: i64[>..] = [];
        var redges: i64[>..] = [];
        var cur = target;
        while true {
            rnodes.push(cur);
            if cur == start { break; }
            let p = parent.get(cur);
            let pe = pedge.get(cur);
            if !p || !pe { break; }
            redges.push(pe);
            cur = p;
        }
        // reverse both
        var rev_nodes: i64[>..] = [];
        var k = rnodes.len - 1;
        while k >= 0 { rev_nodes.push(rnodes[k]); k--; }
        var rev_edges: i64[>..] = [];
        k = redges.len - 1;
        while k >= 0 { rev_edges.push(redges[k]); k--; }
        graph_emit_action(action, space) { w =>
            w.write_key("from"); w.write_string(gnode_key(nodes, nodes.nodes[start]));
            w.write_key("to"); w.write_string(gnode_key(nodes, nodes.nodes[target]));
            w.write_key("found"); w.write_bool(true);
            w.write_key("status"); w.write_string("evidence_found");
            w.write_key("hops"); w.write_int(rev_edges.len);
            w.write_key("nodes"); w.write_array() {
                for i in 0..rev_nodes.len {
                    graph_write_node(w, nodes, nodes.nodes[rev_nodes[i]], false, 0);
                }
            };
            w.write_key("edges"); w.write_array() {
                for i in 0..rev_edges.len {
                    let ev = g.events[rev_edges[i]];
                    graph_write_event(w, g, ev, graph_event_stale(g, ev));
                }
            };
            w.write_key("max_hops"); w.write_int(max_hops);
        };
        return;
    }

    if graph_slice_eq(action, "connect") {
        if from_arg.len == 0 { from_arg = node_arg; }
        if from_arg.len == 0 && binary_arg.len == 0 {
            graph_error("usage", "connect requires --from <key-or-label> [--to <key-or-label>]");
        }
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, "", "", false, 0, nodes);
        let start = graph_node_find(nodes, from_arg);
        var target: i64 = -1;
        if to_arg.len > 0 { target = graph_node_find(nodes, to_arg); }
        var found = false;
        var selected_nodes: i64[>..] = [];
        var selected_edges: i64[>..] = [];
        if start >= 0 {
            if to_arg.len == 0 {
                // local neighborhood up to max_hops
                var visited = dictionary<i64, bool> {};
                visited.insert(start, true);
                var frontier: i64[>..] = [];
                frontier.push(start);
                var layer: i64 = 0;
                let mdepth = min(max_hops, depth);
                while frontier.len > 0 && layer < mdepth {
                    var next: i64[>..] = [];
                    for ei in 0..g.events.len {
                        let ev = g.events[ei];
                        if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
                        if !graph_csv_match(rel_filter, gblob_get(g, ev.rel_o, ev.rel_l)) { continue; }
                        let si = graph_nodes_find_key(nodes, gblob_get(g, ev.skey_o, ev.skey_l));
                        let oi = graph_nodes_find_key(nodes, gblob_get(g, ev.okey_o, ev.okey_l));
                        if si < 0 || oi < 0 { continue; }
                        var touch = false;
                        for fi in 0..frontier.len {
                            if frontier[fi] == si || frontier[fi] == oi { touch = true; }
                        }
                        if !touch { continue; }
                        selected_edges.push(ei);
                        if !visited.contains(si) { visited.insert(si, true); next.push(si); }
                        if !visited.contains(oi) { visited.insert(oi, true); next.push(oi); }
                    }
                    frontier.clear(); for x in next { frontier.push(x); }
                    layer++;
                }
                if selected_edges.len > 0 {
                    found = true;
                    for ni in 0..nodes.nodes.len {
                        if visited.contains(ni) { selected_nodes.push(ni); }
                    }
                }
            } else if target >= 0 {
                var visited = dictionary<i64, bool> {};
                var parent = dictionary<i64, i64> {};
                var pedge = dictionary<i64, i64> {};
                var frontier: i64[>..] = [];
                visited.insert(start, true);
                frontier.push(start);
                var hops: i64 = 0;
                found = start == target;
                while frontier.len > 0 && !found && hops < max_hops {
                    var next: i64[>..] = [];
                    for ei in 0..g.events.len {
                        let ev = g.events[ei];
                        if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
                        if !graph_csv_match(rel_filter, gblob_get(g, ev.rel_o, ev.rel_l)) { continue; }
                        let si = graph_nodes_find_key(nodes, gblob_get(g, ev.skey_o, ev.skey_l));
                        let oi = graph_nodes_find_key(nodes, gblob_get(g, ev.okey_o, ev.okey_l));
                        if si < 0 || oi < 0 { continue; }
                        var touch = -1;
                        var other = -1;
                        for fi in 0..frontier.len {
                            if frontier[fi] == si { touch = si; other = oi; }
                            else if frontier[fi] == oi { touch = oi; other = si; }
                        }
                        if touch < 0 || visited.contains(other) { continue; }
                        visited.insert(other, true);
                        parent.insert(other, touch);
                        pedge.insert(other, ei);
                        next.push(other);
                        if other == target { found = true; }
                    }
                    frontier.clear(); for x in next { frontier.push(x); }
                    hops++;
                }
                if found {
                    var cur = target;
                    while true {
                        selected_nodes.push(cur);
                        if cur == start { break; }
                        let p = parent.get(cur);
                        let pe = pedge.get(cur);
                        if !p || !pe { break; }
                        selected_edges.push(pe);
                        cur = p;
                    }
                    var rn: i64[>..] = [];
                    var k = selected_nodes.len - 1;
                    while k >= 0 { rn.push(selected_nodes[k]); k--; }
                    selected_nodes.clear(); for x in rn { selected_nodes.push(x); }
                    var re: i64[>..] = [];
                    k = selected_edges.len - 1;
                    while k >= 0 { re.push(selected_edges[k]); k--; }
                    selected_edges.clear(); for x in re { selected_edges.push(x); }
                }
            }
        }
        if found {
            graph_emit_action(action, space) { w =>
                w.write_key("status"); w.write_string("evidence_found");
                w.write_key("connected"); w.write_bool(true);
                w.write_key("local_first"); w.write_bool(true);
                w.write_key("engine_calls"); w.write_int(0);
                w.write_key("from"); w.write_string(if start >= 0 { gnode_key(nodes, nodes.nodes[start]) } else { from_arg });
                if to_arg.len > 0 { w.write_key("to"); w.write_string(to_arg); }
                w.write_key("nodes"); w.write_array() {
                    for i in 0..selected_nodes.len {
                        graph_write_node(w, nodes, nodes.nodes[selected_nodes[i]], false, 0);
                    }
                };
                w.write_key("edges"); w.write_array() {
                    for i in 0..selected_edges.len {
                        let ev = g.events[selected_edges[i]];
                        graph_write_event(w, g, ev, graph_event_stale(g, ev));
                    }
                };
            };
            return;
        }
        // Cache miss: retrieve with the optional real zword lens when a binary
        // was supplied.  Local-first behavior above stays zero-engine-call.
        if binary_arg.len > 0 {
            var cache_path: u8[>..] = [];
            if cache_arg.len > 0 {
                cache_path.append(cache_arg);
            } else if root_arg.len > 0 {
                cache_path = default_cache_path(root_arg);
            }
            zg_graph_connect_retrieve(g, space, root_arg, cache_path,
                                      binary_arg, query_arg, from_arg,
                                      to_arg, to_arg, max_functions, offset,
                                      bounded_engine, limit, ttl,
                                      record_negative, analysis_complete, now);
            return;
        }
        // no local evidence: never infer a negative unless explicitly complete.
        if record_negative {
            if !analysis_complete {
                graph_error("analysis_incomplete", "no_evidence is only recorded after complete analysis; pass --complete");
            }
            if start < 0 || target < 0 || to_arg.len == 0 {
                graph_error("node_not_found", "recording no_evidence requires existing --from and --to nodes");
            }
            var inp = GInput { .. };
            inp.kind = 1;
            inp.rel.append("no_evidence");
            gs_set_str(inp.subj, gnode_label(nodes, nodes.nodes[start]));
            gs_set_str(inp.skey, gnode_key(nodes, nodes.nodes[start]));
            gs_set_str(inp.stype, gnode_type(nodes, nodes.nodes[start]));
            gs_set_str(inp.obj, gnode_label(nodes, nodes.nodes[target]));
            gs_set_str(inp.okey, gnode_key(nodes, nodes.nodes[target]));
            gs_set_str(inp.otype, gnode_type(nodes, nodes.nodes[target]));
            gs_set_str(inp.source_root, "");
            gs_set_str(inp.source_path, "");
            inp.expires_at = now + ttl;
            let before = g.events.len;
            let ok = graph_add_event(g, inp);
            var neg_id = "";
            var neg_idx: i64 = -1;
            if ok && g.events.len > before {
                neg_idx = g.events.len - 1;
                neg_id = "recorded";
            }
            graph_emit_action(action, space) { w =>
                w.write_key("status"); w.write_string(if ok { "no_evidence_recorded" } else { "no_evidence" });
                w.write_key("connected"); w.write_bool(false);
                w.write_key("local_first"); w.write_bool(true);
                w.write_key("engine_calls"); w.write_int(0);
                w.write_key("from"); w.write_string(gnode_key(nodes, nodes.nodes[start]));
                w.write_key("to"); w.write_string(gnode_key(nodes, nodes.nodes[target]));
                w.write_key("recorded"); w.write_bool(ok);
                w.write_key("negative_evidence_recorded"); w.write_bool(ok);
                w.write_key("negative_ttl"); w.write_int(ttl);
                w.write_key("expires_at"); w.write_int(now + ttl);
                if neg_idx >= 0 {
                    w.write_key("negative_evidence");
                    graph_write_event(w, g, g.events[neg_idx], false);
                }
                w.write_key("nodes"); w.write_array() {};
                w.write_key("edges"); w.write_array() {};
            };
            return;
        }
        graph_emit_action(action, space) { w =>
            w.write_key("status"); w.write_string("no_evidence");
            w.write_key("connected"); w.write_bool(false);
            w.write_key("local_first"); w.write_bool(true);
            w.write_key("engine_calls"); w.write_int(0);
            w.write_key("from"); w.write_string(if start >= 0 { gnode_key(nodes, nodes.nodes[start]) } else { from_arg });
            if to_arg.len > 0 { w.write_key("to"); w.write_string(to_arg); }
            w.write_key("retrieval"); w.write_object() {
                w.write_key("engine"); w.write_string("zword");
                w.write_key("status"); w.write_string("zword_unavailable");
                w.write_key("available"); w.write_bool(false);
                w.write_key("skipped"); w.write_bool(true);
                w.write_key("reason"); w.write_string("binary lens not configured; no negative evidence recorded");
            };
            w.write_key("negative_evidence_recorded"); w.write_bool(false);
            w.write_key("nodes"); w.write_array() {};
            w.write_key("edges"); w.write_array() {};
        };
        return;
    }

    if graph_slice_eq(action, "contradictions") {
        var count: i64 = 0;
        var truncated = false;
        // We need to stream items; build JSON string? Easier precompute pairs.
        // Use arrays of (kind, ev1, ev2).
        var c_rule: i32[>..] = [];
        var c_a: i64[>..] = [];
        var c_b: i64[>..] = [];
        for i in 0..g.events.len {
            let ev = g.events[i];
            if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
            if graph_slice_eq(gblob_get(g, ev.rel_o, ev.rel_l), "contradicts") {
                if c_rule.len < limit {
                    c_rule.push(0); c_a.push(i); c_b.push(-1);
                } else { truncated = true; }
            }
        }
        // live no_evidence vs positive relation sharing endpoints (either order)
        for i in 0..g.events.len {
            let nev = g.events[i];
            if nev.kind != 1 || !graph_event_live(nev, now) { continue; }
            for j in 0..g.events.len {
                let pev = g.events[j];
                if pev.kind != 0 || !graph_event_live(pev, now) { continue; }
                let pr = gblob_get(g, pev.rel_o, pev.rel_l);
                if !graph_positive_relation(pr) { continue; }
                let same = (graph_key_eq_ev(g, nev.skey_o, nev.skey_l, pev.skey_o, pev.skey_l) &&
                            graph_key_eq_ev(g, nev.okey_o, nev.okey_l, pev.okey_o, pev.okey_l)) ||
                           (graph_key_eq_ev(g, nev.skey_o, nev.skey_l, pev.okey_o, pev.okey_l) &&
                            graph_key_eq_ev(g, nev.okey_o, nev.okey_l, pev.skey_o, pev.skey_l));
                if !same { continue; }
                if c_rule.len < limit {
                    c_rule.push(1); c_a.push(i); c_b.push(j);
                } else { truncated = true; }
            }
        }
        // functional same_as conflicting claims
        for i in 0..g.events.len {
            let aev = g.events[i];
            if aev.kind != 0 || !graph_event_live(aev, now) { continue; }
            if !graph_slice_eq(gblob_get(g, aev.rel_o, aev.rel_l), "same_as") { continue; }
            for j in i + 1..g.events.len {
                let bev = g.events[j];
                if bev.kind != 0 || !graph_event_live(bev, now) { continue; }
                if !graph_slice_eq(gblob_get(g, bev.rel_o, bev.rel_l), "same_as") { continue; }
                if !graph_key_eq_ev(g, aev.skey_o, aev.skey_l, bev.skey_o, bev.skey_l) { continue; }
                if graph_key_eq_ev(g, aev.okey_o, aev.okey_l, bev.okey_o, bev.okey_l) { continue; }
                if c_rule.len < limit {
                    c_rule.push(2); c_a.push(i); c_b.push(j);
                } else { truncated = true; }
            }
        }
        count = c_rule.len;
        graph_emit_action(action, space) { w =>
            w.write_key("count"); w.write_int(count);
            w.write_key("truncated"); w.write_bool(truncated);
            w.write_key("contradictions"); w.write_array() {
                for k in 0..count {
                    w.write_object() {
                        w.write_key("rule");
                        if c_rule[k] == 0 { w.write_string("explicit_contradicts"); }
                        else if c_rule[k] == 1 { w.write_string("no_evidence_conflict"); }
                        else { w.write_string("functional_same_as_conflict"); }
                        w.write_key("evidence"); w.write_array() {
                            let ea = g.events[c_a[k]];
                            graph_write_event(w, g, ea, ea.kind == 0 && graph_event_stale(g, ea));
                            if c_b[k] >= 0 {
                                let eb = g.events[c_b[k]];
                                graph_write_event(w, g, eb, eb.kind == 0 && graph_event_stale(g, eb));
                            }
                        };
                    };
                }
            };
        };
        return;
    }

    if graph_slice_eq(action, "diff") {
        if old_binary_arg.len > 0 || new_binary_arg.len > 0 {
            if old_binary_arg.len == 0 || new_binary_arg.len == 0 {
                graph_error("usage", "diff --binary-old and --binary-new must be used together");
            }
            if root_arg.len == 0 {
                graph_error("usage", "diff --binary-old/--binary-new requires --root <dir>");
            }
            var droot: const u8[:] = root_arg;
            while droot.len > 1 && droot[droot.len - 1] == '/' { droot = droot[..droot.len - 1]; }
            if !is_dir(droot) { graph_error("root_missing", "root is not a directory"); }
            var dcache: u8[>..] = [];
            if cache_arg.len > 0 {
                for b in cache_arg { dcache.push(b); }
            } else {
                dcache = default_cache_path(droot);
            }
            zg_graph_diff_impact(space, droot, dcache[0..dcache.len],
                                 old_binary_arg, new_binary_arg, offset,
                                 limit, max_functions, bounded_engine, g);
            return;
        }
        var new_edges: i64[>..] = [];
        var stale_edges: i64[>..] = [];
        for i in 0..g.events.len {
            let ev = g.events[i];
            if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
            if use_since && ev.observed_at < since { continue; }
            let rel = gblob_get(g, ev.rel_o, ev.rel_l);
            if graph_event_stale(g, ev) || graph_slice_eq(rel, "stale") {
                stale_edges.push(i);
            } else if !use_since || ev.observed_at >= since {
                new_edges.push(i);
            }
        }
        let total_n = new_edges.len;
        let total_s = stale_edges.len;
        let lim_n = min(limit, total_n);
        let lim_s = min(limit, total_s);
        graph_emit_action(action, space) { w =>
            w.write_key("since"); w.write_int(since);
            w.write_key("new_count"); w.write_int(total_n);
            w.write_key("stale_count"); w.write_int(total_s);
            w.write_key("new_edges"); w.write_array() {
                for i in 0..lim_n {
                    let ev = g.events[new_edges[i]];
                    graph_write_event(w, g, ev, false);
                }
            };
            w.write_key("stale_edges"); w.write_array() {
                for i in 0..lim_s {
                    let ev = g.events[stale_edges[i]];
                    graph_write_event(w, g, ev, true);
                }
            };
            w.write_key("truncated"); w.write_bool(total_n > lim_n || total_s > lim_s);
        };
        return;
    }

    if graph_slice_eq(action, "export") {
        if !graph_slice_eq(fmt_arg, "json") && !graph_slice_eq(fmt_arg, "jsonl") &&
           !graph_slice_eq(fmt_arg, "mermaid") {
            graph_error("usage", "--format expects json, jsonl, or mermaid");
        }
        if graph_slice_eq(fmt_arg, "jsonl") {
            var out: u8[>..] = [];
            for i in 0..g.events.len {
                graph_ev_json(g, g.events[i], out);
                out.push('\n');
            }
            write_stdout(out);
            return;
        }
        var nodes = GNodeList { .. };
        graph_collect_nodes(g, now, "", "", false, 0, nodes);
        var edges: i64[>..] = [];
        for i in 0..g.events.len {
            let ev = g.events[i];
            if ev.kind != 0 || !graph_event_live(ev, now) { continue; }
            edges.push(i);
        }
        if graph_slice_eq(fmt_arg, "mermaid") {
            var idx = dictionary<const u8[:], i64> {};
            for ni in 0..nodes.nodes.len {
                idx.insert(gnode_key(nodes, nodes.nodes[ni]), ni);
            }
            let ln = min(limit, nodes.nodes.len);
            let le = min(limit, edges.len);
            var out: u8[>..] = [];
            out.append("graph LR\n");
            for ni in 0..ln {
                out.append("  n"); append_dec(out, ni);
                out.append("[\"");
                for b in gnode_label(nodes, nodes.nodes[ni]) {
                    if b == '"' { out.push('\''); } else { out.push(b); }
                }
                out.append("\"]\n");
            }
            for k in 0..le {
                let ev = g.events[edges[k]];
                let si = idx.get(gblob_get(g, ev.skey_o, ev.skey_l));
                let oi = idx.get(gblob_get(g, ev.okey_o, ev.okey_l));
                if !si || !oi { continue; }
                out.append("  n"); append_dec(out, si);
                out.append(" -->|");
                out.append(gblob_get(g, ev.rel_o, ev.rel_l));
                out.append("| n"); append_dec(out, oi);
                out.push('\n');
            }
            write_stdout(out);
            return;
        }
        let total_n = nodes.nodes.len;
        let total_e = edges.len;
        let lim_n = min(limit, total_n);
        let lim_e = min(limit, total_e);
        graph_emit_action(action, space) { w =>
            w.write_key("format"); w.write_string("json");
            w.write_key("nodes"); w.write_array() {
                for i in 0..lim_n { graph_write_node(w, nodes, nodes.nodes[i], false, 0); }
            };
            w.write_key("edges"); w.write_array() {
                for i in 0..lim_e {
                    let ev = g.events[edges[i]];
                    graph_write_event(w, g, ev, graph_event_stale(g, ev));
                }
            };
            w.write_key("node_total"); w.write_int(total_n);
            w.write_key("edge_total"); w.write_int(total_e);
            w.write_key("events_total"); w.write_int(g.events.len);
            w.write_key("truncated"); w.write_bool(total_n > lim_n || total_e > lim_e);
        };
        return;
    }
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

fn drift_op_name(op: i32) -> const u8[:] {
    if op == DOP_RENAME { return "rename"; }
    if op == DOP_LITERAL { return "literal"; }
    if op == DOP_INSERT { return "insert"; }
    if op == DOP_DELETE { return "delete"; }
    if op == DOP_GAP { return "gap"; }
    if op == DOP_MOVE { return "move"; }
    return "unchanged";
}

fn append_fixed4(out: u8[>..]&, x: f64) {
    var v = x;
    if v < 0.0 { out.push('-'); v = -v; }
    let scaled = (v * 10000.0 + 0.5) as i64;
    append_dec(out, scaled / 10000);
    out.push('.');
    let frac = scaled % 10000;
    out.push((48 + (frac / 1000) % 10) as u8);
    out.push((48 + (frac / 100) % 10) as u8);
    out.push((48 + (frac / 10) % 10) as u8);
    out.push((48 + frac % 10) as u8);
}

fn ansi_sgr(out: u8[>..]&, code: const u8[:]) {
    out.push(27);
    out.push('[');
    out.append(code);
    out.push('m');
}

fn render_structural_ansi(out: u8[>..]&, root: const u8[:],
                          qpath: const u8[:], qlang: i32, qnt: i64,
                          nfps: i64, min_shape: f64, per_file: i64,
                          explain: bool, cross_language: bool,
                          qout: const QOut&, top: i64,
                          elapsed_ms: f64) {
    ansi_sgr(out, "1");
    out.append("gprobe query");
    ansi_sgr(out, "0");
    out.push(' ');
    out.append(root);
    out.append(" mode=structural tokens=");
    append_dec(out, qnt);
    out.append(" fingerprints=");
    append_dec(out, nfps);
    out.append(" min_shape=");
    append_fixed4(out, min_shape);
    if cross_language {
        out.append(" cross_language=role_shape(not semantic equivalence)");
    }
    if per_file > 1 {
        out.append(" per_file=");
        append_dec(out, per_file);
    }
    out.append(" total_matches=");
    append_dec(out, qout.matches.len as i64);
    out.append(" elapsed_ms=");
    append_fixed4(out, elapsed_ms);
    out.push('\n');
    let limit = min(top, qout.matches.len);
    for mi in 0..limit {
        let m = qout.matches[mi];
        out.append("  ");
        ansi_sgr(out, "36");
        out.append(qout.m_rel[m.poff..m.poff + m.plen]);
        ansi_sgr(out, "0");
        out.push(':');
        append_dec(out, m.line as i64);
        out.append("  ");
        ansi_sgr(out, if m.kind == 0 { "32" } else if m.kind == 1 { "33" } else { "35" });
        out.append(kind_name(m.kind));
        ansi_sgr(out, "0");
        out.append(" score=");
        append_fixed4(out, round4(m.score));
        out.append(" shape=");
        append_fixed4(out, round4(m.shape));
        out.append(" exact=");
        append_fixed4(out, round4(m.exact));
        if cross_language {
            out.append(" token_shape=");
            append_fixed4(out, round4(m.token_shape));
            out.append(" role_shape=");
            append_fixed4(out, round4(m.role_shape));
        }
        out.append(" tokens=");
        append_dec(out, m.run as i64);
        out.append("/");
        append_dec(out, m.qlen as i64);
        out.push('\n');
        if !explain { continue; }
        out.append("    block=");
        out.append(block_kind_name(m.block_kind));
        out.append(" lines ");
        append_dec(out, m.block_start_line as i64);
        out.append("-");
        append_dec(out, m.block_end_line as i64);
        out.append("  drift: ");
        ansi_sgr(out, "36");
        append_dec(out, m.sum_rename as i64); out.append(" rename");
        ansi_sgr(out, "0"); out.append(", ");
        ansi_sgr(out, "33");
        append_dec(out, m.sum_literal as i64); out.append(" literal");
        ansi_sgr(out, "0"); out.append(", ");
        ansi_sgr(out, "32");
        append_dec(out, m.sum_insert as i64); out.append(" insert");
        ansi_sgr(out, "0"); out.append(", ");
        ansi_sgr(out, "31");
        append_dec(out, m.sum_delete as i64); out.append(" delete");
        ansi_sgr(out, "0"); out.append(", ");
        ansi_sgr(out, "35");
        append_dec(out, m.sum_gap as i64); out.append(" gap");
        ansi_sgr(out, "0"); out.append(", ");
        ansi_sgr(out, "34");
        append_dec(out, m.sum_move as i64); out.append(" move");
        ansi_sgr(out, "0"); out.append(", ");
        append_dec(out, m.sum_unchanged as i64); out.append(" unchanged");
        if m.drift_truncated { out.append(" (truncated)"); }
        out.push('\n');
        let c0 = m.chg_off as i64;
        let c1 = c0 + (m.chg_len as i64);
        for ci in c0..c1 {
            let c = qout.chg[ci];
            let col = if c.op == DOP_RENAME { "36" }
                      else if c.op == DOP_LITERAL { "33" }
                      else if c.op == DOP_INSERT { "32" }
                      else if c.op == DOP_DELETE { "31" }
                      else if c.op == DOP_GAP { "35" }
                      else { "34" };
            if c.qlen > 0 {
                out.append("    ");
                ansi_sgr(out, col);
                out.append("- ");
                out.append(drift_op_name(c.op));
                out.append(" [q:");
                append_dec(out, c.qline as i64);
                out.append("] ");
                out.append(qout.chg_arena[c.qoff..c.qoff + c.qlen]);
                ansi_sgr(out, "0");
                out.push('\n');
            }
            if c.clen > 0 {
                out.append("    ");
                ansi_sgr(out, "32");
                out.append("+ ");
                out.append(drift_op_name(c.op));
                out.append(" [c:");
                append_dec(out, c.cline as i64);
                out.append("] ");
                out.append(qout.chg_arena[c.coff..c.coff + c.clen]);
                ansi_sgr(out, "0");
                out.push('\n');
            }
        }
    }
}


// ---------------------------------------------------------------------------
// Phase 3 query/patch --binary lens preparation
// ---------------------------------------------------------------------------

fn zg_cli_binary_lens_prepare(root: const u8[:], cache_path: const u8[:],
                              binary_path: const u8[:],
                              in_text: const u8[:], in_lang: i32,
                              stem: const u8[:], top: i64,
                              max_fns: i64, offset: i64, bounded: bool,
                              graph_on_flag: bool, g: Graph&,
                              space: const u8[:],
                              info: ZWordInfo&, ctx: ZCtx&,
                              sl: ZSrcList&, ll: ZLinkList&,
                              rawll: ZLinkList&, link_total: i64&,
                              added_out: i64&, dstatus_out: u8[>..]&) {
    added_out = 0;
    ctx.max_functions = max_fns;
    ctx.start_offset = offset;
    ctx.bounded = bounded;
    zw_import_binary(info, binary_path, ctx);
    if !ctx.imported { return; }
    if in_text.len == 0 { ctx.analysis_complete = false; return; }
    var kw = dictionary<const u8[:], u32> {};
    gprobe_init_kw(kw);
    var qnorm: u32[>..] = [];
    var qroff: i32[>..] = [];
    var qrlen: i32[>..] = [];
    let qnt = zg_tokenize_text(in_text, in_lang, kw, qnorm, qroff, qrlen);
    if qnt <= 0 || qnorm.len == 0 {
        ctx.analysis_complete = false;
        return;
    }
    var qout = QOut { .. };
    var verified: i64 = 0;
    if zg_source_query(root, cache_path, in_text, in_lang, min(top, 12),
                       0.55, qout, verified) {
        zsrc_from_qout(sl, root, qout, min(top, qout.matches.len));
    }
    var fl = ZFnList { .. };
    zg_link_scan(info, ctx, max_fns, offset, in_text, qnorm[0..qnorm.len],
                 qroff[0..qroff.len], qrlen[0..qrlen.len], stem,
                 sl, fl, rawll);
    var eligible_ll = ZLinkList { .. };
    zg_filter_links(rawll, eligible_ll, ZWORD_LENS_MIN_SCORE, rawll.links.len);
    link_total = eligible_ll.links.len;
    zg_filter_links(rawll, ll, ZWORD_LENS_MIN_SCORE,
                    min(top, ZWORD_LINK_LIMIT));
    if graph_on_flag && ll.links.len > 0 && sl.path_o.len > 0 {
        var snap: u8[>..] = [];
        var rhash: u8[>..] = [];
        zg_snapshot_for_root(root, cache_path, snap, rhash);
        let g_before = g.events.len;
        zg_ingest_links(info, g, root, rhash[0..rhash.len],
                        snap[0..snap.len], ctx, sl, ll,
                        ll.links.len, false);
        added_out = g.events.len - g_before;
    }
}

fn main() {
    let t0 = clock_ns();
    let a = args();
    if a.len < 2 { emit_error("usage", "usage: gprobe index|query|patch <root> ..."); }
    let cmd = a[1];
    if cmd == "version" {
        print("gprobe 1.10 (Goose structural retrieval engine: clone search, relational shape patterns, lexical-semantic mode, fix-sibling patch search, explainable drift diff, cross-language role shapes, agent context and receipts, delta index sidecar, headless evidence graph gprobe.graph.v1, advisory bloom prefilter, optional zword bridge)");
        return;
    }
    if cmd == "graph" {
        graph_main(copy(a));
        return;
    }
    if cmd == "zword" {
        zword_main(copy(a));
        return;
    }
    if cmd == "link" {
        link_main(copy(a));
        return;
    }
    if cmd != "index" && cmd != "query" && cmd != "patch" {
        emit_error("usage", "unknown command; expected index, query, patch, link, graph, zword, or version");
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
    var mode_arg: const u8[:] = "structural";
    var diff_arg: const u8[:] = "";
    var before_arg: const u8[:] = "";
    var after_arg: const u8[:] = "";
    var top: i64 = 20;
    var min_shape: f64 = 0.65;
    var min_score: f64 = MIN_SCORE;
    var refresh = false;
    var full_flag = false;
    var incremental = false;
    var delta_flag = false;
    var trust = false;
    var explain_flag = false;
    var diff_flag = false;
    var cross_language = false;
    var per_file: i64 = 1;
    var per_file_set = false;
    var context_lines: i64 = 0;
    var context_set = false;
    var receipt_flag = false;
    var format_ansi = false;
    var graph_on = false;
    var graph_seen = false;
    var graph_space_arg: const u8[:] = "";
    var binary_arg: const u8[:] = "";
    var bounded_engine = false;
    var max_functions: i64 = ZWORD_DEFAULT_MAX_FUNCTIONS;
    var offset_arg: i64 = 0;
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
        } else if arg == "--min-score" && i + 1 < a.len {
            let r, ok = parse_ratio(a[i + 1]);
            if !ok || r < 0.0 || r > 1.0 { emit_error("usage", "--min-score expects 0.0..1.0"); }
            min_score = r;
            i += 2;
        } else if arg == "--diff" {
            // In patch mode `--diff` takes a unified-diff file.  In structural
            // query mode a bare `--diff` is the drift-diff switch; a value
            // after it remains a usage error for query mode.
            if cmd == "query" &&
               (i + 1 >= a.len || (a[i + 1].len > 0 && a[i + 1][0] == '-')) {
                diff_flag = true;
                i++;
            } else if i + 1 < a.len {
                diff_arg = a[i + 1];
                i += 2;
            } else {
                emit_error("usage", "option requires a value");
            }
        } else if arg == "--before" && i + 1 < a.len {
            before_arg = a[i + 1];
            i += 2;
        } else if arg == "--after" && i + 1 < a.len {
            after_arg = a[i + 1];
            i += 2;
        } else if arg == "--binary" && i + 1 < a.len {
            binary_arg = a[i + 1];
            i += 2;
        } else if arg == "--bounded-engine" {
            bounded_engine = true;
            i++;
        } else if arg == "--max-functions" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 1 || n > ZWORD_MAX_FUNCTIONS {
                emit_error("usage", "--max-functions expects 1..256");
            }
            max_functions = n;
            bounded_engine = true;
            i += 2;
        } else if arg == "--offset" && i + 1 < a.len {
            let n, ok = parse_int(a[i + 1]);
            if !ok || n < 0 {
                emit_error("usage", "--offset expects a non-negative integer");
            }
            offset_arg = n;
            i += 2;
        } else if arg == "--mode" && i + 1 < a.len {
            if a[i + 1] == "structural" || a[i + 1] == "semantic" ||
               a[i + 1] == "pattern" {
                mode_arg = a[i + 1];
            } else {
                emit_error("usage", "--mode expects structural, semantic, or pattern");
            }
            i += 2;
        } else if arg == "--refresh" {
            refresh = true;
            i++;
        } else if arg == "--full" {
            full_flag = true;
            i++;
        } else if arg == "--incremental" {
            incremental = true;
            i++;
        } else if arg == "--delta" {
            delta_flag = true;
            i++;
        } else if arg == "--trust" {
            trust = true;
            i++;
        } else if arg == "--explain" {
            explain_flag = true;
            i++;
        } else if arg == "--cross-language" {
            cross_language = true;
            i++;
        } else if arg == "--ansi" {
            format_ansi = true;
            i++;
        } else if arg == "--format" && i + 1 < a.len {
            if a[i + 1] == "json" {
                format_ansi = false;
            } else if a[i + 1] == "ansi" {
                format_ansi = true;
            } else {
                emit_error("usage", "--format expects json or ansi");
            }
            i += 2;
        } else if arg == "--context" && i + 1 < a.len {
            let cl, ok = parse_int(a[i + 1]);
            if !ok || cl < 0 || cl > MAX_CONTEXT_LINES {
                emit_error("usage", "--context expects 0..20");
            }
            context_lines = cl;
            context_set = true;
            i += 2;
        } else if arg == "--receipt" {
            receipt_flag = true;
            i++;
        } else if arg == "--graph" && i + 1 < a.len {
            graph_seen = true;
            if a[i + 1] == "on" {
                graph_on = true;
            } else if a[i + 1] == "off" {
                graph_on = false;
            } else {
                emit_error("usage", "--graph expects on or off");
            }
            i += 2;
        } else if arg == "--graph-space" && i + 1 < a.len {
            graph_space_arg = a[i + 1];
            i += 2;
        } else if arg == "--per-file" && i + 1 < a.len {
            let pf, ok = parse_int(a[i + 1]);
            if !ok || pf < 1 || pf > 100 {
                emit_error("usage", "--per-file expects 1..100");
            }
            per_file = pf;
            per_file_set = true;
            i += 2;
        } else if arg == "--query" || arg == "--cache" || arg == "--top" ||
                  arg == "--min-shape" || arg == "--min-score" || arg == "--mode" ||
                  arg == "--before" || arg == "--after" ||
                  arg == "--format" || arg == "--per-file" || arg == "--context" ||
                  arg == "--graph" || arg == "--graph-space" ||
                  arg == "--binary" || arg == "--max-functions" || arg == "--offset" {
            emit_error("usage", "option requires a value");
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
    if binary_arg.len > 0 && cmd != "query" && cmd != "patch" {
        emit_error("usage", "--binary is only valid with query or patch");
    }
    if (bounded_engine || offset_arg > 0) && cmd == "index" {
        emit_error("usage", "--bounded-engine/--max-functions/--offset are only valid with query or patch");
    }
    if (bounded_engine || offset_arg > 0) && binary_arg.len == 0 {
        emit_error("usage", "--bounded-engine/--max-functions/--offset require --binary");
    }
    if !graph_seen {
        var eg: u8[>..] = [];
        if env("GPROBE_GRAPH", eg) {
            if graph_slice_eq(eg[0..eg.len], "on") {
                graph_on = true;
                graph_seen = true;
            } else if graph_slice_eq(eg[0..eg.len], "off") {
                graph_on = false;
                graph_seen = true;
            }
        }
    }
    var graph_space_buf: u8[>..] = [];
    if graph_space_arg.len > 0 {
        for b in graph_space_arg { graph_space_buf.push(b); }
    } else if graph_on {
        var es: u8[>..] = [];
        if env("GPROBE_GRAPH_SPACE", es) && es.len > 0 {
            for b in es { graph_space_buf.push(b); }
        }
    }
    let gspace: const u8[:] = graph_space_buf[0..graph_space_buf.len];
    let has_diff = diff_arg.len > 0;
    let has_ba = before_arg.len > 0 || after_arg.len > 0;
    if cmd == "patch" {
        if qpath.len > 0 { emit_error("usage", "--query is only valid for query mode"); }
        if has_diff && has_ba {
            emit_error("usage", "use --diff or --before/--after, not both");
        } else if has_diff {
            if before_arg.len > 0 || after_arg.len > 0 {
                emit_error("usage", "use --diff or --before/--after, not both");
            }
        } else if before_arg.len == 0 || after_arg.len == 0 {
            emit_error("usage", "patch requires --diff <file> or both --before <file> and --after <file>");
        }
    } else if has_diff || has_ba {
        emit_error("usage", "--diff/--before/--after are only valid with patch");
    }
    if (explain_flag || diff_flag || per_file_set || format_ansi) &&
       cmd != "query" {
        emit_error("usage", "--explain/--diff/--per-file/--format are only valid with query");
    }
    if cmd == "query" && mode_arg != "structural" &&
       (explain_flag || diff_flag || per_file_set || format_ansi) {
        emit_error("usage", "--explain/--diff/--per-file/ANSI require structural query mode");
    }
    if cross_language && (cmd != "query" || mode_arg != "structural") {
        emit_error("usage", "--cross-language requires structural query mode");
    }
    if context_set && (cmd != "query" || mode_arg != "structural") {
        emit_error("usage", "--context requires structural query mode");
    }
    if receipt_flag && cmd == "index" {
        emit_error("usage", "--receipt is only valid with query or patch");
    }
    if graph_seen && cmd == "index" {
        emit_error("usage", "--graph is only valid with query or patch");
    }
    if graph_on {
        if gspace.len == 0 {
            emit_error("usage", "--graph on requires --graph-space <name>");
        }
        if !graph_space_valid(gspace) {
            emit_error("usage", "--graph-space expects 1..32 chars from letters, digits, dot, underscore or hyphen");
        }
        if format_ansi {
            emit_error("usage", "--graph on requires JSON output");
        }
    } else if graph_space_arg.len > 0 {
        emit_error("usage", "--graph-space requires --graph on");
    }
    if delta_flag && cmd != "index" {
        emit_error("usage", "--delta is only valid with index");
    }
    if delta_flag && (full_flag || refresh) {
        emit_error("usage", "--delta conflicts with --full/--refresh");
    }
    if (context_set || receipt_flag) && format_ansi {
        emit_error("usage", "--context/--receipt require JSON output");
    }
    if binary_arg.len > 0 && format_ansi {
        emit_error("usage", "--binary requires JSON output");
    }
    if diff_flag { explain_flag = true; }
    if incremental && trust { emit_error("usage", "--incremental and --trust conflict"); }
    while root.len > 1 && root[root.len - 1] == '/' {
        root = root[..root.len - 1];
    }
    if !is_dir(root) { emit_error("root_missing", "root is not a directory"); }

    var cache_path: u8[>..] = [];
    if cache_arg.len > 0 {
        cache_path.append(cache_arg);
    } else {
        cache_path = default_cache_path(root);
    }
    let force_full = full_flag || refresh;

    if cmd == "index" {
        var old_ld = Loaded { .. };
        var have_old = false;
        var base_hash: u64 = 0;
        if !force_full {
            var old_data: u8[>..] = [];
            if read_file(cache_path, old_data) {
                if parse_index(old_data, root, old_ld) {
                    have_old = true;
                    base_hash = fnv64(old_data);
                    load_delta_into(cache_path, root, base_hash, old_ld);
                }
            }
        }
        var sum = BuildSummary {
            dirs: 0, files: 0, tokens: 0, stored_fps: 0, kept_keys: 0,
            postings: 0, bytes: 0, reused: 0, updated: 0, added: 0,
            removed: 0, renamed: 0, changed: true,
        };
        var mode_out: const u8[:] = "rebuilt";
        if force_full || !have_old {
            let s, ok = build_full(root, kw, cache_path);
            if !ok { emit_error("cache_write_failed", "could not write index cache"); }
            sum = s;
            mode_out = "rebuilt";
        } else {
            let s, ok = update_incremental(root, kw, old_ld, cache_path,
                                           base_hash, delta_flag);
            if !ok { emit_error("cache_write_failed", "could not write index cache"); }
            sum = s;
            if s.changed { mode_out = "updated"; } else { mode_out = "unchanged"; }
        }
        var out: u8[>..] = [];
        var w = json::Writer { out: out, .. };
        w.write_object() {
            w.write_key("schema"); w.write_string("gprobe.index.v1");
            w.write_key("ok"); w.write_bool(true);
            w.write_key("root"); w.write_string(root);
            w.write_key("cache_path"); w.write_string(cache_path);
            w.write_key("mode"); w.write_string(mode_out);
            w.write_key("dirs"); w.write_int(sum.dirs);
            w.write_key("files"); w.write_int(sum.files);
            w.write_key("tokens"); w.write_int(sum.tokens);
            w.write_key("stored_fingerprints"); w.write_int(sum.stored_fps);
            w.write_key("kept_fingerprints"); w.write_int(sum.kept_keys);
            w.write_key("postings"); w.write_int(sum.postings);
            w.write_key("index_bytes"); w.write_int(sum.bytes);
            w.write_key("reused_files"); w.write_int(sum.reused);
            w.write_key("updated_files"); w.write_int(sum.updated);
            w.write_key("added_files"); w.write_int(sum.added);
            w.write_key("removed_files"); w.write_int(sum.removed);
            w.write_key("renamed_files"); w.write_int(sum.renamed);
        };
        out.push('\n');
        write_stdout(out);
        return;
    }

    // ---- query / patch input preparation ---------------------------------
    var qtext: u8[>..] = [];
    var qlang: i32 = LANG_UNKNOWN;
    var qnorm: u32[>..] = [];
    var qroff: i32[>..] = [];
    var qrlen: i32[>..] = [];
    var qroles: u32[>..] = [];
    var qnt: i64 = 0;
    var qfps: u64[>..] = [];
    var pat_plan = PatPlan { .. };
    let pattern = cmd == "query" && mode_arg == "pattern";
    let semantic = cmd == "query" && mode_arg == "semantic";

    var patch_source: const u8[:] = "";
    var p_diff_text: u8[>..] = [];
    var p_before: u8[>..] = [];
    var p_after: u8[>..] = [];
    var p_bnorm: u32[>..] = [];
    var p_broff: i32[>..] = [];
    var p_brlen: i32[>..] = [];
    var p_anorm: u32[>..] = [];
    var p_aroff: i32[>..] = [];
    var p_arlen: i32[>..] = [];
    var p_lang: i32 = LANG_UNKNOWN;
    var p_bnt: i64 = 0;
    var p_ant: i64 = 0;
    var p_bch_start: i64 = 0;
    var p_bch_end: i64 = 0;
    var p_ach_start: i64 = 0;
    var p_ach_end: i64 = 0;
    var p_excl_off: i64 = 0;
    var p_excl_len: i64 = 0;

    if cmd == "query" {
        if qpath.len == 0 { emit_error("usage", "query requires --query <file>"); }
        if !read_file(qpath, qtext) { emit_error("query_read_failed", "cannot read query file"); }
        if qtext.len == 0 || qtext.len > 4194304 {
            emit_error("query_too_large", "query file is empty or larger than 4 MiB");
        }
        if binary_like(qtext) { emit_error("query_binary", "query file looks binary"); }
        qlang = detect_language(qpath);
        if qlang == LANG_UNKNOWN { qlang = detect_shebang_language(qtext); }
        qnt = tokenize(qtext, qlang, kw, qnorm, qroff, qrlen, MAX_QUERY_TOKENS);
        if qnt < 0 { emit_error("query_too_large", "query exceeds 4000 tokens"); }
        if !pattern && qnt < MIN_QUERY_TOKENS {
            emit_error("query_too_short", "query needs at least 4 tokens");
        }
        if cross_language {
            build_roles(qtext, qlang, qnorm, qroff, qrlen, qroles);
        }
        fingerprints(qnorm, qfps);
        if pattern {
            let perr = compile_pattern(pat_plan, qtext, qnorm, qroff, qrlen);
            if perr == 1 {
                emit_error("pattern_empty", "pattern needs at least one non-wildcard token");
            }
            if perr == 2 {
                emit_error("pattern_too_complex", "pattern supports at most 64 metavariables");
            }
            if perr == 3 {
                emit_error("pattern_too_complex", "pattern supports at most 32 wildcard gaps");
            }
        }
    } else if cmd == "patch" {
        if has_diff {
            patch_source = "diff";
            if !read_file(diff_arg, p_diff_text) {
                emit_error("patch_read_failed", "cannot read --diff file");
            }
            if p_diff_text.len == 0 || p_diff_text.len > 4194304 {
                emit_error("patch_too_large", "diff file is empty or larger than 4 MiB");
            }
            if binary_like(p_diff_text) { emit_error("patch_invalid", "diff file looks binary"); }
            let found, hs, he, poff, plen = patch_find_hunk(p_diff_text);
            if found == 0 {
                emit_error("patch_invalid", "no changed unified-diff hunk found");
            }
            if poff >= 0 && plen > 0 {
                p_excl_off = poff;
                p_excl_len = plen;
            }
            if !patch_fill_hunk(p_diff_text, hs, he, p_before, p_after) {
                emit_error("patch_empty", "hunk has no pre-fix and post-fix code");
            }
            p_lang = detect_language(p_diff_text[p_excl_off..p_excl_off + p_excl_len]);
            if p_lang == LANG_UNKNOWN { p_lang = detect_shebang_language(p_after); }
            if p_lang == LANG_UNKNOWN { p_lang = detect_shebang_language(p_before); }
        } else {
            patch_source = "before_after";
            if !read_file(before_arg, p_before) {
                emit_error("patch_read_failed", "cannot read --before file");
            }
            if !read_file(after_arg, p_after) {
                emit_error("patch_read_failed", "cannot read --after file");
            }
            if p_before.len > 4194304 || p_after.len > 4194304 {
                emit_error("patch_too_large", "before/after file is larger than 4 MiB");
            }
            if binary_like(p_before) || binary_like(p_after) {
                emit_error("patch_binary", "before/after file looks binary");
            }
            p_lang = detect_language(after_arg);
            if p_lang == LANG_UNKNOWN { p_lang = detect_language(before_arg); }
            if p_lang == LANG_UNKNOWN { p_lang = detect_shebang_language(p_after); }
            if p_lang == LANG_UNKNOWN { p_lang = detect_shebang_language(p_before); }
        }
        p_bnt = tokenize(p_before, p_lang, kw, p_bnorm, p_broff, p_brlen,
                         MAX_PATCH_TOKENS);
        if p_bnt < 0 {
            emit_error("patch_too_large", "pre-fix patch query exceeds 1000 tokens");
        }
        p_ant = tokenize(p_after, p_lang, kw, p_anorm, p_aroff, p_arlen,
                         MAX_PATCH_TOKENS);
        if p_ant < 0 {
            emit_error("patch_too_large", "post-fix patch query exceeds 1000 tokens");
        }
        if p_bnt < MIN_PATCH_TOKENS || p_ant < MIN_PATCH_TOKENS {
            emit_error("patch_too_short", "patch query needs at least 4 tokens before and after the change");
        }
        let minlen = min(p_bnorm.len, p_anorm.len);
        var pfx: i64 = 0;
        while pfx < minlen &&
              patch_tok_equal(p_before, p_broff[pfx], p_brlen[pfx],
                              p_after, p_aroff[pfx], p_arlen[pfx]) {
            pfx++;
        }
        var sfx: i64 = 0;
        while sfx < minlen - pfx {
            let bi = p_bnorm.len - 1 - sfx;
            let ai = p_anorm.len - 1 - sfx;
            if !patch_tok_equal(p_before, p_broff[bi], p_brlen[bi],
                                p_after, p_aroff[ai], p_arlen[ai]) { break; }
            sfx++;
        }
        p_bch_start = pfx;
        p_bch_end = p_bnorm.len - sfx;
        p_ach_start = pfx;
        p_ach_end = p_anorm.len - sfx;
        if p_bch_start == p_bch_end && p_ach_start == p_ach_end {
            emit_error("patch_nochange", "pre-fix and post-fix token streams are identical");
        }
    }

    // Load any compatible old index, then choose an index action.
    var old_ld = Loaded { .. };
    var have_old = false;
    var base_hash: u64 = 0;
    if !force_full {
        var old_data: u8[>..] = [];
        if read_file(cache_path, old_data) {
            if parse_index(old_data, root, old_ld) {
                have_old = true;
                base_hash = fnv64(old_data);
                load_delta_into(cache_path, root, base_hash, old_ld);
            }
        }
    }
    var status: const u8[:] = "loaded";
    var st_reused: i64 = 0;
    var st_updated: i64 = 0;
    var st_added: i64 = 0;
    var st_removed: i64 = 0;
    var st_renamed: i64 = 0;
    if (force_full || !have_old) {
        let sum, ok = build_full(root, kw, cache_path);
        if !ok { emit_error("cache_write_failed", "could not build/write index cache"); }
        status = "rebuilt";
        st_reused = sum.reused;
        st_updated = sum.updated;
        st_added = sum.added;
        st_removed = sum.removed;
        st_renamed = sum.renamed;
    } else if trust {
        status = "loaded";
        st_reused = old_ld.n_files;
    } else if incremental {
        let sum, ok = update_incremental(root, kw, old_ld, cache_path,
                                         base_hash, delta_flag);
        if !ok { emit_error("cache_write_failed", "could not build/write index cache"); }
        if sum.changed { status = "updated"; } else { status = "loaded"; }
        st_reused = sum.reused;
        st_updated = sum.updated;
        st_added = sum.added;
        st_removed = sum.removed;
        st_renamed = sum.renamed;
    } else if validate_index(root, old_ld) {
        status = "loaded";
        st_reused = old_ld.n_files;
    } else {
        let sum, ok = update_incremental(root, kw, old_ld, cache_path,
                                         base_hash, delta_flag);
        if !ok { emit_error("cache_write_failed", "could not build/write index cache"); }
        if sum.changed { status = "updated"; } else { status = "loaded"; }
        st_reused = sum.reused;
        st_updated = sum.updated;
        st_added = sum.added;
        st_removed = sum.removed;
        st_renamed = sum.renamed;
    }

    var ld = Loaded { .. };
    var data2: u8[>..] = [];
    if !read_file(cache_path, data2) { emit_error("cache_read_failed", "cannot read index cache"); }
    let index_bytes = data2.len;
    if !parse_index(data2, root, ld) { emit_error("cache_corrupt", "index cache failed validation"); }
    let base_hash2 = fnv64(data2);
    let delta_applied = load_delta_into(cache_path, root, base_hash2, ld);
    var idx_hash = base_hash2;
    if delta_applied {
        var draw: u8[>..] = [];
        if read_file(delta_sidecar_path(cache_path), draw) {
            let dh = fnv64(draw);
            idx_hash = mix64(idx_hash ^ (dh * 0x9E3779B97F4A7C15));
        }
    }
    var idx_snap: u8[>..] = [];
    idx_snap.append("fnv64:");
    append_hex64(idx_snap, idx_hash);
    var g = Graph { .. };
    var graph_ok = false;
    var graph_ingested: i64 = 0;
    if graph_on {
        graph_ensure_dirs(gspace);
        graph_load(g, gspace);
        graph_ok = true;
    }
    let root_hash = graph_root_hash(root, idx_hash);

    var bl_info = ZWordInfo { .. };
    var bl_ctx = ZCtx { .. };
    var bl_sl = ZSrcList { .. };
    var bl_ll = ZLinkList { .. };
    var bl_raw = ZLinkList { .. };
    var bl_total: i64 = 0;
    var bl_added: i64 = 0;
    var bl_dstatus: u8[>..] = [];
    if binary_arg.len > 0 {
        var stem: u8[>..] = [];
        if cmd == "patch" {
            zg_stem(if has_diff { diff_arg } else { after_arg }, stem);
            zg_cli_binary_lens_prepare(root, cache_path[0..cache_path.len],
                binary_arg, p_after[0..p_after.len], p_lang,
                stem[0..stem.len], top, max_functions, offset_arg,
                bounded_engine, graph_on, g, gspace,
                bl_info, bl_ctx, bl_sl, bl_ll, bl_raw,
                bl_total, bl_added, bl_dstatus);
        } else {
            zg_stem(qpath, stem);
            zg_cli_binary_lens_prepare(root, cache_path[0..cache_path.len],
                binary_arg, qtext[0..qtext.len], qlang,
                stem[0..stem.len], top, max_functions, offset_arg,
                bounded_engine, graph_on, g, gspace,
                bl_info, bl_ctx, bl_sl, bl_ll, bl_raw,
                bl_total, bl_added, bl_dstatus);
        }
        if graph_on { graph_ingested += bl_added; }
    }

    var bloom_cache = BloomCache { .. };
    load_bloom_cache(cache_path, root, bloom_cache);
    var bloom_map = dictionary<const u8[:], i64> {};
    bloom_map_build(bloom_cache, root, bloom_map);

    if cmd == "patch" {
        var pout = PatchOut { .. };
        var p_scanned: i64 = 0;
        var p_skipped: i64 = 0;
        var p_excluded: i64 = 0;
        var p_anchors: i64 = 0;
        let p_excl = p_diff_text[p_excl_off..p_excl_off + p_excl_len];
        run_patch(ld, root, kw, p_before, p_bnorm, p_broff, p_brlen,
                  p_after, p_anorm, p_aroff, p_arlen,
                  p_bch_start, p_bch_end, p_ach_start, p_ach_end,
                  bloom_cache, bloom_map, min_shape, min_score, p_excl,
                  pout, p_scanned, p_skipped, p_excluded, p_anchors);
        var p_strategy: const u8[:] = "change_anchors_bloom";
        if p_anchors == 0 { p_strategy = "full_scan_no_anchors"; }
        sort(pout.matches) { a, b =>
            if a.score != b.score { a.score > b.score }
            else if a.run != b.run { a.run > b.run }
            else if a.fid != b.fid { a.fid < b.fid }
            else { a.line < b.line }
        };
        if graph_on {
            let qname = if has_diff { diff_arg } else { after_arg };
            var ptext: u8[>..] = [];
            ptext.append(p_before); ptext.append(p_after);
            let qkey = graph_query_identity("patch", qname, patch_source, ptext[0..ptext.len]);
            graph_ingested = graph_ingest_patch(g, root, root_hash[0..root_hash.len],
                                                idx_snap[0..idx_snap.len],
                                                qkey[0..qkey.len], qname, pout,
                                                min(top, pout.matches.len));
        }
        let elapsed_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        var out: u8[>..] = [];
        var w = json::Writer { out: out, .. };
        w.write_object() {
            w.write_key("schema"); w.write_string("gprobe.result.v1");
            w.write_key("ok"); w.write_bool(true);
            w.write_key("mode"); w.write_string("patch");
            w.write_key("query"); w.write_object() {
                w.write_key("mode"); w.write_string("patch");
                w.write_key("source"); w.write_string(patch_source);
                w.write_key("language"); w.write_string(lang_name(p_lang));
                w.write_key("before_tokens"); w.write_int(p_bnt);
                w.write_key("after_tokens"); w.write_int(p_ant);
                w.write_key("changed_before_tokens");
                w.write_int(p_bch_end - p_bch_start);
                w.write_key("changed_after_tokens");
                w.write_int(p_ach_end - p_ach_start);
                w.write_key("excluded_path"); w.write_string(p_excl);
            };
            w.write_key("disclaimer");
            w.write_string("structural review assistant: finds pre-fix sibling shapes, not a security oracle or auto-patcher; review manually");
            w.write_key("matches"); w.write_array() {
                let limit = min(top, pout.matches.len);
                for mi in 0..limit {
                    let m = pout.matches[mi];
                    w.write_object() {
                        w.write_key("path");
                        w.write_string(pout.m_rel[m.poff..m.poff + m.plen]);
                        w.write_key("mode"); w.write_string("patch");
                        w.write_key("kind"); w.write_string("patch_sibling");
                        w.write_key("language");
                        w.write_string(lang_name(ld.file_lang[m.fid]));
                        w.write_key("score"); w.write_number(round4(m.score));
                        w.write_key("shape"); w.write_number(round4(m.shape));
                        w.write_key("raw"); w.write_number(round4(m.raw));
                        w.write_key("line"); w.write_int(m.line);
                        w.write_key("matched_tokens"); w.write_int(m.run);
                        w.write_key("query_tokens"); w.write_int(m.qlen);
                        w.write_key("explanation");
                        w.write_string("matches the pre-fix token shape across the changed region and lacks the post-fix signature; manual review required");
                    };
                }
            };
            if receipt_flag {
                w.write_key("receipt"); w.write_object() {
                    w.write_key("deterministic"); w.write_bool(true);
                    w.write_key("ordering");
                    w.write_string("score desc, run desc, fid asc, line asc");
                    w.write_key("index"); w.write_object() {
                        w.write_key("format"); w.write_string(INDEX_MAGIC);
                        w.write_key("version"); w.write_int(INDEX_VERSION);
                        w.write_key("snapshot"); w.write_string(idx_snap);
                        w.write_key("bytes"); w.write_int(index_bytes);
                        w.write_key("files"); w.write_int(ld.n_files);
                        w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                    };
                    w.write_key("prefilter"); w.write_object() {
                        w.write_key("strategy"); w.write_string(p_strategy);
                        w.write_key("candidates"); w.write_int(ld.n_files);
                        w.write_key("verified"); w.write_int(p_scanned);
                        w.write_key("skipped");
                        w.write_int(p_skipped + p_excluded);
                    };
                };
            }
            w.write_key("stats"); w.write_object() {
                w.write_key("root"); w.write_string(root);
                w.write_key("mode"); w.write_string("patch");
                w.write_key("index"); w.write_string(status);
                w.write_key("index_bytes"); w.write_int(index_bytes);
                w.write_key("files"); w.write_int(ld.n_files);
                w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                w.write_key("reused_files"); w.write_int(st_reused);
                w.write_key("updated_files"); w.write_int(st_updated);
                w.write_key("added_files"); w.write_int(st_added);
                w.write_key("removed_files"); w.write_int(st_removed);
                w.write_key("renamed_files"); w.write_int(st_renamed);
                w.write_key("scanned"); w.write_int(p_scanned);
                w.write_key("preflight_skipped"); w.write_int(p_skipped);
                w.write_key("excluded_files"); w.write_int(p_excluded);
                w.write_key("total_matches"); w.write_int(pout.matches.len);
                w.write_key("returned"); w.write_int(min(top, pout.matches.len));
                w.write_key("elapsed_ms"); w.write_number(elapsed_ms);
            };
            if binary_arg.len > 0 {
                w.write_key("binary_lens");
                zg_write_binary_lens(w, bl_info, bl_ctx, bl_sl, bl_ll,
                                     max_functions, offset_arg,
                                     bounded_engine, top, bl_total);
            }
            if graph_on {
                w.write_key("graph");
                graph_write_summary(w, g, gspace, graph_ingested, graph_ok);
            }
        };
        out.push('\n');
        write_stdout(out);
        return;
    }

    if pattern {
        var pat = PatOut { .. };
        var scanned: i64 = 0;
        var pat_skipped: i64 = 0;
        run_pattern(ld, root, kw, pat_plan, qtext, bloom_cache, bloom_map,
                    pat, scanned, pat_skipped);
        sort(pat.matches) { a, b =>
            if a.score != b.score { a.score > b.score }
            else if a.run != b.run { a.run < b.run }
            else { a.fid < b.fid }
        };
        if graph_on {
            let qkey = graph_query_identity("pattern", qpath, "", qtext[0..qtext.len]);
            graph_ingested = graph_ingest_pattern(g, root, root_hash[0..root_hash.len],
                                                  idx_snap[0..idx_snap.len],
                                                  qkey[0..qkey.len], qpath, pat,
                                                  min(top, pat.matches.len));
        }
        let elapsed_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        var out: u8[>..] = [];
        var w = json::Writer { out: out, .. };
        w.write_object() {
            w.write_key("schema"); w.write_string("gprobe.result.v1");
            w.write_key("ok"); w.write_bool(true);
            w.write_key("mode"); w.write_string("pattern");
            w.write_key("query"); w.write_object() {
                w.write_key("path"); w.write_string(qpath);
                w.write_key("mode"); w.write_string("pattern");
                w.write_key("language"); w.write_string(lang_name(qlang));
                w.write_key("tokens"); w.write_int(qnt);
                w.write_key("pattern_tokens"); w.write_int(pat_plan.nonwild);
                w.write_key("wildcards"); w.write_int(pat_plan.wildcards);
                w.write_key("variables"); w.write_int(pat_plan.var_off.len);
            };
            w.write_key("matches"); w.write_array() {
                let limit = min(top, pat.matches.len);
                for mi in 0..limit {
                    let m = pat.matches[mi];
                    w.write_object() {
                        w.write_key("path");
                        w.write_string(pat.m_rel[m.poff..m.poff + m.plen]);
                        w.write_key("mode"); w.write_string("pattern");
                        w.write_key("kind"); w.write_string("pattern");
                        w.write_key("language");
                        w.write_string(lang_name(ld.file_lang[m.fid]));
                        w.write_key("score"); w.write_number(round4(m.score));
                        w.write_key("line"); w.write_int(m.line);
                        w.write_key("matched_tokens"); w.write_int(m.run);
                        w.write_key("pattern_tokens"); w.write_int(m.ptokens);
                        w.write_key("captures"); w.write_object() {
                            for vi in 0..pat_plan.var_off.len {
                                let vo = pat_plan.var_off[vi];
                                let vl = pat_plan.var_len[vi];
                                let ci = (m.cap_base as i64) + vi;
                                let co = pat.cap_off[ci];
                                let cl = pat.cap_len[ci];
                                w.write_key(qtext[vo..vo + vl]);
                                w.write_string(pat.cap_arena[co..co + cl]);
                            }
                        };
                        w.write_key("explanation");
                        var expl: u8[>..] = [];
                        expl.append("structural token-shape pattern match");
                        if pat_plan.var_off.len > 0 {
                            expl.append("; captures: ");
                            for vi in 0..pat_plan.var_off.len {
                                if vi > 0 { expl.append(", "); }
                                let vo = pat_plan.var_off[vi];
                                let vl = pat_plan.var_len[vi];
                                let ci = (m.cap_base as i64) + vi;
                                let co = pat.cap_off[ci];
                                let cl = pat.cap_len[ci];
                                expl.append(qtext[vo..vo + vl]);
                                expl.append("=");
                                expl.append(pat.cap_arena[co..co + cl]);
                            }
                        }
                        w.write_string(expl);
                    };
                }
            };
            if receipt_flag {
                w.write_key("receipt"); w.write_object() {
                    w.write_key("deterministic"); w.write_bool(true);
                    w.write_key("ordering");
                    w.write_string("score desc, run asc, fid asc");
                    w.write_key("index"); w.write_object() {
                        w.write_key("format"); w.write_string(INDEX_MAGIC);
                        w.write_key("version"); w.write_int(INDEX_VERSION);
                        w.write_key("snapshot"); w.write_string(idx_snap);
                        w.write_key("bytes"); w.write_int(index_bytes);
                        w.write_key("files"); w.write_int(ld.n_files);
                        w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                    };
                    w.write_key("prefilter"); w.write_object() {
                        w.write_key("strategy");
                        w.write_string("token_floor_bloom_raw_anchors");
                        w.write_key("candidates"); w.write_int(ld.n_files);
                        w.write_key("verified"); w.write_int(scanned);
                        w.write_key("skipped"); w.write_int(pat_skipped);
                    };
                };
            }
            w.write_key("stats"); w.write_object() {
                w.write_key("root"); w.write_string(root);
                w.write_key("mode"); w.write_string("pattern");
                w.write_key("index"); w.write_string(status);
                w.write_key("index_bytes"); w.write_int(index_bytes);
                w.write_key("files"); w.write_int(ld.n_files);
                w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                w.write_key("reused_files"); w.write_int(st_reused);
                w.write_key("updated_files"); w.write_int(st_updated);
                w.write_key("added_files"); w.write_int(st_added);
                w.write_key("removed_files"); w.write_int(st_removed);
                w.write_key("renamed_files"); w.write_int(st_renamed);
                w.write_key("scanned"); w.write_int(scanned);
                w.write_key("total_matches"); w.write_int(pat.matches.len);
                w.write_key("returned"); w.write_int(min(top, pat.matches.len));
                w.write_key("elapsed_ms"); w.write_number(elapsed_ms);
            };
            if binary_arg.len > 0 {
                w.write_key("binary_lens");
                zg_write_binary_lens(w, bl_info, bl_ctx, bl_sl, bl_ll,
                                     max_functions, offset_arg,
                                     bounded_engine, top, bl_total);
            }
            if graph_on {
                w.write_key("graph");
                graph_write_summary(w, g, gspace, graph_ingested, graph_ok);
            }
        };
        out.push('\n');
        write_stdout(out);
        return;
    }

    if semantic {
        var syn = dictionary<u64, i32> {};
        var syn_alias = SynTable { .. };
        build_synonyms(syn, syn_alias);
        var qbag = TermBag { .. };
        var qidx = dictionary<u64, i32> {};
        extract_terms(qtext, qnorm, qroff, qrlen, syn, qbag, qidx, true);
        var sem = SemOut { .. };
        var scanned: i64 = 0;
        var sem_skipped: i64 = 0;
        run_semantic(ld, root, kw, syn, syn_alias, qbag, min_score,
                     bloom_cache, bloom_map, sem, scanned, sem_skipped);
        sort(sem.matches) { a, b =>
            if a.score != b.score { a.score > b.score }
            else if a.dot != b.dot { a.dot > b.dot }
            else { a.fid < b.fid }
        };
        if graph_on {
            let qkey = graph_query_identity("semantic", qpath, "", qtext[0..qtext.len]);
            graph_ingested = graph_ingest_semantic(g, root, root_hash[0..root_hash.len],
                                                   idx_snap[0..idx_snap.len],
                                                   qkey[0..qkey.len], qpath, sem,
                                                   min(top, sem.matches.len));
        }
        let elapsed_ms = ((clock_ns() - t0) as f64) / 1000000.0;
        var out: u8[>..] = [];
        var w = json::Writer { out: out, .. };
        w.write_object() {
            w.write_key("schema"); w.write_string("gprobe.result.v1");
            w.write_key("ok"); w.write_bool(true);
            w.write_key("mode"); w.write_string("semantic");
            w.write_key("query"); w.write_object() {
                w.write_key("path"); w.write_string(qpath);
                w.write_key("mode"); w.write_string("semantic");
                w.write_key("language"); w.write_string(lang_name(qlang));
                w.write_key("tokens"); w.write_int(qnt);
                w.write_key("fingerprints"); w.write_int(qfps.len);
                w.write_key("terms"); w.write_int(qbag.hashes.len);
                w.write_key("min_score"); w.write_number(min_score);
            };
            w.write_key("matches"); w.write_array() {
                let limit = min(top, sem.matches.len);
                for mi in 0..limit {
                    let m = sem.matches[mi];
                    w.write_object() {
                        w.write_key("path");
                        w.write_string(sem.m_rel[m.poff..m.poff + m.plen]);
                        w.write_key("mode"); w.write_string("semantic");
                        w.write_key("kind"); w.write_string("semantic");
                        w.write_key("language");
                        w.write_string(lang_name(ld.file_lang[m.fid]));
                        w.write_key("score"); w.write_number(round4(m.score));
                        w.write_key("query_coverage"); w.write_number(round4(m.coverage));
                        w.write_key("shared_terms"); w.write_array() {
                            for si in 0..m.shared_len as i64 {
                                let qti = sem.shared_ids[m.shared_off + si] as i64;
                                let no = qbag.names_off[qti];
                                let nl = qbag.names_len[qti];
                                w.write_string(qbag.arena[no..no + nl]);
                            }
                        };
                        w.write_key("shared_count"); w.write_int(m.shared_len as i64);
                        w.write_key("explanation");
                        var expl: u8[>..] = [];
                        expl.append("cosine similarity over canonical identifier/keyword terms; shared: ");
                        for si in 0..m.shared_len as i64 {
                            if si > 0 { expl.append(", "); }
                            let qti = sem.shared_ids[m.shared_off + si] as i64;
                            let no = qbag.names_off[qti];
                            let nl = qbag.names_len[qti];
                            expl.append(qbag.arena[no..no + nl]);
                        }
                        w.write_string(expl);
                    };
                }
            };
            if receipt_flag {
                w.write_key("receipt"); w.write_object() {
                    w.write_key("deterministic"); w.write_bool(true);
                    w.write_key("ordering");
                    w.write_string("score desc, dot desc, fid asc");
                    w.write_key("index"); w.write_object() {
                        w.write_key("format"); w.write_string(INDEX_MAGIC);
                        w.write_key("version"); w.write_int(INDEX_VERSION);
                        w.write_key("snapshot"); w.write_string(idx_snap);
                        w.write_key("bytes"); w.write_int(index_bytes);
                        w.write_key("files"); w.write_int(ld.n_files);
                        w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                    };
                    w.write_key("prefilter"); w.write_object() {
                        w.write_key("strategy");
                        w.write_string("bloom_lexical_anchors");
                        w.write_key("candidates"); w.write_int(ld.n_files);
                        w.write_key("verified"); w.write_int(scanned);
                        w.write_key("skipped"); w.write_int(sem_skipped);
                    };
                };
            }
            w.write_key("stats"); w.write_object() {
                w.write_key("root"); w.write_string(root);
                w.write_key("mode"); w.write_string("semantic");
                w.write_key("index"); w.write_string(status);
                w.write_key("index_bytes"); w.write_int(index_bytes);
                w.write_key("files"); w.write_int(ld.n_files);
                w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                w.write_key("reused_files"); w.write_int(st_reused);
                w.write_key("updated_files"); w.write_int(st_updated);
                w.write_key("added_files"); w.write_int(st_added);
                w.write_key("removed_files"); w.write_int(st_removed);
                w.write_key("renamed_files"); w.write_int(st_renamed);
                w.write_key("scanned"); w.write_int(scanned);
                w.write_key("total_matches"); w.write_int(sem.matches.len);
                w.write_key("returned"); w.write_int(min(top, sem.matches.len));
                w.write_key("elapsed_ms"); w.write_number(elapsed_ms);
            };
            if binary_arg.len > 0 {
                w.write_key("binary_lens");
                zg_write_binary_lens(w, bl_info, bl_ctx, bl_sl, bl_ll,
                                     max_functions, offset_arg,
                                     bounded_engine, top, bl_total);
            }
            if graph_on {
                w.write_key("graph");
                graph_write_summary(w, g, gspace, graph_ingested, graph_ok);
            }
        };
        out.push('\n');
        write_stdout(out);
        return;
    }

    // ---- structural mode -------------------------------------------------
    // candidate accumulation from rare-fingerprint postings
    var hits = dictionary<i32, i32> {};
    var matched_query_fps = 0;
    if !cross_language {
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
    }
    var cands: Cand[>..] = [];
    var q_strategy: const u8[:] = "fingerprint_postings";
    if cross_language {
        // GPIDX003 stores token-shape fingerprints, not role fingerprints.
        // Cross-language queries therefore verify every indexed file live so
        // candidates whose keywords differ cannot be missed by postings.
        q_strategy = "full_scan_cross_language";
        for fid in 0..ld.n_files {
            cands.push(Cand { fid: fid as i32, hits: 0 });
        }
    } else if matched_query_fps == 0 && ld.n_files > 0 {
        // Every query fingerprint is absent or too common to index
        // (df > DF_CAP), or the query has fewer than 14 tokens and thus
        // zero winnowed fingerprints.  Fall back to verifying all indexed
        // files so short/common/boilerplate queries do not return zero.
        q_strategy = "full_scan_short_or_common";
        for fid in 0..ld.n_files {
            cands.push(Cand { fid: fid as i32, hits: 0 });
        }
    } else {
        hits.each() { fid, h => cands.push(Cand { fid: fid, hits: h }); };
    }

    var qout = QOut { .. };
    var verified: i64 = 0;
    var qblocks = Blocks { .. };
    if explain_flag || per_file > 1 {
        build_blocks(qtext, qlang, qnorm, qroff, qrlen, qblocks);
    }
    run_verify(ld, root, qtext, qnorm, qroff, qrlen, kw, top, min_shape,
               per_file, explain_flag, qblocks, qroles, cross_language,
               context_set, context_lines,
               cands, qout, verified);
    sort(qout.matches) { a, b =>
        if a.score != b.score { a.score > b.score }
        else if a.exact != b.exact { a.exact > b.exact }
        else if a.fid != b.fid { a.fid < b.fid }
        else { a.line < b.line }
    };

    if graph_on {
        let extra = if cross_language { "cross_language" } else { "structural" };
        let qkey = graph_query_identity("structural", qpath, extra, qtext[0..qtext.len]);
        graph_ingested = graph_ingest_structural(g, root, root_hash[0..root_hash.len],
                                                 idx_snap[0..idx_snap.len],
                                                 qkey[0..qkey.len], qpath, qout,
                                                 min(top, qout.matches.len));
    }
    let elapsed_ms = ((clock_ns() - t0) as f64) / 1000000.0;
    if format_ansi {
        var aout: u8[>..] = [];
        render_structural_ansi(aout, root, qpath, qlang, qnt, qfps.len,
                               min_shape, per_file, explain_flag, cross_language,
                               qout, top, elapsed_ms);
        write_stdout(aout);
        return;
    }
    var out: u8[>..] = [];
    var w = json::Writer { out: out, .. };
    w.write_object() {
        w.write_key("schema"); w.write_string("gprobe.result.v1");
        w.write_key("ok"); w.write_bool(true);
        w.write_key("mode"); w.write_string("structural");
        w.write_key("query"); w.write_object() {
            w.write_key("path"); w.write_string(qpath);
            w.write_key("mode"); w.write_string("structural");
            w.write_key("language"); w.write_string(lang_name(qlang));
            w.write_key("tokens"); w.write_int(qnt);
            w.write_key("fingerprints"); w.write_int(qfps.len);
            w.write_key("min_shape"); w.write_number(min_shape);
            if cross_language { w.write_key("cross_language"); w.write_bool(true); }
            if explain_flag { w.write_key("explain"); w.write_bool(true); }
            if diff_flag { w.write_key("diff"); w.write_bool(true); }
            if per_file > 1 { w.write_key("per_file"); w.write_int(per_file); }
            if context_set {
                w.write_key("context_lines"); w.write_int(context_lines);
            }
        };
        w.write_key("matches"); w.write_array() {
            let limit = min(top, qout.matches.len);
            for mi in 0..limit {
                let m = qout.matches[mi];
                w.write_object() {
                    w.write_key("path"); w.write_string(qout.m_rel[m.poff..m.poff + m.plen]);
                    w.write_key("mode"); w.write_string("structural");
                    w.write_key("kind"); w.write_string(kind_name(m.kind));
                    w.write_key("language");
                    w.write_string(lang_name(ld.file_lang[m.fid]));
                    w.write_key("score"); w.write_number(round4(m.score));
                    w.write_key("shape"); w.write_number(round4(m.shape));
                    w.write_key("exact"); w.write_number(round4(m.exact));
                    if cross_language {
                        w.write_key("token_shape"); w.write_number(round4(m.token_shape));
                        w.write_key("role_shape"); w.write_number(round4(m.role_shape));
                    }
                    w.write_key("line"); w.write_int(m.line);
                    w.write_key("matched_tokens"); w.write_int(m.run);
                    w.write_key("query_tokens"); w.write_int(m.qlen);
                    if context_set {
                        w.write_key("span"); w.write_object() {
                            w.write_key("start_line"); w.write_int(m.span_start);
                            w.write_key("end_line"); w.write_int(m.span_end);
                        };
                        let cx0 = m.ctx_off as i64;
                        let cx1 = cx0 + (m.ctx_len as i64);
                        w.write_key("context"); w.write_object() {
                            if m.ctx_len > 0 {
                                w.write_key("start_line");
                                w.write_int(qout.ctx_line[cx0]);
                                w.write_key("end_line");
                                w.write_int(qout.ctx_line[cx1 - 1]);
                            } else {
                                w.write_key("start_line");
                                w.write_int(m.span_start);
                                w.write_key("end_line");
                                w.write_int(m.span_end);
                            }
                            w.write_key("lines"); w.write_array() {
                                for ci in cx0..cx1 {
                                    let co = qout.ctx_off[ci];
                                    let cl = qout.ctx_len[ci];
                                    w.write_object() {
                                        w.write_key("line");
                                        w.write_int(qout.ctx_line[ci]);
                                        w.write_key("text");
                                        w.write_string(qout.ctx_arena[co..co + cl]);
                                        w.write_key("matched");
                                        w.write_bool(qout.ctx_matched[ci] != 0);
                                    };
                                }
                            };
                        };
                    }
                    if cross_language {
                        var expl: u8[>..] = [];
                        expl.append("cross-language structural similarity, not semantic equivalence; role_shape=");
                        append_fixed4(expl, round4(m.role_shape));
                        expl.append(", token_shape=");
                        append_fixed4(expl, round4(m.token_shape));
                        expl.append(", exact=");
                        append_fixed4(expl, round4(m.exact));
                        if explain_flag {
                            expl.append("; ");
                            expl.append(kind_name(m.kind));
                            expl.append(" role-shape match; block ");
                            expl.append(block_kind_name(m.block_kind));
                            expl.append(" ");
                            append_dec(expl, m.block_start_line as i64);
                            expl.append("-");
                            append_dec(expl, m.block_end_line as i64);
                            expl.append("; drift ");
                            append_dec(expl, m.sum_rename as i64); expl.append(" rename, ");
                            append_dec(expl, m.sum_literal as i64); expl.append(" literal, ");
                            append_dec(expl, m.sum_insert as i64); expl.append(" insert, ");
                            append_dec(expl, m.sum_delete as i64); expl.append(" delete, ");
                            append_dec(expl, m.sum_gap as i64); expl.append(" gap, ");
                            append_dec(expl, m.sum_move as i64); expl.append(" move, ");
                            append_dec(expl, m.sum_unchanged as i64); expl.append(" unchanged");
                        }
                        w.write_key("explanation"); w.write_string(expl);
                    } else if explain_flag {
                        var expl: u8[>..] = [];
                        expl.append(kind_name(m.kind));
                        expl.append(" token-shape match; block ");
                        expl.append(block_kind_name(m.block_kind));
                        expl.append(" ");
                        append_dec(expl, m.block_start_line as i64);
                        expl.append("-");
                        append_dec(expl, m.block_end_line as i64);
                        expl.append("; drift ");
                        append_dec(expl, m.sum_rename as i64); expl.append(" rename, ");
                        append_dec(expl, m.sum_literal as i64); expl.append(" literal, ");
                        append_dec(expl, m.sum_insert as i64); expl.append(" insert, ");
                        append_dec(expl, m.sum_delete as i64); expl.append(" delete, ");
                        append_dec(expl, m.sum_gap as i64); expl.append(" gap, ");
                        append_dec(expl, m.sum_move as i64); expl.append(" move, ");
                        append_dec(expl, m.sum_unchanged as i64); expl.append(" unchanged");
                        w.write_key("explanation"); w.write_string(expl);
                    }
                    if explain_flag {
                        w.write_key("drift"); w.write_object() {
                            w.write_key("block"); w.write_object() {
                                w.write_key("kind"); w.write_string(block_kind_name(m.block_kind));
                                w.write_key("start_line"); w.write_int(m.block_start_line);
                                w.write_key("end_line"); w.write_int(m.block_end_line);
                            };
                            w.write_key("summary"); w.write_object() {
                                w.write_key("rename"); w.write_int(m.sum_rename);
                                w.write_key("literal"); w.write_int(m.sum_literal);
                                w.write_key("insert"); w.write_int(m.sum_insert);
                                w.write_key("delete"); w.write_int(m.sum_delete);
                                w.write_key("gap"); w.write_int(m.sum_gap);
                                w.write_key("move"); w.write_int(m.sum_move);
                                w.write_key("unchanged"); w.write_int(m.sum_unchanged);
                            };
                            w.write_key("changes"); w.write_array() {
                                let c0 = m.chg_off as i64;
                                let c1 = c0 + (m.chg_len as i64);
                                for ci in c0..c1 {
                                    let c = qout.chg[ci];
                                    w.write_object() {
                                        w.write_key("op"); w.write_string(drift_op_name(c.op));
                                        w.write_key("tokens"); w.write_int(c.tokens as i64);
                                        w.write_key("query");
                                        w.write_string(qout.chg_arena[c.qoff..c.qoff + c.qlen]);
                                        w.write_key("candidate");
                                        w.write_string(qout.chg_arena[c.coff..c.coff + c.clen]);
                                        w.write_key("query_line"); w.write_int(c.qline as i64);
                                        w.write_key("candidate_line"); w.write_int(c.cline as i64);
                                    };
                                }
                            };
                            w.write_key("truncated"); w.write_bool(m.drift_truncated);
                            if diff_flag {
                                w.write_key("diff"); w.write_array() {
                                    let c0 = m.chg_off as i64;
                                    let c1 = c0 + (m.chg_len as i64);
                                    for ci in c0..c1 {
                                        let c = qout.chg[ci];
                                        if c.qlen > 0 {
                                            w.write_object() {
                                                w.write_key("tag"); w.write_string("-");
                                                w.write_key("op"); w.write_string(drift_op_name(c.op));
                                                w.write_key("line"); w.write_int(c.qline as i64);
                                                w.write_key("text"); w.write_string(qout.chg_arena[c.qoff..c.qoff + c.qlen]);
                                            };
                                        }
                                        if c.clen > 0 {
                                            w.write_object() {
                                                w.write_key("tag"); w.write_string("+");
                                                w.write_key("op"); w.write_string(drift_op_name(c.op));
                                                w.write_key("line"); w.write_int(c.cline as i64);
                                                w.write_key("text"); w.write_string(qout.chg_arena[c.coff..c.coff + c.clen]);
                                            };
                                        }
                                    }
                                };
                            }
                        };
                    }
                };
            }
        };
        if receipt_flag {
            let q_skipped = if ld.n_files > cands.len {
                ld.n_files - cands.len
            } else {
                0
            };
            w.write_key("receipt"); w.write_object() {
                w.write_key("deterministic"); w.write_bool(true);
                w.write_key("ordering");
                w.write_string("score desc, exact desc, fid asc, line asc");
                w.write_key("index"); w.write_object() {
                    w.write_key("format"); w.write_string(INDEX_MAGIC);
                    w.write_key("version"); w.write_int(INDEX_VERSION);
                    w.write_key("snapshot"); w.write_string(idx_snap);
                    w.write_key("bytes"); w.write_int(index_bytes);
                    w.write_key("files"); w.write_int(ld.n_files);
                    w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
                };
                w.write_key("prefilter"); w.write_object() {
                    w.write_key("strategy"); w.write_string(q_strategy);
                    w.write_key("candidates"); w.write_int(cands.len);
                    w.write_key("verified"); w.write_int(verified);
                    w.write_key("skipped"); w.write_int(q_skipped);
                };
            };
        }
        w.write_key("stats"); w.write_object() {
            w.write_key("root"); w.write_string(root);
            w.write_key("mode"); w.write_string("structural");
            w.write_key("index"); w.write_string(status);
            w.write_key("index_bytes"); w.write_int(index_bytes);
            w.write_key("files"); w.write_int(ld.n_files);
            w.write_key("dirs"); w.write_int(ld.dir_mtime.len);
            w.write_key("reused_files"); w.write_int(st_reused);
            w.write_key("updated_files"); w.write_int(st_updated);
            w.write_key("added_files"); w.write_int(st_added);
            w.write_key("removed_files"); w.write_int(st_removed);
            w.write_key("renamed_files"); w.write_int(st_renamed);
            w.write_key("candidates"); w.write_int(cands.len);
            w.write_key("verified"); w.write_int(verified);
            w.write_key("total_matches"); w.write_int(qout.matches.len);
            w.write_key("returned"); w.write_int(min(top, qout.matches.len));
            w.write_key("elapsed_ms"); w.write_number(elapsed_ms);
        };
        if binary_arg.len > 0 {
            w.write_key("binary_lens");
            zg_write_binary_lens(w, bl_info, bl_ctx, bl_sl, bl_ll,
                                 max_functions, offset_arg,
                                 bounded_engine, top, bl_total);
        }
        if graph_on {
            w.write_key("graph");
            graph_write_summary(w, g, gspace, graph_ingested, graph_ok);
        }
    };
    out.push('\n');
    write_stdout(out);
}
