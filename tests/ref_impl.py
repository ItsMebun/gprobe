#!/usr/bin/env python3
"""Independent reference implementation of gprobe's query semantics.

Scans the tree directly (no index, no winnowing) and computes the longest
common contiguous normalized-token substring between the query and each file.
Also mirrors the language-aware heuristic lexer (extension/shebang detection,
C-style vs # comments, Python triple strings, Go raw backtick strings) and
implements the deterministic lexical-semantic mode (canonical-term cosine
similarity with camelCase/snake_case splitting and a small static synonym table).
"""
import math
import os

KEYWORDS = sorted({
    "function", "return", "const", "let", "var", "for", "while", "if", "else",
    "def", "in", "range", "is", "not", "None", "True", "False", "import",
    "from", "as", "class", "fn", "mut", "loop", "break", "continue", "match",
    "struct", "enum", "impl", "use", "pub", "static", "int", "char", "void",
    "auto", "switch", "case", "default", "typedef", "unsigned", "signed",
    "long", "short", "double", "float", "bool", "new", "delete", "try",
    "catch", "throw", "nil", "null", "true", "false", "this", "self", "async",
    "await", "yield", "export", "type", "interface", "extends", "public",
    "private", "protected", "package", "func", "go", "defer", "chan", "map",
    "select", "sizeof", "do", "elif", "pass", "with", "lambda", "and", "or",
})
KW_CODE = {w: 100 + i for i, w in enumerate(KEYWORDS)}
MIN_QUERY_TOKENS, MIN_FILE_TOKENS, MIN_PARTIAL_TOKENS = 4, 4, 14
MAX_FILE_BYTES, MAX_FILE_TOKENS = 1048576, 12000
MIN_SCORE = 0.15
SEM_KEYWORD_WEIGHT, SEM_ID_WEIGHT = 0.15, 1.0

LANG_UNKNOWN = 0
LANG_PYTHON = 1
LANG_C = 2
LANG_CPP = 3
LANG_JAVA = 4
LANG_TS = 5
LANG_JS = 6
LANG_RUST = 7
LANG_GO = 8
LANG_SHELL = 9
LANG_YAML = 10
LANG_TOML = 11
LANG_RUBY = 12

EXT_LANG = {
    "py": LANG_PYTHON, "pyw": LANG_PYTHON, "pyi": LANG_PYTHON,
    "c": LANG_C, "h": LANG_C,
    "cc": LANG_CPP, "cpp": LANG_CPP, "cxx": LANG_CPP,
    "hpp": LANG_CPP, "hh": LANG_CPP, "hxx": LANG_CPP,
    "java": LANG_JAVA,
    "ts": LANG_TS, "tsx": LANG_TS, "mts": LANG_TS, "cts": LANG_TS,
    "js": LANG_JS, "jsx": LANG_JS, "mjs": LANG_JS, "cjs": LANG_JS,
    "rs": LANG_RUST, "go": LANG_GO,
    "sh": LANG_SHELL, "bash": LANG_SHELL, "zsh": LANG_SHELL,
    "ksh": LANG_SHELL, "fish": LANG_SHELL,
    "yaml": LANG_YAML, "yml": LANG_YAML,
    "toml": LANG_TOML,
    "rb": LANG_RUBY, "rake": LANG_RUBY, "gemspec": LANG_RUBY,
}

SYNONYM_GROUPS = {
    "compute": ["compute", "computes", "computed", "computing", "calculate",
                "calculates", "calculated", "calculating", "calc", "evaluate", "eval"],
    "retry": ["retry", "retries", "retried", "retrying", "attempt", "attempts",
              "attempted", "tries"],
    "backoff": ["backoff", "delay", "delays", "delayed", "wait", "waits",
                "waiting", "sleep", "sleeps", "pause", "pauses", "timeout", "timeouts"],
    "window": ["window", "windows", "interval", "intervals", "span", "period", "duration"],
    "get": ["get", "gets", "getting", "fetch", "fetches", "load", "loads", "read",
            "reads", "retrieve", "retrieves"],
    "set": ["set", "sets", "setting", "put", "puts", "store", "stores", "write",
            "writes", "assign", "assigns"],
    "create": ["create", "creates", "created", "make", "makes", "build", "builds",
               "construct", "init", "initialize"],
    "delete": ["delete", "deletes", "deleted", "remove", "removes", "removed",
               "erase", "destroy", "drop"],
    "size": ["size", "sizes", "length", "lengths", "len", "count", "counts", "capacity"],
    "error": ["error", "errors", "err", "failure", "failures", "fault",
              "exception", "exceptions"],
    "check": ["check", "checks", "validate", "validates", "validation", "verify",
              "verifies", "test", "tests"],
    "find": ["find", "finds", "search", "searches", "lookup", "locate"],
    "result": ["result", "results", "output", "outputs"],
    "input": ["input", "inputs", "arg", "args", "argument", "arguments",
              "param", "params", "parameter", "parameters"],
    "list": ["list", "lists", "array", "arrays", "item", "items", "vector",
             "collection"],
    "start": ["start", "starts", "begin", "begins", "open", "opens"],
    "end": ["end", "ends", "finish", "finishes", "stop", "stops", "close", "closes"],
}
SYNONYMS = {w: canon for canon, words in SYNONYM_GROUPS.items() for w in words}


def detect_language(path):
    base = os.path.basename(path)
    dot = base.rfind(".")
    if dot < 0 or dot + 1 >= len(base):
        return LANG_UNKNOWN
    return EXT_LANG.get(base[dot + 1:].lower(), LANG_UNKNOWN)


def detect_shebang_language(data):
    if len(data) < 3 or data[0:2] != b"#!":
        return LANG_UNKNOWN
    end = 2
    while end < len(data) and data[end] != 10 and end < 256:
        end += 1
    tokens = data[2:end].split()
    if not tokens:
        return LANG_UNKNOWN
    name = tokens[0].rsplit(b"/", 1)[-1]
    if name.lower() == b"env":
        found = None
        for tok in tokens[1:]:
            if tok.startswith(b"-"):
                continue
            found = tok
            break
        if found is None:
            return LANG_UNKNOWN
        name = found.rsplit(b"/", 1)[-1]
    if name[:1] in (b'"', b"'"):
        name = name[1:]
    low = name.lower()
    if low.startswith(b"python") or low.startswith(b"pypy"):
        return LANG_PYTHON
    if low in (b"sh", b"bash", b"zsh", b"dash", b"ksh", b"ash", b"fish"):
        return LANG_SHELL
    if low.startswith(b"ruby"):
        return LANG_RUBY
    if low in (b"node", b"nodejs", b"deno", b"bun"):
        return LANG_JS
    return LANG_UNKNOWN


def shell_hash_comment(data, i):
    if i <= 0:
        return True
    p = data[i - 1]
    return is_ws(p) or p in b";|&()<>"


def comment_style(lang):
    if lang in (LANG_PYTHON, LANG_SHELL, LANG_YAML, LANG_TOML, LANG_RUBY):
        return 2
    if LANG_C <= lang <= LANG_GO:
        return 1
    return 0


def is_ws(b):
    return b in b" \t\n\r\x0b\x0c"


def is_start(b):
    return (97 <= b <= 122) or (65 <= b <= 90) or b in (95, 36)


def is_ident(b):
    return is_start(b) or 48 <= b <= 57


def is_ascii_alpha(b):
    return (65 <= b <= 90) or (97 <= b <= 122)


def tokenize(data, lang=LANG_UNKNOWN):
    """Returns list of (normalized_code, raw_bytes) or None if over token cap."""
    n = len(data)
    style = comment_style(lang)
    slash_comments = style in (0, 1)
    hash_comments = style in (0, 2)
    python = lang == LANG_PYTHON
    go = lang == LANG_GO
    shell = lang == LANG_SHELL
    i = 0
    toks = []
    while i < n:
        b = data[i]
        if is_ws(b):
            i += 1
            continue
        if slash_comments and b == 47 and i + 1 < n and data[i + 1] == 47:
            i += 2
            while i < n and data[i] != 10:
                i += 1
            continue
        if slash_comments and b == 47 and i + 1 < n and data[i + 1] == 42:
            i += 2
            while i + 1 < n and not (data[i] == 42 and data[i + 1] == 47):
                i += 1
            i = i + 2 if i + 1 < n else n
            continue
        if hash_comments and b == 35 and (not shell or shell_hash_comment(data, i)):
            while i < n and data[i] != 10:
                i += 1
            continue
        if len(toks) >= MAX_FILE_TOKENS:
            return None
        start = i
        if (python and b in (34, 39) and i + 2 < n and
                data[i + 1] == b and data[i + 2] == b):
            q = b
            i += 3
            closed = False
            while i + 2 < n:
                c = data[i]
                if c == 92:
                    i = i + 2 if i + 1 < n else n
                    continue
                if c == q and data[i + 1] == q and data[i + 2] == q:
                    i += 3
                    closed = True
                    break
                i += 1
            if not closed:
                i = n
            code = 3
        elif b in (34, 39, 96):
            q = b
            i += 1
            if go and q == 96:
                while i < n and data[i] != 96:
                    i += 1
                if i < n:
                    i += 1
            elif shell and q == 39:
                while i < n and data[i] != 39:
                    i += 1
                if i < n:
                    i += 1
            else:
                while i < n:
                    c = data[i]
                    if c == 92:
                        i = i + 2 if i + 1 < n else n
                        continue
                    i += 1
                    if c == q:
                        break
            code = 3
        elif 48 <= b <= 57:
            i += 1
            while i < n and (is_ident(data[i]) or data[i] == 46):
                i += 1
            code = 2
        elif is_start(b):
            i += 1
            while i < n and is_ident(data[i]):
                i += 1
            word = data[start:i].decode("ascii", "ignore")
            code = KW_CODE.get(word, 1)
        else:
            i += 1
            code = 512 + b
        toks.append((code, data[start:i]))
    return toks


def binary_like(data):
    return b"\x00" in data[:8192]


def partial_floor(qlen):
    if qlen >= MIN_PARTIAL_TOKENS:
        return MIN_PARTIAL_TOKENS
    return (qlen * 65 + 99) // 100


def lcs_sub(a, b):
    """Longest common contiguous normalized-token run; returns (len, a_start, b_start)."""
    m, n = len(a), len(b)
    prev = [0] * (n + 1)
    best = bi = bj = 0
    for i in range(1, m + 1):
        cur = [0] * (n + 1)
        ai = a[i - 1][0]
        for j in range(1, n + 1):
            if ai == b[j - 1][0]:
                v = prev[j - 1] + 1
                cur[j] = v
                if v > best:
                    best, bi, bj = v, i - v, j - v
        prev = cur
    return best, bi, bj


def find_full(q, c):
    qn = [t[0] for t in q]
    cn = [t[0] for t in c]
    m = len(qn)
    if m > len(cn):
        return -1
    for s in range(0, len(cn) - m + 1):
        if cn[s:s + m] == qn:
            return s
    return -1


def iter_indexable_files(root):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if not d.startswith(".") and not os.path.islink(os.path.join(dirpath, d))
        )
        for fn in sorted(filenames):
            if fn.startswith("."):
                continue
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            if not data or len(data) > MAX_FILE_BYTES or binary_like(data):
                continue
            lang = detect_language(p)
            if lang == LANG_UNKNOWN:
                lang = detect_shebang_language(data)
            yield p, data, lang


def search(root, query_path, min_shape=0.65):
    qdata = open(query_path, "rb").read()
    qlang = detect_language(query_path)
    if qlang == LANG_UNKNOWN:
        qlang = detect_shebang_language(qdata)
    qtoks = tokenize(qdata, qlang)
    if qtoks is None or len(qtoks) < MIN_QUERY_TOKENS:
        return []
    qlen = len(qtoks)
    pfloor = partial_floor(qlen)
    out = []
    for p, data, lang in iter_indexable_files(root):
        ctoks = tokenize(data, lang)
        if ctoks is None or len(ctoks) < MIN_FILE_TOKENS:
            continue
        pos = find_full(qtoks, ctoks)
        if pos >= 0:
            run, qs, cs, full = qlen, 0, pos, True
        else:
            run, qs, cs = lcs_sub(qtoks, ctoks)
            full = False
            if run < pfloor:
                continue
        shape = run / qlen
        if shape < min_shape:
            continue
        agree = sum(
            1 for t in range(run)
            if qtoks[qs + t][1] == ctoks[cs + t][1]
        )
        exact = agree / run
        kind = ("exact" if exact == 1.0 else "renamed") if full else "partial"
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        out.append({
            "path": rel, "kind": kind, "shape": shape, "exact": exact,
            "score": 0.70 * shape + 0.30 * exact, "run": run,
        })
    out.sort(key=lambda m: (-m["score"], -m["exact"], m["path"]))
    return out


# --- deterministic lexical-semantic reference -------------------------------

def extract_terms(data, toks):
    """Mirror Goose extract_terms: camel/snake word split + synonym folding."""
    weights = {}
    for code, raw in toks:
        if code == 1:
            wgt = SEM_ID_WEIGHT
        elif 100 <= code <= 183:
            wgt = SEM_KEYWORD_WEIGHT
        else:
            continue
        wb = bytearray()
        for idx, b in enumerate(raw):
            if not is_ascii_alpha(b):
                if wb:
                    _add_word(wb, weights, wgt)
                    wb.clear()
                continue
            if wb and 65 <= b <= 90:
                prev = raw[idx - 1]
                prev_lower = (97 <= prev <= 122) or (48 <= prev <= 57)
                prev_upper = 65 <= prev <= 90
                next_lower = idx + 1 < len(raw) and 97 <= raw[idx + 1] <= 122
                if prev_lower or (prev_upper and next_lower):
                    _add_word(wb, weights, wgt)
                    wb.clear()
            if len(wb) >= 64:
                _add_word(wb, weights, wgt)
                wb.clear()
            wb.append(b + 32 if 65 <= b <= 90 else b)
        if wb:
            _add_word(wb, weights, wgt)
    return weights


def _add_word(wb, weights, wgt):
    if len(wb) < 2 or len(wb) > 64:
        return
    word = bytes(wb).decode("ascii")
    canon = SYNONYMS.get(word, word)
    weights[canon] = weights.get(canon, 0.0) + wgt


def semantic_search(root, query_path, min_score=MIN_SCORE):
    qdata = open(query_path, "rb").read()
    qlang = detect_language(query_path)
    if qlang == LANG_UNKNOWN:
        qlang = detect_shebang_language(qdata)
    qtoks = tokenize(qdata, qlang)
    if qtoks is None or len(qtoks) < MIN_QUERY_TOKENS:
        return []
    qw = extract_terms(qdata, qtoks)
    qnorm = math.sqrt(sum(w * w for w in qw.values()))
    if qnorm <= 0.0:
        return []
    qtotal = sum(qw.values())
    out = []
    for p, data, lang in iter_indexable_files(root):
        ctoks = tokenize(data, lang)
        if ctoks is None or len(ctoks) < MIN_FILE_TOKENS:
            continue
        dw = extract_terms(data, ctoks)
        if not dw:
            continue
        dnorm = math.sqrt(sum(w * w for w in dw.values()))
        if dnorm <= 0.0:
            continue
        shared = sorted(t for t in qw if t in dw)
        if not shared:
            continue
        dot = sum(qw[t] * dw[t] for t in shared)
        score = dot / (qnorm * dnorm)
        if score > 0.999999999:
            score = 1.0
        if score < min_score:
            continue
        coverage = sum(qw[t] for t in shared) / qtotal
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        out.append({
            "path": rel, "score": score, "dot": dot,
            "query_coverage": coverage, "shared_terms": shared,
            "doc_terms": len(dw),
        })
    out.sort(key=lambda m: (-m["score"], -m["dot"], m["path"]))
    return out


# --- relational token-shape pattern reference --------------------------------

def compile_pattern(data, lang=LANG_UNKNOWN):
    """Mirror gprobe compile_pattern; returns plan dict or string error."""
    toks = tokenize(data, lang)
    if toks is None:
        return "too_large"
    elems = []
    var_names = []
    i = 0
    while i < len(toks):
        code, raw = toks[i]
        if (raw == b"." and i + 2 < len(toks) and
                toks[i + 1][1] == b"." and toks[i + 2][1] == b"."):
            elems.append({"kind": "wild"})
            i += 3
            continue
        if len(raw) > 1 and raw[:1] == b"$":
            if raw == b"$_":
                elems.append({"kind": "any"})
                i += 1
                continue
            name = raw[1:]
            if name not in var_names:
                if len(var_names) >= 64:
                    return "too_many_vars"
                var_names.append(name)
            elems.append({"kind": "bind", "var": var_names.index(name)})
            i += 1
            continue
        elems.append({"kind": "lit", "code": code, "raw": raw})
        i += 1
    seg_off, seg_len = [], []
    i = 0
    while i < len(elems) and elems[i]["kind"] == "wild":
        i += 1
    saw_wild = False
    wildcards = 0
    while i < len(elems):
        if elems[i]["kind"] == "wild":
            saw_wild = True
            i += 1
            continue
        if saw_wild:
            if seg_off:
                wildcards += 1
            saw_wild = False
        start = i
        while i < len(elems) and elems[i]["kind"] != "wild":
            i += 1
        seg_off.append(start)
        seg_len.append(i - start)
    if not seg_off:
        return "empty"
    if wildcards > 32:
        return "too_many_wildcards"
    return {
        "elems": elems, "seg_off": seg_off, "seg_len": seg_len,
        "var_names": var_names, "nonwild": sum(seg_len), "wildcards": wildcards,
    }


def _depth_delta(code):
    if code in (512 + 40, 512 + 91, 512 + 123):
        return 1
    if code in (512 + 41, 512 + 93, 512 + 125):
        return -1
    return 0


def _pat_elem_match(e, ctoks, ci, bindings, new_ids):
    code, raw = ctoks[ci]
    if e["kind"] == "any":
        return True
    if e["kind"] == "bind":
        if code != 1:
            return False
        vid = e["var"]
        if vid in bindings:
            return bindings[vid] == raw
        bindings[vid] = raw
        new_ids.append(vid)
        return True
    if e["code"] == 1:
        return code == 1 and raw == e["raw"]
    return code == e["code"]


def _pat_segment_match(plan, seg_i, start, ctoks, bindings, new_ids):
    eo, el = plan["seg_off"][seg_i], plan["seg_len"][seg_i]
    if start < 0 or start + el > len(ctoks):
        return False
    for k in range(el):
        if not _pat_elem_match(plan["elems"][eo + k], ctoks, start + k,
                               bindings, new_ids):
            for vid in new_ids:
                bindings.pop(vid, None)
            return False
    return True


def pattern_search(root, query_path):
    qdata = open(query_path, "rb").read()
    qlang = detect_language(query_path)
    if qlang == LANG_UNKNOWN:
        qlang = detect_shebang_language(qdata)
    plan = compile_pattern(qdata, qlang)
    if isinstance(plan, str):
        return None
    nseg = len(plan["seg_off"])
    suffix_min = [0] * nseg
    acc = 0
    for si in range(nseg - 1, -1, -1):
        acc += plan["seg_len"][si]
        suffix_min[si] = acc

    def find_from(seg_i, frm, ctoks, pref, bindings):
        seg_len = plan["seg_len"][seg_i]
        max_start = len(ctoks) - suffix_min[seg_i]
        if max_start < frm:
            return None
        base = pref[frm]
        for start in range(frm, max_start + 1):
            if seg_i > 0 and pref[start] < base:
                break
            new_ids = []
            if _pat_segment_match(plan, seg_i, start, ctoks, bindings, new_ids):
                nxt = start + seg_len
                if seg_i + 1 >= nseg:
                    return (start, nxt)
                got = find_from(seg_i + 1, nxt, ctoks, pref, bindings)
                if got is not None:
                    return (start, got[1]) if seg_i == 0 else got
                for vid in new_ids:
                    bindings.pop(vid, None)
        return None

    out = []
    for p, data, lang in iter_indexable_files(root):
        ctoks = tokenize(data, lang)
        if ctoks is None or len(ctoks) < MIN_FILE_TOKENS:
            continue
        if len(ctoks) < plan["nonwild"]:
            continue
        pref = [0]
        for code, _ in ctoks:
            pref.append(pref[-1] + _depth_delta(code))
        bindings = {}
        got = find_from(0, 0, ctoks, pref, bindings)
        if got is None:
            continue
        start, end = got
        span = end - start
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        out.append({
            "path": rel,
            "run": span,
            "score": plan["nonwild"] / span,
            "captures": {plan["var_names"][vid].decode("ascii", "ignore"):
                         raw.decode("ascii", "ignore")
                         for vid, raw in bindings.items()},
        })
    out.sort(key=lambda m: (-m["score"], m["run"], m["path"]))
    return out
