#!/usr/bin/env python3
"""Independent reference implementation of gprobe's query semantics.

Scans the tree directly (no index, no winnowing) and computes the longest
common contiguous normalized-token substring between the query and each file.
Used only by the test harness to cross-check the Goose tool's results.
"""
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
KW_CODE = {w: 300 + i for i, w in enumerate(KEYWORDS)}
MIN_QUERY_TOKENS, MIN_PARTIAL_TOKENS = 14, 14
MAX_FILE_BYTES, MAX_FILE_TOKENS = 1048576, 12000


def is_ws(b):
    return b in b" \t\n\r\x0b\x0c"


def is_start(b):
    return (97 <= b <= 122) or (65 <= b <= 90) or b in (95, 36)


def is_ident(b):
    return is_start(b) or 48 <= b <= 57


def tokenize(data):
    """Returns list of (normalized_code, raw_bytes) or None if over token cap."""
    n = len(data)
    i = 0
    toks = []
    while i < n:
        b = data[i]
        if is_ws(b):
            i += 1
            continue
        if b == 47 and i + 1 < n and data[i + 1] == 47:
            i += 2
            while i < n and data[i] != 10:
                i += 1
            continue
        if b == 47 and i + 1 < n and data[i + 1] == 42:
            i += 2
            while i + 1 < n and not (data[i] == 42 and data[i + 1] == 47):
                i += 1
            i = i + 2 if i + 1 < n else n
            continue
        if b == 35:
            while i < n and data[i] != 10:
                i += 1
            continue
        if len(toks) >= MAX_FILE_TOKENS:
            return None
        start = i
        if b in (34, 39, 96):
            q = b
            i += 1
            while i < n:
                c = data[i]
                if c == 92:
                    i += 2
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


def search(root, query_path, min_shape=0.65):
    qdata = open(query_path, "rb").read()
    qtoks = tokenize(qdata)
    qlen = len(qtoks)
    out = []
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
            ctoks = tokenize(data)
            if ctoks is None or len(ctoks) < MIN_QUERY_TOKENS:
                continue
            pos = find_full(qtoks, ctoks)
            if pos >= 0:
                run, qs, cs, full = qlen, 0, pos, True
            else:
                run, qs, cs = lcs_sub(qtoks, ctoks)
                full = False
                if run < MIN_PARTIAL_TOKENS:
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
