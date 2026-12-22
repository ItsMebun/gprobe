#!/usr/bin/env python3
"""Deterministic source-corpus generator for gprobe benchmarks.

Creates a tree of synthetic multi-language source files.  A target function
is planted as exact copies and renamed lookalikes; the rest of the corpus is
procedurally varied code so that a byte-level grep must actually scan it.
"""
import argparse
import os
import random
import shutil

EXTS = [".ts", ".py", ".go", ".rs", ".java", ".c"]

WORDS = [
    "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "theta", "kappa",
    "lambda", "sigma", "omega", "orbit", "pixel", "queue", "stack", "frame",
    "token", "cache", "batch", "chunk", "index", "range", "limit", "bound",
    "parse", "scan", "merge", "split", "route", "flush", "reset", "apply",
    "build", "check", "match", "probe", "trace", "spool", "drain", "yield",
    "retry", "lease", "epoch", "clock", "timer", "guard", "slice", "shape",
]
VERBS = ["compute", "resolve", "collect", "prepare", "validate", "dispatch",
         "normalize", "schedule", "summarize", "transform", "inspect",
         "allocate", "compact", "refresh", "reconcile", "enqueue"]
NOUNS = ["Window", "Result", "Record", "Packet", "Cursor", "Entry", "Policy",
         "Buffer", "Handle", "Signal", "Metric", "Route", "Batch", "State",
         "Ticket", "Lease", "Config", "Filter", "Stream", "Report"]

TARGET_EXACT = '''function computeBackoffWindow(attempts, baseDelay, maxDelay) {
  let wait = baseDelay;
  for (let i = 0; i < attempts; i++) {
    wait = Math.min(wait * 2, maxDelay);
    if (wait >= maxDelay) {
      break;
    }
  }
  return wait;
}
'''

TARGET_RENAMED = '''function calculateRetryWindow(retries, initialDelay, cap) {
  let pause = initialDelay;
  for (let i = 0; i < retries; i++) {
    pause = Math.min(pause * 2, cap);
    if (pause >= cap) {
      break;
    }
  }
  return pause;
}
'''


def ident(rng):
    return rng.choice(VERBS) + rng.choice(NOUNS) + str(rng.randrange(1, 90))


def gen_function(rng, i):
    name = ident(rng)
    a, b, c = ident(rng), ident(rng), ident(rng)
    kind = rng.randrange(4)
    if kind == 0:
        return f'''function {name}({a}, {b}) {{
  let {c} = {a} + {b};
  for (let i = 0; i < {rng.randrange(2, 20)}; i++) {{
    if ({c} > {rng.randrange(5, 80)}) {{
      {c} = {c} - {b};
    }} else {{
      {c} = {c} + {a};
    }}
  }}
  return {c};
}}
'''
    if kind == 1:
        return f'''def {name.lower()}({a}, {b}, {c}=None):
    result = []
    for item in range({rng.randrange(2, 30)}):
        if item % {rng.randrange(2, 7)} == 0 and {a} is not None:
            result.append((item, {b}, {c}))
        else:
            result.append((item, {a}))
    return result
'''
    if kind == 2:
        return f'''fn {name.lower()}({a}: i64, {b}: i64) -> i64 {{
    let mut {c} = {a};
    while {c} < {b} {{
        {c} += {rng.randrange(1, 9)};
        if {c} % {rng.randrange(3, 11)} == 0 {{
            {c} += 1;
        }}
    }}
    {c}
}}
'''
    return f'''static int {name.lower()}(int {a}, int {b}) {{
    int {c} = 0;
    for (int i = 0; i < {a}; i++) {{
        if ((i + {b}) % {rng.randrange(2, 9)} == 0) {{
            {c} += i;
        }} else {{
            {c} -= {b};
        }}
    }}
    return {c};
}}
'''


def make_file(rng, idx, planted):
    parts = []
    nfun = rng.randrange(2, 5)
    for _ in range(nfun):
        parts.append(gen_function(rng, _))
    if planted == "exact":
        parts.append(TARGET_EXACT)
    elif planted == "renamed":
        parts.append(TARGET_RENAMED)
    if rng.random() < 0.25:
        parts.append(f"// module note {rng.randrange(100000)}: " + " ".join(rng.sample(WORDS, 8)) + "\n")
    return "\n".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--files", type=int, default=30000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--exact", type=int, default=8)
    ap.add_argument("--renamed", type=int, default=17)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    out = os.path.abspath(args.out)
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    dirs = max(1, args.files // 100)
    planted = ["exact"] * args.exact + ["renamed"] * args.renamed
    # choose distinct positions spread through the corpus
    positions = set()
    while len(positions) < len(planted):
        positions.add(rng.randrange(args.files))
    plant_at = dict(zip(sorted(positions), planted))

    count = 0
    for d in range(dirs):
        dd = os.path.join(out, f"pkg{d:03d}", f"mod{d % 17:02d}")
        os.makedirs(dd, exist_ok=True)
        for f in range(100):
            if count >= args.files:
                break
            ext = EXTS[count % len(EXTS)]
            path = os.path.join(dd, f"unit{count:05d}{ext}")
            text = make_file(rng, count, plant_at.get(count))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            count += 1
    q = os.path.join(os.path.dirname(os.path.abspath(__file__)), "query.ts")
    with open(q, "w", encoding="utf-8") as fh:
        fh.write(TARGET_EXACT)
    qr = os.path.join(os.path.dirname(os.path.abspath(__file__)), "query_renamed.ts")
    with open(qr, "w", encoding="utf-8") as fh:
        fh.write(TARGET_RENAMED)
    print(f"wrote {count} files under {out}; planted {args.exact} exact + {args.renamed} renamed")
    print(f"query: {q}")


if __name__ == "__main__":
    main()
