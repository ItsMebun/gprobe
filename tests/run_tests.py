#!/usr/bin/env python3
"""Correctness test suite for gprobe (14 cases).

Each case builds a small fixture, runs the compiled Goose binary, and compares
the JSON result with tests/ref_impl.py (an independent Python implementation)
or with explicit expectations for traversal edge cases. The permission-denied
case requires `setpriv` and a readable copy of the binary.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GPROBE = os.environ.get("GPROBE", os.path.join(os.path.dirname(HERE), "gprobe"))
sys.path.insert(0, HERE)
import ref_impl as ref  # noqa: E402

TARGET = '''function computeBackoffWindow(attempts, baseDelay, maxDelay) {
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

RENAMED = '''function calculateRetryWindow(retries, initialDelay, cap) {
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

LITERAL_CHANGED = '''function computeBackoffWindow(tries, seed, ceiling) {
  let sleepTime = seed;
  for (let k = 0; k < tries; k++) {
    sleepTime = Math.max(sleepTime * 3, ceiling);
    if (sleepTime >= ceiling) {
      break;
    }
  }
  return sleepTime;
}
'''

PARTIAL = '''function computeBackoffWindow(attempts, baseDelay, maxDelay) {
  let wait = baseDelay;
  for (let i = 0; i < attempts; i++) {
    wait = Math.min(wait * 2, maxDelay);
  }
  return wait;
}
'''

NOISE = '''function unrelatedThing(alpha, beta) {
  let total = alpha + beta;
  for (let j = 0; j < 10; j++) { total += j; }
  return total;
}
'''


def write(path, content, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if mode == "wb":
        with open(path, "wb") as f:
            f.write(content)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)


class Env:
    def __init__(self):
        self.base = tempfile.mkdtemp(prefix="gprobe-test-")
        os.chmod(self.base, 0o755)
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.query = os.path.join(self.base, "query.ts")
        write(self.query, TARGET)
        self.cache = os.path.join(self.base, "index.gpb")

    def run(self, args, expect_ok=True, as_nobody=False, binary=GPROBE):
        env = dict(os.environ)
        env.pop("GPROBE_CACHE_DIR", None)
        cmd = [binary] + args
        if as_nobody:
            cmd = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"] + cmd
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        try:
            doc = json.loads(p.stdout)
        except Exception:
            raise AssertionError(
                f"non-JSON stdout (rc={p.returncode}): {p.stdout!r} stderr={p.stderr!r}")
        if expect_ok:
            assert p.returncode == 0, f"rc={p.returncode} doc={doc} stderr={p.stderr}"
            assert doc.get("ok") is True, doc
        return doc, p.returncode

    def query_run(self, query_path=None, extra=None, refresh=False, as_nobody=False,
                  binary=GPROBE):
        args = ["query", self.root, "--query", query_path or self.query,
                "--cache", self.cache, "--top", "100"]
        if refresh:
            args.append("--refresh")
        if extra:
            args += extra
        return self.run(args, as_nobody=as_nobody, binary=binary)

    def compare_ref(self, doc, query_path=None, min_shape=0.65):
        expected = ref.search(self.root, query_path or self.query, min_shape)
        got = doc["matches"]
        exp_by_path = {m["path"]: m for m in expected}
        got_by_path = {m["path"]: m for m in got}
        assert set(got_by_path) == set(exp_by_path), (
            f"path mismatch\n got={sorted(got_by_path)}\n exp={sorted(exp_by_path)}")
        for path, e in exp_by_path.items():
            g = got_by_path[path]
            assert g["kind"] == e["kind"], f"{path}: kind {g['kind']} != {e['kind']}"
            assert g["matched_tokens"] == e["run"], f"{path}: run mismatch"
            for field in ("shape", "exact", "score"):
                assert abs(g[field] - e[field]) < 2e-3, (
                    f"{path}: {field} {g[field]} != {e[field]}")
        return expected


def make_base(env):
    write(os.path.join(env.root, "src/exact.ts"), "// lead\n" + TARGET + NOISE)
    write(os.path.join(env.root, "src/renamed.ts"), RENAMED + NOISE)
    write(os.path.join(env.root, "src/literal.ts"), LITERAL_CHANGED)
    write(os.path.join(env.root, "src/partial.ts"), PARTIAL + NOISE)
    write(os.path.join(env.root, "src/noise.txt"), NOISE * 2)
    # whitespace/comment-only variant
    reflow = TARGET.replace("  let wait", "    // reformatted\n\tlet wait").replace(
        "\n  ", "\n\t")
    write(os.path.join(env.root, "src/reflow.ts"), reflow)


def test_empty_dir():
    env = Env()
    doc, _ = env.query_run()
    assert doc["matches"] == []
    assert doc["stats"]["files"] == 0
    assert doc["stats"]["index"] == "rebuilt"
    return "0 files, empty matches"


def test_no_match():
    env = Env()
    write(os.path.join(env.root, "a/util.ts"), NOISE)
    write(os.path.join(env.root, "b/util.ts"), NOISE.replace("alpha", "gamma"))
    doc, _ = env.query_run()
    assert doc["matches"] == []
    assert doc["stats"]["total_matches"] == 0
    return "0 matches (candidates rejected by shape verification)"


def test_exact_renamed_literal_ranking():
    env = Env()
    make_base(env)
    doc, _ = env.query_run()
    exp = env.compare_ref(doc)
    by_path = {m["path"]: m for m in doc["matches"]}
    exact = by_path["src/exact.ts"]
    assert exact["kind"] == "exact" and exact["exact"] == 1.0 and exact["line"] == 2
    assert by_path["src/reflow.ts"]["kind"] == "exact"
    assert by_path["src/renamed.ts"]["kind"] == "renamed"
    assert by_path["src/renamed.ts"]["shape"] == 1.0 and by_path["src/renamed.ts"]["exact"] < 1.0
    assert by_path["src/literal.ts"]["kind"] == "renamed"
    assert doc["matches"][0]["kind"] == "exact"
    assert len(doc["matches"]) == len(exp) == 5
    return f"{len(doc['matches'])} matches, exact first, reference agrees"


def test_partial_and_thresholds():
    env = Env()
    write(os.path.join(env.root, "partial.ts"), PARTIAL)
    write(os.path.join(env.root, "exact.ts"), TARGET)
    doc, _ = env.query_run()
    env.compare_ref(doc)
    kinds = {m["path"]: m["kind"] for m in doc["matches"]}
    assert kinds["partial.ts"] == "partial" and kinds["exact.ts"] == "exact"
    strict, _ = env.query_run(extra=["--min-shape", "0.95"])
    assert [m["path"] for m in strict["matches"]] == ["exact.ts"]
    one, _ = env.query_run(extra=["--top", "1"])
    assert len(one["matches"]) == 1 and one["stats"]["total_matches"] == 2
    return "partial found; min-shape and top enforced"


def test_unicode_paths():
    env = Env()
    p = os.path.join(env.root, "src/日本語/Ελληνικά/😀", "λ_テスト.py")
    write(p, RENAMED)
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert doc["matches"][0]["path"] == "src/日本語/Ελληνικά/😀/λ_テスト.py"
    return "unicode path round-tripped through JSON"


def test_binary_and_query_binary():
    env = Env()
    blob = b"\x00\x01\x02\n" + TARGET.encode() + b"\x00\xff"
    write(os.path.join(env.root, "blob.bin"), blob, mode="wb")
    write(os.path.join(env.root, "text.ts"), TARGET)
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert [m["path"] for m in doc["matches"]] == ["text.ts"]
    badq = os.path.join(env.base, "badq.ts")
    write(badq, b"\x00" + TARGET.encode(), mode="wb")
    errdoc, rc = env.run(["query", env.root, "--query", badq, "--cache", env.cache],
                         expect_ok=False)
    assert rc == 2 and errdoc["ok"] is False and errdoc["error"]["code"] == "query_binary"
    return "binary file skipped; binary query rejected"


def test_symlinks():
    env = Env()
    external = os.path.join(env.base, "outside")
    write(os.path.join(env.root, "real/ok.ts"), TARGET)
    write(os.path.join(external, "ext.ts"), RENAMED)
    os.symlink(os.path.join(env.root, "real/ok.ts"), os.path.join(env.root, "link_file.ts"))
    os.symlink(external, os.path.join(env.root, "link_dir"))
    os.symlink(os.path.join(env.root, "missing"), os.path.join(env.root, "broken.ts"))
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert [m["path"] for m in doc["matches"]] == ["real/ok.ts"]
    return "symlinked file, symlinked dir, broken link all skipped"


def test_permission_denied():
    env = Env()
    write(os.path.join(env.root, "open/a.ts"), TARGET)
    write(os.path.join(env.root, "secret/b.ts"), TARGET)
    write(os.path.join(env.base, "q.ts"), TARGET)
    os.chmod(env.base, 0o755)
    for dirpath, dirs, files in os.walk(env.root):
        os.chmod(dirpath, 0o755)
        for f in files:
            os.chmod(os.path.join(dirpath, f), 0o644)
    os.chmod(env.root, 0o755)
    os.chmod(os.path.join(env.root, "secret"), 0o000)
    bindir = os.path.join(env.base, "bin")
    os.makedirs(bindir)
    os.chmod(bindir, 0o755)
    binpath = os.path.join(bindir, "gprobe")
    shutil.copy2(GPROBE, binpath)
    os.chmod(binpath, 0o755)
    cachedir = os.path.join(env.base, "cache")
    os.makedirs(cachedir)
    os.chmod(cachedir, 0o777)
    env.cache = os.path.join(cachedir, "idx.gpb")
    env.query = os.path.join(env.base, "q.ts")
    doc, _ = env.query_run(as_nobody=True, binary=binpath)
    paths = [m["path"] for m in doc["matches"]]
    assert paths == ["open/a.ts"], paths
    return "unreadable dir skipped as uid nobody; readable clone found"


def test_short_query_and_errors():
    env = Env()
    write(os.path.join(env.root, "a.ts"), TARGET)
    q = os.path.join(env.base, "short.ts")
    write(q, "return wait;\n")
    doc, rc = env.run(["query", env.root, "--query", q, "--cache", env.cache],
                      expect_ok=False)
    assert rc == 2 and doc["error"]["code"] == "query_too_short"
    doc2, rc2 = env.run(["query", env.root, "--query", os.path.join(env.base, "nope.ts"),
                         "--cache", env.cache], expect_ok=False)
    assert rc2 == 2 and doc2["error"]["code"] == "query_read_failed"
    doc3, rc3 = env.run(["query", env.root, "--cache", env.cache], expect_ok=False)
    assert rc3 == 2 and doc3["error"]["code"] == "usage"
    return "structured errors for short/missing/usage"


def test_stale_and_refresh():
    env = Env()
    # tiny file is not indexed (below the 14-token floor)
    write(os.path.join(env.root, "orig.ts"), "let x = 1;\n")
    doc0, _ = env.query_run()
    assert doc0["matches"] == [] and doc0["stats"]["index"] == "rebuilt"
    # add a new file -> directory mtime changes -> validated query rebuilds
    write(os.path.join(env.root, "new/file.ts"), TARGET)
    doc1, _ = env.query_run()
    assert [m["path"] for m in doc1["matches"]] == ["new/file.ts"]
    assert doc1["stats"]["index"] == "rebuilt"
    # in-place edit preserves directory mtime; snapshot index stays stale
    write(os.path.join(env.root, "orig.ts"), NOISE + "\n" + TARGET)
    doc2, _ = env.query_run()
    assert doc2["stats"]["index"] == "loaded"
    assert [m["path"] for m in doc2["matches"]] == ["new/file.ts"]
    doc3, _ = env.query_run(refresh=True)
    assert {m["path"] for m in doc3["matches"]} == {"new/file.ts", "orig.ts"}
    assert doc3["stats"]["index"] == "rebuilt"
    # --trust skips even directory validation
    write(os.path.join(env.root, "third.ts"), RENAMED)
    doc4, _ = env.query_run(extra=["--trust"])
    assert doc4["stats"]["index"] == "loaded"
    assert {m["path"] for m in doc4["matches"]} == {"new/file.ts", "orig.ts"}
    return "dir-change rebuild, refresh for in-place edits, trust snapshot"


def test_duplicate_occurrence_and_line():
    env = Env()
    prefix = "// first\n\n"
    between = "\n" + (NOISE + "\n") * 3
    content = prefix + TARGET + between + RENAMED
    write(os.path.join(env.root, "dup.ts"), content)
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert len(doc["matches"]) == 1
    assert doc["matches"][0]["kind"] == "exact"
    assert doc["matches"][0]["line"] == 3
    return "one result per file, first occurrence line"


def test_hidden_empty_newline_and_corrupt_cache():
    env = Env()
    write(os.path.join(env.root, ".hidden.ts"), TARGET)
    write(os.path.join(env.root, ".git/config.ts"), TARGET)
    write(os.path.join(env.root, "empty.ts"), "")
    write(os.path.join(env.root, "blank.ts"), "   \n\t\n")
    write(os.path.join(env.root, "weird/new\nline.ts"), TARGET)
    # corrupt cache first
    os.makedirs(os.path.dirname(env.cache), exist_ok=True)
    write(env.cache, "not an index at all")
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert [m["path"] for m in doc["matches"]] == ["weird/new\nline.ts"]
    assert doc["stats"]["index"] == "rebuilt"
    return "hidden skipped, empty/blank ignored, newline filename + corrupt cache recovery"


def test_noise_free_corpus_reference():
    env = Env()
    for i in range(12):
        body = (TARGET if i % 4 == 0 else RENAMED if i % 4 == 1 else
                LITERAL_CHANGED if i % 4 == 2 else PARTIAL)
        write(os.path.join(env.root, f"pkg{i // 3}/m{i % 3}/u{i}.ts"),
              NOISE + "\n" + body + "\n" + NOISE)
    doc, _ = env.query_run()
    env.compare_ref(doc)
    assert len(doc["matches"]) == 12
    kinds = [m["kind"] for m in doc["matches"]]
    assert kinds.count("exact") == 3 and kinds.count("renamed") == 6 and kinds.count("partial") == 3
    return "12-file corpus matches independent reference exactly"


def test_common_fingerprint_fallback():
    env = Env()
    # 140 copies push every target fingerprint above DF_CAP=128, so the
    # index keeps zero keys for the query and must fall back to full scan.
    for i in range(140):
        write(os.path.join(env.root, f"pkg{i // 10}/m{i % 10}/u{i}.ts"), TARGET)
    doc, _ = env.query_run()
    assert doc["stats"]["candidates"] == 140
    assert doc["stats"]["total_matches"] == 140
    assert doc["stats"]["returned"] == 100  # capped by --top 100
    assert len(doc["matches"]) == 100
    assert all(m["kind"] == "exact" and m["score"] == 1.0 for m in doc["matches"])
    return "140 identical copies (all fps df>128) recovered via fallback; top cap enforced"


TESTS = [
    test_empty_dir,
    test_no_match,
    test_exact_renamed_literal_ranking,
    test_partial_and_thresholds,
    test_unicode_paths,
    test_binary_and_query_binary,
    test_symlinks,
    test_permission_denied,
    test_short_query_and_errors,
    test_stale_and_refresh,
    test_duplicate_occurrence_and_line,
    test_hidden_empty_newline_and_corrupt_cache,
    test_noise_free_corpus_reference,
    test_common_fingerprint_fallback,
]


def main():
    failures = 0
    for t in TESTS:
        try:
            msg = t()
            print(f"PASS  {t.__name__}: {msg}")
        except Exception as e:
            failures += 1
            print(f"FAIL  {t.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(TESTS) - failures}/{len(TESTS)} tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
