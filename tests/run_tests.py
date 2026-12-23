#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Correctness test suite for gprobe.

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

    def compare_semantic(self, doc, query_path=None, min_score=0.15):
        expected = ref.semantic_search(self.root, query_path or self.query, min_score)
        got = {m["path"]: m for m in doc["matches"]}
        exp = {m["path"]: m for m in expected}
        assert set(got) == set(exp), (
            f"semantic path mismatch\n got={sorted(got)}\n exp={sorted(exp)}")
        for path, e in exp.items():
            g = got[path]
            assert g["mode"] == "semantic" and g["kind"] == "semantic", g
            assert g["shared_terms"] == e["shared_terms"], (
                f"{path}: shared_terms {g['shared_terms']} != {e['shared_terms']}")
            for field in ("score", "query_coverage"):
                assert abs(g[field] - e[field]) < 2e-3, (
                    f"{path}: {field} {g[field]} != {e[field]}")
            assert g.get("explanation"), g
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
    # 3-token file is below the 4-token index floor
    write(os.path.join(env.root, "orig.ts"), "x = 1\n")
    doc0, _ = env.query_run()
    assert doc0["matches"] == [] and doc0["stats"]["index"] == "rebuilt"
    # add a new file -> directory mtime changes -> incremental update reuses old
    write(os.path.join(env.root, "new/file.ts"), TARGET)
    doc1, _ = env.query_run()
    assert [m["path"] for m in doc1["matches"]] == ["new/file.ts"]
    assert doc1["stats"]["index"] == "updated"
    assert doc1["stats"]["reused_files"] == 0 and doc1["stats"]["added_files"] == 1
    # in-place edit preserves directory mtime; default load stays stale
    write(os.path.join(env.root, "orig.ts"), NOISE + "\n" + TARGET)
    doc2, _ = env.query_run()
    assert doc2["stats"]["index"] == "loaded"
    assert [m["path"] for m in doc2["matches"]] == ["new/file.ts"]
    # --incremental detects the new indexed content and updates
    doc_inc, _ = env.query_run(extra=["--incremental"])
    assert doc_inc["stats"]["index"] == "updated"
    assert doc_inc["stats"]["added_files"] == 1
    assert doc_inc["stats"]["reused_files"] == 1
    assert {m["path"] for m in doc_inc["matches"]} == {"new/file.ts", "orig.ts"}
    # --refresh forces a full rebuild
    doc3, _ = env.query_run(refresh=True)
    assert {m["path"] for m in doc3["matches"]} == {"new/file.ts", "orig.ts"}
    assert doc3["stats"]["index"] == "rebuilt"
    assert doc3["stats"]["reused_files"] == 0
    # --trust skips even directory validation (snapshot stays stale)
    write(os.path.join(env.root, "third.ts"), RENAMED)
    doc4, _ = env.query_run(extra=["--trust"])
    assert doc4["stats"]["index"] == "loaded"
    assert {m["path"] for m in doc4["matches"]} == {"new/file.ts", "orig.ts"}
    # --full is an alias forcing full rebuild
    doc5, _ = env.query_run(extra=["--full"])
    assert doc5["stats"]["index"] == "rebuilt"
    assert {m["path"] for m in doc5["matches"]} == {"new/file.ts", "orig.ts", "third.ts"}
    return "add -> updated, in-place addition -> loaded/incremental, refresh/full/trust"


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


def test_incremental_add_remove_rename():
    env = Env()
    write(os.path.join(env.root, "src/exact.ts"), TARGET)
    write(os.path.join(env.root, "src/renamed.ts"), RENAMED)
    write(os.path.join(env.root, "src/partial.ts"), PARTIAL)
    write(os.path.join(env.root, "src/noise.ts"), NOISE * 2)
    doc0, _ = env.query_run()
    assert doc0["stats"]["index"] == "rebuilt"
    assert doc0["stats"]["files"] == 4
    env.compare_ref(doc0)

    # addition
    write(os.path.join(env.root, "src/added.ts"), TARGET)
    doc1, _ = env.query_run()
    assert doc1["stats"]["index"] == "updated"
    assert doc1["stats"]["reused_files"] == 4
    assert doc1["stats"]["added_files"] == 1
    assert doc1["stats"]["updated_files"] == 0
    assert doc1["stats"]["removed_files"] == 0
    assert doc1["stats"]["renamed_files"] == 0
    env.compare_ref(doc1)

    # removal
    os.remove(os.path.join(env.root, "src/partial.ts"))
    doc2, _ = env.query_run()
    assert doc2["stats"]["index"] == "updated"
    assert doc2["stats"]["removed_files"] == 1
    assert doc2["stats"]["reused_files"] == 4
    assert doc2["stats"]["added_files"] == 0
    assert "src/partial.ts" not in [m["path"] for m in doc2["matches"]]
    env.compare_ref(doc2)

    # rename: same content/size/mtime/language pairs with vanished record
    os.rename(os.path.join(env.root, "src/exact.ts"),
              os.path.join(env.root, "src/exact_renamed.ts"))
    doc3, _ = env.query_run()
    assert doc3["stats"]["index"] == "updated"
    assert doc3["stats"]["renamed_files"] == 1
    assert doc3["stats"]["removed_files"] == 0
    assert doc3["stats"]["reused_files"] == 3
    paths = [m["path"] for m in doc3["matches"]]
    assert "src/exact_renamed.ts" in paths and "src/exact.ts" not in paths
    env.compare_ref(doc3)
    return "add reused 4/added 1, remove, rename reused one vanished record"


def test_incremental_inplace_edit_index_cli_and_full():
    env = Env()
    write(os.path.join(env.root, "a/edit.ts"), TARGET)
    write(os.path.join(env.root, "a/steady.ts"), RENAMED)
    write(os.path.join(env.root, "a/noise.ts"), NOISE * 2)
    doc0, _ = env.query_run()
    assert doc0["stats"]["index"] == "rebuilt"
    env.compare_ref(doc0)

    # in-place edit changes size and mtime, not parent directory mtime
    write(os.path.join(env.root, "a/edit.ts"), LITERAL_CHANGED + "\n// edited\n")
    stale, _ = env.query_run()
    assert stale["stats"]["index"] == "loaded"
    inc, _ = env.query_run(extra=["--incremental"])
    assert inc["stats"]["index"] == "updated"
    assert inc["stats"]["updated_files"] == 1
    assert inc["stats"]["reused_files"] == 2
    assert inc["stats"]["added_files"] == 0
    env.compare_ref(inc)

    # gprobe index default is incremental; unchanged is reported as unchanged
    idx, _ = env.run(["index", env.root, "--cache", env.cache, "--incremental"])
    assert idx["schema"] == "gprobe.index.v1" and idx["mode"] == "unchanged"
    assert idx["reused_files"] == 3
    write(os.path.join(env.root, "a/steady.ts"), NOISE + "\n" + RENAMED)
    idx2, _ = env.run(["index", env.root, "--cache", env.cache])
    assert idx2["schema"] == "gprobe.index.v1" and idx2["mode"] == "updated"
    assert idx2["updated_files"] == 1 and idx2["reused_files"] == 2
    idx3, _ = env.run(["index", env.root, "--cache", env.cache, "--full"])
    assert idx3["mode"] == "rebuilt" and idx3["reused_files"] == 0
    assert idx3["added_files"] == 3
    after, _ = env.query_run(extra=["--trust"])
    env.compare_ref(after)
    return "in-place metadata diff updated 1/reused 2; index CLI unchanged/updated/full"


def test_incremental_larger_corpus_reuse():
    env = Env()
    bodies = [TARGET, RENAMED, PARTIAL, NOISE * 2]
    for i in range(40):
        write(os.path.join(env.root, f"p{i // 8}/m{i % 8}/u{i}.ts"), bodies[i % 4])
    doc0, _ = env.query_run()
    assert doc0["stats"]["index"] == "rebuilt" and doc0["stats"]["files"] == 40
    # one in-place edit plus one addition
    write(os.path.join(env.root, "p0/m0/u0.ts"), LITERAL_CHANGED + "\n// changed\n")
    write(os.path.join(env.root, "p4/new.ts"), TARGET)
    doc1, _ = env.query_run()
    assert doc1["stats"]["index"] == "updated"
    assert doc1["stats"]["reused_files"] == 39
    assert doc1["stats"]["updated_files"] == 1
    assert doc1["stats"]["added_files"] == 1
    assert doc1["stats"]["removed_files"] == 0
    env.compare_ref(doc1)
    return "40-file corpus: 39 reused, 1 updated, 1 added"


def test_language_python_comments_triple_strings_and_shebang():
    env = Env()
    py = '''def compute_total(attempts):
    """docstring with tokens function let x = 1 return"""
    # comment with tokens return y ; z
    total = 0
    for i in range(attempts):
        total = total // 2
    return total
'''
    write(os.path.join(env.root, "src/doc_a.py"), py)
    write(os.path.join(env.root, "src/doc_b.py"), py.replace(
        '"""docstring with tokens function let x = 1 return"""',
        '"""completely different docstring text"""').replace(
        "# comment with tokens return y ; z", "# another comment"))
    write(os.path.join(env.root, "src/no_doc.py"), py.replace(
        '    """docstring with tokens function let x = 1 return"""\n', '').replace(
        "    # comment with tokens return y ; z\n", ""))
    q = os.path.join(env.base, "query.py")
    write(q, py)
    doc, _ = env.query_run(query_path=q)
    env.compare_ref(doc, query_path=q)
    assert doc["query"]["language"] == "python"
    by_path = {m["path"]: m for m in doc["matches"]}
    # doc_b has identical code and shape (docstring is one STR token)
    assert by_path["src/doc_a.py"]["kind"] == "exact"
    assert by_path["src/doc_b.py"]["kind"] == "renamed"
    # Python // is floor division, not a comment: query tokens include both '/'
    qdata = open(q, "rb").read()
    expected_tokens = len(ref.tokenize(qdata, ref.detect_language(q)))
    assert doc["query"]["tokens"] == expected_tokens
    # shebang detection when extension is unknown
    q2 = os.path.join(env.base, "query_noext")
    write(q2, "#!/usr/bin/env python3\n" + py)
    doc2, _ = env.query_run(query_path=q2)
    assert doc2["query"]["language"] == "python"
    env.compare_ref(doc2, query_path=q2)
    # short Python snippet with // proves // is not treated as a comment
    q3 = os.path.join(env.base, "short.py")
    write(q3, "total = total // 2\nreturn total\n")
    doc3, _ = env.query_run(query_path=q3)
    env.compare_ref(doc3, query_path=q3)
    assert "src/doc_a.py" in {m["path"] for m in doc3["matches"]}
    return "python #/triple-string/docstring skipping, // preserved, shebang language"


def test_language_c_include_not_comment_and_cpp():
    env = Env()
    c_src = '''#include <stdio.h>
// line comment
#define LIMIT 10
int main(void) {
  int total = 0;
  for (int i = 0; i < LIMIT; i++) {
    total += i;
  }
  return total;
}
'''
    write(os.path.join(env.root, "src/a.c"), c_src)
    write(os.path.join(env.root, "src/b.c"), c_src.replace("#include <stdio.h>\n", ""))
    write(os.path.join(env.root, "src/c.cpp"), c_src.replace("stdio", "vector"))
    q = os.path.join(env.base, "query.c")
    write(q, c_src)
    doc, _ = env.query_run(query_path=q)
    env.compare_ref(doc, query_path=q)
    assert doc["query"]["language"] == "c"
    # preprocessor '#' tokens are present, not line comments
    qdata = open(q, "rb").read()
    expected_tokens = len(ref.tokenize(qdata, ref.LANG_C))
    assert doc["query"]["tokens"] == expected_tokens
    by_path = {m["path"]: m for m in doc["matches"]}
    assert by_path["src/a.c"]["kind"] == "exact"
    assert by_path["src/b.c"]["kind"] == "partial"
    assert by_path["src/c.cpp"]["kind"] == "renamed"
    qcpp = os.path.join(env.base, "query.cpp")
    write(qcpp, c_src.replace("stdio", "vector"))
    doc2, _ = env.query_run(query_path=qcpp)
    env.compare_ref(doc2, query_path=qcpp)
    assert doc2["query"]["language"] == "cpp"
    return "C #include/#define tokenized, // comment skipped; C++ extension detected"


def test_language_go_raw_strings_and_js_templates():
    env = Env()
    go_src = '''package main
func main() {
  s := `C:\\path\\`
  x := 1 + 2
  println(s, x)
}
'''
    write(os.path.join(env.root, "src/a.go"), go_src)
    write(os.path.join(env.root, "src/b.go"),
          go_src.replace("x := 1 + 2", "y := 3 + 4") + "\nfunc extra() int { return 1 }\n")
    qgo = os.path.join(env.base, "query.go")
    write(qgo, go_src)
    doc, _ = env.query_run(query_path=qgo)
    env.compare_ref(doc, query_path=qgo)
    assert doc["query"]["language"] == "go"
    qdata = open(qgo, "rb").read()
    assert len(ref.tokenize(qdata, ref.LANG_GO)) == doc["query"]["tokens"]
    by_path = {m["path"]: m for m in doc["matches"]}
    assert by_path["src/a.go"]["kind"] == "exact"
    assert by_path["src/b.go"]["kind"] == "renamed"

    ts_src = '''export function greet(name: string) {
  const msg = `hello ${name} \\`quoted\\``;
  // comment
  return msg.length;
}
'''
    write(os.path.join(env.root, "web/a.ts"), ts_src)
    write(os.path.join(env.root, "web/b.js"),
          ts_src.replace("`hello ${name} \\`quoted\\``",
                         "`goodbye ${user} \\`mark\\``"))
    qts = os.path.join(env.base, "query.ts")
    write(qts, ts_src)
    doc2, _ = env.query_run(query_path=qts)
    env.compare_ref(doc2, query_path=qts)
    assert doc2["query"]["language"] == "typescript"
    qdata2 = open(qts, "rb").read()
    assert len(ref.tokenize(qdata2, ref.LANG_TS)) == doc2["query"]["tokens"]
    assert {m["path"] for m in doc2["matches"]} == {"web/a.ts", "web/b.js"}
    return "Go raw backtick string (no escapes) and TS template literal scanned as STR"


def test_language_shell_yaml_toml_ruby_unknown():
    cases = [
        ("sh", "#!/bin/sh\n# comment words\nfor f in a b; do\n  echo \"$f\"\ndone\n",
         "#!/bin/sh\n# other comment\nfor f in a b; do\n  echo \"$f\"\ndone\n", "shell"),
        ("yaml", "name: demo\n# comment\nitems:\n  - alpha\n  - beta\n",
         "name: demo\n# different\nitems:\n  - alpha\n  - beta\n", "yaml"),
        ("toml", "[server]\nhost = \"localhost\"\n# comment\nport = 8080\n",
         "[server]\nhost = \"localhost\"\n# other\nport = 8080\n", "toml"),
        ("rb", "def compute_total(items)\n  # comment\n  total = items.count\n  return total\nend\n",
         "def compute_total(items)\n  # other\n  total = items.count\n  return total\nend\n", "ruby"),
        ("txt", "# hash comment\nfunction demo(x) { // slash comment\n  let y = `hello`;\n  return y;\n}\n",
         "# different hash\nfunction demo(x) { /* block */\n  let y = `hello`;\n  return y;\n}\n",
         "unknown"),
    ]
    for ext, body_a, body_b, expected_lang in cases:
        env = Env()
        write(os.path.join(env.root, f"src/a.{ext}"), body_a)
        write(os.path.join(env.root, f"src/b.{ext}"), body_b)
        q = os.path.join(env.base, f"query.{ext}")
        write(q, body_a)
        doc, _ = env.query_run(query_path=q)
        env.compare_ref(doc, query_path=q)
        assert doc["query"]["language"] == expected_lang, (ext, doc["query"])
        paths = {m["path"] for m in doc["matches"]}
        assert paths == {f"src/a.{ext}", f"src/b.{ext}"}, (ext, paths)
        assert all(m["language"] == expected_lang for m in doc["matches"])
    return "shell/yaml/toml/ruby # comments and unknown fallback comments+strings"


def test_short_snippets_4_to_14_tokens():
    env = Env()
    pieces = ["let", "x", "=", "a", ";", "if", "(", "y", ")", "{", "z", "}",
              "return", "u0"]
    queries = []
    for n in range(4, 15):
        chosen = []
        for k, p in enumerate(pieces[:n]):
            if p in "=;(){}":
                chosen.append(p)
            elif p in ("let", "if", "return"):
                chosen.append(p)
            else:
                chosen.append(f"v{n}_{k}")
        body = " ".join(chosen) + "\n"
        write(os.path.join(env.root, f"src/n{n}.ts"), body)
        q = os.path.join(env.base, f"q{n}.ts")
        write(q, body)
        queries.append((n, q))
    for n, q in queries:
        qdata = open(q, "rb").read()
        assert len(ref.tokenize(qdata, ref.LANG_TS)) == n
        doc, _ = env.query_run(query_path=q)
        env.compare_ref(doc, query_path=q)
        assert doc["query"]["tokens"] == n
        if n < 14:
            assert doc["query"]["fingerprints"] == 0
        by_path = {m["path"]: m for m in doc["matches"]}
        target = f"src/n{n}.ts"
        assert target in by_path and by_path[target]["kind"] == "exact", (n, by_path)
        if n == 4:
            assert doc["stats"]["index"] == "rebuilt"
            assert doc["stats"]["candidates"] == doc["stats"]["files"]
        else:
            assert doc["stats"]["index"] == "loaded"
    return "queries 4..14 tokens indexed/found exact; <14 zero-fingerprint fallback"


def test_short_partial_adaptive_floor_and_very_short_errors():
    env = Env()
    qbody = "if (wait >= maxDelay) { break; }\n"
    write(os.path.join(env.root, "candidate_partial.ts"),
          "if (wait >= maxDelay) { return wait; }\n")
    write(os.path.join(env.root, "candidate_short_run.ts"),
          "if (wait >= maxDelay)\n")
    q = os.path.join(env.base, "q.ts")
    write(q, qbody)
    doc, _ = env.query_run(query_path=q)
    env.compare_ref(doc, query_path=q)
    n = doc["query"]["tokens"]
    assert 4 <= n < 14, n
    pfloor = ref.partial_floor(n)
    assert pfloor == 8, pfloor
    by_path = {m["path"]: m for m in doc["matches"]}
    assert by_path["candidate_partial.ts"]["kind"] == "partial"
    assert by_path["candidate_partial.ts"]["matched_tokens"] == pfloor
    assert "candidate_short_run.ts" not in by_path
    # With min-shape 0, the adaptive floor still rejects the 6-token run (<7).
    loose, _ = env.query_run(query_path=q, extra=["--min-shape", "0.0"])
    env.compare_ref(loose, query_path=q, min_shape=0.0)
    loose_paths = {m["path"] for m in loose["matches"]}
    assert "candidate_short_run.ts" not in loose_paths
    assert "candidate_partial.ts" in loose_paths
    # 2-token and 3-token junk is still rejected with query_too_short.
    for text in ("return x\n", "return x;\n"):
        bad = os.path.join(env.base, "bad.ts")
        write(bad, text)
        err, rc = env.run(["query", env.root, "--query", bad, "--cache", env.cache],
                          expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "query_too_short", err
    return "short partial floor ceil(0.65q)=8 rejects run 7; 2/3-token junk rejected"


def test_short_snippet_txt_fallback_and_plugin_contract():
    env = Env()
    snippet = "wait = baseDelay;\n"
    write(os.path.join(env.root, "a.ts"), snippet)
    write(os.path.join(env.root, "b.ts"), NOISE)
    # Plugin snippets are written to a temp query.txt: unknown fallback language.
    q = os.path.join(env.base, "query.txt")
    write(q, snippet)
    doc, _ = env.query_run(query_path=q)
    env.compare_ref(doc, query_path=q)
    assert doc["query"]["language"] == "unknown"
    assert doc["query"]["tokens"] == 4 and doc["query"]["fingerprints"] == 0
    assert doc["stats"]["candidates"] == doc["stats"]["files"]
    assert doc["matches"][0]["path"] == "a.ts"
    assert doc["matches"][0]["kind"] == "exact"
    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in ("mode:", "incremental:", "full:", "refresh:", "trust_index:",
                   "snippet:", "min_score:", "min_shape:", '"semantic"',
                   '"structural"', 'args.push("--mode"', 'args.push("--incremental"',
                   'args.push("--full")', 'args.push("--min-score"'):
        assert needle in plugin, f"plugin missing {needle}"
    return "short query.txt snippet matched via fallback; plugin exposes new options"


def test_semantic_reference_and_renamed_identifiers():
    env = Env()
    make_base(env)
    write(os.path.join(env.root, "only.ts"), TARGET)
    write(os.path.join(env.root, "concept.py"),
          "def calculate_retry_delay(attempts, cap):\n"
          "    # computes a retry wait window using attempts and cap\n"
          "    wait = attempts * cap\n"
          "    return wait\n")
    doc, _ = env.query_run(extra=["--mode", "semantic", "--top", "20"])
    env.compare_semantic(doc)
    assert doc["mode"] == "semantic" and doc["query"]["mode"] == "semantic"
    assert doc["stats"]["mode"] == "semantic"
    by_path = {m["path"]: m for m in doc["matches"]}
    assert "src/renamed.ts" in by_path
    assert "concept.py" in by_path
    assert by_path["only.ts"]["score"] == 1.0
    assert by_path["src/exact.ts"]["score"] < 1.0
    shared = by_path["only.ts"]["shared_terms"]
    assert shared == sorted(shared)
    assert "compute" in by_path["src/renamed.ts"]["shared_terms"]
    assert "window" in by_path["src/renamed.ts"]["shared_terms"]
    assert "compute" in by_path["concept.py"]["shared_terms"]
    assert by_path["concept.py"]["explanation"].startswith("cosine similarity")
    assert by_path["concept.py"]["language"] == "python"
    assert doc["query"]["terms"] > 0
    # structural default remains unchanged
    st, _ = env.query_run()
    assert st["mode"] == "structural" and st["query"]["mode"] == "structural"
    assert {m["kind"] for m in st["matches"]} <= {"exact", "renamed", "partial"}
    assert all("shared_terms" not in m for m in st["matches"])
    return "semantic reference agrees; renamed + cross-language concept retrieved; structural intact"


def test_semantic_short_snippet_and_min_score():
    env = Env()
    write(os.path.join(env.root, "src/retry.ts"),
          "function calculateRetryWindow(attempts, maxDelay) {\n"
          "  let pause = maxDelay;\n"
          "  return pause;\n"
          "}\n")
    write(os.path.join(env.root, "src/user.ts"),
          "function fetchUserProfile(userId) {\n"
          "  let profile = loadProfile(userId);\n"
          "  return profile;\n"
          "}\n")
    q = os.path.join(env.base, "short.ts")
    write(q, "function calculateRetryWindow(attempts, maxDelay) {\n")
    doc, _ = env.query_run(query_path=q, extra=["--mode", "semantic", "--top", "10"])
    assert doc["query"]["tokens"] < 14 and doc["query"]["fingerprints"] == 0
    env.compare_semantic(doc, query_path=q)
    paths = [m["path"] for m in doc["matches"]]
    assert paths and paths[0] == "src/retry.ts", paths
    high, _ = env.query_run(query_path=q,
                            extra=["--mode", "semantic", "--min-score", "0.95"])
    env.compare_semantic(high, query_path=q, min_score=0.95)
    assert abs(high["query"]["min_score"] - 0.95) < 1e-9
    # short semantic query as plugin-like .txt snippet
    qtxt = os.path.join(env.base, "query.txt")
    write(qtxt, "function calculateRetryWindow(attempts, maxDelay) {\n")
    dtxt, _ = env.query_run(query_path=qtxt, extra=["--mode", "semantic"])
    assert dtxt["query"]["language"] == "unknown"
    assert dtxt["matches"] and dtxt["matches"][0]["path"] == "src/retry.ts"
    # invalid CLI combinations and mode names are structured usage errors
    for args in (["query", env.root, "--query", q, "--cache", env.cache,
                  "--mode", "bogus"],
                 ["query", env.root, "--query", q, "--cache", env.cache,
                  "--incremental", "--trust"],
                 ["query", env.root, "--query", q, "--cache", env.cache,
                  "--min-score", "1.5"]):
        err, rc = env.run(args, expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", err
    return "short semantic snippet finds renamed concept; min-score/validation enforced"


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
    test_incremental_add_remove_rename,
    test_incremental_inplace_edit_index_cli_and_full,
    test_incremental_larger_corpus_reuse,
    test_language_python_comments_triple_strings_and_shebang,
    test_language_c_include_not_comment_and_cpp,
    test_language_go_raw_strings_and_js_templates,
    test_language_shell_yaml_toml_ruby_unknown,
    test_short_snippets_4_to_14_tokens,
    test_short_partial_adaptive_floor_and_very_short_errors,
    test_short_snippet_txt_fallback_and_plugin_contract,
    test_semantic_reference_and_renamed_identifiers,
    test_semantic_short_snippet_and_min_score,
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
