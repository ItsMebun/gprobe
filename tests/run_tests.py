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
import struct
import subprocess
import sys
import tempfile
import time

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


def parse_v3_layout(data):
    """Return byte offsets/counts of the GPIDX003 cache fields used by corruption tests."""
    assert data[:8] == b"GPIDX003", data[:8]
    p = 8
    version, kgram, winnow, dfcap, rlen = struct.unpack_from("<IIIII", data, p)
    assert (version, kgram, winnow, dfcap) == (3, 5, 10, 128)
    p += 20 + rlen
    ndirs, = struct.unpack_from("<I", data, p)
    p += 4
    dirs_off = p
    p += ndirs * 24
    rel_len, = struct.unpack_from("<I", data, p)
    p += 4
    rel_off = p
    p += rel_len
    nfiles, = struct.unpack_from("<I", data, p)
    p += 4
    files_off = p
    p += nfiles * 52
    fnlen, = struct.unpack_from("<I", data, p)
    p += 4
    fname_off = p
    p += fnlen
    nfps, = struct.unpack_from("<I", data, p)
    p += 4
    fps_off = p
    p += nfps * 8
    cap, = struct.unpack_from("<I", data, p)
    p += 4
    table_off = p
    p += cap * 12
    npost, = struct.unpack_from("<I", data, p)
    p += 4
    post_off = p
    p += npost * 8
    assert p == len(data), (p, len(data))
    return {
        "ndirs": ndirs, "dirs_off": dirs_off, "rel_off": rel_off, "rel_len": rel_len,
        "nfiles": nfiles, "files_off": files_off, "fname_off": fname_off,
        "nfps": nfps, "fps_off": fps_off, "cap": cap, "table_off": table_off,
        "npost": npost, "post_off": post_off,
    }


class Env:
    def __init__(self):
        self.base = tempfile.mkdtemp(prefix="gprobe-test-")
        os.chmod(self.base, 0o755)
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.query = os.path.join(self.base, "query.ts")
        write(self.query, TARGET)
        self.cache = os.path.join(self.base, "index.gpb")

    def run(self, args, expect_ok=True, as_nobody=False, binary=GPROBE, timeout=90):
        env = dict(os.environ)
        env.pop("GPROBE_CACHE_DIR", None)
        cmd = [binary] + args
        if as_nobody:
            cmd = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"] + cmd
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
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

    def compare_pattern(self, doc, query_path=None):
        expected = ref.pattern_search(self.root, query_path or self.query)
        assert expected is not None, "reference pattern failed to compile"
        got = {m["path"]: m for m in doc["matches"]}
        exp = {m["path"]: m for m in expected}
        assert set(got) == set(exp), (
            f"pattern path mismatch\n got={sorted(got)}\n exp={sorted(exp)}")
        for path, e in exp.items():
            g = got[path]
            assert g["mode"] == "pattern" and g["kind"] == "pattern", g
            assert g["matched_tokens"] == e["run"], (
                f"{path}: run {g['matched_tokens']} != {e['run']}")
            assert abs(g["score"] - e["score"]) < 2e-3, (
                f"{path}: score {g['score']} != {e['score']}")
            assert g["captures"] == e["captures"], (
                f"{path}: captures {g['captures']} != {e['captures']}")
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


def test_incremental_full_equivalence_generated_corpus():
    env = Env()
    initial = {
        "src/exact.ts": TARGET,
        "src/renamed.ts": RENAMED,
        "src/partial.ts": PARTIAL,
        "src/noise.ts": NOISE * 2,
        "lib/short.ts": "x = 1\n",  # 3 tokens: below the index floor
        "lib/tiny_empty.ts": "",
        "scripts/tool.txt": "#!/usr/bin/env python3\n# c\ndef calc(x):\n    return x + 1\n",
        "scripts/shell.txt": "#!/bin/sh\necho alpha beta gamma delta\n",
        "deep/a/b/c/mod.py": "def alpha_total(items):\n    return sum(items)\n",
        "web/app.js": "export function alphaValue(x) {\n  return x * 2;\n}\n",
    }
    for rel, body in initial.items():
        write(os.path.join(env.root, rel), body)
    write(os.path.join(env.root, "lib/blob.ts"), b"\x00\x01" + TARGET.encode(), mode="wb")
    first_idx, _ = env.run(["index", env.root, "--cache", env.cache, "--full"])
    assert first_idx["mode"] == "rebuilt" and first_idx["files"] == 8, first_idx
    fresh_counter = [0]

    def check_equivalence(label):
        inc, _ = env.query_run(extra=["--incremental", "--top", "100"])
        fresh_counter[0] += 1
        fresh = os.path.join(env.base, f"fresh-{fresh_counter[0]}.gpb")
        full_idx, _ = env.run(["index", env.root, "--cache", fresh, "--full"])
        assert full_idx["mode"] == "rebuilt", (label, full_idx)
        full_q, _ = env.run(["query", env.root, "--query", env.query, "--cache", fresh,
                             "--top", "100", "--trust"])
        assert inc["matches"] == full_q["matches"], (label, "structural matches differ")
        assert inc["query"] == full_q["query"], (label, "query metadata differs")
        inc_idx, _ = env.run(["index", env.root, "--cache", env.cache, "--incremental"])
        for field in ("dirs", "files", "tokens", "stored_fingerprints",
                      "kept_fingerprints", "postings", "index_bytes"):
            assert inc_idx[field] == full_idx[field], (label, field, inc_idx, full_idx)
        inc_bytes = open(env.cache, "rb").read()
        fresh_bytes = open(fresh, "rb").read()
        assert inc_bytes == fresh_bytes, (label, "incremental cache bytes != full rebuild")
        sem_inc, _ = env.run(["query", env.root, "--query", env.query, "--cache", env.cache,
                              "--mode", "semantic", "--min-score", "0.0", "--top", "100",
                              "--trust"])
        sem_full, _ = env.run(["query", env.root, "--query", env.query, "--cache", fresh,
                               "--mode", "semantic", "--min-score", "0.0", "--top", "100",
                               "--trust"])
        assert sem_inc["matches"] == sem_full["matches"], (label, "semantic matches differ")
        assert sem_inc["stats"]["scanned"] == sem_full["stats"]["scanned"], label
        return inc

    check_equivalence("initial")

    # Same-size, same-mtime in-place edit: file ctime changes, so metadata
    # diff must re-tokenize rather than reuse stale fingerprints.
    p = os.path.join(env.root, "src/exact.ts")
    st = os.stat(p)
    alt_name = "x" + "y" * (len("computeBackoffWindow") - 1)
    edited = TARGET.replace("computeBackoffWindow", alt_name)
    assert len(edited) == len(TARGET)
    time.sleep(0.02)
    write(p, edited)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert os.stat(p).st_ctime_ns != st.st_ctime_ns
    inc = check_equivalence("same-size-mtime-edit")
    assert inc["stats"]["index"] == "updated"
    assert inc["stats"]["updated_files"] == 1 and inc["stats"]["reused_files"] == 7, inc["stats"]
    by_path = {m["path"]: m for m in inc["matches"]}
    assert by_path["src/exact.ts"]["kind"] == "renamed", by_path["src/exact.ts"]

    # Shrink/blank existing files, remove one, revive an empty file, add binary.
    write(os.path.join(env.root, "src/renamed.ts"), "x = 1\n")
    write(os.path.join(env.root, "src/noise.ts"), "// blank\n")
    os.remove(os.path.join(env.root, "src/partial.ts"))
    write(os.path.join(env.root, "lib/tiny_empty.ts"), TARGET)
    write(os.path.join(env.root, "lib/binary.ts"), b"\x00\xff" + TARGET.encode(), mode="wb")
    inc = check_equivalence("shrink-remove-add")
    assert inc["stats"]["removed_files"] == 3 and inc["stats"]["added_files"] == 1, inc["stats"]
    assert inc["stats"]["files"] == 6, inc["stats"]
    got_paths = {m["path"] for m in inc["matches"]}
    assert "src/renamed.ts" not in got_paths and "lib/tiny_empty.ts" in got_paths, got_paths

    # Unknown-extension file: same size+mtime but shebang language changed
    # python -> ruby; stale language caching must not survive.
    tool = os.path.join(env.root, "scripts/tool.txt")
    body_b = ("#!/usr/bin/env ruby" + " " * 3 + "\n" + initial["scripts/tool.txt"].split("\n", 1)[1])
    assert len(body_b) == len(initial["scripts/tool.txt"])
    st = os.stat(tool)
    time.sleep(0.02)
    write(tool, body_b)
    os.utime(tool, ns=(st.st_atime_ns, st.st_mtime_ns))
    inc = check_equivalence("shebang-language-edit")
    assert inc["stats"]["updated_files"] == 1, inc["stats"]
    tool_q = os.path.join(env.base, "tool-query.txt")
    write(tool_q, body_b)
    tdoc, _ = env.run(["query", env.root, "--query", tool_q, "--cache", env.cache,
                       "--trust", "--top", "20"])
    tmatches = {m["path"]: m for m in tdoc["matches"]}
    assert tmatches["scripts/tool.txt"]["language"] == "ruby", tmatches["scripts/tool.txt"]

    # Rename within language, rename changing extension/language, and add.
    os.rename(os.path.join(env.root, "deep/a/b/c/mod.py"),
              os.path.join(env.root, "deep/a/b/c/mod.ts"))
    os.rename(os.path.join(env.root, "web/app.js"),
              os.path.join(env.root, "web/app2.js"))
    write(os.path.join(env.root, "web/added.ts"), RENAMED)
    inc = check_equivalence("rename-language-add")
    assert inc["stats"]["renamed_files"] == 1, inc["stats"]
    assert inc["stats"]["added_files"] == 2 and inc["stats"]["removed_files"] == 1, inc["stats"]
    assert inc["stats"]["files"] == 7, inc["stats"]

    # Indexed file replaced by binary content becomes skipped/removed.
    write(os.path.join(env.root, "src/exact.ts"),
          b"\x00\x01" + TARGET.encode(), mode="wb")
    inc = check_equivalence("binary-replacement")
    assert inc["stats"]["removed_files"] == 1, inc["stats"]
    return "6 mutation stages: incremental cache bytes and structural/semantic results match full rebuild"


def test_same_size_mtime_ctime_invalidation():
    env = Env()
    p = os.path.join(env.root, "a.ts")
    write(p, TARGET)
    doc0, _ = env.query_run()
    assert doc0["stats"]["index"] == "rebuilt" and doc0["matches"][0]["kind"] == "exact"
    st = os.stat(p)
    alt_name = "z" + "q" * (len("computeBackoffWindow") - 1)
    edited = TARGET.replace("computeBackoffWindow", alt_name)
    assert len(edited) == len(TARGET)
    time.sleep(0.02)
    write(p, edited)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert os.stat(p).st_ctime_ns != st.st_ctime_ns
    # Default query validates directories only, so the cache snapshot stays
    # loaded without a metadata diff (verification still reads live content).
    stale, _ = env.query_run()
    assert stale["stats"]["index"] == "loaded"
    assert stale["stats"]["updated_files"] == 0 and stale["stats"]["reused_files"] == 1
    # `gprobe index` always runs the metadata diff and sees the ctime change.
    idx, _ = env.run(["index", env.root, "--cache", env.cache])
    assert idx["mode"] == "updated" and idx["updated_files"] == 1, idx
    after, _ = env.query_run(extra=["--trust"])
    assert after["matches"][0]["kind"] == "renamed", after["matches"][0]
    env.compare_ref(after)
    return "same size+mtime edit detected via ctime_ns in index/incremental, not default snapshot"


def test_language_shebang_strict_and_shell_hash_edges():
    env = Env()
    shebang_cases = [
        ("#!/usr/bin/env python3\nvalue = 1\nother = 2\n", "python"),
        ("#!/usr/bin/env -S python3 -u\nvalue = 1\nother = 2\n", "python"),
        ("#!/usr/bin/env pypy3\nvalue = 1\nother = 2\n", "python"),
        ("#!/usr/bin/env ruby\nvalue = 1\nother = 2\n", "ruby"),
        ("#!/usr/bin/env node\nvalue = 1\nother = 2\n", "javascript"),
        ("#!/usr/bin/env bash -e\nvalue = 1\nother = 2\n", "shell"),
        ("#!/usr/bin/env fish\nvalue = 1\nother = 2\n", "shell"),
        ("#!/usr/bin/env swashbuckler\nvalue = 1\nother = 2\n", "unknown"),
        ("#!/usr/bin/env pwsh\nvalue = 1\nother = 2\n", "unknown"),
    ]
    for i, (body, expected) in enumerate(shebang_cases):
        q = os.path.join(env.base, f"shebang{i}.txt")
        write(q, body)
        doc, _ = env.query_run(query_path=q)
        assert doc["query"]["language"] == expected, (i, expected, doc["query"])
        data = body.encode()
        ref_lang = ref.detect_shebang_language(data)
        assert doc["query"]["tokens"] == len(ref.tokenize(data, ref_lang)), (i, body)

    shell_body = ('#!/bin/sh\n'
                  'echo "${#items[@]}" foo#bar\n'
                  'if [ -n "$items" ]; then\n'
                  '  echo done\n'
                  'fi\n')
    qsh = os.path.join(env.base, "hash_edges.sh")
    write(qsh, shell_body)
    doc, _ = env.query_run(query_path=qsh)
    assert doc["query"]["language"] == "shell"
    shell_toks = ref.tokenize(shell_body.encode(), ref.LANG_SHELL)
    assert doc["query"]["tokens"] == len(shell_toks)
    raws = [raw for _, raw in shell_toks]
    assert b"#" in raws and b"bar" in raws and b"done" in raws, raws

    unclosed_cases = [
        ("unclosed.c", "int x = 1; /* unterminated comment\n", "c"),
        ("unclosed.py", 'def f():\n    """unterminated docstring\n    return 42\n', "python"),
        ("triple_quotes.py",
         'def f():\n    s = """a \\"quote\\" and \'\'\' inside"""\n    return s\n', "python"),
    ]
    for fname, body, expected in unclosed_cases:
        q = os.path.join(env.base, fname)
        write(q, body)
        doc, _ = env.query_run(query_path=q)
        assert doc["query"]["language"] == expected, (fname, doc["query"])
        data = body.encode()
        assert doc["query"]["tokens"] == len(ref.tokenize(data, ref.detect_language(q))), fname
    return "strict interpreter basename shebangs, shell # word rules, unclosed/triple lexer edges"


def test_corrupt_cache_validation_cycles_and_metadata():
    env = Env()
    write(os.path.join(env.root, "a.ts"), TARGET)
    write(os.path.join(env.root, "b.ts"), RENAMED)
    write(os.path.join(env.root, "sub/c.py"),
          "def alpha_total(items):\n    return sum(items)\n")
    idx, _ = env.run(["index", env.root, "--cache", env.cache, "--full"])
    assert idx["mode"] == "rebuilt" and idx["files"] == 3, idx
    valid = open(env.cache, "rb").read()
    layout = parse_v3_layout(valid)
    assert layout["ndirs"] == 2 and layout["nfiles"] == 3
    assert layout["npost"] >= 2, layout
    cap, table_off, post_off = layout["cap"], layout["table_off"], layout["post_off"]
    frec = layout["files_off"]

    def used_slots(data):
        return [i for i in range(cap)
                if struct.unpack_from("<i", data, table_off + i * 12 + 8)[0] >= 0]

    def empty_slots(data):
        return [i for i in range(cap)
                if struct.unpack_from("<i", data, table_off + i * 12 + 8)[0] == -2]

    assert len(used_slots(valid)) >= 2 and empty_slots(valid)

    def expect_rebuilt(label, mutate, timeout=15):
        data = bytearray(valid)
        mutate(data)
        assert bytes(data) != valid, label
        with open(env.cache, "wb") as f:
            f.write(data)
        doc, rc = env.run(["query", env.root, "--query", env.query, "--cache", env.cache,
                           "--trust", "--top", "100"], timeout=timeout)
        assert rc == 0 and doc["ok"], (label, doc)
        assert doc["stats"]["index"] == "rebuilt", (label, doc["stats"])
        assert doc["stats"]["files"] == 3, (label, doc["stats"])
        assert any(m["path"] == "a.ts" for m in doc["matches"]), (label, doc["matches"])

    def cycle(d):
        struct.pack_into("<i", d, post_off + 8 + 4, 0)
        struct.pack_into("<i", d, post_off + 4, 1)

    def orphan(d):
        npost = layout["npost"]
        # Drop the last posting from its chain and nobody points to it.
        for i in range(cap):
            hd = struct.unpack_from("<i", d, table_off + i * 12 + 8)[0]
            if hd == npost - 1:
                struct.pack_into("<i", d, table_off + i * 12 + 8, -1)
                return
        # If last posting was not a chain head, unlink it by making its bucket empty.
        for i in range(cap):
            hd = struct.unpack_from("<i", d, table_off + i * 12 + 8)[0]
            if hd >= 0:
                struct.pack_into("<i", d, table_off + i * 12 + 8, -2)
                return

    def used_head_minus_one(d):
        i = used_slots(d)[0]
        struct.pack_into("<i", d, table_off + i * 12 + 8, -1)

    def duplicate_key(d):
        a, b = used_slots(d)[:2]
        ka = struct.unpack_from("<Q", d, table_off + a * 12)[0]
        struct.pack_into("<Q", d, table_off + b * 12, ka)

    def empty_key(d):
        i = empty_slots(d)[0]
        struct.pack_into("<Q", d, table_off + i * 12, 1234567)

    def tokens_too_small(d):
        struct.pack_into("<i", d, frec + 12, 2)
        struct.pack_into("<I", d, frec + 48, 0)

    def fp_len_zero(d):
        struct.pack_into("<I", d, frec + 48, 0)

    def fp_len_too_large(d):
        toks = struct.unpack_from("<i", d, frec + 12)[0]
        struct.pack_into("<I", d, frec + 48, toks)

    def size_zero(d):
        struct.pack_into("<q", d, frec + 20, 0)

    def bad_language(d):
        struct.pack_into("<i", d, frec + 16, 99)

    def out_of_range_fid(d):
        struct.pack_into("<i", d, post_off, 999)

    def duplicate_path(d):
        noff = struct.unpack_from("<I", d, frec + 4)[0]
        nlen = struct.unpack_from("<I", d, frec + 8)[0]
        struct.pack_into("<I", d, frec + 52 + 4, noff)
        struct.pack_into("<I", d, frec + 52 + 8, nlen)

    mutations = [
        ("posting-cycle", cycle), ("orphan-posting", orphan),
        ("used-head-minus-one", used_head_minus_one), ("duplicate-key", duplicate_key),
        ("empty-slot-key", empty_key), ("tokens-too-small", tokens_too_small),
        ("fp-len-zero", fp_len_zero), ("fp-len-too-large", fp_len_too_large),
        ("size-zero", size_zero), ("bad-language", bad_language),
        ("out-of-range-fid", out_of_range_fid), ("duplicate-path", duplicate_path),
    ]
    for label, mutate in mutations:
        expect_rebuilt(label, mutate)

    # Old magic/version is incompatible and must rebuild.
    expect_rebuilt("old-magic", lambda d: d.__setitem__(slice(0, 8), b"GPIDX002"))

    # Truncated caches at various boundaries must rebuild cleanly, not crash.
    for cut in (0, 4, 8, 23, len(valid) // 2, len(valid) - 1):
        with open(env.cache, "wb") as f:
            f.write(valid[:cut])
        doc, rc = env.run(["query", env.root, "--query", env.query, "--cache", env.cache,
                           "--trust", "--top", "10"], timeout=15)
        assert rc == 0 and doc["ok"] and doc["stats"]["index"] == "rebuilt", (cut, doc)
    return "posting cycles/orphans, metadata bounds, duplicate keys/paths, truncation -> atomic rebuild"


def test_semantic_determinism_normalization_and_exact_threshold():
    env = Env()
    write(os.path.join(env.root, "a.ts"),
          "function calculateRetryDelay(attempts, maxDelay) {\n"
          "  let pause = maxDelay;\n"
          "  return pause;\n"
          "}\n")
    write(os.path.join(env.root, "b.py"),
          "def fetch_user_window(user_id, count):\n"
          "    total = get_count(user_id)\n"
          "    return total\n")
    write(os.path.join(env.root, "tie_a.ts"),
          "function sharedTieAlpha(value) {\n  return value;\n}\n")
    write(os.path.join(env.root, "tie_b.ts"),
          "function sharedTieAlpha(value) {\n  return value;\n}\n")
    q = os.path.join(env.base, "sem.ts")
    write(q, "function calculateRetryDelay(attempts, maxDelay) {\n"
             "  return fetch_user_window(attempts, maxDelay);\n"
             "}\n")
    doc1, _ = env.query_run(query_path=q,
                            extra=["--mode", "semantic", "--min-score", "0.0", "--top", "50"])
    env.compare_semantic(doc1, query_path=q, min_score=0.0)
    doc2, _ = env.query_run(query_path=q,
                            extra=["--mode", "semantic", "--min-score", "0.0", "--top", "50"])
    assert doc1["matches"] == doc2["matches"], "semantic ordering not deterministic"
    by_path = {m["path"]: m for m in doc1["matches"]}
    a_shared = set(by_path["a.ts"]["shared_terms"])
    assert {"compute", "retry", "backoff"} <= a_shared, a_shared
    b_shared = set(by_path["b.py"]["shared_terms"])
    assert {"get", "user", "window"} <= b_shared, b_shared
    for m in doc1["matches"]:
        assert m["shared_terms"] == sorted(m["shared_terms"])
        assert m["shared_count"] == len(m["shared_terms"])

    # Three distinct identifiers: sqrt(3) * sqrt(3) slightly exceeds 3 in
    # binary floating point; exact match must still clear --min-score 1.0.
    env2 = Env()
    body = "alpha beta gamma;\n"
    write(os.path.join(env2.root, "exact.ts"), body)
    q2 = os.path.join(env2.base, "exact_q.ts")
    write(q2, body)
    exact_doc, _ = env2.query_run(query_path=q2,
                                  extra=["--mode", "semantic", "--min-score", "1.0"])
    assert len(exact_doc["matches"]) == 1, exact_doc["matches"]
    m = exact_doc["matches"][0]
    assert m["path"] == "exact.ts" and m["score"] == 1.0, m
    assert m["shared_terms"] == ["alpha", "beta", "gamma"], m
    env2.compare_semantic(exact_doc, query_path=q2, min_score=1.0)
    return "semantic normalization/determinism verified; identical score 1.0 accepted at min-score 1.0"


def test_cli_edge_validation_and_output_schema():
    env = Env()
    make_base(env)
    doc, _ = env.query_run()
    assert set(doc) == {"schema", "ok", "mode", "query", "matches", "stats"}
    assert set(doc["query"]) == {"path", "mode", "language", "tokens", "fingerprints", "min_shape"}
    assert set(doc["stats"]) == {
        "root", "mode", "index", "index_bytes", "files", "dirs", "reused_files",
        "updated_files", "added_files", "removed_files", "renamed_files",
        "candidates", "verified", "total_matches", "returned", "elapsed_ms"}
    for m in doc["matches"]:
        assert set(m) == {"path", "mode", "kind", "language", "score", "shape",
                          "exact", "line", "matched_tokens", "query_tokens"}
    sem, _ = env.query_run(extra=["--mode", "semantic", "--min-score", "0.0"])
    assert set(sem) == set(doc)
    assert set(sem["query"]) == {"path", "mode", "language", "tokens", "fingerprints",
                                 "terms", "min_score"}
    assert set(sem["stats"]) == {
        "root", "mode", "index", "index_bytes", "files", "dirs", "reused_files",
        "updated_files", "added_files", "removed_files", "renamed_files",
        "scanned", "total_matches", "returned", "elapsed_ms"}
    for m in sem["matches"]:
        assert set(m) == {"path", "mode", "kind", "language", "score", "query_coverage",
                          "shared_terms", "shared_count", "explanation"}
    idx, _ = env.run(["index", env.root, "--cache", env.cache, "--full"])
    assert set(idx) == {
        "schema", "ok", "root", "cache_path", "mode", "dirs", "files", "tokens",
        "stored_fingerprints", "kept_fingerprints", "postings", "index_bytes",
        "reused_files", "updated_files", "added_files", "removed_files", "renamed_files"}
    # Multiple trailing slashes are normalized to the same root.
    slash_doc, _ = env.run(["query", env.root + "///", "--query", env.query,
                            "--cache", env.cache, "--trust", "--top", "100"])
    assert slash_doc["stats"]["root"] == env.root
    assert slash_doc["matches"] == doc["matches"]
    # Missing option values and invalid ranges return structured usage errors.
    for opt in ("--query", "--cache", "--top", "--min-shape", "--min-score", "--mode"):
        err, rc = env.run(["query", env.root, opt], expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", (opt, err)
    invalid = [
        ["--top", "0"], ["--top", "1001"], ["--top", "abc"],
        ["--min-shape", "-0.1"], ["--min-shape", "1.1"],
        ["--min-score", "abc"], ["--mode", "structuralx"],
    ]
    for extra in invalid:
        err, rc = env.run(["query", env.root, "--query", env.query, "--cache",
                           env.cache] + extra, expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", (extra, err)
        assert set(err) == {"schema", "ok", "error"}
        assert set(err["error"]) == {"code", "message"}
    # Query token limits: 4000 accepted, 4001 rejected.
    maxq = os.path.join(env.base, "max.ts")
    write(maxq, "alpha " * 4000)
    maxdoc, _ = env.run(["query", env.root, "--query", maxq, "--cache", env.cache,
                         "--trust", "--top", "1"])
    assert maxdoc["query"]["tokens"] == 4000
    overq = os.path.join(env.base, "over.ts")
    write(overq, "alpha " * 4001)
    err, rc = env.run(["query", env.root, "--query", overq, "--cache", env.cache],
                      expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "query_too_large"
    return "schema keys stable; trailing slash, missing values, ranges, 4000/4001 token boundaries"


def test_pattern_relational_recursion_and_scope_aware_gaps():
    env = Env()
    write(os.path.join(env.root, "src/rec.js"), '''function fact(n) {
  // fact(n) in a comment must not count
  const marker = "fact(n)";
  if (n <= 1) { return 1; }
  return n * fact(n - 1);
}
function caller(x) { return fact(x); }
''')
    write(os.path.join(env.root, "src/nonrec.js"), '''function square(x) { return x * x; }
function caller(x) { return square(x); }
''')
    write(os.path.join(env.root, "src/fake.js"), '''function decoy(n) {
  // decoy(n)
  const s = "decoy(n)";
  return s;
}
''')
    write(os.path.join(env.root, "src/nested.js"), '''function walk(n) {
  if (n <= 1) { return 1; }
  return n + walk(n - 1);
}
''')
    q = os.path.join(env.base, "rec.pat")
    write(q, "function $fn ( ... ) { ... $fn ( ... ) ... }\n")
    doc, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--top", "20"])
    env.compare_pattern(doc, query_path=q)
    by_path = {m["path"]: m for m in doc["matches"]}
    assert set(by_path) == {"src/rec.js", "src/nested.js"}, doc["matches"]
    m = by_path["src/rec.js"]
    assert m["captures"] == {"fn": "fact"} and m["line"] == 1 and m["language"] == "javascript"
    assert by_path["src/nested.js"]["captures"] == {"fn": "walk"}
    assert doc["mode"] == "pattern" and doc["query"]["mode"] == "pattern"
    assert doc["query"]["tokens"] == 21 and doc["query"]["pattern_tokens"] == 9
    assert doc["query"]["wildcards"] == 4 and doc["query"]["variables"] == 1
    assert m["pattern_tokens"] == 9 and m["matched_tokens"] > 9 and m["score"] < 1.0
    assert abs(m["score"] - round(9 / m["matched_tokens"], 4)) < 1e-9
    assert m["explanation"].startswith("structural token-shape pattern match")
    assert "fn=fact" in m["explanation"]
    assert doc["stats"]["scanned"] == doc["stats"]["files"] == 4
    return "relational recursion pattern captures fn; scope-aware gaps reject non-recursive/cross-function matches (including nested block at gap start)"


def test_pattern_cross_language_and_shape_literals():
    env = Env()
    write(os.path.join(env.root, "src/a.py"),
          "for item in items:\n    if item == \"x\":\n        break\n")
    write(os.path.join(env.root, "src/b.sh"),
          "#!/bin/sh\nfor f in a b; do\n  echo \"$f\"\n  break\ndone\n")
    write(os.path.join(env.root, "src/c.js"),
          "for (let i = 0; i < 10; i++) { if (i === 3) { break; } }\n")
    write(os.path.join(env.root, "src/d.js"),
          "const msg = \"for ... break\";\n// for (x) { break }\n")

    qloop = os.path.join(env.base, "loop.pat")
    write(qloop, "for $x in $xs\n")
    d1, _ = env.query_run(query_path=qloop, extra=["--mode", "pattern"])
    env.compare_pattern(d1, query_path=qloop)
    by_path = {m["path"]: m for m in d1["matches"]}
    assert set(by_path) == {"src/a.py", "src/b.sh"}, by_path.keys()
    assert by_path["src/a.py"]["captures"] == {"x": "item", "xs": "items"}
    assert by_path["src/b.sh"]["captures"] == {"x": "f", "xs": "a"}
    assert by_path["src/a.py"]["language"] == "python"
    assert by_path["src/b.sh"]["language"] == "shell"

    qbrace = os.path.join(env.base, "brace.pat")
    write(qbrace, "for ... { ... break ... }\n")
    d2, _ = env.query_run(query_path=qbrace, extra=["--mode", "pattern"])
    env.compare_pattern(d2, query_path=qbrace)
    assert [m["path"] for m in d2["matches"]] == ["src/c.js"], d2["matches"]
    c = d2["matches"][0]
    assert c["line"] == 1 and c["captures"] == {} and c["matched_tokens"] > c["pattern_tokens"]

    write(os.path.join(env.root, "src/shape1.ts"), "const msg = \"anything\";\n")
    write(os.path.join(env.root, "src/shape2.ts"), "let msg = \"anything\";\n")
    qshape = os.path.join(env.base, "shape.pat")
    write(qshape, "const $x = \"expected\" ;\n")
    d3, _ = env.query_run(query_path=qshape, extra=["--mode", "pattern"])
    env.compare_pattern(d3, query_path=qshape)
    # Keywords match their own shape code (`let` does not match `const`),
    # strings match STR shape, and literal identifier `msg` still matches raw.
    assert sorted(m["path"] for m in d3["matches"]) == ["src/d.js", "src/shape1.ts"]
    assert all(m["captures"] == {"x": "msg"} for m in d3["matches"])

    write(os.path.join(env.root, "src/num.js"), "function f() { return 42; }\n")
    qnum = os.path.join(env.base, "num.pat")
    write(qnum, "return 123 ;\n")
    d4, _ = env.query_run(query_path=qnum, extra=["--mode", "pattern"])
    env.compare_pattern(d4, query_path=qnum)
    assert [m["path"] for m in d4["matches"]] == ["src/num.js"]

    write(os.path.join(env.root, "src/li1.js"), "function f(a,b){ return Math.min(a, b); }\n")
    write(os.path.join(env.root, "src/li2.js"), "function f(a,b){ return Math.max(a, b); }\n")
    qlit = os.path.join(env.base, "lit.pat")
    write(qlit, "Math . min ( $a , $b )\n")
    d5, _ = env.query_run(query_path=qlit, extra=["--mode", "pattern"])
    env.compare_pattern(d5, query_path=qlit)
    assert [m["path"] for m in d5["matches"]] == ["src/li1.js"], d5["matches"]
    assert d5["matches"][0]["captures"] == {"a": "a", "b": "b"}
    return "pattern matches across Python/shell/JS, ignores comments/strings, and uses raw/ID/NUM/STR shape rules"


def test_pattern_bindings_wildcards_backtracking_and_reference():
    env = Env()
    write(os.path.join(env.root, "src/a.c"),
          "void f(int a, int b) { pair(a, a); pair(a, b); }\n")
    write(os.path.join(env.root, "src/b.c"),
          "void g(int a, int b) { pair(a, b); pair(b, b); }\n")
    write(os.path.join(env.root, "src/c.c"),
          "void h(int a, int b) { pair(a, b); pair(c, c); }\n")
    qsame = os.path.join(env.base, "same.pat")
    write(qsame, "$fn ( $x , $x )\n")
    d1, _ = env.query_run(query_path=qsame, extra=["--mode", "pattern"])
    env.compare_pattern(d1, query_path=qsame)
    by_path = {m["path"]: m for m in d1["matches"]}
    assert set(by_path) == {"src/a.c", "src/b.c", "src/c.c"}
    assert by_path["src/a.c"]["captures"] == {"fn": "pair", "x": "a"}
    assert by_path["src/b.c"]["captures"] == {"fn": "pair", "x": "b"}
    assert by_path["src/c.c"]["captures"] == {"fn": "pair", "x": "c"}
    assert all(m["line"] == 1 and m["score"] == 1.0 for m in d1["matches"])

    write(os.path.join(env.root, "src/w.ts"),
          "alpha first beta second gamma; first second;\n")
    qwild = os.path.join(env.base, "wild.pat")
    write(qwild, "... first ... second ...\n")
    d2, _ = env.query_run(query_path=qwild, extra=["--mode", "pattern"])
    env.compare_pattern(d2, query_path=qwild)
    assert [m["path"] for m in d2["matches"]] == ["src/w.ts"]
    wm = d2["matches"][0]
    assert d2["query"]["pattern_tokens"] == 2 and d2["query"]["wildcards"] == 1
    assert wm["matched_tokens"] == 3 and wm["score"] == round(2 / 3, 4)
    assert wm["captures"] == {}

    write(os.path.join(env.root, "src/v.ts"),
          "foo = bar;\nbaz = baz;\nqux = qux;\n")
    qvar = os.path.join(env.base, "var.pat")
    write(qvar, "$x = $x ;\n")
    d3, _ = env.query_run(query_path=qvar, extra=["--mode", "pattern"])
    env.compare_pattern(d3, query_path=qvar)
    vm = {m["path"]: m for m in d3["matches"]}["src/v.ts"]
    assert vm["captures"] == {"x": "baz"} and vm["line"] == 2

    # Failed-state memoization must collapse repeated wildcard gaps over many
    # identical tokens; without it this no-match search is combinatorial.
    write(os.path.join(env.root, "src/rep.ts"), "a ; " * 400)
    qrep = os.path.join(env.base, "rep.pat")
    write(qrep, " ... ".join(["$v"] * 7) + " ... z ;\n")
    d4, _ = env.run(["query", env.root, "--query", qrep, "--cache", env.cache,
                     "--mode", "pattern", "--incremental", "--top", "1"], timeout=15)
    assert d4["matches"] == [] and d4["stats"]["total_matches"] == 0
    return "repeated metavariables backtrack/unbind; gaps normalize; failed-state memo avoids combinatorial gaps; ref agrees"


def test_pattern_errors_schema_and_plugin_contract():
    env = Env()
    write(os.path.join(env.root, "src/r.js"), "function f() {\n  return x;\n}\n")
    q = os.path.join(env.base, "one.pat")
    write(q, "return\n")
    doc, _ = env.query_run(query_path=q, extra=["--mode", "pattern"])
    env.compare_pattern(doc, query_path=q)
    assert doc["query"]["tokens"] == 1 and doc["query"]["pattern_tokens"] == 1
    assert doc["query"]["wildcards"] == 0 and doc["query"]["variables"] == 0
    assert set(doc) == {"schema", "ok", "mode", "query", "matches", "stats"}
    assert set(doc["query"]) == {"path", "mode", "language", "tokens",
                                 "pattern_tokens", "wildcards", "variables"}
    assert set(doc["stats"]) == {
        "root", "mode", "index", "index_bytes", "files", "dirs", "reused_files",
        "updated_files", "added_files", "removed_files", "renamed_files",
        "scanned", "total_matches", "returned", "elapsed_ms"}
    for m in doc["matches"]:
        assert set(m) == {"path", "mode", "kind", "language", "score", "line",
                          "matched_tokens", "pattern_tokens", "captures", "explanation"}
        assert m["mode"] == "pattern" and m["kind"] == "pattern"
        assert m["line"] == 2 and m["matched_tokens"] == 1 and m["score"] == 1.0

    q_any = os.path.join(env.base, "any.pat")
    write(q_any, "$_\n")
    d_any, _ = env.query_run(query_path=q_any, extra=["--mode", "pattern"])
    env.compare_pattern(d_any, query_path=q_any)
    assert d_any["query"]["tokens"] == 1 and d_any["query"]["pattern_tokens"] == 1
    assert d_any["query"]["variables"] == 0
    assert len(d_any["matches"]) == 1
    am = d_any["matches"][0]
    assert am["path"] == "src/r.js" and am["line"] == 1
    assert am["matched_tokens"] == 1 and am["captures"] == {} and am["score"] == 1.0
    assert am["explanation"] == "structural token-shape pattern match"

    for name, text, code in [
        ("dots.pat", "...\n", "pattern_empty"),
        ("dots2.pat", "... ...\n", "pattern_empty"),
        ("vars.pat", " ".join(f"$v{i}" for i in range(65)) + "\n", "pattern_too_complex"),
        ("wild.pat", " ".join(["tok"] + ["...", "tok"] * 33) + "\n", "pattern_too_complex"),
    ]:
        bad = os.path.join(env.base, name)
        write(bad, text)
        err, rc = env.run(["query", env.root, "--query", bad, "--cache", env.cache,
                           "--mode", "pattern"], expect_ok=False)
        assert rc == 2 and err["ok"] is False, (name, err)
        assert err["error"]["code"] == code, (name, err)

    err, rc = env.run(["query", env.root, "--query", q, "--cache", env.cache,
                       "--mode", "patternx"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err

    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in ('"pattern"', "captures", "pattern_tokens", "scope-aware", "recursive-function"):
        assert needle in plugin, f"plugin missing {needle}"
    return "one-token and $_ patterns allowed; schema stable; empty/complex errors; plugin exposes pattern mode"


def test_pattern_live_scan_no_match_and_incremental():
    env = Env()
    write(os.path.join(env.root, "src/a.ts"), NOISE)
    q = os.path.join(env.base, "live.pat")
    write(q, "$x = $x ;\n")
    d0, _ = env.query_run(query_path=q, extra=["--mode", "pattern"])
    env.compare_pattern(d0, query_path=q)
    assert d0["matches"] == [] and d0["stats"]["total_matches"] == 0
    assert d0["stats"]["index"] == "rebuilt"

    # In-place edit does not change the directory mtime: --trust loads the old
    # index snapshot, but pattern scanning reads live indexed files.
    write(os.path.join(env.root, "src/a.ts"), NOISE + "\nlet value = value;\n")
    d1, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d1, query_path=q)
    assert d1["stats"]["index"] == "loaded"
    assert len(d1["matches"]) == 1 and d1["matches"][0]["path"] == "src/a.ts"
    assert d1["matches"][0]["captures"] == {"x": "value"}

    write(os.path.join(env.root, "src/comment.ts"),
          "// foo = foo ;\nconst s = \"bar = bar ;\";\n")
    d2, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--incremental"])
    env.compare_pattern(d2, query_path=q)
    assert d2["stats"]["index"] == "updated" and d2["stats"]["files"] == 2
    assert [m["path"] for m in d2["matches"]] == ["src/a.ts"]
    return "pattern scans indexed files live; comments/strings ignored; incremental add handled"


def test_bloom_sidecar_pattern_live_safety_and_recovery():
    env = Env()
    write(os.path.join(env.root, "src/a.ts"), NOISE)
    q = os.path.join(env.base, "rare.pat")
    write(q, "rareAlpha ( $x )\n")
    sidecar = env.cache + ".bloom"
    d0, _ = env.query_run(query_path=q, extra=["--mode", "pattern"])
    env.compare_pattern(d0, query_path=q)
    assert d0["matches"] == [] and os.path.isfile(sidecar), d0["stats"]
    assert d0["stats"]["scanned"] == 0, d0["stats"]

    # Editing the file in place moves its ctime: the stale bloom entry must
    # not hide the new match under --trust.
    write(os.path.join(env.root, "src/a.ts"),
          NOISE + "\nconst rareAlpha = rareBeta + rareGamma + rareDelta; rareAlpha(rareValue);\n")
    d1, _ = env.query_run(query_path=q,
                          extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d1, query_path=q)
    assert len(d1["matches"]) == 1 and d1["matches"][0]["path"] == "src/a.ts"
    assert d1["matches"][0]["captures"] == {"x": "rareValue"}

    # Missing or corrupt sidecar is advisory only: live matches still work,
    # and the next index run rebuilds the bloom for reused files.
    os.remove(sidecar)
    d2, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d2, query_path=q)
    assert len(d2["matches"]) == 1
    with open(sidecar, "wb") as f:
        f.write(b"GPBLM001" + b"\x00" * 32)
    d3, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d3, query_path=q)
    assert len(d3["matches"]) == 1
    idx, _ = env.run(["index", env.root, "--cache", env.cache])
    assert idx["mode"] == "updated" and os.path.isfile(sidecar)
    with open(sidecar, "rb") as f:
        assert f.read(8) == b"GPBLM005"
    d4, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d4, query_path=q)
    assert d4["stats"]["scanned"] == 1, d4["stats"]
    return "bloom sidecar skips definite misses, detects in-place edits, and falls back on missing/corrupt sidecars"


def test_bloom_sidecar_semantic_synonym_and_live_edit():
    env = Env()
    write(os.path.join(env.root, "src/v.ts"),
          "function verifyValue() { return otherThing; }\n")
    q = os.path.join(env.base, "syn.ts")
    write(q, "check beta gamma delta\n")
    d0, _ = env.query_run(query_path=q, extra=["--mode", "semantic"])
    env.compare_semantic(d0, query_path=q)
    assert len(d0["matches"]) == 1 and d0["matches"][0]["path"] == "src/v.ts"
    assert d0["matches"][0]["shared_terms"] == ["check"], d0["matches"]

    # A bloom-negative file that gains a query term in place must be scanned
    # live under --trust rather than skipped from the stale sidecar.
    env2 = Env()
    f2 = os.path.join(env2.root, "src/no.ts")
    write(f2, NOISE)
    q2 = os.path.join(env2.base, "absent.ts")
    write(q2, "xylophone quasar nebula zephyr\n")
    n0, _ = env2.query_run(query_path=q2, extra=["--mode", "semantic"])
    env2.compare_semantic(n0, query_path=q2)
    assert n0["matches"] == [] and n0["stats"]["scanned"] == 0, n0["stats"]
    write(f2, NOISE + "\nconst xylophone = quasar + nebula + zephyr;\n")
    n1, _ = env2.query_run(query_path=q2,
                           extra=["--mode", "semantic", "--trust"])
    env2.compare_semantic(n1, query_path=q2)
    assert len(n1["matches"]) == 1 and n1["matches"][0]["path"] == "src/no.ts"
    assert sorted(n1["matches"][0]["shared_terms"]) == [
        "nebula", "quasar", "xylophone", "zephyr"]
    return "canonical semantic bloom respects synonyms and live in-place edits"


def test_bloom_sidecar_migration_checksum_and_rename():
    env = Env()
    fpath = os.path.join(env.root, "src/comment.ts")
    write(fpath, "// rareAlpha\nconst x = 1;\n")
    q = os.path.join(env.base, "rare.pat")
    write(q, "rareAlpha\n")
    sidecar = env.cache + ".bloom"
    d0, _ = env.query_run(query_path=q, extra=["--mode", "pattern"])
    env.compare_pattern(d0, query_path=q)
    assert d0["matches"] == [] and d0["stats"]["scanned"] == 0, d0["stats"]

    # Flip only the trailing checksum byte: magic stays intact, but the
    # sidecar must be rejected and the raw comment anchor forces a live scan.
    with open(sidecar, "r+b") as f:
        f.seek(-1, os.SEEK_END)
        b = f.read(1)
        f.seek(-1, os.SEEK_END)
        f.write(bytes([b[0] ^ 0xFF]))
    d1, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d1, query_path=q)
    assert d1["matches"] == [] and d1["stats"]["scanned"] == 1, d1["stats"]

    # Reused files with no changes rebuild a missing sidecar during a normal
    # incremental index run, without marking the index itself as updated.
    os.remove(sidecar)
    idx, _ = env.run(["index", env.root, "--cache", env.cache])
    assert idx["mode"] == "unchanged" and idx["reused_files"] == 1, idx
    assert os.path.isfile(sidecar)
    with open(sidecar, "rb") as f:
        assert f.read(8) == b"GPBLM005"
    d2, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d2, query_path=q)
    assert d2["matches"] == [] and d2["stats"]["scanned"] == 0, d2["stats"]

    # A renamed file keeps reused fingerprints but gets a bloom entry keyed by
    # its new path, so the sidecar preflight still skips the comment-only file.
    os.rename(fpath, os.path.join(env.root, "src/renamed.ts"))
    idx2, _ = env.run(["index", env.root, "--cache", env.cache])
    assert idx2["renamed_files"] == 1, idx2
    d3, _ = env.query_run(query_path=q, extra=["--mode", "pattern", "--trust"])
    env.compare_pattern(d3, query_path=q)
    assert d3["matches"] == [] and d3["stats"]["scanned"] == 0, d3["stats"]
    return "sidecar checksum reject, unchanged-cache migration, and rename rekey all fall back safely"


def test_patch_diff_rename_fixed_exclusion_and_schema():
    env = Env()
    write(os.path.join(env.root, "lib/fixed.js"), '''function run(x) {
  safeExec(x);
  return x;
}
''')
    write(os.path.join(env.root, "lib/sibling.js"), '''function runOther(y) {
  eval(y);
  return y;
}
''')
    write(os.path.join(env.root, "lib/literal.js"), '''function runThird(z) {
  eval(z);
  return z;
}
''')
    write(os.path.join(env.root, "lib/fixed_copy.js"), '''function runCopy(w) {
  safeExec(w);
  return w;
}
''')
    write(os.path.join(env.root, "lib/other.js"), NOISE)
    diff = os.path.join(env.base, "fix.diff")
    write(diff, '''diff --git a/lib/fixed.js b/lib/fixed.js
--- a/lib/fixed.js
+++ b/lib/fixed.js
@@ -1,4 +1,4 @@
 function run(x) {
-  eval(x);
+  safeExec(x);
   return x;
 }
''')
    doc, _ = env.run(["patch", env.root, "--diff", diff, "--cache", env.cache])
    assert set(doc) == {"schema", "ok", "mode", "query", "disclaimer", "matches", "stats"}
    assert doc["mode"] == "patch" and doc["ok"] is True
    assert set(doc["query"]) == {
        "mode", "source", "language", "before_tokens", "after_tokens",
        "changed_before_tokens", "changed_after_tokens", "excluded_path"}
    q = doc["query"]
    assert q["source"] == "diff" and q["language"] == "javascript"
    assert q["excluded_path"] == "lib/fixed.js"
    assert q["changed_before_tokens"] == 1 and q["changed_after_tokens"] == 1
    assert "not a security oracle" in doc["disclaimer"]
    assert set(doc["stats"]) == {
        "root", "mode", "index", "index_bytes", "files", "dirs", "reused_files",
        "updated_files", "added_files", "removed_files", "renamed_files",
        "scanned", "preflight_skipped", "excluded_files", "total_matches",
        "returned", "elapsed_ms"}
    assert doc["stats"]["mode"] == "patch" and doc["stats"]["excluded_files"] == 1
    got = {m["path"]: m for m in doc["matches"]}
    # The diff target is excluded by path; the already-fixed copy is excluded by
    # the post-fix raw-token check even though its token shape is identical.
    assert set(got) == {"lib/sibling.js", "lib/literal.js"}, got
    for m in got.values():
        assert m["mode"] == "patch" and m["kind"] == "patch_sibling"
        assert m["language"] == "javascript" and m["line"] == 1
        assert m["shape"] == 1.0 and m["matched_tokens"] == m["query_tokens"]
        assert m["explanation"] and "manual review" in m["explanation"]
        assert set(m) == {
            "path", "mode", "kind", "language", "score", "shape", "raw",
            "line", "matched_tokens", "query_tokens", "explanation"}
    assert [m["score"] for m in doc["matches"]] == sorted(
        [m["score"] for m in doc["matches"]], reverse=True)
    return "patch diff derives pre-fix span, excludes fixed site/copy, and returns ranked siblings with stable schema"


def test_patch_literal_bloom_live_scan_and_preflight():
    env = Env()
    write(os.path.join(env.root, "lib/fixed.js"), '''function hashIt(s) {
  return crypto.createHash("sha256").update(s).digest("hex");
}
''')
    write(os.path.join(env.root, "lib/sibling.js"), '''function hashOther(t) {
  return crypto.createHash("md5").update(t).digest("hex");
}
''')
    write(os.path.join(env.root, "lib/fixed_copy.js"), '''function hashCopy(u) {
  return crypto.createHash("sha256").update(u).digest("hex");
}
''')
    write(os.path.join(env.root, "lib/other.js"), '''function unrelated(alpha, beta) {
  let total = alpha * beta;
  return total;
}
''')
    lit = os.path.join(env.base, "literal.diff")
    write(lit, '''--- a/lib/fixed.js
+++ b/lib/fixed.js
@@ -1,3 +1,3 @@
 function hashIt(s) {
-  return crypto.createHash("md5").update(s).digest("hex");
+  return crypto.createHash("sha256").update(s).digest("hex");
 }
''')
    d0, _ = env.run(["patch", env.root, "--diff", lit, "--cache", env.cache])
    assert [m["path"] for m in d0["matches"]] == ["lib/sibling.js"], d0
    # Literal-only changes have no stable anchor in the changed span, so the
    # bloom preflight must not claim skips; fixed copies still fail the raw check.
    assert d0["stats"]["preflight_skipped"] == 0

    # Structural operator change: '+' is a stable changed-span anchor, so the
    # bloom preflight skips files that cannot contain it.
    write(os.path.join(env.root, "lib/fixed.js"), '''function add(a, b) {
  let result = a - b;
  return result;
}
''')
    write(os.path.join(env.root, "lib/sibling.js"), '''function addOther(x, y) {
  let result = x + y;
  return result;
}
''')
    write(os.path.join(env.root, "lib/fixed_copy.js"), '''function addCopy(m, n) {
  let result = m - n;
  return result;
}
''')
    write(os.path.join(env.root, "lib/other.js"), '''function unrelated(alpha, beta) {
  let total = alpha * beta;
  return total;
}
''')
    write(os.path.join(env.root, "lib/clean.js"), '''function clean(a, b) {
  return a * b;
}
''')
    op = os.path.join(env.base, "operator.diff")
    write(op, '''--- a/lib/fixed.js
+++ b/lib/fixed.js
@@ -1,4 +1,4 @@
 function add(a, b) {
-  let result = a + b;
+  let result = a - b;
   return result;
 }
''')
    d1, _ = env.run(["patch", env.root, "--diff", op, "--cache", env.cache])
    assert [m["path"] for m in d1["matches"]] == ["lib/sibling.js"], d1
    assert d1["stats"]["excluded_files"] == 1
    assert d1["stats"]["preflight_skipped"] >= 2, d1["stats"]
    assert d1["stats"]["scanned"] < d1["stats"]["files"], d1["stats"]

    # Live in-place edit under --trust: the sidecar metadata is stale, so the
    # edited file is scanned live and the newly introduced sibling is found.
    write(os.path.join(env.root, "lib/other.js"), '''function addLive(p, q) {
  let result = p + q;
  return result;
}
''')
    d2, _ = env.run(["patch", env.root, "--diff", op, "--cache", env.cache,
                     "--trust"])
    assert {m["path"] for m in d2["matches"]} == {
        "lib/sibling.js", "lib/other.js"}, d2
    return "literal changes skip no anchors; structural anchors drive bloom skips while stale bloom still live-scans edits"


def test_patch_before_after_multilang_and_errors():
    env = Env()
    write(os.path.join(env.root, "py/fixed.py"), '''def run(x):
    safe_exec(x)
    return x
''')
    write(os.path.join(env.root, "py/sibling.py"), '''def run_other(y):
    eval(y)
    return y
''')
    write(os.path.join(env.root, "py/noise.py"), '''def unrelated(a, b):
    total = a * b
    return total
''')
    before = os.path.join(env.base, "before.py")
    after = os.path.join(env.base, "after.py")
    write(before, "def run(x):\n    eval(x)\n    return x\n")
    write(after, "def run(x):\n    safe_exec(x)\n    return x\n")
    doc, _ = env.run(["patch", env.root, "--before", before, "--after", after,
                      "--cache", env.cache])
    assert doc["query"]["source"] == "before_after"
    assert doc["query"]["language"] == "python"
    assert doc["query"]["excluded_path"] == ""
    # fixed.py has the post-fix raw token and is excluded; sibling.py is the
    # pre-fix sibling.  Python shape detection comes from the file extension.
    assert [m["path"] for m in doc["matches"]] == ["py/sibling.py"], doc
    assert doc["stats"]["excluded_files"] == 0

    diff_ok = os.path.join(env.base, "ok.diff")
    write(diff_ok, '''--- a/a.py
+++ b/a.py
@@ -1,3 +1,3 @@
 def a():
-    eval(x)
+    safe_exec(x)
     return x
''')
    cases = [
        (["patch", env.root], "usage"),
        (["patch", env.root, "--before", before], "usage"),
        (["patch", env.root, "--diff", diff_ok, "--before", before], "usage"),
        (["patch", env.root, "--diff", diff_ok, "--query", before], "usage"),
        (["query", env.root, "--query", before, "--diff", diff_ok], "usage"),
        (["patch", env.root, "--diff", os.path.join(env.base, "missing.diff")],
         "patch_read_failed"),
        (["patch", env.root, "--before", os.path.join(env.base, "missing.py"),
          "--after", after], "patch_read_failed"),
    ]
    for args, code in cases:
        err, rc = env.run(args, expect_ok=False)
        assert rc == 2 and err["ok"] is False and err["error"]["code"] == code, (args, err)
        assert set(err) == {"schema", "ok", "error"}
    bad = os.path.join(env.base, "bad.diff")
    write(bad, "this is not a unified diff\n")
    err, rc = env.run(["patch", env.root, "--diff", bad, "--cache", env.cache],
                      expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "patch_invalid", err
    err, rc = env.run(["patch", env.root, "--before", before, "--after", before,
                       "--cache", env.cache], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "patch_nochange", err
    short_b = os.path.join(env.base, "short_b.py")
    short_a = os.path.join(env.base, "short_a.py")
    write(short_b, "x\n")
    write(short_a, "y\n")
    err, rc = env.run(["patch", env.root, "--before", short_b, "--after", short_a,
                       "--cache", env.cache], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "patch_too_short", err
    empty_diff = os.path.join(env.base, "newfile.diff")
    write(empty_diff, '''--- /dev/null
+++ b/new.js
@@ -0,0 +1,3 @@
+function fresh() {
+  return 1;
+}
''')
    err, rc = env.run(["patch", env.root, "--diff", empty_diff,
                       "--cache", env.cache], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "patch_empty", err
    over_b = os.path.join(env.base, "over_b.py")
    over_a = os.path.join(env.base, "over_a.py")
    write(over_b, "alpha " * 1001 + "\n")
    write(over_a, "alpha " * 999 + " beta\n")
    err, rc = env.run(["patch", env.root, "--before", over_b, "--after", over_a,
                       "--cache", env.cache], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "patch_too_large", err
    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in ("diff_path", "before_path", "after_path", "patch_sibling",
                   'args = ["patch", root]', '"--diff"', '"--before"',
                   '"--after"', "not a security oracle"):
        assert needle in plugin, f"plugin missing {needle}"
    return "before/after Python works; patch validates usage/read/diff/no-change/short/empty/limit errors; plugin exposes patch inputs"


def test_drift_explain_diff_blocks_and_ansi():
    env = Env()
    qpath = os.path.join(env.base, "query.js")
    q = '''function compute(x) {
  let base = 2;
  let wait = base;
  if (wait < x) {
    wait = wait * 2;
  }
  let done = wait + 1;
  return done;
}
'''
    write(qpath, q)
    write(os.path.join(env.root, "ren.js"), q.replace("compute", "calc").replace("= 2", "= 7"))
    write(os.path.join(env.root, "ins.js"), '''function compute(x) {
  let base = 2;
  let wait = base;
  if (wait < x) {
    wait = wait * 2;
  }
  log(wait);
  let done = wait + 1;
  return done;
}
''')
    write(os.path.join(env.root, "del.js"), '''function compute(x) {
  let base = 2;
  if (wait < x) {
    wait = wait * 2;
  }
  let done = wait + 1;
  return done;
}
''')
    write(os.path.join(env.root, "mov.js"), '''function compute(x) {
  let base = 2;
  let wait = base;
  let done = wait + 1;
  if (wait < x) {
    wait = wait * 2;
  }
  return done;
}
''')
    base_args = ["query", env.root, "--query", qpath, "--cache", env.cache]
    default, _ = env.run(base_args + ["--top", "100"])
    assert set(default) == {"schema", "ok", "mode", "query", "matches", "stats"}
    assert set(default["query"]) == {
        "path", "mode", "language", "tokens", "fingerprints", "min_shape"}
    assert set(default["stats"]) == {
        "root", "mode", "index", "index_bytes", "files", "dirs", "reused_files",
        "updated_files", "added_files", "removed_files", "renamed_files",
        "candidates", "verified", "total_matches", "returned", "elapsed_ms"}
    for m in default["matches"]:
        assert set(m) == {
            "path", "mode", "kind", "language", "score", "shape", "exact",
            "line", "matched_tokens", "query_tokens"}
        assert "drift" not in m and "explanation" not in m
    assert {m["path"] for m in default["matches"]} == {"ren.js", "ins.js"}

    doc, _ = env.run(base_args + ["--explain", "--diff", "--min-shape", "0.0",
                                  "--top", "20"])
    assert set(doc) == {"schema", "ok", "mode", "query", "matches", "stats"}
    assert set(doc["query"]) == {
        "path", "mode", "language", "tokens", "fingerprints", "min_shape",
        "explain", "diff"}
    assert doc["query"]["explain"] is True and doc["query"]["diff"] is True
    assert set(doc["stats"]) == set(default["stats"])
    assert doc["stats"]["total_matches"] == 4
    got = {m["path"]: m for m in doc["matches"]}
    assert set(got) == {"ren.js", "ins.js", "del.js", "mov.js"}
    summary_keys = {"rename", "literal", "insert", "delete", "gap", "move", "unchanged"}
    change_keys = {"op", "tokens", "query", "candidate", "query_line", "candidate_line"}
    for m in got.values():
        assert set(m) == {
            "path", "mode", "kind", "language", "score", "shape", "exact",
            "line", "matched_tokens", "query_tokens", "explanation", "drift"}
        assert "token-shape match; block brace 1-9; drift " in m["explanation"]
        assert set(m["drift"]) == {"block", "summary", "changes", "diff", "truncated"}
        assert m["drift"]["truncated"] is False
        assert m["drift"]["block"] == {"kind": "brace", "start_line": 1, "end_line": 9}
        assert set(m["drift"]["summary"]) == summary_keys
        for c in m["drift"]["changes"]:
            assert set(c) == change_keys
        for d in m["drift"]["diff"]:
            assert set(d) == {"tag", "op", "line", "text"}
            assert d["tag"] in ("-", "+")

    ren = got["ren.js"]
    assert ren["kind"] == "renamed"
    assert ren["drift"]["summary"] == {
        "rename": 1, "literal": 1, "insert": 0, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 39}
    assert ren["drift"]["changes"] == [
        {"op": "rename", "tokens": 1, "query": "compute", "candidate": "calc",
         "query_line": 1, "candidate_line": 1},
        {"op": "literal", "tokens": 1, "query": "2", "candidate": "7",
         "query_line": 2, "candidate_line": 2},
    ]
    assert ren["drift"]["diff"] == [
        {"tag": "-", "op": "rename", "line": 1, "text": "compute"},
        {"tag": "+", "op": "rename", "line": 1, "text": "calc"},
        {"tag": "-", "op": "literal", "line": 2, "text": "2"},
        {"tag": "+", "op": "literal", "line": 2, "text": "7"},
    ]
    ins = got["ins.js"]
    assert ins["kind"] == "partial"
    assert ins["drift"]["summary"] == {
        "rename": 0, "literal": 0, "insert": 5, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 41}
    assert ins["drift"]["changes"] == [
        {"op": "insert", "tokens": 5, "query": "", "candidate": "log ( wait ) ;",
         "query_line": 0, "candidate_line": 7}]
    assert ins["drift"]["diff"] == [
        {"tag": "+", "op": "insert", "line": 7, "text": "log ( wait ) ;"}]
    delm = got["del.js"]
    assert delm["kind"] == "partial"
    assert delm["drift"]["summary"] == {
        "rename": 0, "literal": 0, "insert": 0, "delete": 5,
        "gap": 0, "move": 0, "unchanged": 36}
    assert delm["drift"]["changes"] == [
        {"op": "delete", "tokens": 5, "query": "; let wait = base", "candidate": "",
         "query_line": 2, "candidate_line": 0}]
    assert delm["drift"]["diff"] == [
        {"tag": "-", "op": "delete", "line": 2, "text": "; let wait = base"}]
    mov = got["mov.js"]
    assert mov["kind"] == "partial"
    assert mov["drift"]["summary"] == {
        "rename": 0, "literal": 0, "insert": 0, "delete": 0,
        "gap": 0, "move": 7, "unchanged": 34}
    assert mov["drift"]["changes"] == [
        {"op": "move", "tokens": 7, "query": "let done = wait + 1 ;",
         "candidate": "; let done = wait + 1", "query_line": 7, "candidate_line": 3}]
    assert [d["tag"] for d in mov["drift"]["diff"]] == ["-", "+"]
    assert all(d["op"] == "move" for d in mov["drift"]["diff"])

    only_explain, _ = env.run(base_args + ["--explain", "--min-shape", "0.0",
                                           "--top", "20"])
    assert set(only_explain["query"]) == {
        "path", "mode", "language", "tokens", "fingerprints", "min_shape", "explain"}
    for m in only_explain["matches"]:
        assert set(m["drift"]) == {"block", "summary", "changes", "truncated"}

    envvars = dict(os.environ)
    envvars.pop("GPROBE_CACHE_DIR", None)
    ansi = subprocess.run(
        [GPROBE] + base_args + ["--explain", "--diff", "--format", "ansi",
                                "--min-shape", "0.0", "--top", "4"],
        capture_output=True, text=True, env=envvars, timeout=90)
    assert ansi.returncode == 0 and not ansi.stderr, ansi.stderr
    assert not ansi.stdout.lstrip().startswith("{")
    assert "\x1b[" in ansi.stdout
    for needle in ("gprobe query", "block=brace", "drift:", "rename", "literal",
                   "insert", "delete", "move", "compute", "calc", "log ( wait ) ;"):
        assert needle in ansi.stdout, needle
    bare_ansi = subprocess.run(
        [GPROBE] + base_args + ["--ansi", "--top", "1"],
        capture_output=True, text=True, env=envvars, timeout=90)
    assert bare_ansi.returncode == 0 and "\x1b[" in bare_ansi.stdout
    assert "drift:" not in bare_ansi.stdout
    json_doc, _ = env.run(base_args + ["--format", "json", "--explain", "--top", "1"])
    assert "matches" in json_doc and len(json_doc["matches"]) == 1

    invalid = [
        ["--per-file", "0"], ["--per-file", "101"], ["--per-file", "abc"],
        ["--per-file"], ["--format", "xml"], ["--format"],
        ["--diff", qpath],
        ["--mode", "semantic", "--explain"],
        ["--mode", "semantic", "--diff"],
        ["--mode", "semantic", "--per-file", "1"],
        ["--mode", "semantic", "--format", "ansi"],
    ]
    for extra in invalid:
        err, rc = env.run(base_args + extra, expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", (extra, err)
        assert set(err) == {"schema", "ok", "error"}
        assert set(err["error"]) == {"code", "message"}
    pat_err, rc = env.run(["query", env.root, "--pattern", "foo bar", "--per-file", "2",
                           "--cache", env.cache], expect_ok=False)
    assert rc == 2 and pat_err["error"]["code"] == "usage", pat_err
    return "braces drift explain/diff classes; default schema stable; ANSI gated; option errors"


def test_drift_blocks_python_ruby_shell_and_gap():
    env = Env()

    def fixture(name, ext, query_text, files, extra_top=20):
        root = os.path.join(env.base, name + "_root")
        cache = os.path.join(env.base, name + ".gpb")
        query = os.path.join(env.base, name + "_query" + ext)
        write(query, query_text)
        for path, text in files.items():
            write(os.path.join(root, path), text)
        doc, _ = env.run(["query", root, "--query", query, "--cache", cache,
                          "--explain", "--min-shape", "0.0", "--top", str(extra_top)])
        return doc

    py_q = '''def compute(x):
    base = 2
    wait = base
    if wait < x:
        wait = wait * 2
    done = wait + 1
    return done
'''
    py = fixture("py", ".py", py_q, {"p_ren.py": "def helper():\n    return 1\n\n" + py_q.replace(
        "def compute(x):", "def calc(x):").replace("base = 2", "base = 7")})
    assert len(py["matches"]) == 1 and py["matches"][0]["path"] == "p_ren.py"
    pm = py["matches"][0]
    assert pm["kind"] == "renamed" and pm["line"] == 4
    assert pm["drift"]["block"] == {"kind": "indent", "start_line": 1, "end_line": 7}
    assert pm["drift"]["summary"] == {
        "rename": 1, "literal": 1, "insert": 0, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 27}
    assert [c["op"] for c in pm["drift"]["changes"]] == ["rename", "literal"]

    rb_q = '''def compute(x)
  base = 2
  wait = base
  if wait < x
    wait = wait * 2
  end
  done = wait + 1
  return done
end
'''
    rb = fixture("rb", ".rb", rb_q, {"r_ren.rb": "def helper\n  return 1\nend\n\n" + rb_q.replace(
        "def compute(x)", "def calc(x)").replace("base = 2", "base = 7")})
    assert len(rb["matches"]) == 1 and rb["matches"][0]["path"] == "r_ren.rb"
    rm = rb["matches"][0]
    assert rm["kind"] == "renamed" and rm["line"] == 5
    assert rm["drift"]["block"] == {"kind": "keyword", "start_line": 1, "end_line": 9}
    assert rm["drift"]["summary"] == {
        "rename": 1, "literal": 1, "insert": 0, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 27}

    sh_q = '''compute() {
  base=2
  wait=$base
  if [ "$wait" -lt "$1" ]; then
    wait=$((wait * 2))
  fi
  done=$((wait + 1))
  echo "$done"
}
'''
    sh = fixture("sh", ".sh", sh_q, {"s_ins.sh": '''compute() {
  base=2
  wait=$base
  echo "$wait"
  if [ "$wait" -lt "$1" ]; then
    wait=$((wait * 2))
  fi
  done=$((wait + 1))
  echo "$done"
}
'''})
    assert len(sh["matches"]) == 1 and sh["matches"][0]["path"] == "s_ins.sh"
    sm = sh["matches"][0]
    assert sm["kind"] == "partial"
    assert sm["drift"]["block"] == {"kind": "brace", "start_line": 1, "end_line": 9}
    assert sm["drift"]["summary"] == {
        "rename": 0, "literal": 0, "insert": 2, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 43}
    assert sm["drift"]["changes"] == [
        {"op": "insert", "tokens": 2, "query": "", "candidate": 'echo "$wait"',
         "query_line": 0, "candidate_line": 4}]

    # Shell keyword block: query is an if/fi block nested inside a function that
    # has an earlier if/fi block (verifies keyword stack reuse/scope bounds).
    sh_if_q = '''if [ "$wait" -lt "$1" ]; then
  wait=$((wait * 2))
fi
'''
    sh_if = fixture("shif", ".sh", sh_if_q, {"s_if.sh": '''compute() {
  if [ "$other" -lt 1 ]; then
    other=1
  fi
  if [ "$pause" -lt "$1" ]; then
    pause=$((pause * 3))
  fi
  echo "$pause"
}
'''})
    assert len(sh_if["matches"]) == 1 and sh_if["matches"][0]["path"] == "s_if.sh"
    sim = sh_if["matches"][0]
    assert sim["kind"] == "renamed" and sim["line"] == 5
    assert sim["drift"]["block"] == {"kind": "keyword", "start_line": 1, "end_line": 3}
    smm = sim["drift"]["summary"]
    # Double-quoted shell "$var" tokens are string literals; identifier wait
    # and literal 2/3 are separate drift classes.
    assert smm == {
        "rename": 2, "literal": 2, "insert": 0, "delete": 0,
        "gap": 0, "move": 0, "unchanged": 16}
    assert set(c["op"] for c in sim["drift"]["changes"]) == {"rename", "literal"}

    gap_q = '''async function compute(x) {
  let base = 2;
  let wait = base;
  if (wait < x) {
    wait = wait * 2;
  }
  let done = wait + 1;
  return done;
}
'''
    gap = fixture("gap", ".js", gap_q, {"c.js": gap_q.replace("async ", "", 1)})
    assert len(gap["matches"]) == 1 and gap["matches"][0]["path"] == "c.js"
    gm = gap["matches"][0]
    assert gm["kind"] == "partial"
    assert gm["drift"]["block"] == {"kind": "brace", "start_line": 1, "end_line": 9}
    assert gm["drift"]["summary"] == {
        "rename": 0, "literal": 0, "insert": 0, "delete": 0,
        "gap": 1, "move": 0, "unchanged": 41}
    assert gm["drift"]["changes"] == [
        {"op": "gap", "tokens": 1, "query": "async", "candidate": "",
         "query_line": 1, "candidate_line": 0}]
    return "indent/brace/keyword block scopes; gap classification on partial edges"


def test_multimatch_per_file_options_and_plugin_contract():
    env = Env()
    query = os.path.join(env.base, "q.js")
    q = "function compute(x) { let base = 2; let wait = base; return wait + 1; }\n"
    write(query, q)
    write(os.path.join(env.root, "m.js"), '''function alpha(x) { let base = 9; let wait = base; return wait + 1; }
function beta(x) { let base = 5; let wait = base; return wait + 1; }
function gamma(x) { let base = 7; let wait = base; return wait + 1; }
''')
    base_args = ["query", env.root, "--query", query, "--cache", env.cache, "--explain"]

    one, _ = env.run(base_args)
    assert len(one["matches"]) == 1 and one["matches"][0]["line"] == 1
    assert "per_file" not in one["query"]
    assert set(one["matches"][0]["drift"]) == {"block", "summary", "changes", "truncated"}

    names = {1: "alpha", 2: "beta", 3: "gamma"}
    for per_file, expected_lines in ((2, [1, 2]), (3, [1, 2, 3]), (4, [1, 2, 3])):
        doc, _ = env.run(base_args + ["--per-file", str(per_file)])
        assert doc["query"]["per_file"] == per_file
        assert doc["stats"]["total_matches"] == len(expected_lines)
        assert len(doc["matches"]) == len(expected_lines)
        lines = [m["line"] for m in doc["matches"]]
        assert sorted(lines) == expected_lines and len(lines) == len(set(lines))
        for m in doc["matches"]:
            assert m["path"] == "m.js" and m["kind"] == "renamed"
            assert m["matched_tokens"] == m["query_tokens"]
            assert m["drift"]["block"] == {"kind": "brace", "start_line": 1,
                                           "end_line": 1}
            assert m["drift"]["summary"] == {
                "rename": 1, "literal": 1, "insert": 0, "delete": 0,
                "gap": 0, "move": 0, "unchanged": 20}
            changed_names = [c["candidate"] for c in m["drift"]["changes"]
                             if c["op"] == "rename"]
            assert changed_names == [names[m["line"]]]

    capped, _ = env.run(base_args + ["--per-file", "3", "--top", "2"])
    assert capped["stats"]["total_matches"] == 3
    assert capped["stats"]["returned"] == 2 and len(capped["matches"]) == 2
    many, _ = env.run(base_args + ["--per-file", "100", "--top", "100"])
    assert len(many["matches"]) == 3 and many["query"]["per_file"] == 100

    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in (
        "interface GprobeDrift", "interface GprobeDriftChange",
        "interface GprobeDriftDiffLine", "drift?: GprobeDrift",
        "explain?: boolean", "diff?: boolean", "per_file?: number",
        'format?: "json" | "markdown"', "explain: {", "diff: {", "per_file: {",
        "format: {", "renderMarkdown", 'format === "markdown"',
        'args.push("--explain")', 'args.push("--per-file"', 'args.push("--diff")',
        "explain, diff, and per_file are only valid in structural mode.",
        "token drift classifications", "rename, literal, insert, delete, gap, move",
        "multiple non-overlapping occurrences per file",
    ):
        assert needle in plugin, f"plugin missing {needle}"
    return "per-file multi-match, top cap, overlapping-free lines, and plugin schema/render contract"


def test_cross_language_role_shapes_and_conformance():
    env = Env()
    qflow = os.path.join(env.base, "flow.js")
    flow = "function flow() { if (true) { return; } else { return; } }\n"
    write(qflow, flow)
    write(os.path.join(env.root, "src/js.js"), flow)
    write(os.path.join(env.root, "src/rust.rs"),
          "fn flow() { if (true) { return; } else { return; } }\n")
    write(os.path.join(env.root, "src/go.go"),
          "func flow() { if (true) { return; } else { return; } }\n")
    write(os.path.join(env.root, "src/py.py"),
          "a = True; b = None; c = False\n")
    write(os.path.join(env.root, "src/lit.js"),
          "a = true; b = null; c = false;\n")
    write(os.path.join(env.root, "src/decoy.rb"),
          "class TotallyDifferent; end; puts 1;\n")

    # Default mode keeps its exact schema and does not match fn/func variants
    # under a token-shape threshold above their token_shape.
    default, _ = env.query_run(query_path=qflow,
                               extra=["--min-shape", "0.98", "--top", "10"],
                               refresh=True)
    assert set(default["query"]) == {
        "path", "mode", "language", "tokens", "fingerprints", "min_shape"}
    assert set(default["matches"][0]) == {
        "path", "mode", "kind", "language", "score", "shape", "exact",
        "line", "matched_tokens", "query_tokens"}
    assert {m["path"] for m in default["matches"]} == {"src/js.js"}

    cross, _ = env.query_run(query_path=qflow,
                             extra=["--cross-language", "--min-shape", "0.98",
                                    "--top", "10"])
    assert cross["query"]["cross_language"] is True
    assert set(cross["query"]) == {
        "path", "mode", "language", "tokens", "fingerprints", "min_shape",
        "cross_language"}
    assert cross["stats"]["candidates"] == cross["stats"]["files"]
    assert cross["stats"]["verified"] == cross["stats"]["files"]
    by_path = {m["path"]: m for m in cross["matches"]}
    assert {"src/js.js", "src/rust.rs", "src/go.go"} <= set(by_path), by_path
    assert by_path["src/js.js"]["kind"] == "exact"
    assert by_path["src/js.js"]["role_shape"] == 1.0
    for pth in ("src/rust.rs", "src/go.go"):
        m = by_path[pth]
        assert m["kind"] == "renamed", m
        assert m["role_shape"] == 1.0, m
        # 18 of 19 tokens match; role threshold passes while token_shape < 0.98.
        assert abs(m["token_shape"] - 18 / 19) < 2e-3, m
        assert m["shape"] == m["token_shape"] == m["exact"], m
        assert abs(m["score"] - (0.70 + 0.30 * m["exact"])) < 2e-3, m
        assert "cross-language structural similarity, not semantic equivalence" in m["explanation"]
        assert set(m) == {
            "path", "mode", "kind", "language", "score", "shape", "exact",
            "token_shape", "role_shape", "line", "matched_tokens",
            "query_tokens", "explanation"}

    # Python bool/null literal roles align with JS true/null/false while the
    # original token shapes remain visibly different.
    pyq = os.path.join(env.root, "src/py.py")
    py_cross, _ = env.query_run(query_path=pyq,
                                extra=["--cross-language", "--top", "10"])
    by_path = {m["path"]: m for m in py_cross["matches"]}
    assert "src/lit.js" in by_path, by_path
    lit = by_path["src/lit.js"]
    assert lit["role_shape"] == 1.0 and lit["kind"] == "renamed", lit
    assert abs(lit["token_shape"] - 8 / 11) < 2e-3, lit
    assert abs(lit["exact"] - 8 / 11) < 2e-3, lit
    assert "not semantic equivalence" in lit["explanation"]
    py_default, _ = env.query_run(query_path=pyq, extra=["--top", "10"])
    assert "src/lit.js" not in {m["path"] for m in py_default["matches"]}

    # Gated drift and ANSI rendering combine with cross-language matching.
    exp, _ = env.run(["query", env.root, "--query", qflow, "--cache", env.cache,
                      "--cross-language", "--explain", "--diff", "--min-shape",
                      "0.98", "--top", "1"])
    em = exp["matches"][0]
    assert exp["query"]["cross_language"] is True
    assert exp["query"]["explain"] is True and exp["query"]["diff"] is True
    assert "cross-language structural similarity, not semantic equivalence" in em["explanation"]
    assert "role_shape=1.0000" in em["explanation"]
    assert set(em["drift"]) == {"block", "summary", "changes", "truncated", "diff"}
    proc = subprocess.run(
        [GPROBE, "query", env.root, "--query", qflow, "--cache", env.cache,
         "--cross-language", "--format", "ansi", "--min-shape", "0.98", "--top", "3"],
        capture_output=True, text=True, timeout=60,
        env={k: v for k, v in os.environ.items() if k != "GPROBE_CACHE_DIR"})
    assert proc.returncode == 0, proc.stderr
    assert "\x1b[" in proc.stdout
    assert "cross_language=role_shape(not semantic equivalence)" in proc.stdout
    assert "token_shape=0.9474" in proc.stdout and "role_shape=1.0000" in proc.stdout

    # Per-language conformance: every existing language profile tokenizes and
    # produces role/token fields with the explicit caveat on a self-match.
    samples = {
        "python": ("py", "def f(x):\n    try:\n        return x\n    except:\n        raise\n"),
        "c": ("c", "int f(int x) { if (x) { return 1; } else { return 0; } }\n"),
        "cpp": ("cpp", "class A { int f(int x) { return x + 1; } };\n"),
        "java": ("java", "class A { int f(int x) { try { return x; } catch (Exception e) { throw e; } } }\n"),
        "typescript": ("ts", "function f(x: number): number { if (x) { return x; } else { return 0; } }\n"),
        "javascript": ("js", "function f(x) { if (x) { return x; } else { return 0; } }\n"),
        "rust": ("rs", "fn f(x) -> i32 { if (x) { return x; } else { return 0; } }\n"),
        "go": ("go", "func f(x int) int { if (x) { return x; } else { return 0; } }\n"),
        "shell": ("sh", "for x in a; do\n  if [ \"$x\" ]; then\n    echo \"$x\"\n  fi\ndone\n"),
        "yaml": ("yaml", "a: true\nb: null\nc: 1\n"),
        "toml": ("toml", "a = true\nb = 1\nc = \"x\"\n"),
        "ruby": ("rb", "def f(x)\n  begin\n    return x\n  rescue\n    raise\n  end\nend\n"),
    }
    for name, (ext, body) in samples.items():
        broot = os.path.join(env.base, "lang-" + name)
        bq = os.path.join(env.base, "q-" + name + "." + ext)
        bcache = os.path.join(env.base, "idx-" + name + ".gpb")
        write(os.path.join(broot, "sample." + ext), body)
        write(bq, body)
        doc, _ = env.run(["query", broot, "--query", bq, "--cache", bcache,
                          "--cross-language", "--top", "5", "--refresh"])
        assert doc["query"]["cross_language"] is True, name
        assert len(doc["matches"]) == 1, (name, doc["matches"])
        m = doc["matches"][0]
        assert m["path"] == "sample." + ext and m["kind"] == "exact", (name, m)
        assert m["token_shape"] == 1.0 and m["role_shape"] == 1.0, (name, m)
        assert "cross-language structural similarity, not semantic equivalence" in m["explanation"], (name, m)

    # Invalid combinations are rejected as structured usage errors.
    for extra in (["--cross-language", "--mode", "semantic"],
                  ["--cross-language", "--mode", "pattern"]):
        err, rc = env.run(["query", env.root, "--query", qflow, "--cache",
                           env.cache] + extra, expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", (extra, err)
    err, rc = env.run(["index", env.root, "--cache", env.cache,
                       "--cross-language"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err
    err, rc = env.run(["patch", env.root, "--diff", qflow,
                       "--cross-language"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err

    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in (
        "token_shape?: number", "role_shape?: number", "cross_language?: boolean",
        "cross_language: {", 'args.push("--cross-language")',
        "explain, diff, and per_file are only valid in structural mode. cross_language is structural-only too.",
        "cross-language structural similarity, not semantic equivalence",
        "not-semantic-equivalence caveat",
    ):
        assert needle in plugin, f"plugin missing {needle}"
    return "cross-language role shapes, both similarity fields, 12-language conformance, gating, and plugin contract"


def test_phase4_language_profiles_and_lexer_edges():
    env = Env()
    # New dialect profiles: extension mapping, all comment styles, string
    # tokenization, self-match and cross-language role fields.
    samples = {
        "php": ("php", "<?php\n// zzcomment\n# zzcomment\n/* zzcomment */\n"
                "function zzcode($x) { return \"zzstring\"; }\n"),
        "csharp": ("cs", "// zzcomment\n/* zzcomment */\n"
                "class A { string zzcode() { foreach (var x in xs) { return \"zzstring\"; } return \"\"; } }\n"),
        "kotlin": ("kt", "// zzcomment\n/* zzcomment */\n"
                "fun zzcode(x: Int): String { return \"zzstring\" }\n"),
        "swift": ("swift", "// zzcomment\n/* zzcomment */\n"
                "func zzcode(_ x: Int) -> String { guard x > 0 else { return \"zzstring\" }; return \"zzstring\" }\n"),
        "sql": ("sql", "-- zzcomment\n/* zzcomment */\n"
                "SELECT 'zzstring' AS zzcode FROM t WHERE x = 1;\n"),
        "lua": ("lua", "-- zzcomment\n--[[ zzcomment ]]\n"
                "local zzcode = [[zzstring]]\nfunction f(x) return x end\n"),
        "dart": ("dart", "// zzcomment\n/* zzcomment */\n"
                "String zzcode(int x) => \"zzstring\";\n"),
        "scala": ("scala", "// zzcomment\n/* zzcomment */\n"
                "def zzcode(x: Int): String = { \"zzstring\" }\n"),
    }
    broot = os.path.join(env.base, "newlangs")
    for name, (ext, body) in samples.items():
        write(os.path.join(broot, "sample." + ext), body)
    bcache = os.path.join(env.base, "newlangs.gpb")
    for name, (ext, body) in samples.items():
        q = os.path.join(env.base, "q-" + name + "." + ext)
        write(q, body)
        doc, _ = env.run(["query", broot, "--query", q, "--cache", bcache,
                          "--cross-language", "--top", "20", "--refresh"])
        assert doc["query"]["language"] == name, (name, doc["query"])
        assert doc["query"]["cross_language"] is True, name
        own = [m for m in doc["matches"] if m["path"] == "sample." + ext]
        assert own, (name, doc["matches"])
        m = own[0]
        assert m["kind"] == "exact" and m["token_shape"] == 1.0 and m["role_shape"] == 1.0, (name, m)
        assert "cross-language structural similarity, not semantic equivalence" in m["explanation"], name

    # Pattern probes prove comments/strings are not tokenized as identifiers
    # and that every new profile still exposes real code tokens.
    def pattern_probe(probe, root, cache, query_name=None, lang=".js"):
        qp = os.path.join(env.base, query_name or ("probe-" + probe.replace(" ", "_").replace("/", "s") + lang))
        write(qp, probe + "\n")
        return env.run(["query", root, "--query", qp, "--cache", cache,
                        "--mode", "pattern", "--top", "30", "--trust"])[0]

    got_code = pattern_probe("zzcode", broot, bcache)
    assert sorted(m["path"] for m in got_code["matches"]) == [
        "sample.cs", "sample.dart", "sample.kt", "sample.lua",
        "sample.php", "sample.scala", "sample.sql", "sample.swift"], got_code
    assert pattern_probe("zzcomment", broot, bcache)["matches"] == []
    assert pattern_probe("zzstring", broot, bcache)["matches"] == []

    # Kotlin `fun` normalizes to FUNC_DECL like JavaScript `function` while
    # token_shape still records the lexical difference.
    kroot = os.path.join(env.base, "kotlin-role")
    write(os.path.join(kroot, "k.kt"), "fun flow() { return }\n")
    qjs = os.path.join(env.base, "flow.js")
    write(qjs, "function flow() { return }\n")
    kdoc, _ = env.run(["query", kroot, "--query", qjs, "--cache",
                       os.path.join(env.base, "kotlin-role.gpb"),
                       "--cross-language", "--min-shape", "0.98", "--refresh"])
    assert kdoc["matches"], kdoc
    km = kdoc["matches"][0]
    assert km["path"] == "k.kt" and km["kind"] == "renamed", km
    assert km["role_shape"] == 1.0 and abs(km["token_shape"] - 6 / 7) < 2e-3, km

    # Extension aliases and shebang detection for the new profiles.
    alias_root = os.path.join(env.base, "aliases")
    aliases = {
        "alias.phtml": ("php", "<?php\nfunction zzcode() { return 1; }\n"),
        "alias.csx": ("csharp", "string zzcode() { return \"x\"; }\n"),
        "alias.kts": ("kotlin", "fun zzcode() { return }\n"),
        "alias.sc": ("scala", "def zzcode(): Int = 1\n"),
        "php_sh.txt": ("php", "#!/usr/bin/env php\nfunction zzcode() { return 1; }\n"),
        "lua_sh.txt": ("lua", "#!/usr/bin/env lua\nlocal zzcode = [[x]]\n"),
    }
    for rel, (lang, body) in aliases.items():
        write(os.path.join(alias_root, rel), body)
    acache = os.path.join(env.base, "aliases.gpb")
    for rel, (lang, body) in aliases.items():
        doc, _ = env.run(["query", alias_root, "--query",
                          os.path.join(alias_root, rel), "--cache", acache,
                          "--top", "20", "--refresh"])
        assert doc["query"]["language"] == lang, (rel, doc["query"])
        own = [m for m in doc["matches"] if m["path"] == rel]
        assert own and own[0]["kind"] == "exact", (rel, doc["matches"])

    # Lexer edge fixtures: explicit token counts plus pattern probes.
    eroot = os.path.join(env.base, "edges")
    edges = {
        "f.py": ("python", 6, "x = f\"hello {y} # zzcomment zzstring\"\n"
                  "y = rf\"\"\"raw {z}\"\"\"\n# zzcomment\n"),
        "r.js": ("javascript", 17, "const re = /a\\/b[/]c/gi;\n"
                  "const div = a / b;\n"
                  "const t = `hi ${x} zzstring`;\n// zzcomment\n"),
        "a.rs": ("rust", 10, "let s = r#\"raw \"quoted\" // zzcomment zzstring\"#;\n"
                  "let t = br\"bytes\";\n// zzcomment\n"),
        "a.java": ("java", 5, "String s = \"\"\"\n"
                    "  hello \"quoted\" // zzcomment zzstring\n  \"\"\";\n"),
        "a.sql": ("sql", 13, "-- zzcomment\n/* zzcomment */\n"
                   "SELECT 'a''b' AS zzcode, 'zzstring' FROM t WHERE x = 1;\n"),
        "a.lua": ("lua", 16, "--[[\nzzcomment zzstring\n]]\n"
                   "local s = [[hello ]]\nlocal t = 'x'\n-- zzcomment\n"
                   "function f(x) return x end\n"),
        "a.sh": ("shell", 4, "cat <<EOF\nzzcomment zzstring\n"
                  "function zzfake() { }\nEOF\necho done # zzcomment\n"),
    }
    for rel, (lang, ntok, body) in edges.items():
        write(os.path.join(eroot, rel), body)
    ecache = os.path.join(env.base, "edges.gpb")
    for rel, (lang, ntok, body) in edges.items():
        doc, _ = env.run(["query", eroot, "--query",
                          os.path.join(eroot, rel), "--cache", ecache,
                          "--top", "20", "--refresh"])
        assert doc["query"]["language"] == lang, (rel, doc["query"])
        assert doc["query"]["tokens"] == ntok, (rel, ntok, doc["query"])
        own = [m for m in doc["matches"] if m["path"] == rel]
        assert own and own[0]["kind"] == "exact", (rel, doc["matches"])
    assert pattern_probe("zzcomment", eroot, ecache)["matches"] == []
    assert pattern_probe("zzstring", eroot, ecache)["matches"] == []
    assert pattern_probe("quoted", eroot, ecache)["matches"] == []
    assert pattern_probe("zzfake", eroot, ecache)["matches"] == []
    divm = pattern_probe("a / b", eroot, ecache)
    assert [(m["path"], m["line"]) for m in divm["matches"]] == [("r.js", 2)], divm
    echom = pattern_probe("echo done", eroot, ecache)
    assert [(m["path"], m["line"]) for m in echom["matches"]] == [("a.sh", 5)], echom

    # New language profiles keep the GPIDX003 index format.
    idx, _ = env.run(["index", broot, "--cache", bcache, "--full"])
    assert idx["schema"] == "gprobe.index.v1" and idx["files"] == 8, idx
    return "8 new dialect profiles (comments/strings/aliases/shebangs), Kotlin role alignment, and lexer edge fixtures"



def test_agent_context_span_receipt_and_plugin():
    env = Env()
    header = "const headerValue = 1;\n"
    footer = "const footerValue = 2;\n"
    write(os.path.join(env.root, "src/a.ts"), header + TARGET + footer)
    write(os.path.join(env.root, "src/b.ts"),
          "const unrelatedValue = 7;\nconst secondValue = 8;\n"
          "const thirdValue = 9;\nconst fourthValue = 10;\n")

    # Default structural schema remains unchanged without agent options.
    plain, _ = env.run(["query", env.root, "--query", env.query,
                        "--cache", env.cache, "--top", "5", "--refresh"])
    assert set(plain) == {"schema", "ok", "mode", "query", "matches", "stats"}
    assert "context_lines" not in plain["query"]
    assert all("span" not in m and "context" not in m for m in plain["matches"])
    assert all(m["path"] != "src/b.ts" for m in plain["matches"])

    # --context adds gated query.context_lines plus span/context per match.
    doc, _ = env.run(["query", env.root, "--query", env.query,
                      "--cache", env.cache, "--top", "5", "--trust",
                      "--context", "1", "--receipt"])
    assert doc["query"]["context_lines"] == 1, doc["query"]
    m = doc["matches"][0]
    assert m["path"] == "src/a.ts"
    assert m["span"] == {"start_line": 2, "end_line": 11}, m["span"]
    cx = m["context"]
    assert cx["start_line"] == 1 and cx["end_line"] == 12, cx
    assert [cl["line"] for cl in cx["lines"]] == list(range(1, 13)), cx
    assert [cl["matched"] for cl in cx["lines"]] == [False] + [True] * 10 + [False], cx
    assert cx["lines"][0]["text"] == "const headerValue = 1;", cx["lines"][0]
    assert cx["lines"][-1]["text"] == "const footerValue = 2;", cx["lines"][-1]
    assert set(cx["lines"][1]) == {"line", "text", "matched"}

    # Receipt is gated, deterministic, and reports snapshot/prefilter counts.
    r = doc["receipt"]
    assert set(r) == {"deterministic", "ordering", "index", "prefilter"}, r
    assert r["deterministic"] is True
    assert r["ordering"] == "score desc, exact desc, fid asc, line asc"
    assert set(r["index"]) == {"format", "version", "snapshot", "bytes", "files", "dirs"}
    assert r["index"]["format"] == "GPIDX003" and r["index"]["version"] == 3, r["index"]
    assert r["index"]["snapshot"].startswith("fnv64:") and len(r["index"]["snapshot"]) == 22
    assert r["index"]["bytes"] == doc["stats"]["index_bytes"]
    assert r["index"]["files"] == doc["stats"]["files"] == 2
    assert r["index"]["dirs"] == doc["stats"]["dirs"]
    assert set(r["prefilter"]) == {"strategy", "candidates", "verified", "skipped"}
    assert r["prefilter"]["strategy"] == "fingerprint_postings", r["prefilter"]
    assert r["prefilter"]["candidates"] == doc["stats"]["candidates"] == 1
    assert r["prefilter"]["verified"] == doc["stats"]["verified"] == 1
    assert r["prefilter"]["skipped"] == 1, r["prefilter"]
    doc2, _ = env.run(["query", env.root, "--query", env.query,
                       "--cache", env.cache, "--top", "5", "--trust",
                       "--context", "1", "--receipt"])
    assert doc2["receipt"] == r, (doc2["receipt"], r)

    # context=0 returns only the matched span lines.
    zero, _ = env.run(["query", env.root, "--query", env.query,
                       "--cache", env.cache, "--top", "1", "--trust",
                       "--context", "0"])
    zm = zero["matches"][0]
    assert zero["query"]["context_lines"] == 0
    assert zm["span"] == {"start_line": 2, "end_line": 11}
    assert [cl["line"] for cl in zm["context"]["lines"]] == list(range(2, 12))
    assert all(cl["matched"] for cl in zm["context"]["lines"])
    assert "receipt" not in zero

    # Long/UTF-8 context lines truncate to <=240 bytes with an ellipsis and
    # remain valid UTF-8 JSON.
    lroot = os.path.join(env.base, "longctx")
    lq = os.path.join(env.base, "longq.ts")
    long_body = ("function zzLongName(alpha, beta, gamma) {\n"
                 "  const s = \"" + ("é" * 200) + "\"; // tail\n}\n")
    write(os.path.join(lroot, "long.ts"), long_body)
    write(lq, "function zzLongName(alpha, beta, gamma) {\n")
    ldoc, _ = env.run(["query", lroot, "--query", lq, "--cache",
                       os.path.join(env.base, "longctx.gpb"),
                       "--context", "1", "--refresh"])
    lcx = ldoc["matches"][0]["context"]
    long_line = [cl for cl in lcx["lines"] if cl["line"] == 2][0]
    assert long_line["text"].endswith("..."), long_line["text"][-30:]
    assert len(long_line["text"].encode("utf-8")) <= 240, len(long_line["text"].encode("utf-8"))

    # Pattern/semantic/cross-language receipts use their own strategies and
    # consistent index/prefilter schema.
    patq = os.path.join(env.base, "probe.pat")
    write(patq, "computeBackoffWindow\n")
    pdoc, _ = env.run(["query", env.root, "--query", patq, "--cache", env.cache,
                       "--mode", "pattern", "--receipt", "--trust", "--top", "5"])
    pr = pdoc["receipt"]
    assert pr["ordering"] == "score desc, run asc, fid asc"
    assert pr["prefilter"]["strategy"] == "token_floor_bloom_raw_anchors", pr
    assert pr["prefilter"]["candidates"] == pdoc["stats"]["files"] == 2
    assert pr["prefilter"]["verified"] == pdoc["stats"]["scanned"]
    assert pr["prefilter"]["skipped"] == 1, pr
    assert pr["index"]["snapshot"] == r["index"]["snapshot"]
    pdoc2, _ = env.run(["query", env.root, "--query", patq, "--cache", env.cache,
                        "--mode", "pattern", "--receipt", "--trust", "--top", "5"])
    assert pdoc2["receipt"] == pr

    sdoc, _ = env.run(["query", env.root, "--query", env.query, "--cache",
                       env.cache, "--mode", "semantic", "--receipt",
                       "--trust", "--top", "5"])
    sr = sdoc["receipt"]
    assert sr["ordering"] == "score desc, dot desc, fid asc"
    assert sr["prefilter"]["strategy"] == "bloom_lexical_anchors"
    assert sr["prefilter"]["candidates"] == sdoc["stats"]["files"] == 2
    assert sr["prefilter"]["verified"] == sdoc["stats"]["scanned"]
    assert 0 <= sr["prefilter"]["skipped"] <= 2

    cdoc, _ = env.run(["query", env.root, "--query", env.query, "--cache",
                       env.cache, "--cross-language", "--receipt",
                       "--trust", "--top", "5"])
    cr = cdoc["receipt"]
    assert cr["prefilter"]["strategy"] == "full_scan_cross_language"
    assert cr["prefilter"]["candidates"] == cdoc["stats"]["files"] == 2
    assert cr["prefilter"]["skipped"] == 0
    assert cr["prefilter"]["verified"] == cdoc["stats"]["verified"]

    # Patch receipts retain patch ordering and count both preflight skips
    # and the excluded diff target as skipped files.
    before = os.path.join(env.base, "before.ts")
    after = os.path.join(env.base, "after.ts")
    write(before, TARGET)
    write(after, TARGET.replace("wait * 2", "wait * 3"))
    pdiff, _ = env.run(["patch", env.root, "--before", before, "--after", after,
                        "--cache", env.cache, "--receipt", "--trust", "--top", "5"])
    prc = pdiff["receipt"]
    assert set(prc) == {"deterministic", "ordering", "index", "prefilter"}
    assert prc["deterministic"] is True
    assert prc["ordering"] == "score desc, run desc, fid asc, line asc"
    assert set(prc["index"]) == {"format", "version", "snapshot", "bytes", "files", "dirs"}
    assert set(prc["prefilter"]) == {"strategy", "candidates", "verified", "skipped"}
    assert prc["prefilter"]["strategy"] == "full_scan_no_anchors", prc["prefilter"]
    assert prc["prefilter"]["candidates"] == pdiff["stats"]["files"] == 2
    assert prc["prefilter"]["verified"] == pdiff["stats"]["scanned"]
    assert prc["prefilter"]["skipped"] == (
        pdiff["stats"]["preflight_skipped"] + pdiff["stats"]["excluded_files"]), prc
    assert prc["index"]["snapshot"] == r["index"]["snapshot"]
    pdiff2, _ = env.run(["patch", env.root, "--before", before, "--after", after,
                         "--cache", env.cache, "--receipt", "--trust", "--top", "5"])
    assert pdiff2["receipt"] == prc

    # Option validation and gating.
    for bad in (["--context", "21"], ["--context", "-1"], ["--context", "x"],
                ["--context"], ["--context", "1", "--format", "ansi"],
                ["--receipt", "--format", "ansi"],
                ["--context", "1", "--mode", "semantic"],
                ["--context", "1", "--mode", "pattern"]):
        err, rc = env.run(["query", env.root, "--query", env.query,
                           "--cache", env.cache] + bad, expect_ok=False)
        assert rc == 2 and err["error"]["code"] == "usage", (bad, err)
    err, rc = env.run(["index", env.root, "--cache", env.cache, "--context", "1"],
                      expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err
    err, rc = env.run(["index", env.root, "--cache", env.cache, "--receipt"],
                      expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err
    err, rc = env.run(["patch", env.root, "--before", before, "--after", after,
                       "--cache", env.cache, "--context", "1"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage", err

    plugin = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                  encoding="utf-8").read()
    for needle in (
        "interface GprobeSpan", "interface GprobeContextLine",
        "interface GprobeReceipt", "span?: GprobeSpan",
        "context?: GprobeContext", "receipt?: GprobeReceipt",
        "context_lines?: number", "context?: number", "receipt?: boolean",
        'args.push("--context"', 'args.push("--receipt")',
        "context must be an integer from 0 to 20.",
        "context is not valid with patch inputs.",
        "context is only valid in structural mode.",
        "appendReceipt", "span: lines",
    ):
        assert needle in plugin, f"plugin missing {needle}"
    return "context/span/truncation, deterministic receipts across all modes, gating, and plugin contract"




def test_phase4_mcp_stdio_wrapper():
    env = Env()
    write(os.path.join(env.root, "src/a.ts"),
          "const headerValue = 1;\n" + TARGET + "const footerValue = 2;\n")
    write(os.path.join(env.root, "src/b.ts"),
          "const unrelatedValue = 7;\nconst secondValue = 8;\n")
    wrapper = os.path.join(HERE, "..", "mcp", "gprobe_mcp.py")
    assert os.path.isfile(wrapper)
    before = os.path.join(env.base, "before.ts")
    after = os.path.join(env.base, "after.ts")
    write(before, TARGET)
    write(after, TARGET.replace("wait * 2", "wait * 3"))
    cache_dir = os.path.join(env.base, "mcp-cache")
    os.makedirs(cache_dir, exist_ok=True)
    cenv = dict(os.environ)
    cenv["GPROBE_BIN"] = GPROBE
    cenv["GPROBE_CACHE_DIR"] = cache_dir

    requests = [
        {"jsonrpc": "2.0", "id": "init",
         "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": env.root, "snippet": TARGET, "top": 3,
             "context": 1, "receipt": True}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": env.root, "snippet": TARGET, "top": 3,
             "context": 1, "receipt": True, "format": "markdown"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": env.root, "before_path": before, "after_path": after,
             "receipt": True, "top": 3}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {"root": env.root}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": env.root, "snippet": TARGET, "context": 21}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
         "params": {"name": "other_tool", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 9, "method": "ping"},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": env.root, "snippet": TARGET,
             "explain": True, "mode": "semantic"}}},
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    p = subprocess.run([sys.executable, wrapper], input=payload, capture_output=True,
                       text=True, env=cenv, cwd=env.base, timeout=120)
    assert p.returncode == 0, (p.returncode, p.stderr)
    lines = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert len(lines) == 10, (len(lines), p.stdout[:1000], p.stderr)
    by_id = {r["id"]: r for r in lines}
    init = by_id["init"]["result"]
    assert init["protocolVersion"] == "2025-06-18"
    assert init["serverInfo"]["name"] == "gprobe-mcp"
    assert "tools" in init["capabilities"]
    tools = by_id[2]["result"]["tools"]
    assert [t["name"] for t in tools] == ["gprobe_search", "gprobe_graph"], tools
    schema = tools[0]["inputSchema"]
    assert schema["additionalProperties"] is False
    for prop in ("root", "query_path", "snippet", "diff_path", "before_path",
                 "after_path", "mode", "refresh", "full", "incremental",
                 "trust_index", "top", "min_shape", "min_score", "explain",
                 "diff", "per_file", "cross_language", "context", "receipt",
                 "format", "graph", "graph_space", "binary_path",
                 "bounded_engine", "max_functions", "offset"):
        assert prop in schema["properties"], prop
    assert schema["properties"]["context"]["minimum"] == 0
    assert schema["properties"]["context"]["maximum"] == 20
    assert schema["properties"]["receipt"]["type"] == "boolean"
    gschema = tools[1]["inputSchema"]
    assert gschema["additionalProperties"] is False
    assert gschema["required"] == ["action"]
    for prop in ("action", "space", "root", "query_path", "snippet",
                 "binary_path", "binary_old", "binary_new", "cache_dir",
                 "node", "from", "to", "edge", "type", "relations", "depth",
                 "max_hops", "limit", "since", "ttl", "record_negative",
                 "complete", "bounded_engine", "max_functions", "offset",
                 "format", "export_format"):
        assert prop in gschema["properties"], prop
    for act in ("stats", "entities", "nodes", "expand", "path", "connect",
                "explain", "contradictions", "diff", "export", "forget"):
        assert act in gschema["properties"]["action"]["enum"], act

    r3 = by_id[3]["result"]
    assert not r3.get("isError"), r3
    doc = json.loads(r3["content"][0]["text"])
    assert doc["schema"] == "gprobe.result.v1" and doc["ok"] is True
    assert doc["matches"][0]["path"] == "src/a.ts"
    assert doc["matches"][0]["span"] == {"start_line": 2, "end_line": 11}
    assert doc["query"]["context_lines"] == 1
    assert doc["receipt"]["deterministic"] is True
    assert doc["receipt"]["prefilter"]["candidates"] >= 1
    assert len(doc["receipt"]["index"]["snapshot"]) == 22

    r4 = by_id[4]["result"]
    assert not r4.get("isError"), r4
    md = r4["content"][0]["text"]
    assert md.startswith("# gprobe structural results"), md[:100]
    assert md.count("span: lines 2-11") == 1, md
    assert "Receipt: deterministic=true" in md, md
    assert "> " in md and "|" in md, md

    r5 = by_id[5]["result"]
    assert not r5.get("isError"), r5
    pd = json.loads(r5["content"][0]["text"])
    assert pd["mode"] == "patch" and pd["matches"][0]["path"] == "src/a.ts"
    assert pd["receipt"]["ordering"] == "score desc, run desc, fid asc, line asc"

    r6 = by_id[6]["result"]
    assert r6["isError"] is True
    e6 = json.loads(r6["content"][0]["text"])
    assert e6["ok"] is False and e6["error"]["code"] == "missing_query", e6
    r7 = by_id[7]["result"]
    assert r7["isError"] is True
    assert json.loads(r7["content"][0]["text"])["error"]["code"] == "invalid_options"
    assert by_id[8]["error"]["code"] == -32602
    assert by_id[9]["result"] == {}
    r10 = by_id[10]["result"]
    assert r10["isError"] is True
    assert json.loads(r10["content"][0]["text"])["error"]["code"] == "invalid_options"
    # Snippet tempfile must be removed after the call.
    leftovers = [f for f in os.listdir(tempfile.gettempdir())
                 if f.startswith("gprobe-mcp-")]
    assert not leftovers, leftovers
    return "MCP stdio initialize/list/call, context+receipt, Markdown, patch, errors, offline adapter"




def test_phase4_delta_index_sidecar():
    env = Env()
    write(os.path.join(env.root, "src/a.ts"), TARGET)
    write(os.path.join(env.root, "src/b.ts"),
          "const unrelatedValue = 7;\nconst secondValue = 8;\n")
    def run_cmd(args):
        return subprocess.run([GPROBE] + args, capture_output=True, text=True,
                              timeout=120)

    cache = os.path.join(env.base, "delta-cache.gpb")
    delta_path = cache + ".delta"
    q = os.path.join(env.base, "q.ts")
    write(q, TARGET)

    r = run_cmd(["index", env.root, "--cache", cache, "--full"])
    assert r.returncode == 0, r.stderr
    d0 = json.loads(r.stdout)
    assert d0["ok"] and d0["mode"] == "rebuilt"
    base_bytes = open(cache, "rb").read()
    assert not os.path.exists(delta_path)

    # Overwrite one file, add another: delta should leave the GPIDX003 base
    # untouched and record only the changed records in the sidecar.
    write(os.path.join(env.root, "src/a.ts"), RENAMED)
    write(os.path.join(env.root, "src/c.ts"), TARGET)
    r = run_cmd(["index", env.root, "--cache", cache, "--delta"])
    assert r.returncode == 0, r.stderr
    d1 = json.loads(r.stdout)
    assert d1["ok"] and d1["mode"] == "updated", d1
    assert open(cache, "rb").read() == base_bytes
    assert os.path.isfile(delta_path) and os.path.getsize(delta_path) > 0

    r1 = run_cmd(["query", env.root, "--query", q, "--cache", cache,
                     "--top", "5", "--receipt"])
    r2 = run_cmd(["query", env.root, "--query", q, "--cache", cache,
                     "--top", "5", "--receipt"])
    assert r1.returncode == 0, r1.stderr
    q1 = json.loads(r1.stdout)
    q2 = json.loads(r2.stdout)
    assert q1["ok"] and q1["stats"]["index"] == "loaded", q1
    paths = sorted(m["path"] for m in q1["matches"])
    assert paths == ["src/a.ts", "src/c.ts"], paths
    assert q1["receipt"]["index"]["snapshot"] == q2["receipt"]["index"]["snapshot"]
    assert q1["matches"] == q2["matches"]

    # Append another delta update (edit existing + remove a file).
    changed = """function changedProbe(items, limit) {
  let total = 0;
  for (let i = 0; i < items.length; i++) {
    total = total + items[i];
    if (total > limit) { break; }
  }
  return total;
}
"""
    write(os.path.join(env.root, "src/c.ts"), changed)
    os.unlink(os.path.join(env.root, "src/a.ts"))
    r = run_cmd(["index", env.root, "--cache", cache, "--incremental",
                    "--delta"])
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["mode"] == "updated"
    assert open(cache, "rb").read() == base_bytes
    q2_path = os.path.join(env.base, "q2.ts")
    write(q2_path, changed)
    q3 = json.loads(run_cmd(["query", env.root, "--query", q2_path, "--cache", cache,
                                "--top", "5"]).stdout)
    assert "src/c.ts" in [m["path"] for m in q3["matches"]], q3
    q3_old = json.loads(run_cmd(["query", env.root, "--query", q, "--cache", cache,
                                    "--top", "5"]).stdout)
    assert all(m["path"] != "src/a.ts" for m in q3_old["matches"]), q3_old

    # A directory-layout change cannot be layered as a delta; gprobe falls
    # back to a canonical GPIDX003 rewrite and removes the sidecar.
    os.makedirs(os.path.join(env.root, "src/sub"))
    write(os.path.join(env.root, "src/sub/d.ts"), TARGET)
    r = run_cmd(["index", env.root, "--cache", cache, "--delta"])
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["mode"] == "updated"
    assert not os.path.exists(delta_path)
    assert open(cache, "rb").read() != base_bytes

    # A corrupt sidecar is ignored; the next query repairs the cache from
    # the live tree rather than serving deltas it cannot authenticate.
    with open(delta_path, "wb") as f:
        f.write(b"not a real delta file")
    q4 = json.loads(run_cmd(["query", env.root, "--query", q, "--cache", cache,
                                "--top", "5"]).stdout)
    assert q4["ok"]
    assert "src/sub/d.ts" in [m["path"] for m in q4["matches"]], q4

    bad_q = run_cmd(["query", env.root, "--query", q, "--cache", cache,
                        "--delta"])
    assert bad_q.returncode != 0 and json.loads(bad_q.stdout)["error"]["code"] == "usage"
    bad_f = run_cmd(["index", env.root, "--cache", cache, "--delta", "--full"])
    assert bad_f.returncode != 0 and json.loads(bad_f.stdout)["error"]["code"] == "usage"
    return "delta sidecar write, query overlay, append/delete, fallback, corrupt-sidecar recovery, gating"



def graph_run(args, cache_dir, expect_ok=True):
    env = dict(os.environ)
    env["GPROBE_CACHE_DIR"] = cache_dir
    p = subprocess.run([GPROBE] + args, capture_output=True, text=True,
                       env=env, timeout=90)
    try:
        doc = json.loads(p.stdout)
    except Exception:
        raise AssertionError(
            f"non-JSON stdout (rc={p.returncode}): {p.stdout!r} stderr={p.stderr!r}")
    if expect_ok:
        assert p.returncode == 0, f"rc={p.returncode} doc={doc} stderr={p.stderr}"
        assert doc.get("ok") is True, doc
    return doc, p.returncode


def graph_raw(args, cache_dir):
    env = dict(os.environ)
    env["GPROBE_CACHE_DIR"] = cache_dir
    p = subprocess.run([GPROBE] + args, capture_output=True, text=True,
                       env=env, timeout=90)
    assert p.returncode == 0, f"rc={p.returncode} stderr={p.stderr}"
    return p.stdout


def test_phase1_graph_query_ingest_receipts_and_actions():
    env = Env()
    make_base(env)
    cache_dir = os.path.join(env.base, "gcache")
    default_doc, _ = env.query_run()
    assert "graph" not in default_doc
    assert not os.path.exists(cache_dir)
    doc, _ = graph_run(["query", env.root, "--query", env.query,
                        "--cache", env.cache, "--top", "100", "--receipt",
                        "--graph", "on", "--graph-space", "proj"], cache_dir)
    assert set(doc.keys()) == set(default_doc.keys()) | {"graph", "receipt"}
    assert doc["matches"] == default_doc["matches"]
    gs = doc["graph"]
    assert gs["schema"] == "gprobe.graph.v1" and gs["ok"] is True
    assert gs["space"] == "proj" and gs["matches_ingested"] == len(doc["matches"])
    log_path = os.path.join(cache_dir, "graph", "proj", "events.jsonl")
    assert gs["path"] == log_path
    assert os.path.isfile(log_path)
    raw_lines = open(log_path, "r", encoding="utf-8").read().splitlines()
    assert len(raw_lines) == gs["events_total"] == gs["events_added"]
    assert gs["events_added"] > 0 and gs["corrupt_lines"] == 0
    events = [json.loads(l) for l in raw_lines]
    rel_counts = {}
    for e in events:
        assert set(e) == {"schema", "id", "obs", "kind", "relation",
                          "subject", "subject_key", "subject_type",
                          "object", "object_key", "object_type", "receipt",
                          "observed_at", "expires_at"}
        assert e["schema"] == "gprobe.graph.v1"
        assert e["kind"] == "relation"
        assert e["relation"] in {"matches", "clone_of", "contained_in"}
        rel_counts[e["relation"]] = rel_counts.get(e["relation"], 0) + 1
        r = e["receipt"]
        assert set(r) == {"tool", "tool_version", "engine", "engine_version",
                          "status", "confidence", "evidence_class", "source",
                          "binary", "scores", "timestamp"}
        assert r["tool"] == "gprobe" and r["tool_version"] == "1.10"
        assert r["engine"] == "gprobe" and r["engine_version"] == "1.10"
        assert r["status"] and r["confidence"] and r["evidence_class"]
        assert r["timestamp"] > 0
        src = r["source"]
        assert set(src) == {"root", "path", "snapshot", "root_hash", "file_hash",
                            "span", "quote_hash"}
        assert src["root"] == env.root
        assert src["path"] and src["snapshot"].startswith("fnv64:")
        assert src["root_hash"].startswith("fnv64:")
        assert src["file_hash"].startswith("fnv64:")
        assert src["quote_hash"].startswith("fnv64:")
        sp = src["span"]
        assert set(sp) == {"start_line", "end_line"}
        assert 1 <= sp["start_line"] <= sp["end_line"]
        b = r["binary"]
        assert set(b) == {"binary_id", "path", "artifact_id", "function",
                          "address", "pseudocode_line", "instruction_address",
                          "instruction_bytes"}
        assert set(r["scores"]) == {"score", "shape", "exact"}
    assert rel_counts.get("matches") == len(doc["matches"])
    assert rel_counts.get("contained_in") == len(doc["matches"])
    assert rel_counts.get("clone_of", 0) >= 2
    exact = next(m for m in doc["matches"] if m["path"] == "src/exact.ts")
    match_ev = next(e for e in events if e["relation"] == "matches" and
                    e["receipt"]["source"]["path"] == "src/exact.ts")
    sp = match_ev["receipt"]["source"]["span"]
    assert sp["start_line"] == exact["line"]
    assert sp["end_line"] >= sp["start_line"]
    # source snapshot in the receipt matches the query receipt snapshot
    assert match_ev["receipt"]["source"]["snapshot"] == doc["receipt"]["index"]["snapshot"]

    stats, _ = graph_run(["graph", "stats", "--space", "proj"], cache_dir)
    assert stats["schema"] == "gprobe.graph.v1" and stats["action"] == "stats"
    assert stats["events"] == len(events)
    assert stats["edges"] == len(events)
    assert stats["nodes"] >= 3 and stats["stale_edges"] == 0
    assert stats["by_relation"]["matches"] == rel_counts["matches"]
    assert stats["max_events"] == 1200 and stats["max_bytes"] == 524288

    ents, _ = graph_run(["graph", "entities", "--space", "proj"], cache_dir)
    assert ents["action"] == "entities"
    types = {n["type"] for n in ents["nodes"]}
    assert {"query", "source_region", "source_snapshot"} <= types
    qnode = next(n for n in ents["nodes"] if n["type"] == "query")
    rnode = next(n for n in ents["nodes"] if n["type"] == "source_region")
    filt, _ = graph_run(["graph", "nodes", "--space", "proj", "--type",
                         "source_region"], cache_dir)
    assert all(n["type"] == "source_region" for n in filt["nodes"])
    assert filt["total"] == len(filt["nodes"])

    exp, _ = graph_run(["graph", "expand", "--space", "proj", "--node",
                        qnode["key"], "--depth", "1"], cache_dir)
    assert exp["start"] == qnode["key"] and exp["node_total"] >= 2
    assert exp["edge_total"] >= 2

    pth, _ = graph_run(["graph", "path", "--space", "proj", "--from",
                        qnode["key"], "--to", rnode["key"]], cache_dir)
    assert pth["found"] is True and pth["status"] == "evidence_found"
    assert pth["hops"] >= 1 and len(pth["edges"]) == pth["hops"]
    assert all("receipt" in e for e in pth["edges"])

    ev_id = match_ev["id"]
    ex, _ = graph_run(["graph", "explain", "--space", "proj", "--edge", ev_id], cache_dir)
    assert ex["edge"]["id"] == ev_id
    assert ex["edge"]["receipt"]["source"]["path"] == "src/exact.ts"

    expjson, _ = graph_run(["graph", "export", "--space", "proj"], cache_dir)
    assert expjson["action"] == "export" and expjson["format"] == "json"
    assert expjson["edge_total"] == len(events)
    jsonl = graph_raw(["graph", "export", "--space", "proj", "--format", "jsonl"], cache_dir)
    assert len(jsonl.splitlines()) == len(events)
    mermaid = graph_raw(["graph", "export", "--space", "proj", "--format", "mermaid"], cache_dir)
    assert mermaid.startswith("graph LR\n") and "-->" in mermaid

    # validation errors use the graph schema
    bad, rc = graph_run(["graph", "stats", "--space", "../bad"], cache_dir, expect_ok=False)
    assert rc == 2 and bad["schema"] == "gprobe.graph.v1"
    assert bad["error"]["code"] == "invalid_space"
    bad, rc = graph_run(["graph", "bogus", "--space", "proj"], cache_dir, expect_ok=False)
    assert rc == 2 and bad["error"]["code"] == "usage"
    err, rc = env.run(["query", env.root, "--query", env.query, "--cache",
                       env.cache, "--graph", "on"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage"
    err, rc = env.run(["query", env.root, "--query", env.query, "--cache",
                       env.cache, "--graph-space", "proj"], expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage"
    err, rc = graph_run(["query", env.root, "--query", env.query, "--cache",
                         env.cache, "--graph", "on", "--graph-space", "bad/space"],
                        cache_dir, expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage"
    return "query ingestion, receipts, stats/nodes/expand/path/explain/export, schema and error gating"


def test_phase1_graph_connect_negative_staleness_and_contradictions():
    env = Env()
    make_base(env)
    cache_dir = os.path.join(env.base, "gcache")
    doc, _ = graph_run(["query", env.root, "--query", env.query, "--cache",
                        env.cache, "--top", "100", "--graph", "on",
                        "--graph-space", "proj"], cache_dir)
    log_path = os.path.join(cache_dir, "graph", "proj", "events.jsonl")
    events = [json.loads(l) for l in open(log_path, encoding="utf-8").read().splitlines()]
    qev = next(e for e in events if e["relation"] == "matches")
    qkey = qev["subject_key"]
    rkey = qev["object_key"]
    assert qev["subject_type"] == "query" and qev["object_type"] == "source_region"

    hit, _ = graph_run(["graph", "connect", "--space", "proj", "--from", qkey,
                        "--to", rkey], cache_dir)
    assert hit["status"] == "evidence_found" and hit["connected"] is True
    assert hit["local_first"] is True and hit["engine_calls"] == 0
    assert len(hit["edges"]) >= 1

    old_n = len(events)
    miss, _ = graph_run(["graph", "connect", "--space", "proj", "--from", qkey,
                         "--to", rkey, "--relations", "corresponds_to"], cache_dir)
    assert miss["status"] == "no_evidence" and miss["connected"] is False
    assert miss["local_first"] is True and miss["engine_calls"] == 0
    assert miss["negative_evidence_recorded"] is False
    assert miss["retrieval"]["engine"] == "zword"
    assert miss["retrieval"]["status"] == "zword_unavailable"
    assert miss["retrieval"]["available"] is False
    assert len(open(log_path, encoding="utf-8").read().splitlines()) == old_n

    err, rc = graph_run(["graph", "connect", "--space", "proj", "--from", qkey,
                         "--to", rkey, "--relations", "corresponds_to",
                         "--record-negative"], cache_dir, expect_ok=False)
    assert rc == 2 and err["schema"] == "gprobe.graph.v1"
    assert err["error"]["code"] == "analysis_incomplete"

    neg, _ = graph_run(["graph", "connect", "--space", "proj", "--from", qkey,
                        "--to", rkey, "--relations", "corresponds_to",
                        "--record-negative", "--complete", "--ttl", "60"], cache_dir)
    assert neg["status"] == "no_evidence_recorded" and neg["recorded"] is True
    ne = neg["negative_evidence"]
    assert ne["kind"] == "no_evidence" and ne["relation"] == "no_evidence"
    assert ne["subject"]["key"] == qkey and ne["object"]["key"] == rkey
    assert ne["expires_at"] > ne["observed_at"]
    assert ne["receipt"]["timestamp"] > 0
    # replay is deduplicated (no second identical no_evidence event)
    neg2, _ = graph_run(["graph", "connect", "--space", "proj", "--from", qkey,
                         "--to", rkey, "--relations", "corresponds_to",
                         "--record-negative", "--complete", "--ttl", "60"], cache_dir)
    assert neg2["status"] == "no_evidence" and neg2["recorded"] is False

    con, _ = graph_run(["graph", "contradictions", "--space", "proj"], cache_dir)
    assert con["count"] >= 1 and con["truncated"] is False
    item = next(c for c in con["contradictions"] if c["rule"] == "no_evidence_conflict")
    assert len(item["evidence"]) == 2
    kinds = {e["kind"] for e in item["evidence"]}
    assert kinds == {"no_evidence", "relation"}
    assert all("receipt" in e for e in item["evidence"])
    ex, _ = graph_run(["graph", "explain", "--space", "proj", "--edge", ne["id"]], cache_dir)
    assert ex["edge"]["kind"] == "no_evidence"

    # staleness follows source content hashes
    write(os.path.join(env.root, "src/exact.ts"), "// changed lead\n" + TARGET + NOISE)
    diff, _ = graph_run(["graph", "diff", "--space", "proj"], cache_dir)
    assert diff["stale_count"] >= 1
    assert diff["stale_edges"] and all(e["stale"] is True for e in diff["stale_edges"])
    assert any(e["receipt"]["source"]["path"] == "src/exact.ts" for e in diff["stale_edges"])
    stats, _ = graph_run(["graph", "stats", "--space", "proj"], cache_dir)
    assert stats["stale_edges"] >= 1
    # re-query after the edit appends fresh evidence alongside stale edges
    doc2, _ = graph_run(["query", env.root, "--query", env.query, "--cache",
                         env.cache, "--top", "100", "--graph", "on",
                         "--graph-space", "proj"], cache_dir)
    assert doc2["graph"]["events_total"] > doc["graph"]["events_total"]
    assert any(e["stale"] is False for e in diff["new_edges"])

    # deterministic expiry: age the recorded negative evidence past its TTL
    now = int(time.time())
    lines2 = open(log_path, encoding="utf-8").read().splitlines()
    out2 = []
    for l in lines2:
        e = json.loads(l)
        if e["kind"] == "no_evidence":
            e["observed_at"] = now - 100
            e["expires_at"] = now - 50
            e["receipt"]["timestamp"] = now - 100
        out2.append(json.dumps(e, separators=(",", ":")))
    write(log_path, "\n".join(out2) + "\n")
    stats2, _ = graph_run(["graph", "stats", "--space", "proj"], cache_dir)
    assert stats2["no_evidence_expired"] >= 1 and stats2["no_evidence_active"] == 0
    con2, _ = graph_run(["graph", "contradictions", "--space", "proj"], cache_dir)
    assert all(c["rule"] != "no_evidence_conflict" for c in con2["contradictions"])
    return "local-first connect, typed zword_unavailable, complete-only negative TTL, staleness, contradictions"


def test_phase1_graph_caps_compaction_corruption_lock_and_forget():
    env = Env()
    make_base(env)
    cache_dir = os.path.join(env.base, "gcache")
    base, _ = graph_run(["query", env.root, "--query", env.query, "--cache",
                         env.cache, "--top", "20", "--graph", "on",
                         "--graph-space", "cap"], cache_dir)
    log_path = os.path.join(cache_dir, "graph", "cap", "events.jsonl")
    base_lines = open(log_path, encoding="utf-8").read().splitlines()
    sample = json.loads(base_lines[0])
    # Simulate a pre-cap log beyond GRAPH_MAX_BYTES; next append compacts it.
    big = []
    for i in range(500):
        e = dict(sample)
        e["id"] = "e_test_%040d" % i
        e["obs"] = "obs_test_%040d" % i
        e["observed_at"] = 1700000000 + i
        e["receipt"] = dict(sample["receipt"])
        e["receipt"]["timestamp"] = 1700000000 + i
        big.append(json.dumps(e, separators=(",", ":")))
    write(log_path, "\n".join(big) + "\n")
    assert os.path.getsize(log_path) > 524288
    doc, _ = graph_run(["query", env.root, "--query", env.query, "--cache",
                        env.cache, "--top", "20", "--graph", "on",
                        "--graph-space", "cap"], cache_dir)
    gs = doc["graph"]
    assert gs["corrupt_lines"] == 0
    assert os.path.getsize(log_path) <= 524288
    assert gs["events_total"] < 500 and gs["events_added"] > 0
    lines = [json.loads(l) for l in open(log_path, encoding="utf-8").read().splitlines()]
    assert len(lines) == gs["events_total"]
    stats, _ = graph_run(["graph", "stats", "--space", "cap"], cache_dir)
    assert stats["file_bytes"] <= 524288 and stats["events"] <= 1200

    # Corrupt lines are counted and skipped without breaking valid evidence.
    with open(log_path, "a", encoding="utf-8") as f:
        f.write("not json at all\n")
        f.write('{"schema":"gprobe.graph.v1"}\n')
    stats_bad, _ = graph_run(["graph", "stats", "--space", "cap"], cache_dir)
    assert stats_bad["corrupt_lines"] == 2 and stats_bad["events"] == len(lines)

    # Concurrent queries append complete JSONL lines under the advisory lock.
    lock_cache = os.path.join(env.base, "gcache")
    procs = []
    for k in range(3):
        qp = os.path.join(env.base, f"q_lock_{k}.ts")
        write(qp, TARGET + f"\nfunction lockExtra{k}(x) {{ return x + {k}; }}\n")
        cenv = dict(os.environ)
        cenv["GPROBE_CACHE_DIR"] = lock_cache
        procs.append(subprocess.Popen(
            [GPROBE, "query", env.root, "--query", qp, "--cache", env.cache,
             "--top", "5", "--graph", "on", "--graph-space", "lock"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cenv))
    for pr in procs:
        out, err = pr.communicate(timeout=90)
        assert pr.returncode == 0, err
        assert json.loads(out)["ok"] is True
    lock_path = os.path.join(cache_dir, "graph", "lock", "events.jsonl")
    lock_lines = open(lock_path, encoding="utf-8").read().splitlines()
    assert len(lock_lines) >= 6
    for l in lock_lines:
        e = json.loads(l)
        assert e["schema"] == "gprobe.graph.v1" and "receipt" in e
    lstats, _ = graph_run(["graph", "stats", "--space", "lock"], cache_dir)
    assert lstats["corrupt_lines"] == 0 and lstats["events"] == len(lock_lines)

    fgt, _ = graph_run(["graph", "forget", "--space", "cap"], cache_dir)
    assert fgt["existed"] is True and fgt["removed"] is True
    assert fgt["events_forgotten"] > 0
    assert not os.path.exists(log_path)
    fgt2, _ = graph_run(["graph", "forget", "--space", "cap"], cache_dir)
    assert fgt2["existed"] is False and fgt2["removed"] is False
    st0, _ = graph_run(["graph", "stats", "--space", "cap"], cache_dir)
    assert st0["events"] == 0 and st0["edges"] == 0
    return "byte-cap compaction, corrupt-line tolerance, locked concurrent append, forget"


# ---------------------------------------------------------------------------
# Phase 2: optional zword binary-lens bridge
# ---------------------------------------------------------------------------

ZWORD_DOUBLE = os.path.join(HERE, "zword_contract_double.py")
ZW_KNOWN_ENV = ("ZWORD_BIN", "ZWORD_DOUBLE_MODE", "ZWORD_DOUBLE_VERSION",
                "ZWORD_DOUBLE_LOG", "ZWORD_DOUBLE_RESPONSE",
                "ZWORD_DOUBLE_RESPONSE_FILE", "ZWORD_DOUBLE_PIDFILE",
                "ZWORD_DOUBLE_ENV", "ZWORD_DOUBLE_STDIN_OK")


def zword_invoke(args, cache_dir, mode="good", set_bin=True, extra_env=None,
                 timeout=30):
    env = dict(os.environ)
    for k in ZW_KNOWN_ENV:
        env.pop(k, None)
    env["GPROBE_CACHE_DIR"] = cache_dir
    if set_bin:
        env["ZWORD_BIN"] = ZWORD_DOUBLE
    env["ZWORD_DOUBLE_MODE"] = mode
    if extra_env:
        env.update(extra_env)
    p = subprocess.run([GPROBE, "zword"] + args, capture_output=True,
                       text=True, env=env, timeout=timeout)
    try:
        doc = json.loads(p.stdout)
    except Exception:
        raise AssertionError(
            f"non-JSON stdout (rc={p.returncode}): {p.stdout!r} stderr={p.stderr!r}")
    return doc, p.returncode


def zword_log_read(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def test_phase2_zword_status_discovery_compat_and_isolation():
    tmp = tempfile.mkdtemp(prefix="gprobe-zw-status-")
    cache_dir = os.path.join(tmp, "cache")
    store = os.path.join(cache_dir, "zword")
    graph_dir = os.path.join(cache_dir, "graph")

    # Explicit ZWORD_BIN: complete compatibility handshake, no store creation
    # and no graph side effect during a read-only probe.
    doc, rc = zword_invoke(["status"], cache_dir)
    assert rc == 0 and doc["ok"] is True, doc
    assert set(doc) == {"schema", "ok", "action", "engine", "status", "ready",
                        "available", "compatible", "binary", "discovered_via",
                        "version", "min_version", "version_range", "store",
                        "isolated_store", "store_exists", "read_only", "shell",
                        "probe_ms", "capabilities_probed", "capabilities",
                        "required_capabilities",
                        "missing_capabilities", "allowed_commands",
                        "denied_command_classes",
                        "negative_evidence_policy"}, doc
    assert doc["schema"] == "gprobe.zword.v1"
    assert doc["action"] == "status" and doc["engine"] == "zword"
    assert doc["status"] == "ready" and doc["ready"] is True
    assert doc["available"] is True and doc["compatible"] is True
    assert doc["binary"] == ZWORD_DOUBLE and doc["discovered_via"] == "ZWORD_BIN"
    assert doc["version"] == "0.2.7" and doc["min_version"] == "0.2.6"
    assert doc["version_range"] == "0.2.x >= 0.2.6"
    assert doc["store"] == store and doc["isolated_store"] is True
    assert doc["store_exists"] is False
    assert doc["read_only"] is True and doc["shell"] is False
    assert isinstance(doc["probe_ms"], (int, float)) and doc["probe_ms"] >= 0
    assert doc["capabilities_probed"] is True
    caps = doc["capabilities"]
    assert set(caps) == {"import", "functions", "preview-function-inventory",
                         "decompile", "callers", "callees", "xrefs",
                         "find-string", "find-function", "function-at",
                         "diff", "source-import", "source-inventory",
                         "source-search", "source-read",
                         "source-build-symbols", "source-symbols"}
    assert all(caps.values())
    assert doc["required_capabilities"] == [
        "import", "functions", "decompile", "callers", "callees", "xrefs",
        "find-string", "find-function", "function-at", "diff"]
    assert doc["missing_capabilities"] == []
    assert doc["allowed_commands"] == [
        "import", "functions", "preview-function-inventory", "decompile",
        "callers", "callees", "xrefs", "find-string", "find-function",
        "function-at", "diff", "source-import", "source-inventory",
        "source-search", "source-read", "source-build-symbols",
        "source-symbols"]
    denied = set(doc["denied_command_classes"])
    assert {"debugger", "emulation", "patch_write"} <= denied
    assert "no_evidence" in doc["negative_evidence_policy"] and \
        "non-negative" in doc["negative_evidence_policy"]
    assert not os.path.exists(store) and not os.path.exists(graph_dir)

    # Version window: patch >= 6 within 0.2.x is accepted, and the real
    # 0.2.7 build-detail suffix is parsed down to the base version.
    doc, rc = zword_invoke(["status"], cache_dir, "good",
                           extra_env={"ZWORD_DOUBLE_VERSION":
                                      "zword 0.2.7 (commit 9b04013f2ab5, aarch64-unknown-linux-gnu)"})
    assert rc == 0 and doc["status"] == "ready" and doc["compatible"] is True
    assert doc["version"] == "0.2.7"
    doc, rc = zword_invoke(["status"], cache_dir, "good",
                           extra_env={"ZWORD_DOUBLE_VERSION": "zword 0.2.10"})
    assert rc == 0 and doc["status"] == "ready" and doc["compatible"] is True
    assert doc["version"] == "0.2.10"

    # PATH discovery when ZWORD_BIN is absent.
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir)
    os.symlink(ZWORD_DOUBLE, os.path.join(bindir, "zword"))
    old_path = os.environ.get("PATH", "")
    doc, rc = zword_invoke(["status"], cache_dir, set_bin=False,
                           extra_env={"PATH": bindir + ":" + old_path})
    assert rc == 0 and doc["status"] == "ready"
    assert doc["binary"] == "zword" and doc["discovered_via"] == "PATH"

    # Older, newer-major, pre-release and malformed version outputs fail closed.
    for ver, expect_ver in [("zword 0.2.5", "0.2.5"), ("0.3.0", "0.3.0"),
                            ("zword 0.2.6-rc1", None), ("garbage", None)]:
        doc, rc = zword_invoke(["status"], cache_dir, "good",
                               extra_env={"ZWORD_DOUBLE_VERSION": ver})
        assert rc == 0 and doc["ok"] is True, doc
        assert doc["status"] == "zword_incompatible", doc
        assert doc["available"] is True and doc["compatible"] is False
        assert doc["ready"] is False and doc["capabilities_probed"] is False
        assert doc["missing_capabilities"] == []
        assert "zword" in doc["reason"] or "requires" in doc["reason"]
        if expect_ver:
            assert doc["version"] == expect_ver and expect_ver in doc["reason"]
        else:
            assert "version" not in doc

    # Capability gating: missing CLI commands produce a typed incompatibility
    # rather than silently ingesting a partial interface.
    doc, rc = zword_invoke(["status"], cache_dir, "missing_caps")
    assert rc == 0 and doc["status"] == "zword_incompatible"
    assert doc["available"] is True and doc["compatible"] is False
    assert doc["capabilities_probed"] is True
    assert doc["missing_capabilities"] == ["find-function", "function-at", "diff"]
    assert doc["capabilities"]["find-function"] is False
    assert doc["capabilities"]["source-symbols"] is False
    assert "missing required zword CLI capabilities" in doc["reason"]

    # Optional source-* capabilities are reported but not required for the
    # core binary lens; their absence only blocks those commands.
    doc, rc = zword_invoke(["status"], cache_dir, "no_source_caps")
    assert rc == 0 and doc["status"] == "ready" and doc["compatible"] is True
    assert doc["capabilities_probed"] is True
    assert doc["missing_capabilities"] == []
    assert doc["capabilities"]["source-import"] is False
    assert doc["capabilities"]["source-symbols"] is False

    # Probe failures stay typed and unavailable/incompatible as appropriate.
    for mode, status, available in [("unavailable", "zword_unavailable", False),
                                    ("version_fail", "zword_failed", False),
                                    ("help_fail", "zword_failed", True)]:
        doc, rc = zword_invoke(["status"], cache_dir, mode)
        assert rc == 0 and doc["ok"] is True
        assert doc["status"] == status and doc["ready"] is False, doc
        assert doc["available"] is available and doc["compatible"] is False

    # Missing executable and shell-metacharacter executable names never fall
    # back to a shell.
    marker = os.path.join(tmp, "shell-marker")
    for bad_bin in [os.path.join(tmp, "does-not-exist"),
                    f"{ZWORD_DOUBLE};touch {marker}",
                    f"{ZWORD_DOUBLE} --version"]:
        doc, rc = zword_invoke(["status"], cache_dir,
                               extra_env={"ZWORD_BIN": bad_bin})
        assert rc == 0 and doc["status"] == "zword_unavailable", doc
        assert doc["ready"] is False and doc["available"] is False
        assert doc["missing_capabilities"] == []
    assert not os.path.exists(marker)
    assert not os.path.exists(graph_dir)

    # Usage validation for the status action.
    doc, rc = zword_invoke(["status", "--timeout-ms", "0"], cache_dir)
    assert rc == 2 and doc["ok"] is False and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["status", "--bogus"], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["status", "extra"], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    return "explicit/PATH discovery, version and capability gates, isolated store, typed failures, no shell"


def test_phase2_zword_call_allowlist_store_and_status_mapping():
    tmp = tempfile.mkdtemp(prefix="gprobe-zw-call-")
    cache_dir = os.path.join(tmp, "cache")
    store = os.path.join(cache_dir, "zword")
    log = os.path.join(tmp, "invocations.jsonl")
    graph_dir = os.path.join(cache_dir, "graph")
    env = {"ZWORD_DOUBLE_LOG": log, "ZWORD_DOUBLE_ENV": "bridge-env"}

    # import: argv is passed literally, isolated store appended by gprobe,
    # and the engine response is returned under gprobe.zword.v1.
    doc, rc = zword_invoke(["call", "import", "/tmp/sample;name.bin"],
                           cache_dir, extra_env=env)
    assert rc == 0 and doc["ok"] is True, doc
    assert set(doc) == {"schema", "ok", "action", "engine", "engine_version",
                        "command", "store", "transport_status",
                        "engine_status", "retryable", "analysis_complete",
                        "negative_evidence_eligible", "negative_evidence_recorded",
                        "exit_code", "response"}, doc
    assert doc["schema"] == "gprobe.zword.v1" and doc["action"] == "call"
    assert doc["engine"] == "zword" and doc["engine_version"] == "0.2.7"
    assert doc["command"] == "import" and doc["store"] == store
    assert doc["transport_status"] == "ok" and doc["engine_status"] == "ok"
    assert doc["retryable"] is False and doc["analysis_complete"] is True
    assert doc["negative_evidence_eligible"] is False
    assert doc["negative_evidence_recorded"] is False and doc["exit_code"] == 0
    assert doc["response"] == {"source": "/tmp/sample;name.bin",
                               "path": "/tmp/sample;name.bin",
                               "binary_id": "bin-demo", "size": 0}
    assert os.path.isdir(store)
    assert not os.path.exists(graph_dir)

    invocations = zword_log_read(log)
    calls = [e for e in invocations if e["argv"] and e["argv"][0] == "import"]
    assert len(calls) == 1
    assert calls[0]["argv"] == ["import", "/tmp/sample;name.bin",
                                "--store", store], calls[0]
    assert calls[0]["marker"] == "bridge-env"

    # decompile passes through the complete engine response and receipt flags.
    doc, rc = zword_invoke(["call", "--timeout-ms", "5000", "decompile",
                            "bin-demo", "check"], cache_dir, extra_env=env)
    assert rc == 0 and doc["ok"] is True and doc["command"] == "decompile"
    assert doc["engine_status"] == "complete"
    assert doc["analysis_complete"] is True and doc["retryable"] is False
    assert doc["response"]["function"] == {"name": "check",
                                           "named_by": ["symbol"]}
    assert doc["response"]["complete_text"] is True
    last = [e for e in zword_log_read(log) if e["argv"][0] == "decompile"][-1]
    assert last["argv"] == ["decompile", "bin-demo", "check", "--store", store]
    assert "--timeout-ms" not in last["argv"]

    # Real zword 0.2.7 reports decompile status "complete" while analysis is
    # partial; the wrapper must not claim complete analysis in that case.
    doc, rc = zword_invoke(["call", "decompile", "bin-demo", "check_token"],
                           cache_dir, mode="sweep_not_prepared")
    assert rc == 0 and doc["ok"] is True
    assert doc["engine_status"] == "complete"
    assert doc["analysis_complete"] is False

    # Non-complete engine states are surfaced verbatim and never become
    # negative evidence or graph events.
    for est, retry, complete in [
            ("preparing", True, False), ("busy", True, False),
            ("partial", False, False), ("unsupported", False, False),
            ("failed", False, False), ("dirty", False, False),
            ("complete", False, True), ("ok", False, True)]:
        response = json.dumps({"status": est, "binary_id": "bin-demo",
                               "sweep_id": "s1", "offset": 0, "total": 0,
                               "functions": []})
        doc, rc = zword_invoke(["call", "functions", "bin-demo"],
                               cache_dir,
                               extra_env={"ZWORD_DOUBLE_LOG": log,
                                          "ZWORD_DOUBLE_RESPONSE": response})
        assert rc == 0 and doc["ok"] is True, (est, doc)
        assert doc["engine_status"] == est, doc
        assert doc["retryable"] is retry and doc["analysis_complete"] is complete
        assert doc["negative_evidence_eligible"] is False
        assert doc["negative_evidence_recorded"] is False
        assert doc["response"]["status"] == est
    assert not os.path.exists(graph_dir)

    # Read-only allowlist denies mutation/debug/emulation commands before any
    # process launch for that command.
    denied_before = len(zword_log_read(log))
    for bad in ["debug", "emulate", "emulate-until", "patch", "patch-write",
                "annotate", "define-function", "types-apply", "materialize",
                "decrypt", "sweep-run", "shell", "../import"]:
        doc, rc = zword_invoke(["call", bad, "bin-demo"], cache_dir,
                               extra_env={"ZWORD_DOUBLE_LOG": log})
        assert rc == 2 and doc["ok"] is False, (bad, doc)
        assert doc["schema"] == "gprobe.zword.v1"
        assert doc["error"]["code"] == "zword_command_denied", (bad, doc)
    after_denied = zword_log_read(log)
    assert all(e["argv"][0] in ("--version", "--help")
               for e in after_denied[denied_before:])

    # Store override is refused both as a flag and as a trailing value.
    for args, code in [
            (["call", "import", "x", "--store", "/tmp/evil"],
             "zword_command_denied"),
            (["call", "import", "x", "--store=/tmp/evil"],
             "zword_command_denied"),
            (["call", "--store", "/tmp/evil", "import", "x"], "usage"),
            (["call", "import", "x", "--store"], "zword_command_denied")]:
        doc, rc = zword_invoke(args, cache_dir)
        assert rc == 2 and doc["ok"] is False and doc["error"]["code"] == code, doc
    assert not os.path.exists("/tmp/evil")

    # No shell interpolation: metacharacters and substitutions stay a single
    # literal argv element and no side-effect file appears.
    marker = os.path.join(tmp, "injected")
    payloads = [f"needle;touch {marker}", f"$(touch {marker})",
                f"`touch {marker}`", f"a && touch {marker}"]
    for payload in payloads:
        doc, rc = zword_invoke(["call", "find-string", "bin-demo", payload],
                               cache_dir, extra_env=env)
        assert rc == 0 and doc["ok"] is True, doc
        logged = [e for e in zword_log_read(log)
                  if e["argv"][0] == "find-string"][-1]["argv"]
        assert logged == ["find-string", "bin-demo", payload, "--store", store]
    assert not os.path.exists(marker)

    # Optional source commands fail typed when this zword build lacks them,
    # before the command is launched.
    log_src = os.path.join(tmp, "log-source.jsonl")
    doc, rc = zword_invoke(["call", "source-symbols", "snap", "idx", "name"],
                           cache_dir, "no_source_caps",
                           extra_env={"ZWORD_DOUBLE_LOG": log_src})
    assert rc == 2 and doc["ok"] is False, doc
    assert doc["error"]["code"] == "zword_capability_unavailable", doc
    assert all(e["argv"][0] in ("--version", "--help")
               for e in zword_log_read(log_src))
    doc, rc = zword_invoke(["call", "source-import", "/some/src"], cache_dir,
                           "good", extra_env={"ZWORD_DOUBLE_LOG": log_src})
    assert rc == 0 and doc["ok"] is True and doc["command"] == "source-import", doc
    assert [e for e in zword_log_read(log_src)
            if e["argv"][0] == "source-import"][-1]["argv"] == [
                "source-import", "/some/src", "--store", store]

    # Unavailable and incompatible engines fail closed with typed errors and
    # never launch the requested command.
    for mode, code in [("unavailable", "zword_unavailable"),
                       ("missing_caps", "zword_incompatible"),
                       ("version_fail", "zword_failed")]:
        log2 = os.path.join(tmp, f"log-{mode}.jsonl")
        doc, rc = zword_invoke(["call", "import", "/bin/x"], cache_dir, mode,
                               extra_env={"ZWORD_DOUBLE_LOG": log2})
        assert rc == 2 and doc["ok"] is False and doc["error"]["code"] == code, doc
        assert all(e["argv"][0] in ("--version", "--help")
                   for e in zword_log_read(log2))

    # Bridge argument bounds and malformed call syntax.
    doc, rc = zword_invoke(["call"], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["call", "import"] + ["a"] * 70, cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["call", "import", ""], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["call", "import", "a" * 5000], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["call", "--bogus", "import", "x"], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    doc, rc = zword_invoke(["bogus"], cache_dir)
    assert rc == 2 and doc["error"]["code"] == "usage"
    return "argv-only calls, isolated store, read-only allowlist, non-negative status mapping, typed failures"


def test_phase2_zword_bounds_timeout_output_and_process_cleanup():
    tmp = tempfile.mkdtemp(prefix="gprobe-zw-bounds-")
    cache_dir = os.path.join(tmp, "cache")
    graph_dir = os.path.join(cache_dir, "graph")

    # Probe timeout is bounded and yields a typed status rather than hanging.
    t0 = time.monotonic()
    doc, rc = zword_invoke(["status", "--timeout-ms", "200"], cache_dir,
                           "hang_version", timeout=20)
    elapsed = time.monotonic() - t0
    assert rc == 0 and doc["status"] == "zword_timeout", doc
    assert doc["ready"] is False and doc["available"] is False
    assert doc["probe_ms"] >= 150 and elapsed < 4.0, (doc["probe_ms"], elapsed)

    # A command timeout kills the whole process group, including grandchildren.
    pidfile = os.path.join(tmp, "grandchild.pid")
    t0 = time.monotonic()
    doc, rc = zword_invoke(["status", "--timeout-ms", "1500"], cache_dir,
                           "hang_child", extra_env={"ZWORD_DOUBLE_PIDFILE": pidfile},
                           timeout=20)
    elapsed = time.monotonic() - t0
    assert rc == 0 and doc["status"] == "zword_timeout", doc
    assert elapsed < 5.0 and doc["probe_ms"] >= 1000, (elapsed, doc["probe_ms"])
    assert os.path.exists(pidfile)
    child_pid = int(open(pidfile).read().strip())
    dead = False
    for _ in range(100):
        try:
            st = open(f"/proc/{child_pid}/stat").read()
            state = st.rsplit(")", 1)[1].strip().split()[0]
            if state == "Z":
                dead = True
                break
        except FileNotFoundError:
            dead = True
            break
        time.sleep(0.02)
    assert dead, f"grandchild {child_pid} survived process-group kill"

    # Per-command timeout after a successful probe handshake.
    t0 = time.monotonic()
    doc, rc = zword_invoke(["call", "--timeout-ms", "250", "import", "/bin/x"],
                           cache_dir, "hang_command", timeout=20)
    elapsed = time.monotonic() - t0
    assert rc == 2 and doc["ok"] is False and doc["error"]["code"] == "zword_timeout", doc
    assert elapsed < 4.0, elapsed

    # Output cap, malformed JSON and command failures are typed and do not
    # write graph events.
    for mode, code, needle in [
            ("oversize", "zword_output_capped", "cap"),
            ("invalid_json", "zword_invalid_json", "JSON"),
            ("command_fail", "zword_failed", "simulated zword command failure"),
            ("exit_127", "zword_unavailable", "zword")]:
        doc, rc = zword_invoke(["call", "import", "/bin/x"], cache_dir, mode)
        assert rc == 2 and doc["ok"] is False, (mode, doc)
        assert doc["error"]["code"] == code, (mode, doc)
        assert needle.lower() in doc["error"]["message"].lower(), (mode, doc)
    assert not os.path.exists(graph_dir)

    # stdin is closed promptly so a child reading it sees EOF, not a timeout.
    t0 = time.monotonic()
    doc, rc = zword_invoke(["call", "--timeout-ms", "2000", "import", "/bin/x"],
                           cache_dir, "good",
                           extra_env={"ZWORD_DOUBLE_STDIN_OK": "1"})
    elapsed = time.monotonic() - t0
    assert rc == 0 and doc["ok"] is True and doc["engine_status"] == "ok", doc
    assert elapsed < 1.8, elapsed
    return "probe/command timeouts, process-group kill, output cap, invalid JSON, stdin EOF, no graph writes"


# ---------------------------------------------------------------------------
# Phase 3: cross-domain retrieval, binary lens, graph connect/diff, agent tools
# ---------------------------------------------------------------------------

P3_CHECK_TS = '''function check_token(value) {
  if (value > 0) {
    return value * 2;
  }
  return 0;
}
function other_token(x) { return x + 1; }
'''

P3_VERIFY_TS = '''function verify_token(token) {
  if (token < 0) {
    return 0;
  }
  return token > 10;
}
'''

P3_HELPER_C = '''int helper_value(int x) {
    return x + 1;
}
'''

P3_UNRELATED = '''zebra quantum volcano matrix
nimbus orbit lantern compass
'''


def p3_fixture():
    base = tempfile.mkdtemp(prefix="gprobe-p3-")
    root = os.path.join(base, "root")
    write(os.path.join(root, "src/a.ts"), P3_CHECK_TS)
    write(os.path.join(root, "src/c.ts"), P3_CHECK_TS)
    write(os.path.join(root, "src/b.ts"), P3_VERIFY_TS)
    write(os.path.join(root, "src/h.ts"), P3_HELPER_C)
    q = os.path.join(base, "check.js")
    write(q, P3_CHECK_TS)
    qh = os.path.join(base, "helper.js")
    write(qh, P3_HELPER_C)
    qu = os.path.join(base, "unrelated.js")
    write(qu, P3_UNRELATED)
    old_bin = os.path.join(base, "old.elf")
    new_bin = os.path.join(base, "new.elf")
    write(old_bin, b"oldbinary-v1-payload\n", mode="wb")
    write(new_bin, b"newbinary-v2-payload\n", mode="wb")
    cache_dir = os.path.join(base, "gcache")
    idx = os.path.join(base, "index.gpb")
    return base, root, q, qh, qu, old_bin, new_bin, cache_dir, idx


def p3_run(args, cache_dir, mode="good", extra_env=None, expect_ok=True,
           timeout=180):
    env = dict(os.environ)
    for k in ZW_KNOWN_ENV:
        env.pop(k, None)
    env.pop("GPROBE_GRAPH_SPACE", None)
    env.pop("GPROBE_GRAPH", None)
    env["GPROBE_CACHE_DIR"] = cache_dir
    env["ZWORD_BIN"] = ZWORD_DOUBLE
    env["ZWORD_DOUBLE_MODE"] = mode
    if extra_env:
        env.update(extra_env)
    p = subprocess.run([GPROBE] + args, capture_output=True, text=True,
                       env=env, timeout=timeout)
    try:
        doc = json.loads(p.stdout)
    except Exception:
        raise AssertionError(
            f"non-JSON stdout (rc={p.returncode}): {p.stdout!r} stderr={p.stderr!r}")
    if expect_ok:
        assert p.returncode == 0, (p.returncode, doc, p.stderr)
        assert doc.get("ok") is True, doc
    return doc, p.returncode


def p3_events(cache_dir, space):
    path = os.path.join(cache_dir, "graph", space, "events.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path, encoding="utf-8").read().splitlines() if l.strip()]


def p3_assert_receipt(r, candidate=False, observed=False):
    assert set(r) == {"tool", "tool_version", "engine", "engine_version",
                      "status", "confidence", "evidence_class", "source",
                      "binary", "scores", "timestamp"}, r
    assert r["tool"] == "gprobe" and r["tool_version"] == "1.10"
    assert r["engine"] in ("gprobe", "zword"), r
    if r["engine"] == "zword":
        assert r["engine_version"] == "0.2.7", r
    else:
        assert r["engine_version"] == "1.10", r
    assert r["timestamp"] > 0
    src = r["source"]
    assert set(src) == {"root", "path", "snapshot", "root_hash", "file_hash",
                        "span", "quote_hash"}, src
    sp = src["span"]
    assert set(sp) == {"start_line", "end_line"}
    b = r["binary"]
    base_bkeys = {"binary_id", "path", "artifact_id", "function",
                  "address", "pseudocode_line", "instruction_address",
                  "instruction_bytes"}
    assert base_bkeys <= set(b), b
    assert set(b) <= base_bkeys | {"binary_file_hash", "evidence_hash"}, b
    if r["engine"] == "zword":
        assert b["binary_id"] == "bin-demo"
    else:
        assert b["binary_id"] == ""
    assert set(r["scores"]) == {"score", "shape", "exact"}
    if candidate:
        assert r["engine"] == "zword"
        assert r["status"] == "candidate" and r["confidence"] == "candidate"
        assert r["evidence_class"] == "inferred"
        assert b["binary_file_hash"].startswith("fnv64:")
        assert b["evidence_hash"].startswith("fnv64:")
    else:
        for k in ("binary_file_hash", "evidence_hash"):
            if k in b:
                assert b[k].startswith("fnv64:")
    if observed:
        assert r["evidence_class"] == "observed"


def test_phase3_binary_lens_and_link_workflows():
    base, root, q, qh, qu, old_bin, new_bin, cache_dir, idx = p3_fixture()
    log = os.path.join(base, "zw.log")

    base_doc, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20"], cache_dir)
    assert "binary_lens" not in base_doc and "graph" not in base_doc
    base_keys = set(base_doc.keys())

    doc, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20",
                     "--binary", old_bin, "--bounded-engine", "--max-functions", "2",
                     "--offset", "0", "--graph", "on", "--graph-space", "lens"],
                    cache_dir, extra_env={"ZWORD_DOUBLE_LOG": log})
    assert set(doc.keys()) == base_keys | {"binary_lens", "graph"}, set(doc.keys())
    assert doc["matches"] == base_doc["matches"]
    lens = doc["binary_lens"]
    assert lens["schema"] == "gprobe.binary_lens.v1"
    assert lens["engine"] == "zword" and lens["candidate"] is True
    assert lens["confidence"] == "candidate" and lens["evidence_class"] == "inferred"
    assert "not general binary-to-source proof" in lens["uniqueness"]
    assert lens["status"] == "incomplete"
    assert lens["available"] is True and lens["ready"] is True
    assert lens["analysis_complete"] is False
    assert lens["negative_evidence_recorded"] is False
    assert lens["negative_evidence_eligible"] is False
    assert lens["bounded"] is True and lens["max_functions"] == 2 and lens["offset"] == 0
    assert lens["engine_version"] == "0.2.7" and lens["engine_calls"] > 0
    assert lens["binary"]["binary_id"] == "bin-demo"
    assert lens["binary"]["file_hash"].startswith("fnv64:")
    assert lens["binary"]["import_status"] == "ok"
    assert lens["functions"] == {
        "total": 3, "seen": 2, "returned": 2, "next_offset": 2,
        "sweep_id": "sweep-1", "sweep_status": "complete", "complete": False,
    }, lens["functions"]
    assert lens["decompiles"] == {"attempted": 2, "incomplete": 0}
    assert lens["link_total"] == 2 and lens["returned"] == 2 and lens["truncated"] is False
    assert lens["caps"]["max_functions"] == 256
    assert lens["caps"]["max_functions_default"] == 25
    assert lens["caps"]["decompile_max_bytes"] == 65536
    assert lens["caps"]["links"] == 20
    assert len(lens["links"]) == 2
    for l in lens["links"]:
        assert l["candidate"] is True and l["confidence"] == "candidate"
        assert l["evidence_class"] == "inferred"
        assert l["status"] == "complete" and l["analysis_complete"] is True
        assert l["evidence_hash"].startswith("fnv64:")
        assert l["artifact_id"].startswith("art-")
        assert l["instruction_address"] == "0x401004" and l["instruction_bytes"] == "4889d0"
        assert isinstance(l["symbol_name_evidence"], bool)
        assert l["source"]["path"].startswith("src/")
        assert 1 <= l["source"]["span"]["start_line"] <= l["source"]["span"]["end_line"]
    # Source result must remain gated to JSON output for the binary lens too.
    err, rc = p3_run(["query", root, "--query", q, "--cache", idx, "--binary", old_bin,
                      "--ansi"], cache_dir, expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage"
    err, rc = p3_run(["query", root, "--query", q, "--cache", idx,
                      "--bounded-engine"], cache_dir, expect_ok=False)
    assert rc == 2 and err["error"]["code"] == "usage"

    gs = doc["graph"]
    assert gs["schema"] == "gprobe.graph.v1" and gs["ok"] is True
    assert gs["space"] == "lens" and gs["events_added"] > 0
    assert gs["matches_ingested"] == len(doc["matches"])
    events = p3_events(cache_dir, "lens")
    assert len(events) == gs["events_total"]
    rels = {}
    corr = []
    for e in events:
        assert set(e) == {"schema", "id", "obs", "kind", "relation",
                          "subject", "subject_key", "subject_type",
                          "object", "object_key", "object_type", "receipt",
                          "observed_at", "expires_at"}
        assert e["kind"] == "relation"
        rels[e["relation"]] = rels.get(e["relation"], 0) + 1
        if e["relation"] == "corresponds_to":
            corr.append(e)
            p3_assert_receipt(e["receipt"], candidate=True)
            assert e["receipt"]["source"]["root"] == root
            assert e["receipt"]["binary"]["binary_file_hash"] == lens["binary"]["file_hash"]
            assert e["subject_type"] == "source_region"
            assert e["object_type"] == "binary_function"
        elif e["relation"] == "contained_in":
            p3_assert_receipt(e["receipt"], observed=True)
        else:
            p3_assert_receipt(e["receipt"])
    assert rels.get("matches") == len(doc["matches"])
    assert rels.get("corresponds_to") == 2
    assert len(corr) == 2
    assert any(e["relation"] == "contained_in" and
               e["receipt"]["evidence_class"] == "observed" and
               e["object_type"] in ("binary", "binary_function", "artifact")
               for e in events)
    # zword invocations are argv-only read/analysis commands with isolated store.
    entries = zword_log_read(log)
    cmds = [e["argv"][0] for e in entries]
    assert "--version" in cmds and "--help" in cmds
    allowed = {"--version", "--help", "import", "functions",
               "preview-function-inventory", "decompile", "callers", "callees",
               "xrefs", "find-string", "find-function", "function-at", "diff",
               "source-import", "source-inventory", "source-search",
               "source-read", "source-build-symbols", "source-symbols"}
    assert set(cmds) <= allowed, set(cmds) - allowed
    for e in entries:
        av = e["argv"]
        if av[0] in allowed - {"--version", "--help"}:
            assert "--store" in av, av
            st = av[av.index("--store") + 1]
            assert st == os.path.join(cache_dir, "zword"), st
        if av[0] == "functions":
            assert av[1] == "bin-demo" and "--offset" in av and "--limit" in av

    prev_total = gs["events_total"]
    doc2, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20",
                      "--binary", old_bin, "--bounded-engine", "--max-functions", "2",
                      "--offset", "2", "--graph", "on", "--graph-space", "lens"],
                     cache_dir, extra_env={"ZWORD_DOUBLE_LOG": log})
    l2 = doc2["binary_lens"]
    assert l2["status"] == "complete" and l2["analysis_complete"] is True
    assert l2["bounded"] is True and l2["offset"] == 2
    assert l2["functions"]["total"] == 3 and l2["functions"]["seen"] == 1
    assert l2["functions"]["returned"] == 1 and l2["functions"]["next_offset"] == -1
    assert l2["functions"]["complete"] is True
    assert l2["returned"] == 1 and l2["links"][0]["function"] == "helper_value"
    assert l2["links"][0]["candidate"] is True and l2["links"][0]["evidence_class"] == "inferred"
    assert doc2["graph"]["events_total"] > prev_total

    doc_full, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20",
                          "--binary", old_bin], cache_dir,
                         extra_env={"ZWORD_DOUBLE_LOG": log})
    lf = doc_full["binary_lens"]
    assert lf["status"] == "complete" and lf["analysis_complete"] is True
    assert lf["bounded"] is False and lf["max_functions"] == 25 and lf["offset"] == 0
    assert lf["functions"]["total"] == 3 and lf["functions"]["seen"] == 3
    assert lf["functions"]["returned"] == 3 and lf["functions"]["complete"] is True
    assert lf["functions"]["next_offset"] == -1
    assert lf["link_total"] >= 2 and lf["returned"] == len(lf["links"])

    # patch --binary produces the same gated additive surface.
    before = os.path.join(base, "before.js")
    after = os.path.join(base, "after.js")
    write(before, P3_CHECK_TS)
    write(after, P3_CHECK_TS.replace("value * 2", "value * 3"))
    patch_base, _ = p3_run(["patch", root, "--before", before, "--after", after,
                            "--cache", idx, "--top", "20"], cache_dir)
    patch_doc, _ = p3_run(["patch", root, "--before", before, "--after", after,
                           "--cache", idx, "--top", "20", "--binary", old_bin,
                           "--graph", "on", "--graph-space", "lens"],
                          cache_dir, extra_env={"ZWORD_DOUBLE_LOG": log})
    assert set(patch_doc.keys()) == set(patch_base.keys()) | {"binary_lens", "graph"}
    assert patch_doc["matches"] == patch_base["matches"]
    pl = patch_doc["binary_lens"]
    assert pl["schema"] == "gprobe.binary_lens.v1" and pl["candidate"] is True
    assert pl["status"] == "complete" and pl["analysis_complete"] is True
    assert pl["negative_evidence_recorded"] is False
    assert all(l["candidate"] is True and l["evidence_class"] == "inferred"
               for l in pl["links"])

    # Explicit source -> binary link emits gprobe.graph.v1 with receipts.
    lk, _ = p3_run(["link", "--root", root, "--binary", old_bin, "--query", q,
                    "--space", "lens", "--cache", idx], cache_dir,
                   extra_env={"ZWORD_DOUBLE_LOG": log})
    assert lk["schema"] == "gprobe.graph.v1" and lk["ok"] is True
    assert lk["action"] == "link" and lk["mode"] == "source_to_binary"
    assert lk["candidate"] is True and lk["confidence"] == "candidate"
    assert lk["evidence_class"] == "inferred"
    assert "candidate correspondences" in lk["uniqueness"]
    assert "proof of equivalence" in lk["uniqueness"]
    assert lk["root"] == root and lk["binary_path"] == old_bin
    assert lk["query_path"] == q
    rt = lk["retrieval"]
    assert rt["engine"] == "zword" and rt["status"] == "complete"
    assert rt["available"] is True and rt["ready"] is True
    assert rt["analysis_complete"] is True
    assert rt["negative_evidence_recorded"] is False
    assert rt["bounded"] is False and rt["max_functions"] == 25 and rt["offset"] == 0
    assert rt["binary_id"] == "bin-demo"
    assert rt["binary_file_hash"] == lf["binary"]["file_hash"]
    assert rt["decompile_status"] == "not_started"
    assert rt["functions_total"] == 3 and rt["functions_returned"] == 3
    assert rt["next_offset"] == -1 and rt["sweep_status"] == "complete"
    assert lk["link_total"] >= 2 and lk["returned"] == len(lk["links"])
    assert lk["truncated"] is False
    for l in lk["links"]:
        assert l["candidate"] is True and l["confidence"] == "candidate"
        assert l["evidence_class"] == "inferred"
        assert l["status"] == "complete" and l["analysis_complete"] is True
    assert lk["graph"]["ok"] is True and lk["graph"]["events_added"] == 0
    assert lk["graph"]["events_total"] >= 12
    assert lk["edges"] and len(lk["edges"]) <= 50
    assert lk["edges_truncated"] is False
    assert lk["caps"] == {"max_nodes": 25, "max_edges": 50, "max_bytes": 16384}
    for e in lk["edges"]:
        assert "receipt" in e and e["relation"] in {
            "contained_in", "matches", "clone_of", "corresponds_to"}
        if e["relation"] == "corresponds_to":
            p3_assert_receipt(e["receipt"], candidate=True)
        else:
            p3_assert_receipt(e["receipt"])

    # Explicit binary function -> source link resolves and decompiles one function.
    lkf, _ = p3_run(["link", "--root", root, "--binary", old_bin,
                     "--function", "check_token", "--space", "lens",
                     "--cache", idx], cache_dir,
                    extra_env={"ZWORD_DOUBLE_LOG": log})
    assert lkf["mode"] == "binary_function_to_source" and lkf["function"] == "check_token"
    assert lkf["candidate"] is True and lkf["evidence_class"] == "inferred"
    rtf = lkf["retrieval"]
    assert rtf["status"] == "complete" and rtf["analysis_complete"] is True
    assert rtf["decompile_status"] == "complete"
    assert rtf["negative_evidence_recorded"] is False
    assert lkf["link_total"] >= 1 and lkf["returned"] >= 1
    assert all(l["candidate"] is True and l["evidence_class"] == "inferred"
               for l in lkf["links"])
    assert lkf["graph"]["events_added"] >= 1
    assert any(e["relation"] == "corresponds_to" for e in lkf["edges"])

    # Validation errors keep gprobe.graph.v1 schema and exit code 2.
    for bad_args, code in [
        (["link", "--root", root, "--binary", old_bin], "usage"),
        (["link", "--binary", old_bin, "--query", q], "usage"),
        (["link", "--root", root, "--query", q], "usage"),
        (["link", "--root", root, "--binary", old_bin, "--query", q,
          "--function", "check_token"], "usage"),
        (["link", "--root", root, "--binary", old_bin, "--query", q,
          "--max-functions", "0"], "usage"),
        (["link", "--root", root, "--binary", old_bin, "--query", q,
          "--format", "ansi"], "usage"),
    ]:
        err, rc = p3_run(bad_args, cache_dir, expect_ok=False)
        assert rc == 2 and err["schema"] == "gprobe.graph.v1", err
        assert err["ok"] is False and err["error"]["code"] == code, err

    # Uncertainty states never become negative evidence or correspondences.
    # When a fresh store answers sweep_not_prepared, gprobe falls back to the
    # read-only transient preview-function-inventory; positive rows are kept
    # as partial evidence.  Without that optional capability it stops typed.
    for mode, want_status, expect_links, prefix in [
            ("unavailable", "zword_unavailable", False, ""),
            ("preparing", "preparing", False, ""),
            ("sweep_not_prepared", "partial", True, "partial"),
            ("sweep_not_prepared_no_preview", "sweep_not_prepared", False, ""),
            ("decompile_partial", "incomplete", True, "incomplete")]:
        sp = "unc_sweep_nopreview" if mode == "sweep_not_prepared_no_preview" \
            else "unc_" + mode
        udoc, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20",
                          "--binary", old_bin, "--graph", "on", "--graph-space", sp],
                         cache_dir, mode=mode)
        assert udoc["matches"] == base_doc["matches"]
        ul = udoc["binary_lens"]
        assert ul["status"] == want_status, (mode, ul["status"], ul["reason"])
        assert ul["analysis_complete"] is False
        assert ul["negative_evidence_recorded"] is False
        assert ul["negative_evidence_eligible"] is False
        if mode == "unavailable":
            assert ul["available"] is False and ul["ready"] is False
            assert ul["engine_calls"] == 0 and ul["links"] == []
        if mode == "sweep_not_prepared":
            assert ul["functions"]["total"] == 3
            assert ul["functions"]["returned"] == 3
            assert ul["functions"]["sweep_status"] == "transient"
            assert ul["functions"]["complete"] is False
        if mode == "sweep_not_prepared_no_preview":
            assert ul["functions"]["returned"] == 0
            assert ul["functions"]["complete"] is False
        if not expect_links:
            assert ul["links"] == []
        else:
            assert ul["links"]
            for l in ul["links"]:
                assert l["status"] == "partial" and l["analysis_complete"] is False
                assert l["candidate"] is True and l["evidence_class"] == "inferred"
        uevents = p3_events(cache_dir, sp)
        assert all(e["kind"] != "no_evidence" for e in uevents)
        if not expect_links:
            assert all(e["relation"] != "corresponds_to" for e in uevents)
        else:
            assert any(e["relation"] == "corresponds_to" for e in uevents)

        lk_u, _ = p3_run(["link", "--root", root, "--binary", old_bin,
                          "--query", q, "--space", sp, "--cache", idx],
                         cache_dir, mode=mode)
        assert lk_u["schema"] == "gprobe.graph.v1" and lk_u["ok"] is True
        assert lk_u["candidate"] is True
        assert lk_u["retrieval"]["analysis_complete"] is False
        assert lk_u["retrieval"]["negative_evidence_recorded"] is False
        if mode == "unavailable":
            assert lk_u["links"] == [] and lk_u["link_total"] == 0
            assert lk_u["retrieval"]["status"] == "zword_unavailable"
            assert lk_u["retrieval"]["available"] is False
            assert lk_u["graph"]["events_added"] == 0
        if mode == "preparing":
            assert lk_u["retrieval"]["status"] == "preparing"
            assert lk_u["links"] == []
        if mode == "sweep_not_prepared_no_preview":
            assert lk_u["retrieval"]["status"] == "sweep_not_prepared"
            assert lk_u["links"] == []
        if prefix:
            assert lk_u["retrieval"]["status"] == prefix
            assert lk_u["links"]
        assert all(e["kind"] != "no_evidence" for e in p3_events(cache_dir, sp))
    return "binary lens bounds/paging, patch lens, link source/function, receipts, zword gating and uncertainty"


def test_phase3_graph_connect_binary_diff_replay_staleness_and_contradictions():
    base, root, q, qh, qu, old_bin, new_bin, cache_dir, idx = p3_fixture()
    log = os.path.join(base, "zw.log")
    lenv = {"ZWORD_DOUBLE_LOG": log}

    # Populate a graph space with candidate source<->binary links.
    link_doc, _ = p3_run(["link", "--root", root, "--binary", old_bin,
                          "--query", q, "--space", "base", "--cache", idx],
                         cache_dir, extra_env=lenv)
    assert link_doc["graph"]["events_added"] > 0
    # Repeating identical ingestion is deduplicated.
    link_again, _ = p3_run(["link", "--root", root, "--binary", old_bin,
                            "--query", q, "--space", "base", "--cache", idx],
                           cache_dir, extra_env=lenv)
    assert link_again["graph"]["events_added"] == 0
    assert link_again["graph"]["events_total"] == link_doc["graph"]["events_total"]

    nodes_doc, _ = p3_run(["graph", "nodes", "--space", "base", "--limit", "100"], cache_dir)
    regions = [n for n in nodes_doc["nodes"] if n["type"] == "source_region"]
    bfs = [n for n in nodes_doc["nodes"] if n["type"] == "binary_function"]
    assert regions and len(bfs) >= 2
    # Choose a source region matched by the helper query later.
    lk_h, _ = p3_run(["link", "--root", root, "--binary", old_bin,
                      "--query", qh, "--space", "base", "--cache", idx],
                     cache_dir, extra_env=lenv)
    assert lk_h["links"] and any(l["function"] == "helper_value" for l in lk_h["links"])
    nodes2, _ = p3_run(["graph", "nodes", "--space", "base", "--limit", "100"], cache_dir)
    h_events = [e for e in p3_events(cache_dir, "base")
                if e["relation"] == "corresponds_to" and
                e["receipt"]["binary"]["function"] == "helper_value"]
    assert h_events, "expected helper_value correspondence"
    region_h = h_events[0]["subject_key"]
    bf_helper = h_events[0]["object_key"]
    bf_check = next(n["key"] for n in bfs if "check_token@0x401000" in n["label"])

    # Local-first replay uses zero zword invocations and needs no zword binary.
    n_log = len(zword_log_read(log))
    replay, _ = p3_run(["graph", "connect", "--space", "base", "--from", region_h,
                        "--to", bf_helper], cache_dir,
                       extra_env={"ZWORD_BIN": os.path.join(base, "missing-zword")})
    assert replay["status"] == "evidence_found" and replay["connected"] is True
    assert replay["local_first"] is True and replay["engine_calls"] == 0
    assert replay["edges"] and all("receipt" in e for e in replay["edges"])
    assert any(e["relation"] == "corresponds_to" and e["stale"] is False
               for e in replay["edges"])
    assert len(zword_log_read(log)) == n_log

    # GPROBE_GRAPH_SPACE supplies the default graph subcommand space.
    st_env, _ = p3_run(["graph", "stats"], cache_dir,
                       extra_env={"GPROBE_GRAPH_SPACE": "base"})
    st_explicit, _ = p3_run(["graph", "stats", "--space", "base"], cache_dir)
    assert st_env["space"] == "base" and st_env["events"] == st_explicit["events"]
    st_override, _ = p3_run(["graph", "stats", "--space", "lens_alias"],
                            cache_dir,
                            extra_env={"GPROBE_GRAPH_SPACE": "base"})
    assert st_override["space"] == "lens_alias" and st_override["events"] == 0

    # Cache miss with --binary retrieves through zword and ingests candidate edges.
    override_cache = os.path.join(base, "override-cache")
    miss, _ = p3_run(["graph", "connect", "--space", "miss", "--root", root,
                      "--cache-dir", override_cache, "--binary", old_bin,
                      "--query", q, "--from", region_h, "--to", bf_helper],
                     cache_dir, extra_env=lenv)
    assert miss["schema"] == "gprobe.graph.v1" and miss["ok"] is True
    assert miss["connected"] is True and miss["status"] == "evidence_found"
    assert miss["local_first"] is True and miss["engine_calls"] > 0
    assert miss["candidate"] is True and miss["confidence"] == "candidate"
    assert miss["evidence_class"] == "inferred"
    assert "not proof of equivalence" in miss["uniqueness"]
    assert miss["retrieval_mode"] == "source_query_to_binary"
    assert miss["retrieval"]["status"] == "complete"
    assert miss["retrieval"]["available"] is True and miss["retrieval"]["ready"] is True
    assert miss["retrieval"]["analysis_complete"] is True
    assert miss["retrieval"]["negative_evidence_recorded"] is False
    assert miss["retrieval"]["binary_id"] == "bin-demo"
    assert miss["retrieval"]["engine_version"] == "0.2.7"
    assert miss["links"] and all(l["candidate"] is True and l["evidence_class"] == "inferred"
                                 for l in miss["links"])
    assert miss["graph"]["space"] == "miss" and miss["graph"]["events_added"] > 0
    assert miss["edges"] and all("receipt" in e for e in miss["edges"])
    assert miss["node_total"] >= 1 and miss["edge_total"] >= 1
    assert miss["caps"] == {"max_nodes": 25, "max_edges": 50, "max_bytes": 16384}
    assert os.path.exists(os.path.join(override_cache, "graph", "miss", "events.jsonl"))
    assert not os.path.exists(os.path.join(cache_dir, "graph", "miss", "events.jsonl"))

    # Function -> source mode on a local miss.
    missf, _ = p3_run(["graph", "connect", "--space", "missfn", "--root", root,
                       "--cache", idx, "--binary", old_bin, "--to", "check_token"],
                      cache_dir, extra_env=lenv)
    assert missf["retrieval_mode"] == "binary_function_to_source"
    assert missf["connected"] is True and missf["status"] == "evidence_found"
    assert missf["engine_calls"] > 0
    assert missf["retrieval"]["status"] == "complete"
    assert missf["retrieval"]["decompile_status"] == "complete"
    assert missf["retrieval"]["analysis_complete"] is True
    assert missf["links"] and missf["graph"]["events_added"] > 0
    assert any(e["relation"] == "corresponds_to" for e in missf["edges"])
    missf_bad, _ = p3_run(["graph", "connect", "--space", "missbad", "--root", root,
                           "--cache", idx, "--binary", old_bin, "--to", "no_such_fn",
                           "--record-negative", "--complete", "--ttl", "30"],
                          cache_dir, extra_env=lenv)
    assert missf_bad["connected"] is False and missf_bad["status"] == "no_evidence"
    assert missf_bad["retrieval"]["status"] == "function_not_found"
    assert missf_bad["retrieval"]["analysis_complete"] is False
    assert missf_bad["negative_evidence_recorded"] is False
    assert missf_bad["links"] == []
    assert all(e["kind"] != "no_evidence" for e in p3_events(cache_dir, "missbad"))

    # Sweep-only mode imports and pages functions without inventing links.
    sweep, _ = p3_run(["graph", "connect", "--space", "sweep", "--binary", old_bin,
                       "--max-functions", "2"], cache_dir, extra_env=lenv)
    assert sweep["retrieval_mode"] == "binary_sweep_only"
    assert sweep["connected"] is False and sweep["status"] == "no_evidence"
    assert sweep["links"] == [] and sweep["link_total"] == 0
    assert sweep["retrieval"]["bounded"] is True
    assert sweep["retrieval"]["max_functions"] == 2 and sweep["retrieval"]["offset"] == 0
    assert sweep["retrieval"]["functions_total"] == 3
    assert sweep["retrieval"]["functions_returned"] == 2
    assert sweep["retrieval"]["next_offset"] == 2
    assert sweep["retrieval"]["analysis_complete"] is False
    assert sweep["retrieval"]["negative_evidence_recorded"] is False
    assert sweep["graph"]["events_added"] == 0
    assert sweep["edges"] == []

    # Bounded and incomplete analyses are never negative evidence.
    qn = os.path.join(base, "unrelated_query.js")
    write(qn, P3_UNRELATED)
    before_neg_events = len(p3_events(cache_dir, "base"))
    bounded_neg, _ = p3_run(
        ["graph", "connect", "--space", "base", "--root", root, "--cache", idx,
         "--binary", old_bin, "--query", qn, "--from", region_h, "--to", bf_check,
         "--relations", "corresponds_to", "--bounded-engine", "--max-functions", "2",
         "--record-negative", "--complete", "--ttl", "30"],
        cache_dir, extra_env=lenv)
    assert bounded_neg["status"] == "no_evidence" and bounded_neg["connected"] is False
    assert bounded_neg["negative_evidence_recorded"] is False
    assert all(e["kind"] != "no_evidence"
               for e in p3_events(cache_dir, "base"))
    prep_neg, _ = p3_run(
        ["graph", "connect", "--space", "base", "--root", root, "--cache", idx,
         "--binary", old_bin, "--query", qn, "--from", region_h, "--to", bf_check,
         "--relations", "corresponds_to", "--record-negative", "--complete",
         "--ttl", "30"], cache_dir, mode="preparing", extra_env=lenv)
    assert prep_neg["retrieval"]["status"] == "preparing"
    assert prep_neg["retrieval"]["analysis_complete"] is False
    assert prep_neg["negative_evidence_recorded"] is False
    assert all(e["kind"] != "no_evidence"
               for e in p3_events(cache_dir, "base"))
    err, rc = p3_run(
        ["graph", "connect", "--space", "base", "--root", root, "--cache", idx,
         "--binary", old_bin, "--query", qn, "--from", region_h, "--to", bf_check,
         "--relations", "corresponds_to", "--record-negative"],
        cache_dir, expect_ok=False, extra_env=lenv)
    assert rc == 2 and err["schema"] == "gprobe.graph.v1"
    assert err["error"]["code"] == "analysis_incomplete"

    # Explicit complete negative is recorded with TTL and then expires.
    neg_ev_before = len([e for e in p3_events(cache_dir, "base")
                         if e["kind"] == "no_evidence"])
    neg_rec, _ = p3_run(
        ["graph", "connect", "--space", "base", "--from", region_h, "--to", bf_helper,
         "--relations", "matches", "--record-negative", "--complete", "--ttl", "60"],
        cache_dir)
    assert neg_rec["status"] == "no_evidence_recorded" and neg_rec["recorded"] is True
    ne = neg_rec["negative_evidence"]
    assert ne["kind"] == "no_evidence" and ne["relation"] == "no_evidence"
    assert ne["subject_key"] == region_h and ne["object_key"] == bf_helper
    assert ne["expires_at"] > ne["observed_at"]
    assert len([e for e in p3_events(cache_dir, "base")
                if e["kind"] == "no_evidence"]) == neg_ev_before + 1
    con, _ = p3_run(["graph", "contradictions", "--space", "base"], cache_dir)
    conflict = next((c for c in con["contradictions"]
                     if c["rule"] == "no_evidence_conflict"), None)
    assert conflict is not None and len(conflict["evidence"]) == 2
    assert {e["kind"] for e in conflict["evidence"]} == {"no_evidence", "relation"}
    assert all("receipt" in e for e in conflict["evidence"])
    assert any(e["relation"] == "corresponds_to" for e in conflict["evidence"])
    # Age the negative evidence past TTL: contradiction clears and stats count expired.
    log_path = os.path.join(cache_dir, "graph", "base", "events.jsonl")
    now = int(time.time())
    aged = []
    for e in p3_events(cache_dir, "base"):
        if e["kind"] == "no_evidence":
            e["observed_at"] = now - 200
            e["expires_at"] = now - 100
            e["receipt"]["timestamp"] = now - 200
        aged.append(json.dumps(e, separators=(",", ":")))
    write(log_path, "\n".join(aged) + "\n")
    stats_exp, _ = p3_run(["graph", "stats", "--space", "base"], cache_dir)
    assert stats_exp["no_evidence_expired"] >= 1
    assert stats_exp["no_evidence_active"] == 0
    con2, _ = p3_run(["graph", "contradictions", "--space", "base"], cache_dir)
    assert all(c["rule"] != "no_evidence_conflict" for c in con2["contradictions"])

    # Binary diff impact: changed function -> source candidates -> patch siblings.
    ddiff, _ = p3_run(["graph", "diff", "--space", "diffspace", "--root", root,
                       "--cache", idx, "--binary-old", old_bin,
                       "--binary-new", new_bin], cache_dir, extra_env=lenv)
    assert ddiff["schema"] == "gprobe.graph.v1" and ddiff["ok"] is True
    assert ddiff["action"] == "diff" and ddiff["binary_diff"] is True
    assert ddiff["root"] == root and ddiff["engine"] == "zword"
    assert ddiff["candidate"] is True and ddiff["confidence"] == "candidate"
    assert ddiff["evidence_class"] == "inferred"
    assert "not proof of equivalence" in ddiff["uniqueness"]
    dr = ddiff["retrieval"]
    assert dr["status"] == "complete" and dr["available"] is True
    assert dr["ready"] is True and dr["analysis_complete"] is True
    assert dr["engine_calls"] > 0 and dr["negative_evidence_recorded"] is False
    assert dr["negative_evidence_eligible"] is False
    assert dr["engine_version"] == "0.2.7"
    assert ddiff["old"]["path"] == old_bin and ddiff["new"]["path"] == new_bin
    assert ddiff["old"]["binary_id"] == "bin-demo" and ddiff["new"]["binary_id"] == "bin-demo"
    assert ddiff["old"]["file_hash"].startswith("fnv64:")
    assert ddiff["new"]["file_hash"].startswith("fnv64:")
    assert ddiff["old"]["file_hash"] != ddiff["new"]["file_hash"]
    assert ddiff["old"]["import_status"] == "ok" and ddiff["new"]["import_status"] == "ok"
    assert ddiff["summary"]["status"] == "complete"
    assert ddiff["summary"]["changed_count"] == 2
    assert ddiff["summary"]["identical_count"] == 1
    assert ddiff["changed_total"] == 2 and ddiff["returned"] == 2
    assert ddiff["next_offset"] == -1 and ddiff["complete"] is True
    assert ddiff["truncated"] is False and ddiff["negative_evidence_recorded"] is False
    cfs = ddiff["changed_functions"]
    assert [f["function"] for f in cfs] == ["check_token", "helper_value"]
    for f in cfs:
        assert f["change"] == "modified"
        assert f["old_address"].startswith("0x") and f["new_address"].startswith("0x")
        assert f["decompile_old"] == "complete" and f["decompile_new"] == "complete"
        assert f["source_candidate_total"] == len(f["source_candidates"])
        for sc in f["source_candidates"]:
            assert sc["candidate"] is True and sc["evidence_class"] == "inferred"
            assert sc["path"].startswith("src/")
            assert sc["span"]["start_line"] <= sc["span"]["end_line"]
            assert sc["score"] > 0.0
        pi = f["patch_impact"]
        assert pi["patch_search_complete"] is True
        assert pi["fix_sibling_total"] == len(pi["fix_siblings"])
        for sib in pi["fix_siblings"]:
            assert sib["kind"] == "patch_sibling" and sib["candidate"] is True
            assert sib["evidence_class"] == "inferred"
            assert "manual review" in sib["explanation"]
    assert ddiff["caps"] == {"max_nodes": 25, "max_edges": 50, "max_bytes": 16384,
                             "changed_functions": 100,
                             "source_candidates_per_function": 5,
                             "fix_siblings_per_function": 10}
    assert ddiff["graph"]["space"] == "diffspace"
    assert ddiff["graph"]["events_added"] > 0 and ddiff["edges"]
    drels = set()
    for e in ddiff["edges"]:
        assert "receipt" in e
        drels.add(e["relation"])
        if e["relation"] == "corresponds_to":
            p3_assert_receipt(e["receipt"], candidate=True)
        else:
            p3_assert_receipt(e["receipt"], observed=True)
    assert "changed_in" in drels and "contained_in" in drels
    # Diff paging returns next_offset and marks analysis incomplete when truncated.
    dpage, _ = p3_run(["graph", "diff", "--space", "diffspace2", "--root", root,
                       "--cache", idx, "--binary-old", old_bin,
                       "--binary-new", new_bin, "--offset", "0", "--limit", "1"],
                      cache_dir, extra_env=lenv)
    assert len(dpage["changed_functions"]) == 1
    assert dpage["changed_total"] == 2 and dpage["next_offset"] == 1
    assert dpage["complete"] is False and dpage["truncated"] is True
    assert dpage["retrieval"]["analysis_complete"] is False
    assert dpage["retrieval"]["status"] == "incomplete"
    dpage2, _ = p3_run(["graph", "diff", "--space", "diffspace3", "--root", root,
                        "--cache", idx, "--binary-old", old_bin,
                        "--binary-new", new_bin, "--offset", "1", "--limit", "1"],
                       cache_dir, extra_env=lenv)
    assert [f["function"] for f in dpage2["changed_functions"]] == ["helper_value"]
    assert dpage2["next_offset"] == -1 and dpage2["complete"] is True
    assert dpage2["truncated"] is False
    # Partial diff summary never becomes complete or negative evidence.
    dpart, _ = p3_run(["graph", "diff", "--space", "diffpartial", "--root", root,
                       "--cache", idx, "--binary-old", old_bin,
                       "--binary-new", new_bin], cache_dir, mode="diff_partial",
                      extra_env=lenv)
    assert dpart["retrieval"]["status"] == "partial"
    assert dpart["retrieval"]["analysis_complete"] is False
    assert dpart["complete"] is False
    assert dpart["negative_evidence_recorded"] is False
    assert dpart["changed_functions"] == []
    assert all(e["kind"] != "no_evidence" for e in p3_events(cache_dir, "diffpartial"))

    # Staleness from changed source content and changed binary bytes.
    stale_query, _ = p3_run(["query", root, "--query", q, "--cache", idx, "--top", "20",
                             "--binary", old_bin, "--graph", "on",
                             "--graph-space", "stale"], cache_dir, extra_env=lenv)
    assert stale_query["graph"]["events_added"] > 0
    stale_events = p3_events(cache_dir, "stale")
    corr_ev = next(e for e in stale_events if e["relation"] == "corresponds_to")
    st0, _ = p3_run(["graph", "stats", "--space", "stale"], cache_dir)
    assert st0["stale_edges"] == 0
    # edit source file matched by the query
    write(os.path.join(root, "src/a.ts"), P3_CHECK_TS.replace("value * 2", "value * 5"))
    st1, _ = p3_run(["graph", "stats", "--space", "stale"], cache_dir)
    assert st1["stale_edges"] >= 1
    ex1, _ = p3_run(["graph", "explain", "--space", "stale", "--edge", corr_ev["id"]], cache_dir)
    assert ex1["edge"]["stale"] is True
    sd, _ = p3_run(["graph", "diff", "--space", "stale"], cache_dir)
    assert sd["stale_count"] >= 1
    assert any(e["relation"] == "corresponds_to" and e["stale"] is True
               for e in sd["stale_edges"])
    assert any(e["receipt"]["source"]["path"] == "src/a.ts"
               for e in sd["stale_edges"] if e["relation"] == "corresponds_to")
    # restore source, then change binary bytes
    write(os.path.join(root, "src/a.ts"), P3_CHECK_TS)
    st2, _ = p3_run(["graph", "stats", "--space", "stale"], cache_dir)
    assert st2["stale_edges"] == 0
    write(old_bin, b"oldbinary-CHANGED-payload\n", mode="wb")
    st3, _ = p3_run(["graph", "stats", "--space", "stale"], cache_dir)
    assert st3["stale_edges"] >= 1
    ex3, _ = p3_run(["graph", "explain", "--space", "stale", "--edge", corr_ev["id"]], cache_dir)
    assert ex3["edge"]["stale"] is True
    sd3, _ = p3_run(["graph", "diff", "--space", "stale"], cache_dir)
    assert any(e["relation"] == "corresponds_to" and e["stale"] is True
               for e in sd3["stale_edges"])
    # query --binary with graph on does not mark stale edges fresh until re-query
    return "local-first replay, graph env/cache-dir, binary connect modes, negative gating/TTL, diff impact paging, staleness, contradictions"


def test_phase3_mcp_graph_tools_caps_and_plugin_contract():
    base, root, q, qh, qu, old_bin, new_bin, cache_dir, idx = p3_fixture()
    log = os.path.join(base, "zw.log")
    # Populate a real space so MCP calls exercise the compiled CLI end to end.
    lk, _ = p3_run(["link", "--root", root, "--binary", old_bin, "--query", q,
                    "--space", "mcp", "--cache", idx], cache_dir)
    assert lk["graph"]["events_added"] > 0
    nodes, _ = p3_run(["graph", "nodes", "--space", "mcp", "--limit", "100"], cache_dir)
    reg = next(n for n in nodes["nodes"] if n["type"] == "source_region")
    bf = next(n for n in nodes["nodes"] if n["type"] == "binary_function")

    # Build a large valid graph space directly from a real event to exercise caps.
    sample = p3_events(cache_dir, "mcp")[0]
    big_space_dir = os.path.join(cache_dir, "graph", "bigcap")
    os.makedirs(big_space_dir, exist_ok=True)
    hub_key = "query:cap-hub"
    hub_label = "cap-hub"
    big_lines = []
    for i in range(60):
        e = json.loads(json.dumps(sample))
        e["id"] = "e_cap_%040d" % i
        e["obs"] = "obs_cap_%040d" % i
        e["relation"] = "matches"
        e["subject"] = hub_label
        e["subject_key"] = hub_key
        e["subject_type"] = "query"
        e["object"] = "src/cap_%02d.ts:1-1" % i
        e["object_key"] = "region:cap_%02d" % i
        e["object_type"] = "source_region"
        e["receipt"]["source"]["path"] = "src/cap_%02d.ts" % i
        e["observed_at"] = int(time.time())
        e["expires_at"] = 0
        big_lines.append(json.dumps(e, separators=(",", ":")))
    write(os.path.join(big_space_dir, "events.jsonl"), "\n".join(big_lines) + "\n")

    wrapper = os.path.join(HERE, "..", "mcp", "gprobe_mcp.py")
    cenv = dict(os.environ)
    for k in ZW_KNOWN_ENV:
        cenv.pop(k, None)
    cenv["GPROBE_BIN"] = GPROBE
    cenv["GPROBE_CACHE_DIR"] = cache_dir
    cenv["ZWORD_BIN"] = ZWORD_DOUBLE
    cenv["ZWORD_DOUBLE_MODE"] = "good"
    cenv["ZWORD_DOUBLE_LOG"] = log

    requests = [
        {"jsonrpc": "2.0", "id": "init", "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "stats", "space": "mcp"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "nodes", "space": "mcp", "type": "source_region"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "connect", "space": "mcp",
             "from": reg["key"], "to": bf["key"]}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "connect", "space": "mcp",
             "from": reg["key"], "to": bf["key"], "format": "markdown"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "diff", "space": "mcpdiff", "root": root,
             "cache_dir": cache_dir, "binary_old": old_bin,
             "binary_new": new_bin}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "expand", "space": "bigcap",
             "node": hub_key, "depth": 1, "limit": 1000}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "expand", "space": "bigcap",
             "node": hub_key, "depth": 1, "limit": 1000, "format": "markdown"}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "export", "space": "bigcap", "export_format": "jsonl"}}},
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
         "params": {"name": "gprobe_search", "arguments": {
             "root": root, "query_path": q, "top": 5,
             "binary_path": old_bin, "graph": True, "graph_space": "mcpsearch",
             "bounded_engine": True, "max_functions": 2}}},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "bogus"}}},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "diff", "root": root, "binary_old": old_bin}}},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "stats", "bogus_option": 1}}},
        {"jsonrpc": "2.0", "id": 13, "method": "tools/call",
         "params": {"name": "gprobe_graph", "arguments": {
             "action": "stats", "space": "mcp", "format": "markdown"}}},
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    p = subprocess.run([sys.executable, wrapper], input=payload, capture_output=True,
                       text=True, env=cenv, cwd=base, timeout=180)
    assert p.returncode == 0, (p.returncode, p.stderr)
    lines = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert len(lines) == len(requests), (len(lines), p.stdout[:1000], p.stderr)
    by_id = {r["id"]: r for r in lines}

    r1 = by_id[1]["result"]
    assert not r1.get("isError"), r1
    gstats = json.loads(r1["content"][0]["text"])
    assert gstats["schema"] == "gprobe.graph.v1" and gstats["action"] == "stats"
    assert gstats["caps"] == {"max_nodes": 25, "max_edges": 50, "max_bytes": 16384}
    assert gstats["output_truncated"] is False

    r2 = by_id[2]["result"]
    gnodes = json.loads(r2["content"][0]["text"])
    assert gnodes["action"] == "nodes" and gnodes["nodes"]
    assert len(gnodes["nodes"]) <= 25
    assert gnodes["caps"]["max_nodes"] == 25

    r3 = by_id[3]["result"]
    assert not r3.get("isError"), r3
    gcon = json.loads(r3["content"][0]["text"])
    assert gcon["action"] == "connect" and gcon["connected"] is True
    assert gcon["local_first"] is True and gcon["engine_calls"] == 0
    assert gcon["edges"] and all("receipt" in e for e in gcon["edges"])
    assert gcon["caps"]["max_edges"] == 50 and len(gcon["edges"]) <= 50

    r4 = by_id[4]["result"]
    assert not r4.get("isError"), r4
    md = r4["content"][0]["text"]
    assert md.startswith("# gprobe graph connect"), md[:120]
    assert "Path:" in md and "Evidence edges" in md and "[receipt:" in md
    assert "confidence=candidate" in md and "evidence_class=inferred" in md, md
    assert len(md.encode("utf-8")) <= 16384

    r5 = by_id[5]["result"]
    assert not r5.get("isError"), r5
    gdiff = json.loads(r5["content"][0]["text"])
    assert gdiff["binary_diff"] is True and gdiff["action"] == "diff"
    assert gdiff["changed_functions"] and gdiff["complete"] is True
    assert gdiff["caps"]["changed_functions"] == 100
    assert gdiff["retrieval"]["analysis_complete"] is True
    assert len(json.dumps(gdiff, separators=(",", ":")).encode("utf-8")) <= 16384

    r6 = by_id[6]["result"]
    assert not r6.get("isError"), r6
    big = json.loads(r6["content"][0]["text"])
    assert big["action"] == "expand"
    assert big["caps"] == {"max_nodes": 25, "max_edges": 50, "max_bytes": 16384}
    assert big["truncated"] is True and big["output_truncated"] is True
    assert len(big["nodes"]) <= 25 and big["nodes_returned"] == len(big["nodes"])
    assert len(big["edges"]) <= 50 and big["edges_returned"] == len(big["edges"])
    assert big["edges_truncated"] is True
    assert big["nodes_truncated"] is True
    assert len(r6["content"][0]["text"].encode("utf-8")) <= 16384
    assert all("receipt" in e for e in big["edges"])
    assert big["node_total"] == 61 and big["edge_total"] == 60

    r7 = by_id[7]["result"]
    assert not r7.get("isError"), r7
    bigmd = r7["content"][0]["text"]
    assert bigmd.startswith("# gprobe graph expand")
    assert "Output capped: nodes<=25, edges<=50, bytes<=16384 (truncated=true)" in bigmd, bigmd[:400]
    assert len(bigmd.encode("utf-8")) <= 16384

    r8 = by_id[8]["result"]
    assert not r8.get("isError"), r8
    exp = json.loads(r8["content"][0]["text"])
    assert exp["action"] == "export" and exp["format"] == "jsonl"
    assert exp["truncated"] is True and exp["output_truncated"] is True
    assert exp["caps"]["max_bytes"] == 16384
    assert len(exp["text"].encode("utf-8")) <= 16384
    assert len(r8["content"][0]["text"].encode("utf-8")) <= 16384

    r9 = by_id[9]["result"]
    assert not r9.get("isError"), r9
    sdoc = json.loads(r9["content"][0]["text"])
    assert sdoc["schema"] == "gprobe.result.v1" and sdoc["ok"] is True
    assert sdoc["binary_lens"]["candidate"] is True
    assert sdoc["binary_lens"]["bounded"] is True
    assert sdoc["binary_lens"]["max_functions"] == 2
    assert sdoc["graph"]["space"] == "mcpsearch"
    assert sdoc["graph"]["events_added"] > 0

    r10 = by_id[10]["result"]
    assert r10["isError"] is True
    e10 = json.loads(r10["content"][0]["text"])
    assert e10["schema"] == "gprobe.graph.v1" and e10["error"]["code"] == "invalid_action"
    r11 = by_id[11]["result"]
    assert r11["isError"] is True
    assert json.loads(r11["content"][0]["text"])["error"]["code"] == "invalid_options"
    r12 = by_id[12]["result"]
    assert r12["isError"] is True
    assert json.loads(r12["content"][0]["text"])["error"]["code"] == "invalid_options"
    r13 = by_id[13]["result"]
    md13 = r13["content"][0]["text"]
    assert md13.startswith("# gprobe graph stats") and "Status:" not in md13
    assert "gprobe.graph.v1" not in md13

    plugin_src = open(os.path.join(HERE, "..", "opencode-plugin", "index.ts"),
                      encoding="utf-8").read()
    for needle in ("gprobe_graph", "GRAPH_ACTIONS", "GRAPH_MAX_NODES = 25",
                   "GRAPH_MAX_EDGES = 50", "GRAPH_MAX_BYTES = 16384",
                   "capGraphDocument", "renderGraphMarkdown", "output_truncated",
                   "nodes_truncated", "edges_truncated", "--cache-dir",
                   "binary_old", "binary_new", "bounded_engine", "max_functions",
                   "source<->binary"):
        assert needle in plugin_src, needle
    return "MCP gprobe_graph actions/caps/truncation/Markdown, MCP binary search, validation, plugin contract"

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
    test_incremental_full_equivalence_generated_corpus,
    test_same_size_mtime_ctime_invalidation,
    test_language_shebang_strict_and_shell_hash_edges,
    test_corrupt_cache_validation_cycles_and_metadata,
    test_semantic_determinism_normalization_and_exact_threshold,
    test_cli_edge_validation_and_output_schema,
    test_pattern_relational_recursion_and_scope_aware_gaps,
    test_pattern_cross_language_and_shape_literals,
    test_pattern_bindings_wildcards_backtracking_and_reference,
    test_pattern_errors_schema_and_plugin_contract,
    test_pattern_live_scan_no_match_and_incremental,
    test_bloom_sidecar_pattern_live_safety_and_recovery,
    test_bloom_sidecar_semantic_synonym_and_live_edit,
    test_bloom_sidecar_migration_checksum_and_rename,
    test_patch_diff_rename_fixed_exclusion_and_schema,
    test_patch_literal_bloom_live_scan_and_preflight,
    test_patch_before_after_multilang_and_errors,
    test_drift_explain_diff_blocks_and_ansi,
    test_drift_blocks_python_ruby_shell_and_gap,
    test_multimatch_per_file_options_and_plugin_contract,
    test_cross_language_role_shapes_and_conformance,
    test_phase4_language_profiles_and_lexer_edges,
    test_agent_context_span_receipt_and_plugin,
    test_phase4_mcp_stdio_wrapper,
    test_phase4_delta_index_sidecar,
    test_phase1_graph_query_ingest_receipts_and_actions,
    test_phase1_graph_connect_negative_staleness_and_contradictions,
    test_phase1_graph_caps_compaction_corruption_lock_and_forget,
    test_phase2_zword_status_discovery_compat_and_isolation,
    test_phase2_zword_call_allowlist_store_and_status_mapping,
    test_phase2_zword_bounds_timeout_output_and_process_cleanup,
    test_phase3_binary_lens_and_link_workflows,
    test_phase3_graph_connect_binary_diff_replay_staleness_and_contradictions,
    test_phase3_mcp_graph_tools_caps_and_plugin_contract,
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
