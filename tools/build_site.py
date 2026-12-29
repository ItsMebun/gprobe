#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the static GitHub Pages site in docs/ from README.md.

No third-party Python packages are required. The generated site is plain
HTML/CSS/JS with no runtime external dependencies or tracking.
"""
from __future__ import annotations

import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
OUT = ROOT / "docs" / "index.html"
REPO_URL = "https://github.com/ItsMebun/gprobe"
REPO_BLOB = REPO_URL + "/blob/main/"


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def slugify(text: str) -> str:
    """GitHub-style heading slug."""
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").replace("*", "").replace("~", "")
    text = html.unescape(text).strip().lower()
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE)
    text = re.sub(r"\s+", "-", text)
    return text


def plain_inline(text: str) -> str:
    """Plain text for TOC labels/search from markdown inline markup."""
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").replace("**", "").replace("__", "")
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"\1", text)
    return html.unescape(text).strip()


def split_table_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def is_sep_row(line: str) -> bool:
    if "-" not in line or "|" not in line:
        return False
    cells = split_table_row(line)
    return bool(cells) and all(re.fullmatch(r":?-{1,}:?", c.strip()) for c in cells)


def link_href(url: str) -> tuple[str, bool]:
    url = url.strip()
    if url.startswith("#"):
        return url, False
    if url.startswith(("http://", "https://", "mailto:")):
        return url, True
    return REPO_BLOB + url.lstrip("./"), True


def render_inline(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "`":
            j = text.find("`", i + 1)
            if j != -1:
                out.append("<code>" + esc(text[i + 1 : j]) + "</code>")
                i = j + 1
                continue
        if ch == "\\" and i + 1 < n:
            # Preserve markdown backslash escapes for characters that matter.
            nxt = text[i + 1]
            if nxt in r"[]()|*_`":
                out.append(esc(nxt))
                i += 2
                continue
        if text.startswith("**", i):
            j = text.find("**", i + 2)
            if j != -1:
                out.append("<strong>" + render_inline(text[i + 2 : j]) + "</strong>")
                i = j + 2
                continue
        if ch == "[":
            close = text.find("](", i + 1)
            if close != -1:
                end = text.find(")", close + 2)
                if end != -1:
                    label = text[i + 1 : close]
                    url = text[close + 2 : end]
                    href, external = link_href(url)
                    attrs = f' href="{esc(href)}"'
                    if external:
                        attrs += ' target="_blank" rel="noopener noreferrer"'
                    out.append(f"<a{attrs}>" + render_inline(label) + "</a>")
                    i = end + 1
                    continue
        if ch == "*" and (i + 1 < n and text[i + 1] != "*"):
            j = text.find("*", i + 1)
            if j != -1 and j > i + 1 and text[i + 1] not in " \t" and text[j - 1] not in " \t":
                out.append("<em>" + render_inline(text[i + 1 : j]) + "</em>")
                i = j + 1
                continue
        # gather plain run until next special char
        j = i + 1
        while j < n and text[j] not in "`[*\\":
            j += 1
        out.append(esc(text[i:j]))
        i = j
    return "".join(out)


LIST_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
FENCE_RE = re.compile(r"^\s*```([A-Za-z0-9_+-]*)\s*$")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")


class Renderer:
    def __init__(self) -> None:
        self.toc: list[dict] = []
        self.h2 = 0
        self.h3 = 0
        self.used_ids: set[str] = set()
        self.heading_ids: list[tuple[int, str, str]] = []

    def unique_id(self, base: str) -> str:
        slug = base or "section"
        cand = slug
        k = 1
        while cand in self.used_ids:
            cand = f"{slug}-{k}"
            k += 1
        self.used_ids.add(cand)
        return cand

    def render_heading(self, level: int, raw: str) -> str:
        base = slugify(raw)
        hid = self.unique_id(base)
        label = plain_inline(raw)
        num = ""
        if level == 2:
            self.h2 += 1
            self.h3 = 0
            num = f"{self.h2:02d}"
        elif level == 3:
            self.h3 += 1
            num = f"{self.h2:02d}.{self.h3:02d}" if self.h2 else f"{self.h3:02d}"
        elif level > 3:
            num = ""
        if level in (2, 3):
            self.toc.append({"level": level, "id": hid, "label": label, "num": num})
            self.heading_ids.append((level, hid, label))
        tag = f"h{level}"
        num_span = f'<span class="h-num" aria-hidden="true">{num}</span>' if num else ""
        anchor = f'<a class="heading-anchor" href="#{esc(hid)}" aria-label="Permalink to {esc(label)}"><span aria-hidden="true">#</span></a>'
        return f'<{tag} id="{esc(hid)}" class="md-heading" data-level="{level}">{num_span}<span class="h-text">{render_inline(raw)}</span>{anchor}</{tag}>'

    def render_code(self, lang: str, code: str) -> str:
        lang_label = lang.strip() or "text"
        cls = f' class="language-{esc(lang_label)}"' if re.fullmatch(r"[A-Za-z0-9_+-]+", lang_label) else ""
        return (
            '<div class="code-block">'
            f'<div class="code-head"><span class="code-lang">{esc(lang_label)}</span>'
            f'<button class="copy-btn" type="button" data-copy-code aria-label="Copy {esc(lang_label)} code">Copy</button></div>'
            f"<pre><code{cls}>{esc(code)}</code></pre></div>"
        )

    def render_table(self, rows: list[str]) -> str:
        header = split_table_row(rows[0])
        align_cells = split_table_row(rows[1])
        aligns: list[str] = []
        for c in align_cells:
            c = c.strip()
            if c.startswith(":") and c.endswith(":"):
                aligns.append("center")
            elif c.endswith(":"):
                aligns.append("right")
            elif c.startswith(":"):
                aligns.append("left")
            else:
                aligns.append("")
        out = ['<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable table">', "<table>", "<thead><tr>"]
        for idx, cell in enumerate(header):
            al = aligns[idx] if idx < len(aligns) else ""
            style = f' style="text-align:{al}"' if al else ""
            out.append(f'<th scope="col"{style}>{render_inline(cell)}</th>')
        out.append("</tr></thead><tbody>")
        for row in rows[2:]:
            cells = split_table_row(row)
            out.append("<tr>")
            for idx in range(len(header)):
                cell = cells[idx] if idx < len(cells) else ""
                al = aligns[idx] if idx < len(aligns) else ""
                style = f' style="text-align:{al}"' if al else ""
                out.append(f"<td{style}>{render_inline(cell)}</td>")
            out.append("</tr>")
        out.append("</tbody></table></div>")
        return "".join(out)

    def parse_list(self, lines: list[str], i: int, base_indent: int) -> tuple[str, int]:
        first = LIST_RE.match(lines[i])
        assert first
        ordered = first.group(2)[0].isdigit()
        start_num = int(re.match(r"\d+", first.group(2)).group(0)) if ordered else 1
        items: list[str] = []
        while i < len(lines):
            m = LIST_RE.match(lines[i])
            if not m:
                break
            indent = len(m.group(1).expandtabs(4))
            if indent != base_indent:
                break
            marker = m.group(2)
            text = m.group(3).strip()
            i += 1
            nested = ""
            # Nested lists immediately follow their parent item in this README.
            while i < len(lines):
                m2 = LIST_RE.match(lines[i])
                if not m2:
                    break
                ind2 = len(m2.group(1).expandtabs(4))
                if ind2 <= base_indent:
                    break
                nested, i = self.parse_list(lines, i, ind2)
                # Only one nested block is expected; merge if another appears.
                if i < len(lines) and LIST_RE.match(lines[i]):
                    m3 = LIST_RE.match(lines[i])
                    ind3 = len(m3.group(1).expandtabs(4)) if m3 else 0
                    if ind3 > base_indent:
                        more, i = self.parse_list(lines, i, ind3)
                        nested += more
            items.append(f"<li>{render_inline(text)}{nested}</li>")
        tag = "ol" if ordered else "ul"
        start_attr = f' start="{start_num}"' if ordered and start_num != 1 else ""
        return f"<{tag}{start_attr}>" + "".join(items) + f"</{tag}>", i

    def render_blocks(self, lines: list[str]) -> str:
        out: list[str] = []
        i = 0
        n = len(lines)
        while i < n:
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            fm = FENCE_RE.match(line)
            if fm:
                lang = fm.group(1)
                i += 1
                code_lines: list[str] = []
                while i < n and not re.match(r"^\s*```\s*$", lines[i]):
                    code_lines.append(lines[i])
                    i += 1
                if i < n:
                    i += 1
                out.append(self.render_code(lang, "\n".join(code_lines)))
                continue
            hm = HEADING_RE.match(line)
            if hm:
                out.append(self.render_heading(len(hm.group(1)), hm.group(2)))
                i += 1
                continue
            if re.fullmatch(r"\s*---+\s*", line):
                out.append('<hr class="md-rule">')
                i += 1
                continue
            if "|" in line and i + 1 < n and is_sep_row(lines[i + 1]):
                rows = [line, lines[i + 1]]
                i += 2
                while i < n and lines[i].strip() and "|" in lines[i] and not FENCE_RE.match(lines[i]):
                    rows.append(lines[i])
                    i += 1
                out.append(self.render_table(rows))
                continue
            lm = LIST_RE.match(line)
            if lm:
                base_indent = len(lm.group(1).expandtabs(4))
                html_list, i = self.parse_list(lines, i, base_indent)
                out.append(html_list)
                continue
            # paragraph: gather until blank or a block starter
            para: list[str] = [line.strip()]
            i += 1
            while i < n and lines[i].strip():
                nxt = lines[i]
                if FENCE_RE.match(nxt) or HEADING_RE.match(nxt) or re.fullmatch(r"\s*---+\s*", nxt):
                    break
                if LIST_RE.match(nxt):
                    break
                if "|" in nxt and i + 1 < n and is_sep_row(lines[i + 1]):
                    break
                para.append(nxt.strip())
                i += 1
            out.append("<p>" + render_inline(" ".join(para)) + "</p>")
        return "\n".join(out)


def prepare_markdown(text: str) -> str:
    lines = text.splitlines()
    # Drop the leading H1 title (hero supplies it).
    for idx, line in enumerate(lines):
        if HEADING_RE.match(line) and HEADING_RE.match(line).group(1) == "#":
            lines = lines[:idx] + lines[idx + 1 :]
            break
    # Drop the README's static Table of contents section; the site renders an
    # interactive sidebar + command palette from the real headings instead.
    out: list[str] = []
    skipping = False
    for line in lines:
        hm = HEADING_RE.match(line)
        if hm and len(hm.group(1)) == 2 and plain_inline(hm.group(2)).lower() == "table of contents":
            skipping = True
            continue
        if skipping:
            if hm and len(hm.group(1)) <= 2:
                skipping = False
                out.append(line)
            continue
        out.append(line)
    return "\n".join(out)


def build_toc_html(toc: list[dict]) -> str:
    parts: list[str] = ['<ul class="toc-root">']
    group_open = False
    sub_open = False
    for item in toc:
        if item["level"] == 2:
            if sub_open:
                parts.append("</ul>")
                sub_open = False
            if group_open:
                parts.append("</li>")
            label = f'<span class="toc-num">{item["num"]}</span><span class="toc-label">{esc(item["label"])}</span>'
            parts.append(f'<li class="toc-group" data-toc-group><a class="toc-link toc-link--h2" href="#{esc(item["id"])}" data-toc-link="{esc(item["id"])}">{label}</a>')
            group_open = True
        elif item["level"] == 3:
            if not sub_open:
                parts.append('<ul class="toc-sub">')
                sub_open = True
            label = f'<span class="toc-num">{item["num"]}</span><span class="toc-label">{esc(item["label"])}</span>'
            parts.append(f'<li class="toc-subgroup"><a class="toc-link toc-link--h3" href="#{esc(item["id"])}" data-toc-link="{esc(item["id"])}">{label}</a></li>')
    if sub_open:
        parts.append("</ul>")
    if group_open:
        parts.append("</li>")
    parts.append("</ul>")
    return "".join(parts)


SHELL_TOP = """<!doctype html>
<html lang="en" data-grade="paper">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="gprobe — structural code retrieval engine: clone search, relational patterns, fix-sibling patch search, proof-carrying evidence graph, and optional zword binary lens.">
  <meta name="theme-color" content="#eee9df">
  <title>gprobe — Structural Retrieval Engine</title>
  <link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
  <script>
    (function () {
      try {
        var g = localStorage.getItem('gprobe-grade');
        if (g === 'paper' || g === 'studio' || g === 'blueprint') {
          document.documentElement.setAttribute('data-grade', g);
        }
      } catch (e) {}
    })();
  </script>
  <link rel="stylesheet" href="assets/site.css">
</head>
<body>
  <a class="skip-link" href="#content">Skip to documentation</a>
  <div class="read-progress" aria-hidden="true"><span id="read-progress-bar"></span></div>

  <header class="topbar" id="topbar">
    <a class="brand" href="#top" aria-label="gprobe home">
      <svg class="brand-mark" viewBox="0 0 36 36" aria-hidden="true">
        <rect x="2" y="2" width="13" height="13" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/>
        <rect x="21" y="2" width="13" height="13" rx="2.5" fill="currentColor"/>
        <rect x="2" y="21" width="13" height="13" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/>
        <rect x="21" y="21" width="13" height="13" rx="2.5" fill="var(--accent)"/>
        <path d="M15.5 8.5h5.5M8.5 15.5v5.5M15.5 27.5h5.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"/>
      </svg>
      <span class="brand-copy"><span class="brand-name">gprobe</span><span class="brand-sub">structural retrieval</span></span>
    </a>

    <nav class="topnav" aria-label="Primary">
      <a href="#content">Manual</a>
      <a href="#headless-evidence-graph-gprobegraphv1">Graph</a>
      <a href="#optional-zword-binary-lens-gprobezwordv1">Binary lens</a>
      <a href="#benchmarks">Benchmarks</a>
    </nav>

    <div class="top-actions">
      <button class="search-trigger" type="button" data-open-search aria-haspopup="dialog" aria-controls="search-dialog">
        <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="m13 13 4 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>
        <span>Find a section</span>
        <kbd data-shortcut-hint>Ctrl K</kbd>
      </button>

      <div class="grade-picker" role="group" aria-label="Color grade">
        <button class="grade-swatch grade-swatch--paper" type="button" data-grade-set="paper" aria-pressed="true" title="Color grade: Paper"><span class="sr-only">Paper color grade</span></button>
        <button class="grade-swatch grade-swatch--studio" type="button" data-grade-set="studio" aria-pressed="false" title="Color grade: Studio"><span class="sr-only">Studio color grade</span></button>
        <button class="grade-swatch grade-swatch--blueprint" type="button" data-grade-set="blueprint" aria-pressed="false" title="Color grade: Blueprint"><span class="sr-only">Blueprint color grade</span></button>
      </div>

      <a class="top-github" href="https://github.com/ItsMebun/gprobe" target="_blank" rel="noopener noreferrer" aria-label="gprobe on GitHub">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 .5a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2.2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.9 1.3 1.9 1.3 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.4-5.5-6.1 0-1.3.5-2.4 1.3-3.2-.1-.3-.6-1.6.1-3.2 0 0 1-.3 3.3 1.3a11.5 11.5 0 0 1 6 0C17.4 5.2 18.4 5.5 18.4 5.5c.7 1.6.2 2.9.1 3.2.8.8 1.3 1.9 1.3 3.2 0 4.7-2.8 5.8-5.5 6.1.4.4.8 1.1.8 2.3v3.5c0 .3.2.7.8.6A12 12 0 0 0 12 .5Z"/></svg>
      </a>

      <button class="menu-toggle" type="button" aria-controls="sidebar" aria-expanded="false" aria-label="Open contents" data-menu-toggle>
        <span class="menu-toggle-bars" aria-hidden="true"><span></span><span></span></span>
        <span>Contents</span>
      </button>
    </div>
  </header>

  <main id="top">
    <section class="hero" aria-labelledby="hero-title">
      <div class="hero-grid" aria-hidden="true"></div>
      <div class="hero-lights" aria-hidden="true"></div>
      <div class="hero-wordmark" aria-hidden="true" data-wordmark="GPROBE">GPROBE</div>

      <div class="hero-inner">
      <div class="hero-copy">
        <p class="eyebrow"><span class="status-dot" aria-hidden="true"></span> v1.10 · Goose native · Linux/POSIX</p>
        <h1 id="hero-title">Find the code that <em>looks like</em> this.</h1>
        <p class="hero-lead">gprobe matches code by <strong>token structure</strong> — exact copies, renamed copies, and close partial clones — then ranks them by shape and literal similarity. A single native binary with a persistent index, relational patterns, fix-sibling review, and a proof-carrying evidence graph that can read binaries through optional <code>zword</code>.</p>
        <div class="hero-actions">
          <a class="btn btn--primary" href="#content">Read the manual <span aria-hidden="true">↓</span></a>
          <a class="btn btn--ghost" href="#set-up-with-an-ai-agent-copy-paste-prompts">AI-agent setup <span aria-hidden="true">→</span></a>
          <a class="text-link" href="https://github.com/ItsMebun/gprobe" target="_blank" rel="noopener noreferrer">Source on GitHub ↗</a>
        </div>
        <dl class="hero-stats">
          <div><dt>20</dt><dd>language profiles</dd></div>
          <div><dt>60</dt><dd>correctness tests</dd></div>
          <div><dt>63×</dt><dd>replay speedup<sup>1</sup></dd></div>
          <div><dt>0</dt><dd>engine calls on replay</dd></div>
        </dl>
        <p class="hero-footnote"><sup>1</sup> Benchmark uses the deterministic zword contract double. See <a href="#hgc-flat-retrieval-vs-graph-replay-2026-12-29">HGC flat retrieval vs graph replay</a>.</p>
      </div>

      <div class="hero-visual">
        <div class="lattice-frame clearcoat">
          <div class="lattice-head">
            <div class="lattice-title"><span class="rec-dot" aria-hidden="true"></span> PROCEDURAL LATTICE</div>
            <button class="mini-btn" type="button" data-lattice-reseed>New sample</button>
          </div>
          <div class="lattice-canvas-wrap">
            <canvas id="lattice-canvas" width="640" height="400" role="img" aria-label="Procedural 2D lattice of normalized code tokens with a highlighted matching shape. Move the pointer over cells to inspect them."></canvas>
            <div class="lattice-overlay" aria-hidden="true"><span>shape 0.912</span><span>candidate / inferred</span></div>
          </div>
          <div class="lattice-foot">
            <p class="lattice-readout" id="lattice-readout" aria-live="polite">Move across the lattice to inspect a token cell.</p>
            <span class="lattice-seed" id="lattice-seed">seed 0x7a31</span>
          </div>
        </div>
      </div>
      </div>
    </section>

    <section class="material-section" aria-labelledby="material-title" data-material-strip>
      <div class="material-inner">
      <div class="section-head">
        <p class="eyebrow">Surface study · seven rendering ideas, flattened to 2D</p>
        <h2 id="material-title">No WebGL. Still material.</h2>
        <p class="section-intro">The visual language translates seven real-time rendering ideas into plain HTML, CSS, SVG and Canvas 2D. Pick a specimen to see how it is built.</p>
      </div>
      <div class="material-grid" role="group" aria-label="Design material specimens">
        <button class="material-card clearcoat" type="button" data-material="instancing" aria-pressed="true" data-note="One seeded rule, repeated with variance. The hero lattice is drawn from a deterministic PRNG and redrawn on resize — no image files, no WebGL.">
          <span class="material-index">01</span>
          <span class="specimen specimen--instancing" aria-hidden="true"></span>
          <span class="material-name">Procedural instancing</span>
          <span class="material-sub">seeded lattice</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="pbr" aria-pressed="false" data-note="Inline SVG turbulence grain and layered CSS gradients give panels a tactile finish without bitmap assets. The noise is one cached data URI, not a JS particle system.">
          <span class="material-index">02</span>
          <span class="specimen specimen--pbr" aria-hidden="true"></span>
          <span class="material-name">PBR textures</span>
          <span class="material-sub">grain + layers</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="clearcoat" aria-pressed="false" data-note="A thin translucent highlight sits above surfaces. Hover or focus the cards and frames and a soft sheen slides across the top layer.">
          <span class="material-index">03</span>
          <span class="specimen specimen--clearcoat" aria-hidden="true"></span>
          <span class="material-name">Clear coat</span>
          <span class="material-sub">top-layer sheen</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="reflection" aria-pressed="false" data-note="Planar reflections are faked in 2D: the ghost GPROBE wordmark is a mirrored copy, masked and faded out. No reflection render pass required.">
          <span class="material-index">04</span>
          <span class="specimen specimen--reflection" aria-hidden="true"></span>
          <span class="material-name">Planar reflections</span>
          <span class="material-sub">mirrored + masked</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="bloom" aria-pressed="false" data-note="Active navigation, focus rings and the current section cast a soft halo using layered shadows and accent colour — emissive, quiet, and never animated on a loop.">
          <span class="material-index">05</span>
          <span class="specimen specimen--bloom" aria-hidden="true"></span>
          <span class="material-name">Emissive bloom</span>
          <span class="material-sub">layered halo</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="volumetric" aria-pressed="false" data-note="Blurred conic and linear light shafts sit behind the hero and the documentation rail. They are fixed 2D gradients with pointer-events disabled.">
          <span class="material-index">06</span>
          <span class="specimen specimen--volumetric" aria-hidden="true"></span>
          <span class="material-name">Volumetric lights</span>
          <span class="material-sub">soft light shafts</span>
        </button>
        <button class="material-card clearcoat" type="button" data-material="grading" aria-pressed="false" data-note="Three hand-tuned grades — Paper, Studio and Blueprint — recolour every surface, text token, glow and code panel through CSS custom properties. Your choice is saved locally.">
          <span class="material-index">07</span>
          <span class="specimen specimen--grading" aria-hidden="true"></span>
          <span class="material-name">Color grading</span>
          <span class="material-sub">three CSS palettes</span>
        </button>
      </div>
      <p class="material-note" id="material-note" aria-live="polite"><span class="material-note-label">01 / 07</span> One seeded rule, repeated with variance. The hero lattice is drawn from a deterministic PRNG and redrawn on resize — no image files, no WebGL.</p>
      </div>
    </section>

    <div class="docs-shell" id="content">
      <aside class="sidebar" id="sidebar" aria-label="Documentation contents">
        <div class="sidebar-head">
          <span class="eyebrow">README.md</span>
          <button class="sidebar-close" type="button" data-menu-close aria-label="Close contents">Close ×</button>
        </div>
        <label class="toc-filter">
          <span class="sr-only">Filter contents</span>
          <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="m13 13 4 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>
          <input type="search" id="toc-filter" placeholder="Filter contents…" autocomplete="off" spellcheck="false">
        </label>
        <nav class="toc" id="toc" aria-label="Sections">
"""

SHELL_MID = """
        </nav>
        <p class="toc-empty" id="toc-empty" hidden>No sections match that filter.</p>
        <div class="sidebar-foot">
          <span class="sidebar-meta">Generated from <code>README.md</code></span>
          <a href="https://github.com/ItsMebun/gprobe/blob/main/docs/REPORT.md" target="_blank" rel="noopener noreferrer">Full report ↗</a>
        </div>
      </aside>

      <article class="readme" id="readme" aria-label="gprobe README">
"""

SHELL_BOTTOM = """
      </article>
    </div>
  </main>

  <footer class="site-footer">
    <div class="footer-grid">
      <div>
        <a class="brand brand--footer" href="#top" aria-label="Back to top">
          <svg class="brand-mark" viewBox="0 0 36 36" aria-hidden="true">
            <rect x="2" y="2" width="13" height="13" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/>
            <rect x="21" y="2" width="13" height="13" rx="2.5" fill="currentColor"/>
            <rect x="2" y="21" width="13" height="13" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/>
            <rect x="21" y="21" width="13" height="13" rx="2.5" fill="var(--accent)"/>
          </svg>
          <span class="brand-copy"><span class="brand-name">gprobe</span><span class="brand-sub">structural retrieval engine</span></span>
        </a>
        <p class="footer-note">Query-by-example clone search, relational shape patterns, deterministic lexical search, fix-sibling review, and a proof-carrying evidence graph. MIT licensed; original source in this repository.</p>
      </div>
      <div>
        <p class="eyebrow">Repository</p>
        <ul class="footer-links">
          <li><a href="https://github.com/ItsMebun/gprobe" target="_blank" rel="noopener noreferrer">GitHub source ↗</a></li>
          <li><a href="https://github.com/ItsMebun/gprobe/blob/main/README.md" target="_blank" rel="noopener noreferrer">README.md ↗</a></li>
          <li><a href="https://github.com/ItsMebun/gprobe/blob/main/docs/REPORT.md" target="_blank" rel="noopener noreferrer">Design report ↗</a></li>
          <li><a href="https://github.com/ItsMebun/gprobe/blob/main/LICENSE" target="_blank" rel="noopener noreferrer">License ↗</a></li>
        </ul>
      </div>
      <div>
        <p class="eyebrow">Shortcuts</p>
        <ul class="footer-keys">
          <li><kbd>Ctrl</kbd> / <kbd>⌘</kbd> + <kbd>K</kbd><span>Search sections</span></li>
          <li><kbd>/</kbd><span>Focus contents filter</span></li>
          <li><kbd>Esc</kbd><span>Close dialog / drawer</span></li>
        </ul>
        <p class="footer-fine">Static site, zero tracking, zero runtime dependencies. Rendered from the repository README.</p>
      </div>
    </div>
    <div class="footer-base">
      <span>gprobe v1.10 · Built with Goose · Docs generated from README.md</span>
      <a href="#top">Back to top ↑</a>
    </div>
  </footer>

  <button class="to-top" type="button" id="to-top" aria-label="Back to top">
    <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 16V4m0 0L4 10m6-6 6 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square" stroke-linejoin="miter"/></svg>
  </button>

  <dialog class="search-dialog" id="search-dialog" aria-labelledby="search-title">
    <div class="search-panel">
      <div class="search-head">
        <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="m13 13 4 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>
        <label class="sr-only" id="search-title" for="search-input">Search README sections</label>
        <input id="search-input" type="search" placeholder="Jump to a section or search the README…" autocomplete="off" spellcheck="false">
        <button class="search-close" type="button" data-close-search aria-label="Close search">Esc</button>
      </div>
      <div class="search-results" id="search-results" role="listbox" aria-label="Matching sections"></div>
      <div class="search-foot">
        <span><kbd>↑</kbd><kbd>↓</kbd> navigate</span>
        <span><kbd>↵</kbd> open</span>
        <span><kbd>Esc</kbd> close</span>
        <span class="search-count" id="search-count"></span>
      </div>
    </div>
  </dialog>

  <div class="sidebar-backdrop" data-menu-close hidden></div>
  <div class="toast" id="toast" role="status" aria-live="polite"></div>
  <script src="assets/site.js" defer></script>
</body>
</html>
"""


def main() -> int:
    if not README.exists():
        print(f"README not found: {README}", file=sys.stderr)
        return 1
    source = README.read_text(encoding="utf-8")
    prepared = prepare_markdown(source)
    renderer = Renderer()
    body_html = renderer.render_blocks(prepared.splitlines())
    toc_html = build_toc_html(renderer.toc)
    page = SHELL_TOP + toc_html + SHELL_MID + body_html + SHELL_BOTTOM
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(page, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(page):,} bytes, {len(renderer.toc)} TOC entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
