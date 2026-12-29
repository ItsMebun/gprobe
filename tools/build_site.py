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


PIXEL_FONT = {
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11110", "10001", "10001", "10001", "10001", "10001", "11110"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    "I": ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
    "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "N": ["10001", "11001", "10101", "10101", "10011", "10001", "10001"],
    "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    ".": ["00000", "00000", "00000", "00000", "00000", "00110", "00110"],
}
PIXEL_TITLE_LINES = (
    ("FIND THE", "ink"),
    ("CODE THAT", "ink"),
    ("LOOKS LIKE", "accent"),
    ("THIS.", "ink"),
)


def pixel_game_title() -> str:
    """Render the hero phrase as original pixel-art SVG (no webfont needed)."""
    unit = 6

    def glyph_path(ch: str, col: int, row: int) -> str:
        parts: list[str] = []
        for r, glyph_row in enumerate(PIXEL_FONT[ch]):
            c = 0
            while c < len(glyph_row):
                if glyph_row[c] == "1":
                    end = c
                    while end < len(glyph_row) and glyph_row[end] == "1":
                        end += 1
                    parts.append(
                        f"M{(col + c) * unit} {(row + r) * unit}"
                        f"h{(end - c) * unit}v{unit}h-{(end - c) * unit}z"
                    )
                    c = end
                else:
                    c += 1
        return "".join(parts)

    ink: list[str] = []
    accent: list[str] = []
    for line_index, (text, style) in enumerate(PIXEL_TITLE_LINES):
        col = 0
        row = line_index * 10
        for ch in text:
            if ch == " ":
                col += 3
                continue
            path = glyph_path(ch, col, row)
            (accent if style == "accent" else ink).append(path)
            col += 4 if ch == "." else 6

    ink_path = "".join(ink)
    accent_path = "".join(accent)
    all_paths = ink_path + accent_path
    cursor_x = 6 + 30 * unit
    cursor_y = 6 + 32 * unit
    return f"""<svg class="pixel-title" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 354 240" width="354" height="240" aria-hidden="true" focusable="false">
            <g transform="translate(12 12)" class="pixel-title__shadow"><path d="{all_paths}"/></g>
            <g transform="translate(6 6)">
              <path class="pixel-title__ink" d="{ink_path}"/>
              <path class="pixel-title__accent" d="{accent_path}"/>
              <rect class="pixel-title__cursor" x="{cursor_x}" y="{cursor_y}" width="{2 * unit}" height="{5 * unit}"/>
            </g>
          </svg>"""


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


COMPARE_SECTION = """    <section class="compare" id="before-after" aria-labelledby="compare-title">
      <div class="compare-inner">
        <div class="compare-head">
          <div>
            <p class="eyebrow">Before / after</p>
            <h2 id="compare-title" class="compare-title">Same logic.<br>Different names.<br><span>Only gprobe finds both.</span></h2>
          </div>
          <div class="compare-head-copy">
            <p class="compare-lead">Text search matches the exact words you type. gprobe compares <strong>token structure</strong> instead — so a renamed copy still lights up, with a similarity score and a deterministic receipt.</p>
            <a class="text-link compare-jump" href="#content">See the full manual <span aria-hidden="true">↓</span></a>
          </div>
        </div>

        <div class="compare-demo" id="compare-demo" data-compare-demo role="region" aria-label="Animated before and after comparison of text search and gprobe structural search">
          <div class="compare-topbar">
            <div class="compare-brand" aria-hidden="true">
              <span class="compare-logo">
                <svg viewBox="0 0 20 20"><rect x="2.5" y="4" width="6" height="12" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M9.5 10h2.5M12 10l-1.3-1.3M12 10l-1.3 1.3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square"/><rect x="13.5" y="4" width="4" height="12" rx="1.5" fill="currentColor"/></svg>
              </span>
              <span class="compare-brand-name">before / after</span>
              <span class="compare-brand-sep">/</span>
              <span class="compare-brand-tag">same logic · renamed</span>
            </div>
            <div class="agent-controls compare-controls" data-compare-controls>
              <button class="agent-ctrl" type="button" data-compare-toggle aria-label="Pause comparison" title="Pause comparison">
                <svg class="agent-icon agent-icon--pause" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3.5v9M11 3.5v9" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>
                <svg class="agent-icon agent-icon--play" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3.5 12 8l-7 4.5z" fill="currentColor"/></svg>
              </button>
              <button class="agent-ctrl" type="button" data-compare-replay aria-label="Replay comparison" title="Replay comparison">
                <svg class="agent-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.8v3h-3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square"/></svg>
              </button>
            </div>
          </div>

          <div class="compare-steps" aria-hidden="true">
            <span class="compare-step is-done" data-compare-step="1"><b>01</b><span>Query</span></span>
            <span class="compare-step is-done" data-compare-step="2"><b>02</b><span>Text search</span></span>
            <span class="compare-step is-done" data-compare-step="3"><b>03</b><span>gprobe</span></span>
          </div>

          <div class="compare-stage" aria-hidden="true">
            <div class="compare-query">
              <span class="compare-query-label">You have</span>
              <span class="compare-query-field"><code class="compare-query-code" data-compare-query>function totalPrice(items) { ... }</code><span class="compare-caret" data-compare-caret></span></span>
            </div>

            <div class="compare-panels">
              <div class="compare-panel compare-panel--before is-done" data-compare-panel="before">
                <div class="compare-panel-head">
                  <div>
                    <span class="compare-kicker">Before</span>
                    <h3>Traditional text search</h3>
                  </div>
                  <span class="compare-verdict compare-verdict--miss" data-compare-verdict="before">missed 1 copy</span>
                </div>
                <div class="compare-searchbar">
                  <span class="compare-search-icon"><svg viewBox="0 0 20 20"><circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="m13 13 4 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg></span>
                  <code class="compare-search-term">"totalPrice"</code>
                  <span class="compare-search-count" data-compare-count="before">1 of 2 files</span>
                </div>
                <div class="compare-files">
                  <div class="compare-file is-match" data-compare-file="before-original">
                    <div class="compare-file-head">
                      <span class="compare-file-name">src/cart.ts</span>
                      <span class="compare-file-badge" data-compare-file-badge="before-original">1 match</span>
                    </div>
                    <pre><code>function <mark class="lit-hit">totalPrice</mark>(items) {
  return items.reduce((a, b) =&gt; a + b.price, 0);
}</code></pre>
                  </div>
                  <div class="compare-file is-miss" data-compare-file="before-renamed">
                    <div class="compare-file-head">
                      <span class="compare-file-name">src/order.ts</span>
                      <span class="compare-file-badge" data-compare-file-badge="before-renamed">0 literal matches</span>
                    </div>
                    <pre><code>function computeTotal(entries) {
  return entries.reduce((a, b) =&gt; a + b.cost, 0);
}</code></pre>
                  </div>
                </div>
                <p class="compare-explain" data-compare-explain="before">The renamed copy has the same logic, but none of the words you searched for. Literal search stops at <strong>1 of 2 files</strong>.</p>
              </div>

              <div class="compare-panel compare-panel--after is-done" data-compare-panel="after">
                <div class="compare-panel-head">
                  <div>
                    <span class="compare-kicker">After</span>
                    <h3>gprobe structural search</h3>
                  </div>
                  <span class="compare-verdict compare-verdict--found" data-compare-verdict="after">found both</span>
                </div>
                <div class="compare-searchbar">
                  <span class="compare-search-icon"><svg viewBox="0 0 20 20"><rect x="2.5" y="2.5" width="6" height="6" rx="1" fill="none" stroke="currentColor" stroke-width="1.6"/><rect x="11.5" y="2.5" width="6" height="6" rx="1" fill="currentColor"/><rect x="2.5" y="11.5" width="6" height="6" rx="1" fill="currentColor"/><path d="M11.5 14.5h6M14.5 11.5v6" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square"/></svg></span>
                  <span class="compare-shape">
                    <i>fn</i><i class="is-id">id</i><i>(</i><i class="is-id">id</i><i>)</i><i>{</i><i>return</i><i class="is-id">id</i><i>.</i><i class="is-id">id</i><i>(</i><i class="is-id">…</i><i>)</i><i>}</i>
                  </span>
                  <span class="compare-search-count" data-compare-count="after">2 of 2 files</span>
                </div>
                <div class="compare-files">
                  <div class="compare-file is-match" data-compare-file="after-original">
                    <div class="compare-file-head">
                      <span class="compare-file-name">src/cart.ts</span>
                      <span class="compare-file-badge" data-compare-file-badge="after-original">1.0000 exact</span>
                    </div>
                    <pre><code><mark class="shape-hit">function</mark> totalPrice(items) {
  <mark class="shape-hit">return</mark> items.reduce((a, b) <mark class="shape-hit">=&gt;</mark> a <mark class="shape-hit">+</mark> b.price, 0);
}</code></pre>
                  </div>
                  <div class="compare-file is-match" data-compare-file="after-renamed">
                    <div class="compare-file-head">
                      <span class="compare-file-name">src/order.ts</span>
                      <span class="compare-file-badge" data-compare-file-badge="after-renamed">0.9350 · renamed</span>
                    </div>
                    <pre><code><mark class="shape-hit">function</mark> computeTotal(entries) {
  <mark class="shape-hit">return</mark> entries.reduce((a, b) <mark class="shape-hit">=&gt;</mark> a <mark class="shape-hit">+</mark> b.cost, 0);
}</code></pre>
                  </div>
                </div>
                <p class="compare-explain" data-compare-explain="after">Names changed, token structure did not. Both files match — the renamed copy at <strong>0.9350</strong>, with a deterministic receipt.</p>
              </div>
            </div>
          </div>

          <div class="compare-foot">
            <span class="compare-foot-note">Illustrative example · identifiers renamed, logic unchanged</span>
            <span class="compare-state" data-compare-state>complete</span>
          </div>
        </div>
        <p class="sr-only">Before and after comparison: you have a function named totalPrice. Traditional text search for "totalPrice" finds only the original file and misses a copy where the function is renamed computeTotal. gprobe structural search reports both files: the original at 1.0000 and the renamed copy at 0.9350 with a receipt.</p>
      </div>
    </section>"""


SHELL_TOP = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, shrink-to-fit=no">
  <meta name="description" content="gprobe — structural code retrieval engine: clone search, relational patterns, fix-sibling patch search, proof-carrying evidence graph, and optional zword binary lens.">
  <meta name="theme-color" content="#101214">
  <title>gprobe — Structural Retrieval Engine</title>
  <link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
  <link rel="preload" href="assets/anime-night-bg.svg" as="image" type="image/svg+xml">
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
      <a href="#before-after">Before / after</a>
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
        <p class="eyebrow">v1.10 · Goose native · Linux/POSIX</p>
        <h1 id="hero-title" class="hero-title">
          <span class="sr-only">Find the code that looks like this.</span>
          <!--PIXEL_TITLE-->
        </h1>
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
        <div class="agent-demo" id="agent-demo" data-agent-demo role="region" aria-label="Simulated OpenCode agent session using the gprobe tool">
          <div class="agent-topbar">
            <div class="agent-brand">
              <span class="agent-logo" aria-hidden="true">
                <svg viewBox="0 0 20 20"><rect x="2.5" y="4" width="15" height="12" rx="2" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="m6 8 2.2 2L6 12M10.5 12h3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square"/></svg>
              </span>
              <span class="agent-brand-name">opencode</span>
              <span class="agent-brand-sep" aria-hidden="true">/</span>
              <span class="agent-brand-tag">gprobe</span>
            </div>
            <div class="agent-controls" data-agent-controls>
              <button class="agent-ctrl" type="button" data-agent-toggle aria-label="Pause demo" title="Pause demo">
                <svg class="agent-icon agent-icon--pause" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3.5v9M11 3.5v9" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>
                <svg class="agent-icon agent-icon--play" viewBox="0 0 16 16" aria-hidden="true"><path d="M5 3.5 12 8l-7 4.5z" fill="currentColor"/></svg>
              </button>
              <button class="agent-ctrl" type="button" data-agent-replay aria-label="Replay demo" title="Replay demo">
                <svg class="agent-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.8v3h-3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square"/></svg>
              </button>
            </div>
          </div>

          <div class="agent-screen" data-agent-screen aria-hidden="true">
            <div class="agent-log">
              <div class="agent-user agent-step" data-agent-user hidden>
                <span class="agent-user-label">You</span>
                <p class="agent-user-text" data-agent-user-text></p>
              </div>

              <div class="agent-assistant" data-agent-assistant hidden>
                <div class="agent-assistant-head">
                  <span class="agent-avatar" aria-hidden="true">g</span>
                  <span class="agent-assistant-name">assistant</span>
                  <span class="agent-assistant-meta">opencode · build</span>
                </div>

                <div class="agent-thinking" data-agent-thinking="1" hidden>
                  <span class="agent-spinner" aria-hidden="true"></span>
                  <span class="agent-thinking-text">Thinking</span><span class="agent-dots" aria-hidden="true"><i>.</i><i>.</i><i>.</i></span>
                </div>

                <div class="agent-tool" data-agent-tool="search" hidden>
                  <div class="agent-tool-head">
                    <span class="agent-tool-state" aria-hidden="true">
                      <span class="agent-spinner"></span>
                      <svg class="agent-check" viewBox="0 0 16 16"><path d="m3.5 8.5 3 3 6-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>
                    </span>
                    <span class="agent-tool-name">gprobe_search</span>
                    <span class="agent-tool-desc">structural clone search</span>
                    <span class="agent-tool-time" data-agent-tool-time></span>
                  </div>
                  <div class="agent-tool-args"><span class="agent-k">root</span> repo <span class="agent-k">query_path</span> query.ts <span class="agent-k">top</span> 3 <span class="agent-k">receipt</span> true</div>
                  <div class="agent-tool-result" data-agent-tool-result hidden>
                    <div class="agent-result"><span class="agent-result-path">src/exact.ts:2</span><span class="agent-result-kind">exact</span><span class="agent-result-score">1.0000</span></div>
                    <div class="agent-result"><span class="agent-result-path">src/reflow.ts:1</span><span class="agent-result-kind">exact</span><span class="agent-result-score">1.0000</span></div>
                    <div class="agent-result"><span class="agent-result-path">src/renamed.ts:1</span><span class="agent-result-kind">renamed</span><span class="agent-result-score">0.9350</span></div>
                    <div class="agent-result-foot">gprobe.result.v1 · 6 files · deterministic receipt</div>
                  </div>
                </div>

                <p class="agent-text" data-agent-text="1" hidden></p>

                <div class="agent-thinking" data-agent-thinking="2" hidden>
                  <span class="agent-spinner" aria-hidden="true"></span>
                  <span class="agent-thinking-text">Thinking</span><span class="agent-dots" aria-hidden="true"><i>.</i><i>.</i><i>.</i></span>
                </div>

                <div class="agent-tool" data-agent-tool="graph" hidden>
                  <div class="agent-tool-head">
                    <span class="agent-tool-state" aria-hidden="true">
                      <span class="agent-spinner"></span>
                      <svg class="agent-check" viewBox="0 0 16 16"><path d="m3.5 8.5 3 3 6-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>
                    </span>
                    <span class="agent-tool-name">gprobe_graph</span>
                    <span class="agent-tool-desc">evidence graph</span>
                    <span class="agent-tool-time" data-agent-tool-time></span>
                  </div>
                  <div class="agent-tool-args"><span class="agent-k">action</span> stats <span class="agent-k">space</span> audit</div>
                  <div class="agent-tool-result" data-agent-tool-result hidden>
                    <div class="agent-graph-stats">
                      <span><strong>3</strong> nodes</span>
                      <span><strong>2</strong> edges</span>
                      <span><strong>2</strong> receipts</span>
                    </div>
                    <div class="agent-result-foot">gprobe.graph.v1 · every edge has a receipt</div>
                  </div>
                </div>

                <p class="agent-text" data-agent-text="2" hidden></p>
              </div>
            </div>
          </div>

          <div class="agent-composer" aria-hidden="true">
            <span class="agent-composer-prompt">›</span>
            <span class="agent-composer-field">
              <span class="agent-input" data-agent-input></span><span class="agent-cursor" aria-hidden="true"></span>
              <span class="agent-placeholder" data-agent-placeholder>Ask gprobe…</span>
            </span>
            <span class="agent-composer-hint" data-agent-hint>enter send</span>
          </div>

          <div class="agent-foot">
            <span class="agent-loop-state" data-agent-state>ready</span>
          </div>
        </div>
        <p class="sr-only">Simulated OpenCode session: a user asks the agent to search query.ts with gprobe and show graph receipts. The agent calls gprobe_search, finds exact, renamed, and partial matches, then calls gprobe_graph and reports two edges with deterministic receipts.</p>
      </div>
      </div>
    </section>

<!--COMPARE-->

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
    shell_top = SHELL_TOP.replace("<!--PIXEL_TITLE-->", pixel_game_title()).replace("<!--COMPARE-->", COMPARE_SECTION)
    page = shell_top + toc_html + SHELL_MID + body_html + SHELL_BOTTOM
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(page, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(page):,} bytes, {len(renderer.toc)} TOC entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
