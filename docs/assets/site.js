/* gprobe README site — vanilla JS, no dependencies. */
(function () {
  'use strict';

  var root = document.documentElement;
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var $ = function (sel, ctx) { return (ctx || document).querySelector(sel); };
  var $$ = function (sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); };

  function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }
  function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  function scrollToEl(el, offset) {
    if (!el) return;
    var behavior = reduceMotion ? 'auto' : 'smooth';
    if (offset === 0) {
      window.scrollTo({ top: 0, behavior: behavior });
      return;
    }
    el.scrollIntoView({ behavior: behavior, block: 'start' });
  }

  /* ---------- toast ---------- */
  var toastEl = $('#toast');
  var toastTimer = null;
  function toast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.classList.add('is-visible');
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () { toastEl.classList.remove('is-visible'); }, 1900);
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return fallbackCopy(text); });
    }
    return Promise.resolve(fallbackCopy(text));
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  /* ---------- color grading ---------- */
  var GRADES = ['paper', 'studio', 'blueprint'];
  var GRADE_META = { paper: '#eee9df', studio: '#101214', blueprint: '#08245e' };
  var gradeButtons = $$('[data-grade-set]');
  function applyGrade(name, persist) {
    if (GRADES.indexOf(name) === -1) name = 'paper';
    root.setAttribute('data-grade', name);
    gradeButtons.forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('data-grade-set') === name ? 'true' : 'false');
    });
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', GRADE_META[name]);
    if (persist) {
      try { localStorage.setItem('gprobe-grade', name); } catch (e) {}
    }
    window.dispatchEvent(new CustomEvent('gprobe-grade', { detail: name }));
  }
  gradeButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      applyGrade(btn.getAttribute('data-grade-set'), true);
    });
  });
  applyGrade(root.getAttribute('data-grade') || 'paper', false);

  /* ---------- material cards ---------- */
  var materialCards = $$('.material-card');
  var materialNote = $('#material-note');
  function selectMaterial(card) {
    materialCards.forEach(function (c) { c.setAttribute('aria-pressed', c === card ? 'true' : 'false'); });
    if (!materialNote) return;
    var num = $('.material-index', card);
    var label = document.createElement('span');
    label.className = 'material-note-label';
    label.textContent = (num ? num.textContent.trim() : '') + ' / 0' + materialCards.length;
    materialNote.textContent = '';
    materialNote.appendChild(label);
    materialNote.appendChild(document.createTextNode(' ' + (card.getAttribute('data-note') || '')));
  }
  materialCards.forEach(function (card) {
    card.addEventListener('click', function () { selectMaterial(card); });
  });

  /* ---------- procedural 2D token lattice ---------- */
  var canvas = $('#lattice-canvas');
  var readout = $('#lattice-readout');
  var seedLabel = $('#lattice-seed');
  var reseedBtn = $('[data-lattice-reseed]');
  var lattice = null;

  function mulberry32(seed) {
    var a = seed >>> 0;
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      var t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  var TOKENS = [
    ['fn', 'FUNC_DECL'], ['if', 'BRANCH'], ['return', 'RETURN'], ['for', 'LOOP'],
    ['match', 'BRANCH'], ['try', 'TRY'], ['let', 'ID'], ['value', 'ID'],
    ['token', 'ID'], ['count', 'ID'], ['42', 'LITERAL_NUM'], ['"ok"', 'LITERAL_STR'],
    ['true', 'LITERAL_BOOL'], ['null', 'LITERAL_NULL'], ['{', 'PUNCT'], ['}', 'PUNCT'],
    ['(', 'PUNCT'], [')', 'PUNCT'], ['=', 'ASSIGN'], ['call', 'CALL'],
    ['+', 'PUNCT'], ['->', 'PUNCT'], ['...', 'GAP'], ['$x', 'META']
  ];

  function initLattice() {
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    var state = {
      seed: 0x7a31,
      cells: [],
      cols: 0,
      rows: 0,
      cellW: 0,
      cellH: 0,
      cssW: 0,
      cssH: 0,
      hover: -1,
      primary: [],
      secondary: []
    };

    function readColors() {
      var cs = getComputedStyle(root);
      function v(name) { return cs.getPropertyValue(name).trim(); }
      return {
        bg: v('--bg-deep'),
        ink: v('--ink'),
        soft: v('--ink-soft'),
        muted: v('--muted'),
        rule: v('--rule'),
        accent: v('--accent'),
        accentInk: v('--accent-ink') || '#fff',
        accentDeep: v('--accent-deep'),
        accent2: v('--accent-2'),
        surface: v('--surface'),
        surface2: v('--surface-2'),
        mono: v('--font-mono') || 'monospace'
      };
    }

    function hexSeed(seed) {
      return 'seed 0x' + (seed >>> 0).toString(16).padStart(4, '0');
    }

    function buildCells() {
      var rand = mulberry32(state.seed);
      state.cells = [];
      for (var i = 0; i < state.cols * state.rows; i++) {
        var pick = TOKENS[Math.floor(rand() * TOKENS.length)];
        state.cells.push({ token: pick[0], kind: pick[1], weight: rand() });
      }
      state.primary = [];
      state.secondary = [];
      if (state.rows < 3 || state.cols < 6) return;
      var row1 = Math.max(1, Math.floor(state.rows * (0.32 + rand() * 0.22)));
      var start1 = Math.max(1, Math.floor(state.cols * (0.1 + rand() * 0.08)));
      var len1 = Math.max(4, Math.floor(state.cols * (0.45 + rand() * 0.14)));
      for (var c1 = start1; c1 < Math.min(state.cols - 1, start1 + len1); c1++) state.primary.push(row1 * state.cols + c1);
      var row2 = Math.max(1, Math.min(state.rows - 2, row1 + (rand() > 0.5 ? 2 : -2)));
      var start2 = Math.max(1, Math.floor(state.cols * (0.2 + rand() * 0.2)));
      var len2 = Math.max(3, Math.floor(state.cols * (0.28 + rand() * 0.1)));
      for (var c2 = start2; c2 < Math.min(state.cols - 1, start2 + len2); c2++) {
        var idx = row2 * state.cols + c2;
        if (state.primary.indexOf(idx) === -1) state.secondary.push(idx);
      }
    }

    function resize() {
      var rect = canvas.getBoundingClientRect();
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      var w = Math.max(1, Math.round(rect.width));
      var h = Math.max(1, Math.round(rect.height));
      if (state.cssW === w && state.cssH === h) return;
      state.cssW = w;
      state.cssH = h;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var cols = Math.max(10, Math.floor((w - 12) / 24));
      var rows = Math.max(6, Math.floor((h - 12) / 19));
      if (cols !== state.cols || rows !== state.rows) {
        state.cols = cols;
        state.rows = rows;
        buildCells();
      }
      state.cellW = (w - 12) / state.cols;
      state.cellH = (h - 12) / state.rows;
      draw();
    }

    function draw() {
      var colors = readColors();
      var w = state.cssW, h = state.cssH;
      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = colors.bg;
      ctx.fillRect(0, 0, w, h);
      if (!state.cols || !state.rows) return;
      var cw = state.cellW, ch = state.cellH;
      var fontSize = Math.max(7, Math.min(10.5, ch * 0.46));
      var monoFont = '500 ' + fontSize.toFixed(1) + 'px ' + colors.mono;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.lineWidth = 1;

      // grid
      ctx.strokeStyle = colors.rule;
      ctx.globalAlpha = 0.35;
      ctx.beginPath();
      for (var c = 0; c <= state.cols; c++) {
        var gx = 6 + c * cw;
        ctx.moveTo(gx + 0.5, 6);
        ctx.lineTo(gx + 0.5, 6 + state.rows * ch);
      }
      for (var r = 0; r <= state.rows; r++) {
        var gy = 6 + r * ch;
        ctx.moveTo(6, gy + 0.5);
        ctx.lineTo(6 + state.cols * cw, gy + 0.5);
      }
      ctx.stroke();
      ctx.globalAlpha = 1;

      for (var i = 0; i < state.cells.length; i++) {
        var col = i % state.cols;
        var row = Math.floor(i / state.cols);
        var x = 6 + col * cw;
        var y = 6 + row * ch;
        var cell = state.cells[i];
        var isPrimary = state.primary.indexOf(i) !== -1;
        var isSecondary = state.secondary.indexOf(i) !== -1;
        var isHover = i === state.hover;
        var isDim = cell.weight < 0.22 && !isPrimary && !isSecondary;

        if (isPrimary) {
          ctx.save();
          ctx.shadowColor = colors.accent;
          ctx.shadowBlur = 10;
          ctx.fillStyle = colors.accent;
          ctx.globalAlpha = 0.92;
          ctx.fillRect(x + 2.5, y + 2.5, cw - 5, ch - 5);
          ctx.restore();
          ctx.globalAlpha = 1;
        } else if (isSecondary) {
          ctx.strokeStyle = colors.accent2;
          ctx.globalAlpha = 0.65;
          ctx.strokeRect(x + 2.5, y + 2.5, cw - 5, ch - 5);
          ctx.globalAlpha = 1;
        }
        if (isHover) {
          ctx.strokeStyle = colors.ink;
          ctx.lineWidth = 1.5;
          ctx.strokeRect(x + 1.2, y + 1.2, cw - 2.4, ch - 2.4);
          ctx.lineWidth = 1;
        }

        ctx.font = monoFont;
        if (isPrimary) {
          ctx.fillStyle = colors.accentInk;
          ctx.globalAlpha = 1;
        } else {
          ctx.fillStyle = isSecondary ? colors.accent2 : colors.soft;
          ctx.globalAlpha = isDim ? 0.28 : (isHover ? 1 : 0.68);
        }
        ctx.fillText(cell.token, x + cw / 2, y + ch / 2 + 0.5);
        ctx.globalAlpha = 1;
      }
    }

    function inspectCell(clientX, clientY) {
      var rect = canvas.getBoundingClientRect();
      var px = clientX - rect.left;
      var py = clientY - rect.top;
      var col = Math.floor((px - 6) / state.cellW);
      var row = Math.floor((py - 6) / state.cellH);
      var idx = (col < 0 || row < 0 || col >= state.cols || row >= state.rows) ? -1 : row * state.cols + col;
      if (idx === state.hover) return;
      state.hover = idx;
      if (readout) {
        if (idx === -1) {
          readout.textContent = 'Move across the lattice to inspect a token cell.';
        } else {
          var cell = state.cells[idx];
          var role = state.primary.indexOf(idx) !== -1 ? ' · MATCH RUN' : (state.secondary.indexOf(idx) !== -1 ? ' · CANDIDATE' : '');
          readout.textContent = '';
          var strong = document.createElement('strong');
          strong.textContent = cell.kind;
          readout.appendChild(strong);
          readout.appendChild(document.createTextNode(' · cell ' + String(row + 1).padStart(2, '0') + ':' + String(col + 1).padStart(2, '0') + ' · ' + cell.token + role));
        }
      }
      draw();
    }

    canvas.addEventListener('mousemove', function (e) { inspectCell(e.clientX, e.clientY); });
    canvas.addEventListener('mouseleave', function () {
      state.hover = -1;
      if (readout) readout.textContent = 'Move across the lattice to inspect a token cell.';
      draw();
    });
    canvas.addEventListener('click', function (e) { inspectCell(e.clientX, e.clientY); });

    if (reseedBtn) {
      reseedBtn.addEventListener('click', function () {
        var next = 0;
        if (window.crypto && window.crypto.getRandomValues) {
          var buf = new Uint32Array(1);
          window.crypto.getRandomValues(buf);
          next = buf[0] & 0xffff;
        } else {
          next = Math.floor(Math.random() * 0xffff);
        }
        if (next === state.seed) next = (next + 1) & 0xffff;
        state.seed = next;
        state.hover = -1;
        if (seedLabel) seedLabel.textContent = hexSeed(state.seed);
        if (readout) readout.textContent = 'New seed. Move across the lattice to inspect a token cell.';
        buildCells();
        draw();
      });
    }

    if (window.ResizeObserver) {
      new ResizeObserver(function () { resize(); }).observe(canvas);
    } else {
      window.addEventListener('resize', resize);
    }
    window.addEventListener('gprobe-grade', function () { draw(); });
    lattice = { resize: resize, draw: draw };
    resize();
    if (seedLabel) seedLabel.textContent = hexSeed(state.seed);
  }

  /* ---------- copy code buttons ---------- */
  document.addEventListener('click', function (event) {
    var btn = event.target.closest ? event.target.closest('[data-copy-code]') : null;
    if (!btn) return;
    var block = btn.closest('.code-block');
    var code = block ? block.querySelector('code') : null;
    if (!code) return;
    copyText(code.textContent || '').then(function (ok) {
      if (!ok) { toast('Copy failed — select the code manually'); return; }
      var original = 'Copy';
      btn.textContent = 'Copied';
      btn.classList.add('is-copied');
      toast('Code copied');
      window.setTimeout(function () {
        btn.textContent = original;
        btn.classList.remove('is-copied');
      }, 1600);
    });
  });

  /* ---------- mobile sidebar ---------- */
  var body = document.body;
  var sidebar = $('#sidebar');
  var menuToggle = $('[data-menu-toggle]');
  var backdrop = $('.sidebar-backdrop');
  function setSidebar(open) {
    body.classList.toggle('sidebar-open', open);
    if (menuToggle) menuToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (backdrop) backdrop.hidden = !open;
  }
  if (menuToggle) {
    menuToggle.addEventListener('click', function () {
      setSidebar(!body.classList.contains('sidebar-open'));
    });
  }
  $$('[data-menu-close]').forEach(function (el) {
    el.addEventListener('click', function () { setSidebar(false); });
  });
  if (sidebar) {
    sidebar.addEventListener('click', function (event) {
      if (event.target.closest && event.target.closest('a[href^="#"]')) setSidebar(false);
    });
  }
  window.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && body.classList.contains('sidebar-open')) {
      setSidebar(false);
    }
  });

  /* ---------- sidebar TOC filter ---------- */
  var filterInput = $('#toc-filter');
  var tocEmpty = $('#toc-empty');
  var tocGroups = $$('.toc-group');
  function applyTocFilter() {
    if (!filterInput) return;
    var q = filterInput.value.trim().toLowerCase();
    var visibleGroups = 0;
    tocGroups.forEach(function (group) {
      var groupLink = $('.toc-link--h2', group);
      var groupMatch = !q || (groupLink && groupLink.textContent.toLowerCase().indexOf(q) !== -1);
      var subItems = $$('.toc-subgroup', group);
      var visibleSubs = 0;
      subItems.forEach(function (sub) {
        var showSub = groupMatch || (sub.textContent.toLowerCase().indexOf(q) !== -1);
        sub.hidden = !showSub;
        if (showSub) visibleSubs++;
      });
      // If a group title does not match, still show it when a child matches.
      var showGroup = groupMatch || visibleSubs > 0;
      group.hidden = !showGroup;
      if (showGroup) visibleGroups++;
    });
    if (tocEmpty) tocEmpty.hidden = visibleGroups > 0;
  }
  if (filterInput) {
    filterInput.addEventListener('input', applyTocFilter);
    filterInput.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        filterInput.value = '';
        applyTocFilter();
        filterInput.blur();
      }
    });
  }

  /* ---------- active section + progress + back-to-top ---------- */
  var headings = $$('#readme h2[id], #readme h3[id]');
  var tocLinkById = {};
  $$('[data-toc-link]').forEach(function (a) { tocLinkById[a.getAttribute('data-toc-link')] = a; });
  var tocEl = $('#toc');
  var activeId = '';
  var progressBar = $('#read-progress-bar');
  var toTop = $('#to-top');
  var scrollTicking = false;
  function onScrollFrame() {
    scrollTicking = false;
    var doc = document.documentElement;
    var max = doc.scrollHeight - window.innerHeight;
    var y = window.scrollY || doc.scrollTop || 0;
    var ratio = max > 0 ? Math.max(0, Math.min(1, y / max)) : 0;
    if (progressBar) progressBar.style.width = (ratio * 100).toFixed(2) + '%';
    if (toTop) toTop.classList.toggle('is-visible', y > 620);

    var current = null;
    for (var i = 0; i < headings.length; i++) {
      var rect = headings[i].getBoundingClientRect();
      if (rect.top <= 132) current = headings[i];
      else break;
    }
    if (!current && headings.length && window.innerHeight + y >= doc.scrollHeight - 4) current = headings[headings.length - 1];
    if (current && current.id !== activeId) {
      if (activeId && tocLinkById[activeId]) {
        tocLinkById[activeId].classList.remove('is-active');
        tocLinkById[activeId].removeAttribute('aria-current');
      }
      activeId = current.id;
      var link = tocLinkById[activeId];
      if (link) {
        link.classList.add('is-active');
        link.setAttribute('aria-current', 'location');
        if (tocEl && tocEl.scrollHeight > tocEl.clientHeight) {
          var lr = link.getBoundingClientRect();
          var tr = tocEl.getBoundingClientRect();
          if (lr.top < tr.top + 8 || lr.bottom > tr.bottom - 8) {
            tocEl.scrollTop += lr.top - tr.top - tr.height / 2;
          }
        }
      }
    }
  }
  function requestScrollUpdate() {
    if (!scrollTicking) {
      scrollTicking = true;
      window.requestAnimationFrame(onScrollFrame);
    }
  }
  window.addEventListener('scroll', requestScrollUpdate, { passive: true });
  window.addEventListener('resize', requestScrollUpdate);
  if (toTop) {
    toTop.addEventListener('click', function () { scrollToEl(null, 0); });
  }

  /* ---------- search command palette ---------- */
  var dialog = $('#search-dialog');
  var searchInput = $('#search-input');
  var searchResults = $('#search-results');
  var searchCount = $('#search-count');
  var sections = [];
  var selectedIndex = 0;
  var lastQuery = '';

  function buildSearchIndex() {
    var article = $('#readme');
    if (!article) return;
    var hs = $$('h2[id], h3[id]', article);
    var currentH2 = '';
    sections = hs.map(function (h, index) {
      var level = h.tagName === 'H2' ? 2 : 3;
      var titleEl = $('.h-text', h);
      var title = (titleEl ? titleEl.textContent : h.textContent).trim();
      var numEl = $('.h-num', h);
      var num = numEl ? numEl.textContent.trim() : '';
      if (level === 2) currentH2 = title;
      var body = '';
      var el = h.nextElementSibling;
      while (el && !(el.tagName === 'H2' || el.tagName === 'H3')) {
        if (!el.classList.contains('md-rule')) body += ' ' + (el.textContent || '');
        el = el.nextElementSibling;
      }
      body = body.replace(/\s+/g, ' ').trim();
      return {
        index: index, id: h.id, level: level, title: title, num: num,
        parent: level === 3 ? currentH2 : '',
        body: body,
        titleLower: title.toLowerCase(),
        bodyLower: body.toLowerCase()
      };
    });
  }

  function highlightTerms(text, terms) {
    if (!terms.length) return escapeHTML(text);
    var re = new RegExp('(' + terms.map(escapeRegExp).join('|') + ')', 'gi');
    return String(text).split(re).map(function (part, i) {
      return i % 2 ? '<mark>' + escapeHTML(part) + '</mark>' : escapeHTML(part);
    }).join('');
  }
  function makeSnippet(section, lowerTerms) {
    var body = section.body;
    if (!body) return '';
    var pos = -1;
    for (var i = 0; i < lowerTerms.length; i++) {
      var p = body.toLowerCase().indexOf(lowerTerms[i]);
      if (p !== -1 && (pos === -1 || p < pos)) pos = p;
    }
    if (pos === -1) return body.slice(0, 120) + (body.length > 120 ? '…' : '');
    var start = Math.max(0, pos - 34);
    var end = Math.min(body.length, start + 130);
    return (start > 0 ? '…' : '') + body.slice(start, end) + (end < body.length ? '…' : '');
  }

  function getMatches(query) {
    var terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) {
      return sections.map(function (s) { return { section: s, score: 0 }; });
    }
    var matches = [];
    sections.forEach(function (s) {
      var score = 0;
      var all = true;
      for (var i = 0; i < terms.length; i++) {
        var t = terms[i];
        var inTitle = s.titleLower.indexOf(t) !== -1;
        var inParent = s.parent.toLowerCase().indexOf(t) !== -1;
        var inBody = s.bodyLower.indexOf(t) !== -1;
        if (!inTitle && !inParent && !inBody) { all = false; break; }
        if (inTitle) score += 12;
        if (inParent) score += 2;
        if (inBody) score += 1;
      }
      if (!all) return;
      if (s.titleLower.indexOf(terms[0]) === 0) score += 5;
      if (s.level === 2) score += 1;
      score -= s.index * 0.0001;
      matches.push({ section: s, score: score });
    });
    matches.sort(function (a, b) { return b.score - a.score || a.section.index - b.section.index; });
    return matches;
  }

  function updateSelection(nextIndex) {
    var items = $$('.search-result', searchResults);
    if (!items.length) return;
    selectedIndex = (nextIndex + items.length) % items.length;
    items.forEach(function (item, i) {
      var active = i === selectedIndex;
      item.classList.toggle('is-selected', active);
      item.setAttribute('aria-selected', active ? 'true' : 'false');
      if (active && item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
    });
  }

  function renderSearch(query) {
    if (!searchResults) return;
    lastQuery = query;
    var terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    var matches = getMatches(query);
    searchResults.textContent = '';
    selectedIndex = 0;

    if (!matches.length) {
      var empty = document.createElement('div');
      empty.className = 'search-empty';
      empty.textContent = 'No sections matched “' + query.trim() + '”. Try a shorter term like “zword”, “patch”, or “benchmark”.';
      searchResults.appendChild(empty);
      if (searchCount) searchCount.textContent = '0 sections';
      return;
    }

    var frag = document.createDocumentFragment();
    matches.forEach(function (match, i) {
      var s = match.section;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'search-result' + (i === 0 ? ' is-selected' : '');
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
      btn.setAttribute('data-id', s.id);

      var num = document.createElement('span');
      num.className = 'search-result-num';
      num.textContent = s.num || '·';

      var title = document.createElement('span');
      title.className = 'search-result-title';
      title.innerHTML = highlightTerms(s.title, terms);

      var meta = document.createElement('span');
      meta.className = 'search-result-meta';
      var metaPrefix = s.level === 2 ? 'Section ' + (s.num || '') : 'in ' + s.parent;
      var snippet = makeSnippet(s, terms);
      meta.innerHTML = escapeHTML(metaPrefix) + (snippet ? ' — ' + highlightTerms(snippet, terms) : '');

      btn.appendChild(num);
      btn.appendChild(title);
      btn.appendChild(meta);
      btn.addEventListener('mouseenter', function () {
        var items = $$('.search-result', searchResults);
        updateSelection(items.indexOf(btn));
      });
      btn.addEventListener('click', function () { goToSection(s.id); });
      frag.appendChild(btn);
    });
    searchResults.appendChild(frag);
    if (searchCount) {
      searchCount.textContent = matches.length + (matches.length === 1 ? ' section' : ' sections');
    }
  }

  function goToSection(id) {
    if (dialog && dialog.open) dialog.close();
    var target = document.getElementById(id);
    if (target) {
      try { if (history.replaceState) history.replaceState(null, '', '#' + id); } catch (e) {}
      scrollToEl(target, 1);
    }
  }

  function openSearch() {
    if (!dialog || !searchInput) return;
    if (dialog.showModal) {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
    searchInput.value = '';
    renderSearch('');
    window.setTimeout(function () { searchInput.focus(); }, 20);
  }
  function closeSearch() {
    if (!dialog) return;
    if (dialog.open && dialog.close) dialog.close();
    else dialog.removeAttribute('open');
  }

  $$('[data-open-search]').forEach(function (btn) {
    btn.addEventListener('click', openSearch);
  });
  $$('[data-close-search]').forEach(function (btn) {
    btn.addEventListener('click', closeSearch);
  });
  if (dialog) {
    dialog.addEventListener('click', function (event) {
      if (event.target === dialog) closeSearch();
    });
    dialog.addEventListener('close', function () {
      if (searchInput) searchInput.value = '';
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', function () { renderSearch(searchInput.value); });
    searchInput.addEventListener('keydown', function (event) {
      if (event.key === 'ArrowDown') { event.preventDefault(); updateSelection(selectedIndex + 1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); updateSelection(selectedIndex - 1); }
      else if (event.key === 'Enter') {
        event.preventDefault();
        var items = $$('.search-result', searchResults);
        if (items.length) {
          var item = items[selectedIndex] || items[0];
          if (item) goToSection(item.getAttribute('data-id'));
        }
      }
    });
  }

  /* ---------- global shortcuts ---------- */
  var isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || '');
  var shortcutHint = $('[data-shortcut-hint]');
  if (shortcutHint) shortcutHint.textContent = isMac ? '⌘ K' : 'Ctrl K';
  window.addEventListener('keydown', function (event) {
    var target = event.target;
    var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
    var typing = tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable);
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openSearch();
      return;
    }
    if (event.key === '/' && !typing && !(dialog && dialog.open)) {
      event.preventDefault();
      if (filterInput) {
        if (window.matchMedia && window.matchMedia('(max-width: 1080px)').matches) setSidebar(true);
        filterInput.focus();
        filterInput.select();
      }
      return;
    }
    if (event.key === 'Escape' && !typing && dialog && dialog.open) closeSearch();
  });

  /* ---------- boot ---------- */
  initLattice();
  buildSearchIndex();
  requestScrollUpdate();
  if (window.location.hash) {
    // In-page links are native; just make sure the TOC highlights after load.
    window.setTimeout(function () { onScrollFrame(); }, 60);
  }
})();
