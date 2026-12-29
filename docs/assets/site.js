/* gprobe README site — vanilla JS, no dependencies. */
(function () {
  'use strict';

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
    var behavior = reduceMotion ? 'auto' : 'smooth';
    if (offset === 0) {
      window.scrollTo({ top: 0, behavior: behavior });
      return;
    }
    if (!el) return;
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

  /* ---------- simulated OpenCode agent demo ---------- */
  var agentDemo = $('[data-agent-demo]');
  if (agentDemo) initAgentDemo(agentDemo);

  function initAgentDemo(demo) {
    var PROMPT = 'Search query.ts with gprobe and show the graph receipts.';
    var TEXT1 = 'Found 3 returned matches. src/renamed.ts:1 is a renamed clone at score 0.9350.';
    var TEXT2 = '2 edges, 2 receipts. Source matches are observed; binary links stay candidate/inferred.';
    var T = {
      typeStart: 250,
      submit: 2000,
      think1: 2200,
      tool1: 2550,
      tool1Done: 3850,
      text1: 4000,
      text1End: 5450,
      think2: 5550,
      tool2: 5850,
      tool2Done: 7050,
      text2: 7200,
      text2End: 8750,
      holdEnd: 12500
    };
    var FINAL_ELAPSED = T.text2End + 300;

    var screen = $('[data-agent-screen]', demo);
    var user = $('[data-agent-user]', demo);
    var userText = $('[data-agent-user-text]', demo);
    var assistant = $('[data-agent-assistant]', demo);
    var think1 = $('[data-agent-thinking="1"]', demo);
    var think2 = $('[data-agent-thinking="2"]', demo);
    var toolSearch = $('[data-agent-tool="search"]', demo);
    var toolGraph = $('[data-agent-tool="graph"]', demo);
    var searchTime = $('[data-agent-tool-time]', toolSearch);
    var graphTime = $('[data-agent-tool-time]', toolGraph);
    var searchResult = $('[data-agent-tool-result]', toolSearch);
    var graphResult = $('[data-agent-tool-result]', toolGraph);
    var text1El = $('[data-agent-text="1"]', demo);
    var text2El = $('[data-agent-text="2"]', demo);
    var controls = $('[data-agent-controls]', demo);
    var toggleBtn = $('[data-agent-toggle]', demo);
    var replayBtn = $('[data-agent-replay]', demo);
    var inputEl = $('[data-agent-input]', demo);
    var placeholderEl = $('[data-agent-placeholder]', demo);
    var hintEl = $('[data-agent-hint]', demo);
    var stateEl = $('[data-agent-state]', demo);

    var playing = !reduceMotion;
    var visible = true;
    var elapsed = reduceMotion ? FINAL_ELAPSED : 0;
    var rafId = 0;
    var lastTs = 0;
    var lastElapsed = -1;
    var shown = {};
    var texts = {};

    function setVisible(el, key, visibleNow) {
      if (!el || shown[key] === visibleNow) return false;
      shown[key] = visibleNow;
      el.hidden = !visibleNow;
      if (visibleNow) {
        el.classList.remove('is-in');
        void el.offsetWidth;
        el.classList.add('is-in');
      } else {
        el.classList.remove('is-in');
      }
      return true;
    }
    function setClass(el, key, className, active) {
      if (!el || shown[key] === active) return false;
      shown[key] = active;
      el.classList.toggle(className, active);
      return true;
    }
    function setText(el, key, value) {
      if (!el || texts[key] === value) return false;
      texts[key] = value;
      el.textContent = value;
      return true;
    }
    function typedCount(text, now, start, end) {
      if (now < start) return 0;
      if (now >= end) return text.length;
      return Math.floor(((now - start) / (end - start)) * text.length);
    }

    function render(now) {
      var changed = false;
      var reset = lastElapsed === -1 || now < lastElapsed;
      lastElapsed = now;

      var inputValue = now < T.submit ? PROMPT.slice(0, typedCount(PROMPT, now, T.typeStart, T.submit - 250)) : '';
      changed = setText(inputEl, 'input', inputValue) || changed;
      changed = setVisible(placeholderEl, 'placeholder', now < T.typeStart || now >= FINAL_ELAPSED) || changed;

      var busy = now >= T.think1 && now < T.text2End;
      changed = setText(hintEl, 'hint', busy ? 'esc interrupt' : 'enter send') || changed;

      var userVisible = now >= T.submit;
      changed = setVisible(user, 'user', userVisible) || changed;
      if (userVisible) changed = setText(userText, 'userText', PROMPT) || changed;

      var assistantVisible = now >= T.think1;
      changed = setVisible(assistant, 'assistant', assistantVisible) || changed;

      changed = setVisible(think1, 'think1', now >= T.think1 && now < T.tool1) || changed;

      var tool1Visible = now >= T.tool1;
      var tool1Done = now >= T.tool1Done;
      changed = setVisible(toolSearch, 'toolSearch', tool1Visible) || changed;
      changed = setClass(toolSearch, 'searchDone', 'is-done', tool1Done) || changed;
      changed = setVisible(searchResult, 'searchResult', tool1Done) || changed;
      if (tool1Visible) changed = setText(searchTime, 'searchTime', tool1Done ? '412 ms' : 'running') || changed;

      var text1Visible = now >= T.text1;
      changed = setVisible(text1El, 'text1Visible', text1Visible) || changed;
      if (text1Visible) {
        var text1Count = typedCount(TEXT1, now, T.text1, T.text1End);
        changed = setText(text1El, 'text1', TEXT1.slice(0, text1Count)) || changed;
      }

      changed = setVisible(think2, 'think2', now >= T.think2 && now < T.tool2) || changed;

      var tool2Visible = now >= T.tool2;
      var tool2Done = now >= T.tool2Done;
      changed = setVisible(toolGraph, 'toolGraph', tool2Visible) || changed;
      changed = setClass(toolGraph, 'graphDone', 'is-done', tool2Done) || changed;
      changed = setVisible(graphResult, 'graphResult', tool2Done) || changed;
      if (tool2Visible) changed = setText(graphTime, 'graphTime', tool2Done ? '286 ms' : 'running') || changed;

      var text2Visible = now >= T.text2;
      changed = setVisible(text2El, 'text2Visible', text2Visible) || changed;
      if (text2Visible) {
        var text2Count = typedCount(TEXT2, now, T.text2, T.text2End);
        changed = setText(text2El, 'text2', TEXT2.slice(0, text2Count)) || changed;
      }

      var status = now >= T.text2End
        ? 'complete'
        : (now >= T.submit && now < T.text2End ? 'working' : (now >= T.typeStart && now < T.submit ? 'typing' : 'ready'));
      changed = setText(stateEl, 'state', status) || changed;

      if (screen) {
        if (reset) screen.scrollTop = 0;
        else if (changed && now >= T.submit) screen.scrollTop = screen.scrollHeight;
      }
    }

    function frame(ts) {
      if (!playing || !visible) { rafId = 0; lastTs = 0; return; }
      if (!lastTs) lastTs = ts;
      var delta = Math.min(120, ts - lastTs);
      lastTs = ts;
      elapsed += delta;
      if (elapsed >= T.holdEnd) elapsed = 0;
      render(elapsed);
      rafId = window.requestAnimationFrame(frame);
    }
    function startLoop() {
      if (reduceMotion || rafId) return;
      lastTs = 0;
      rafId = window.requestAnimationFrame(frame);
    }
    function stopLoop() {
      if (rafId) window.cancelAnimationFrame(rafId);
      rafId = 0;
      lastTs = 0;
    }
    function syncControls() {
      demo.classList.toggle('is-paused', !playing);
      if (toggleBtn) {
        var label = playing ? 'Pause demo' : 'Resume demo';
        toggleBtn.setAttribute('aria-label', label);
        toggleBtn.setAttribute('title', label);
        toggleBtn.setAttribute('aria-pressed', playing ? 'false' : 'true');
      }
    }

    if (reduceMotion) {
      render(elapsed);
      if (controls) controls.hidden = true;
      demo.classList.add('is-paused');
      return;
    }

    render(elapsed);
    syncControls();

    if (toggleBtn) {
      toggleBtn.addEventListener('click', function () {
        playing = !playing;
        if (playing) startLoop(); else stopLoop();
        syncControls();
      });
    }
    if (replayBtn) {
      replayBtn.addEventListener('click', function () {
        stopLoop();
        elapsed = 0;
        lastElapsed = -1;
        playing = true;
        render(0);
        if (screen) screen.scrollTop = 0;
        startLoop();
        syncControls();
      });
    }

    if ('IntersectionObserver' in window) {
      new IntersectionObserver(function (entries) {
        var entry = entries[0];
        visible = !!(entry && entry.isIntersecting);
        if (visible) startLoop(); else stopLoop();
      }, { threshold: 0.12 }).observe(demo);
    } else {
      startLoop();
    }
  }

  /* ---------- before/after comparison demo ---------- */
  var compareDemo = $('[data-compare-demo]');
  if (compareDemo) initCompareDemo(compareDemo);

  function initCompareDemo(demo) {
    var QUERY = 'function totalPrice(items) { ... }';
    var T = {
      typeStart: 250,
      typeEnd: 1900,
      textScanStart: 2050,
      textOriginalHit: 2700,
      textRenamedMiss: 3300,
      textVerdict: 3550,
      gprobeScanStart: 4300,
      gprobeOriginalHit: 4950,
      gprobeRenamedHit: 5500,
      gprobeVerdict: 6000,
      holdEnd: 12200
    };

    var queryEl = $('[data-compare-query]', demo);
    var stateEl = $('[data-compare-state]', demo);
    var controls = $('[data-compare-controls]', demo);
    var toggleBtn = $('[data-compare-toggle]', demo);
    var replayBtn = $('[data-compare-replay]', demo);
    var step1 = $('[data-compare-step="1"]', demo);
    var step2 = $('[data-compare-step="2"]', demo);
    var step3 = $('[data-compare-step="3"]', demo);
    var panels = {
      before: $('[data-compare-panel="before"]', demo),
      after: $('[data-compare-panel="after"]', demo)
    };
    var files = {
      beforeOriginal: $('[data-compare-file="before-original"]', demo),
      beforeRenamed: $('[data-compare-file="before-renamed"]', demo),
      afterOriginal: $('[data-compare-file="after-original"]', demo),
      afterRenamed: $('[data-compare-file="after-renamed"]', demo)
    };
    var badges = {
      beforeOriginal: $('[data-compare-file-badge="before-original"]', demo),
      beforeRenamed: $('[data-compare-file-badge="before-renamed"]', demo),
      afterOriginal: $('[data-compare-file-badge="after-original"]', demo),
      afterRenamed: $('[data-compare-file-badge="after-renamed"]', demo)
    };
    var counts = {
      before: $('[data-compare-count="before"]', demo),
      after: $('[data-compare-count="after"]', demo)
    };
    var verdicts = {
      before: $('[data-compare-verdict="before"]', demo),
      after: $('[data-compare-verdict="after"]', demo)
    };
    var explains = {
      before: $('[data-compare-explain="before"]', demo),
      after: $('[data-compare-explain="after"]', demo)
    };

    var playing = !reduceMotion;
    var visible = true;
    var elapsed = 0;
    var rafId = 0;
    var lastTs = 0;
    var lastElapsed = -1;
    var shown = {};
    var texts = {};

    function setVisible(el, key, isVisible) {
      if (!el || shown[key] === isVisible) return false;
      shown[key] = isVisible;
      el.hidden = !isVisible;
      if (isVisible) {
        el.classList.remove('is-in');
        void el.offsetWidth;
        el.classList.add('is-in');
      } else {
        el.classList.remove('is-in');
      }
      return true;
    }
    function setClass(el, key, className, active) {
      if (!el || shown[key] === active) return false;
      shown[key] = active;
      el.classList.toggle(className, active);
      return true;
    }
    function setText(el, key, value) {
      if (!el || texts[key] === value) return false;
      texts[key] = value;
      el.textContent = value;
      return true;
    }
    function setStep(el, key, active, done) {
      var changed = false;
      changed = setClass(el, key + ':active', 'is-active', active) || changed;
      changed = setClass(el, key + ':done', 'is-done', done) || changed;
      return changed;
    }
    function typedCount(text, now, start, end) {
      if (now < start) return 0;
      if (now >= end) return text.length;
      return Math.floor(((now - start) / (end - start)) * text.length);
    }

    function render(now) {
      if (lastElapsed === -1 || now < lastElapsed) {
        shown = {};
        texts = {};
      }
      lastElapsed = now;

      var typed = typedCount(QUERY, now, T.typeStart, T.typeEnd);
      setText(queryEl, 'query', QUERY.slice(0, typed));

      var beforeActive = now >= T.textScanStart && now < T.textVerdict;
      var beforeDone = now >= T.textVerdict;
      var afterActive = now >= T.gprobeScanStart && now < T.gprobeVerdict;
      var afterDone = now >= T.gprobeVerdict;

      setClass(panels.before, 'beforePanel:active', 'is-active', beforeActive);
      setClass(panels.before, 'beforePanel:done', 'is-done', beforeDone);
      setClass(panels.after, 'afterPanel:active', 'is-active', afterActive);
      setClass(panels.after, 'afterPanel:done', 'is-done', afterDone);

      setStep(step1, 'step1', now < T.typeEnd, now >= T.typeEnd);
      setStep(step2, 'step2', now >= T.textScanStart && now < T.textVerdict, now >= T.textVerdict);
      setStep(step3, 'step3', now >= T.gprobeScanStart && now < T.gprobeVerdict, now >= T.gprobeVerdict);

      var beforeOriginalHit = now >= T.textOriginalHit;
      var beforeRenamedMiss = now >= T.textRenamedMiss;
      setClass(files.beforeOriginal, 'beforeOriginal', 'is-match', beforeOriginalHit);
      setClass(files.beforeRenamed, 'beforeRenamed', 'is-miss', beforeRenamedMiss);
      setText(badges.beforeOriginal, 'badgeBeforeOriginal', beforeOriginalHit ? '1 match' : 'pending');
      setText(badges.beforeRenamed, 'badgeBeforeRenamed', beforeRenamedMiss ? '0 literal matches' : 'pending');

      var afterOriginalHit = now >= T.gprobeOriginalHit;
      var afterRenamedHit = now >= T.gprobeRenamedHit;
      setClass(files.afterOriginal, 'afterOriginal', 'is-match', afterOriginalHit);
      setClass(files.afterRenamed, 'afterRenamed', 'is-match', afterRenamedHit);
      setText(badges.afterOriginal, 'badgeAfterOriginal', afterOriginalHit ? '1.0000 exact' : 'pending');
      setText(badges.afterRenamed, 'badgeAfterRenamed', afterRenamedHit ? '0.9350 · renamed' : 'pending');

      var beforeCount = now < T.textScanStart ? 'queued' : (now < T.textVerdict ? 'scanning…' : '1 of 2 files');
      var afterCount = now < T.gprobeScanStart ? 'queued' : (now < T.gprobeVerdict ? 'scanning…' : '2 of 2 files');
      setText(counts.before, 'countBefore', beforeCount);
      setText(counts.after, 'countAfter', afterCount);

      setVisible(verdicts.before, 'verdictBefore', now >= T.textVerdict);
      setVisible(explains.before, 'explainBefore', now >= T.textVerdict);
      setVisible(verdicts.after, 'verdictAfter', now >= T.gprobeVerdict);
      setVisible(explains.after, 'explainAfter', now >= T.gprobeVerdict);

      var status;
      if (now < T.typeStart) status = 'ready';
      else if (now < T.typeEnd) status = 'typing';
      else if (now < T.textScanStart) status = 'query ready';
      else if (now < T.textVerdict) status = 'text search';
      else if (now < T.gprobeScanStart) status = 'text search · 1 of 2';
      else if (now < T.gprobeVerdict) status = 'gprobe · matching';
      else status = 'complete';
      setText(stateEl, 'state', status);
    }

    function frame(ts) {
      if (!playing || !visible) { rafId = 0; lastTs = 0; return; }
      if (!lastTs) lastTs = ts;
      var delta = Math.min(120, ts - lastTs);
      lastTs = ts;
      elapsed += delta;
      if (elapsed >= T.holdEnd) elapsed = 0;
      render(elapsed);
      rafId = window.requestAnimationFrame(frame);
    }
    function startLoop() {
      if (reduceMotion || rafId) return;
      lastTs = 0;
      rafId = window.requestAnimationFrame(frame);
    }
    function stopLoop() {
      if (rafId) window.cancelAnimationFrame(rafId);
      rafId = 0;
      lastTs = 0;
    }
    function syncControls() {
      demo.classList.toggle('is-paused', !playing);
      if (toggleBtn) {
        var label = playing ? 'Pause comparison' : 'Resume comparison';
        toggleBtn.setAttribute('aria-label', label);
        toggleBtn.setAttribute('title', label);
        toggleBtn.setAttribute('aria-pressed', playing ? 'false' : 'true');
      }
    }

    if (reduceMotion) {
      if (controls) controls.hidden = true;
      demo.classList.add('is-paused');
      return;
    }

    render(0);
    syncControls();

    if (toggleBtn) {
      toggleBtn.addEventListener('click', function () {
        playing = !playing;
        if (playing) startLoop(); else stopLoop();
        syncControls();
      });
    }
    if (replayBtn) {
      replayBtn.addEventListener('click', function () {
        stopLoop();
        elapsed = 0;
        lastElapsed = -1;
        playing = true;
        render(0);
        startLoop();
        syncControls();
      });
    }

    if ('IntersectionObserver' in window) {
      new IntersectionObserver(function (entries) {
        var entry = entries[0];
        visible = !!(entry && entry.isIntersecting);
        if (visible) startLoop(); else stopLoop();
      }, { threshold: 0.12 }).observe(demo);
    } else {
      startLoop();
    }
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
  buildSearchIndex();
  requestScrollUpdate();
  if (window.location.hash) {
    // In-page links are native; just make sure the TOC highlights after load.
    window.setTimeout(function () { onScrollFrame(); }, 60);
  }
})();
