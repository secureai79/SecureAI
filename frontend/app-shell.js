/* ==========================================================================
   SecureAI — application shell & shared UI helpers
   Renders the sidebar + top bar used by dashboard, history and settings.
   Exposes window.SA (helpers consumed by the page scripts).
   ========================================================================== */
(function () {
  'use strict';

  const GH = '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.1.79-.25.79-.56v-2c-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.71.08-.7.08-.7 1.15.08 1.76 1.19 1.76 1.19 1.03 1.76 2.69 1.25 3.35.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.04 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.58.23 2.75.11 3.04.74.81 1.19 1.83 1.19 3.09 0 4.42-2.69 5.39-5.25 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"/></svg>';

  const I = {
    ov: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="3.5" width="7" height="7" rx="1.8"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.8"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.8"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.8"/></svg>',
    hi: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.5 12a8.5 8.5 0 1 0 2.3-5.8L3.5 8.5"/><path d="M3.5 4.5v4h4"/><path d="M12 7v5l3.3 2"/></svg>',
    se: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h10M18 7h2M4 17h2M10 17h10M4 12h6M14 12h6"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/><circle cx="12" cy="12" r="2"/></svg>',
    help: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/></svg>',
    out: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 4.5H6.5a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2H10"/><path d="M13 8l4 4-4 4M8 12h9"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9a6 6 0 1 1 12 0c0 6 2 7 2 7H4s2-1 2-7"/><path d="M10 20a2 2 0 0 0 4 0"/></svg>',
    chev: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
    ws: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20V6.5L12 3l8 3.5V20"/><path d="M4 20h16M9 20v-5h6v5M9 9h.01M15 9h.01M9 12.5h.01M15 12.5h.01"/></svg>',
    menu: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
    close: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>',
    sun: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/></svg>',
    moon: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z"/></svg>',
    shield: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.6 4.6 5.6v5.5c0 4.7 3 7.9 7.4 9.8 4.4-1.9 7.4-5.1 7.4-9.8V5.6L12 2.6Z" fill="currentColor" opacity=".16"/><path d="M12 2.6 4.6 5.6v5.5c0 4.7 3 7.9 7.4 9.8 4.4-1.9 7.4-5.1 7.4-9.8V5.6L12 2.6Z"/><path d="m9 12 2.2 2.2L15.2 9.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'
  };
  window.SA = { GH: GH, I: I };

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

  SA.store = (k, d) => { try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? d : v; } catch (e) { return d; } };
  SA.me = () => (window.SecureAI && SecureAI.me) || SA.store('secureai-me', null) || {};
  SA.profile = () => {
    const em = SA.me().email || '';
    const nm = (em.split('@')[0] || '').replace(/[._-]+/g, ' ').replace(/\d+$/, '').trim().replace(/\b\w/g, c => c.toUpperCase());
    return Object.assign({ name: nm || 'Account', email: '', photo: '' }, SA.store('secureai-profile', {}), { email: em });
  };
  SA.workspace = () => SA.me().organization_name || 'Your workspace';
  SA.esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  SA.toast = m => {
    let t = $('#toast');
    if (!t) { t = document.createElement('div'); t.id = 'toast'; t.setAttribute('role', 'status'); document.body.appendChild(t); }
    t.textContent = m; t.classList.add('show');
    clearTimeout(SA._t); SA._t = setTimeout(() => t.classList.remove('show'), 2800);
  };

  SA.theme = () => {
    let t = 'light';
    try { t = localStorage.getItem('secureai-theme') || 'light'; } catch (e) {}
    return t === 'dark' || (t === 'system' && window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  };
  SA.applyTheme = function () {
    const t = SA.theme();
    const h = document.documentElement;
    h.dataset.saTheme = t;
    h.style.colorScheme = t;
    h.dataset.saCompact = localStorage.getItem('secureai-compact-layout') === 'true' ? 'true' : 'false';
    const b = $('#saThemeBtn');
    if (b) { b.innerHTML = t === 'dark' ? I.sun : I.moon; b.setAttribute('aria-label', t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'); b.title = t === 'dark' ? 'Light theme' : 'Dark theme'; }
  };
  window.addEventListener('storage', SA.applyTheme);
  try { matchMedia('(prefers-color-scheme: dark)').addEventListener('change', SA.applyTheme); } catch (e) {}
  document.addEventListener('secureai:theme', SA.applyTheme);

  SA.avatar = function () {
    const p = SA.profile();
    $$('.sa-avatar').forEach(a => {
      a.textContent = p.photo ? '' : (p.name || 'S').trim().charAt(0).toUpperCase();
      a.style.backgroundImage = p.photo ? 'url(' + p.photo + ')' : '';
      a.style.backgroundSize = 'cover'; a.style.backgroundPosition = 'center';
    });
    $$('#saUserName').forEach(n => { n.textContent = p.name || 'Account'; });
    $$('#saUserMail').forEach(n => { n.textContent = p.email || ''; });
    $$('.sa-ws-name-text').forEach(n => { n.textContent = SA.workspace(); });
    const w = $('#saWsName'); if (w) w.textContent = SA.workspace();
  };

  SA.logout = function () {
    if (typeof window.secureaiLogout === 'function') return window.secureaiLogout();
    try { sessionStorage.removeItem('secureai_access_token'); sessionStorage.removeItem('secureai_organization_id'); sessionStorage.removeItem('secureai_user_id'); } finally { location.href = 'login.html'; }
  };

  SA.build = function (active, opts) {
    opts = opts || {};
    const pageMeta = {
      ov: { crumb: 'Overview', title: 'SecureAI — Overview', search: 'Search repositories, scans…' },
      hi: { crumb: 'Scan history', title: 'SecureAI — Scan history', search: 'Search repositories, scans…' },
      se: { crumb: 'Settings', title: 'SecureAI — Settings', search: 'Search repositories, scans…' }
    };
    const meta = pageMeta[active] || pageMeta.ov;

    /* ---------- sidebar ---------- */
    const side = document.createElement('aside');
    side.className = 'sa-side';
    side.id = 'saSide';
    side.setAttribute('aria-label', 'Workspace navigation');
    const navLink = (href, key, label, icon) =>
      '<a href="' + href + '" title="' + label + '"' + (active === key ? ' class="active" aria-current="page"' : '') + '>' + I[icon] + '<span>' + label + '</span></a>';

    side.innerHTML =
      '<div class="sa-side-top">' +
        '<a class="sa-brand" href="dashboard.html" aria-label="SecureAI overview">' +
          '<span class="sa-brand-mark">' + I.shield + '</span>' +
          '<span class="sa-brand-text"><b>SecureAI</b><small>AI security posture</small></span>' +
        '</a>' +
        '<button type="button" class="sa-side-close" id="saSideClose" aria-label="Close navigation">' + I.close + '</button>' +
      '</div>' +
      '<div class="sa-ws">' +
        '<button type="button" class="sa-ws-btn" id="saWs" aria-haspopup="true" aria-expanded="false">' +
          '<span class="sa-ws-ic">' + I.ws + '</span>' +
          '<span class="sa-ws-txt"><small>Workspace</small><span id="saWsName" class="sa-ws-name-text">Your workspace</span></span>' +
          '<span class="sa-ws-chev">' + I.chev + '</span>' +
        '</button>' +
        '<div class="sa-pop sa-ws-pop" id="saWsPop">' +
          '<div class="sa-pop-h">Workspaces</div>' +
          '<div id="saWsPopName" class="sa-ws-current"></div>' +
          '<a href="settings.html" class="sa-pop-link">Workspace settings</a>' +
        '</div>' +
      '</div>' +
      '<div class="sa-nav-label">Workspace</div>' +
      '<nav class="sa-nav" aria-label="Main navigation">' +
        navLink('dashboard.html', 'ov', 'Overview', 'ov') +
        navLink('history.html', 'hi', 'Scan history', 'hi') +
        navLink('settings.html', 'se', 'Settings', 'se') +
      '</nav>' +
      '<div class="sa-side-foot">' +
        '<div class="sa-side-user">' +
          '<a class="sa-avatar" href="settings.html" aria-label="Profile and settings">S</a>' +
          '<div class="sa-side-user-txt"><strong id="saUserName">Account</strong><small id="saUserMail"></small></div>' +
        '</div>' +
        '<div class="sa-side-actions">' +
          '<button type="button" id="saHelp" title="Help &amp; Support">' + I.help + '<span>Help &amp; support</span></button>' +
          '<button type="button" id="saOut" title="Log out">' + I.out + '<span>Log out</span></button>' +
        '</div>' +
      '</div>';

    /* ---------- top bar ---------- */
    const top = document.createElement('header');
    top.className = 'sa-top';
    top.innerHTML =
      '<button type="button" class="sa-menu" id="saMenu" aria-label="Open navigation" aria-controls="saSide" aria-expanded="false">' + I.menu + '</button>' +
      '<nav class="sa-crumbs" aria-label="Breadcrumb"><a href="dashboard.html">Workspace</a><span>/</span><strong>' + meta.crumb + '</strong></nav>' +
      '<span class="sa-spacer"></span>' +
      '<label class="sa-search">' + I.search + '<input id="saSearch" type="search" placeholder="' + meta.search + '" autocomplete="off" aria-label="Search repositories and scans"><kbd>⌘K</kbd></label>' +
      '<button type="button" class="sa-icon-btn" id="saThemeBtn" aria-label="Toggle dark mode" title="Theme"></button>' +
      '<div class="sa-bell-wrap">' +
        '<button type="button" class="sa-icon-btn" id="saBell" aria-label="Notifications">' + I.bell + '<i class="sa-dot" id="saBellDot"></i></button>' +
        '<div class="sa-pop sa-bell-pop" id="saBellPop"></div>' +
      '</div>' +
      '<a class="sa-avatar" href="settings.html" aria-label="Profile and settings">S</a>';

    const scrim = document.createElement('div');
    scrim.className = 'sa-scrim'; scrim.id = 'saScrim';

    document.body.prepend(side);
    document.body.prepend(top);
    document.body.appendChild(scrim);
    document.title = meta.title;

    /* ---------- behaviour ---------- */
    const $id = id => document.getElementById(id);
    $id('saOut').onclick = () => SA.logout();
    $id('saHelp').onclick = () => { if (window.SecureAIHelp && typeof window.SecureAIHelp.open === 'function') window.SecureAIHelp.open(); else SA.toast('Help & Support is not configured for this workspace yet.'); };
    $id('saThemeBtn').onclick = () => {
      const next = SA.theme() === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('secureai-theme', next); } catch (e) {}
      SA.applyTheme();
      document.dispatchEvent(new CustomEvent('secureai:theme', { detail: next }));
    };

    const pops = ['saWsPop', 'saBellPop'];
    const closeAll = () => { pops.forEach(i => { const p = $('#' + i); if (p) p.classList.remove('open'); }); const w = $('#saWs'); if (w) w.setAttribute('aria-expanded', 'false'); };
    $id('saWs').onclick = e => {
      e.stopPropagation();
      const o = $id('saWsPop').classList.contains('open');
      closeAll();
      if (!o) { const n = $id('saWsPopName'); if (n) n.textContent = SA.workspace(); $id('saWsPop').classList.add('open'); $id('saWs').setAttribute('aria-expanded', 'true'); }
    };
    $id('saBell').onclick = e => {
      e.stopPropagation();
      const o = $id('saBellPop').classList.contains('open');
      closeAll();
      if (!o) { SA.bell(); $id('saBellPop').classList.add('open'); }
    };
    document.addEventListener('click', e => {
      if (!e.target.closest || !e.target.closest('.sa-pop, #saWs, #saBell')) closeAll();
      $$('.sa-rowmenu.open').forEach(m => m.classList.remove('open'));
    });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeAll(); closeSide(); } });

    /* mobile drawer */
    const openSide = () => { document.body.classList.add('sa-nav-open'); const b = $id('saMenu'); if (b) b.setAttribute('aria-expanded', 'true'); };
    const closeSide = () => { document.body.classList.remove('sa-nav-open'); const b = $id('saMenu'); if (b) b.setAttribute('aria-expanded', 'false'); };
    if ($id('saMenu')) $id('saMenu').onclick = openSide;
    if ($id('saSideClose')) $id('saSideClose').onclick = closeSide;
    scrim.onclick = closeSide;

    /* search shortcut */
    const s = $id('saSearch');
    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); if (s) { s.focus(); s.select(); } }
    });
    if (s) {
      s.addEventListener('keydown', e => {
        if (e.key === 'Enter') { if (opts.onSearch) opts.onSearch(s.value); else location.href = 'history.html?q=' + encodeURIComponent(s.value); }
      });
      if (opts.onSearch) s.addEventListener('input', () => opts.onSearch(s.value));
      const q = new URLSearchParams(location.search).get('q');
      if (q && opts.onSearch) s.value = q;
    }

    SA.applyTheme();
    SA.avatar();
    SA.bell();
  };

  SA.bell = function () {
    let h = []; try { h = JSON.parse(localStorage.getItem('secureai_scan_history') || '[]'); } catch (e) {}
    const p = $('#saBellPop'), d = $('#saBellDot');
    if (!p) return;
    p.innerHTML = '<div class="sa-pop-h">Notifications</div>' +
      (h.length
        ? h.slice(0, 4).map(x => '<div class="sa-note"><b>Scan ' + SA.esc(x.status || 'completed') + '</b><span>' + SA.esc(SA.repoName(x.repoName)) + '</span></div>').join('')
        : '<div class="sa-note is-empty">You are all caught up. No new notifications.</div>');
    if (d) d.style.display = h.length ? '' : 'none';
  };

  SA.repoName = n => { n = String(n || 'Repository').replace(/\.git$/i, '').replace(/\/+$/, ''); return n.split('/').pop() || n; };
  SA.fmtDate = iso => {
    const d = new Date(iso);
    if (isNaN(d)) return '—';
    return d.toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }) + ' · ' + d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  };
  SA.statusChip = s => {
    s = String(s || 'completed').toLowerCase();
    const m = /progress|running|pending/.test(s) ? ['warn', 'In progress'] : /fail|error/.test(s) ? ['bad', 'Failed'] : ['ok', 'Completed'];
    return '<span class="sa-chip ' + m[0] + '"><i></i>' + m[1] + '</span>';
  };
  SA.findingsCell = x => {
    if (x.findings == null) return '<span class="sa-dim">—</span>';
    const f = x.findings, h = x.high || 0;
    return h > 0 ? '<span class="sa-f-bad">' + f + '</span> <small class="sa-f-note">' + h + ' high</small>' : String(f);
  };
  SA.scoreCell = x => x.score == null ? '<span class="sa-dim">—</span>' : '<span class="sa-score ' + (x.score >= 80 ? 'ok' : x.score >= 50 ? 'warn' : 'bad') + '">' + x.score + '</span>';

  SA.history = () => { try { const h = JSON.parse(localStorage.getItem('secureai_scan_history') || '[]'); return Array.isArray(h) ? h : []; } catch (e) { return []; } };
  SA.row = function (x, num) {
    const ok = !/fail|error|progress|pending|running/i.test(x.status || '');
    return '<tr>' +
      (num != null ? '<td data-label="#" class="sa-col-num">' + num + '</td>' : '') +
      '<td data-label="Repository"><div class="sa-repo"><i>' + GH + '</i><span title="' + SA.esc(x.repoName) + '">' + SA.esc(SA.repoName(x.repoName)) + '</span></div></td>' +
      '<td data-label="Scan date"><span class="sa-cell-date">' + SA.esc(SA.fmtDate(x.scannedAt)) + '</span></td>' +
      '<td data-label="Status">' + SA.statusChip(x.status) + '</td>' +
      '<td data-label="Findings">' + SA.findingsCell(x) + '</td>' +
      '<td data-label="Score">' + SA.scoreCell(x) + '</td>' +
      '<td data-label="Actions"><div class="sa-act">' +
        '<button type="button" class="sa-view" data-view="' + SA.esc(x.scanId) + '"' + (ok ? '' : ' disabled') + '>Open report</button>' +
        '<button type="button" class="sa-more" aria-label="More actions" aria-haspopup="true" data-more="' + SA.esc(x.scanId) + '">' +
          '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>' +
        '</button>' +
        '<div class="sa-rowmenu" role="menu">' +
          '<button type="button" role="menuitem" data-rescan="' + SA.esc(x.repoId) + '">Rescan repository</button>' +
          '<button type="button" role="menuitem" data-download="' + SA.esc(x.scanId) + '">Download PDF report</button>' +
        '</div>' +
      '</div></td></tr>';
  };
  SA.bindRows = function (root) {
    root.querySelectorAll('[data-view]').forEach(b => { b.onclick = e => { e.stopPropagation(); if (typeof window.openDashboardScan === 'function') window.openDashboardScan(b.dataset.view); else location.href = 'dashboard.html?scan=' + encodeURIComponent(b.dataset.view); }; });
    root.querySelectorAll('[data-download]').forEach(b => { b.onclick = e => { e.stopPropagation(); if (typeof window.downloadHistoryReport === 'function') window.downloadHistoryReport(b.dataset.download); }; });
    root.querySelectorAll('[data-rescan]').forEach(b => { b.onclick = e => { e.stopPropagation(); if (typeof window.rescanHistoryRepo === 'function') { SA.toast('Rescan started — results will appear in your history.'); window.rescanHistoryRepo(b.dataset.rescan); } }; });
    const closeMenus = () => root.querySelectorAll('.sa-rowmenu.open').forEach(m => m.classList.remove('open'));
    root.querySelectorAll('[data-more]').forEach(b => {
      b.onclick = e => {
        e.stopPropagation();
        const m = b.nextElementSibling; const o = m.classList.contains('open');
        document.querySelectorAll('.sa-rowmenu.open').forEach(x => x.classList.remove('open'));
        if (o) return;
        m.classList.add('open');
        const br = b.getBoundingClientRect(), mw = m.offsetWidth || 180, mh = m.offsetHeight || 96;
        let left = Math.max(8, Math.min(window.innerWidth - mw - 8, br.right - mw));
        let top = br.bottom + 6;
        if (top + mh > window.innerHeight - 8) top = Math.max(8, br.top - mh - 6);
        m.style.position = 'fixed'; m.style.left = left + 'px'; m.style.top = top + 'px'; m.style.right = 'auto';
      };
    });
    if (!root.__saRowGlobal) {
      root.__saRowGlobal = true;
      const dismiss = () => closeMenus();
      window.addEventListener('scroll', dismiss, true);
      window.addEventListener('resize', dismiss);
      window.addEventListener('keydown', e => { if (e.key === 'Escape') dismiss(); });
    }
  };

  /* enrich stored history with score/findings of the scan that just completed */
  SA.enrich = function () {
    try {
      if (typeof scanId === 'undefined' || !scanId) return;
      const sn = document.getElementById('scoreNum');
      const sc = sn ? parseInt(sn.textContent, 10) : NaN;
      if (isNaN(sc) || typeof allFindingsCache === 'undefined' || !Array.isArray(allFindingsCache)) return;
      const open = allFindingsCache.filter(f => f.scored && f.status !== 'resolved');
      const high = open.filter(f => f.severity === 'HIGH' || f.severity === 'CRITICAL').length;
      const h = SA.history();
      const it = h.find(x => x.scanId === scanId);
      if (!it) return;
      if (it.score === sc && it.findings === open.length && it.high === high) return;
      it.score = sc; it.findings = open.length; it.high = high;
      localStorage.setItem('secureai_scan_history', JSON.stringify(h));
      if (SA.refresh) SA.refresh();
    } catch (e) {}
  };

  /* Keep the Settings appearance controls in sync when the top-bar toggle is used. */
  document.addEventListener('secureai:theme', function () {
    try {
      document.querySelectorAll('#themes button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.t === (localStorage.getItem('secureai-theme') || 'light'))));
    } catch (e) {}
  });
})();
