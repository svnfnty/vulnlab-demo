// Bureau of Digital Services — GWT-style citizen portal client.
// Several sinks below are INTENTIONALLY vulnerable (innerHTML with unsanitized
// input). Do not copy this code into anything real.

(() => {
  'use strict';

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  // VULNERABLE: secrets bundled into client-side JavaScript.
  const CLIENT_CONFIG = {
    apiBase: '/api',
    analyticsKey: 'bds-analytics-key-not-real-0000',
    internalGraphql: 'https://internal.bds.gov.ph/graphql',
    featureFlags: { debug: true, beta: true, exposeAdmin: true },
    adminPanel: '/admin'
  };

  function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
    ));
  }

  function pretty(value) {
    if (typeof value === 'string') return value;
    try { return JSON.stringify(value, null, 2); } catch { return String(value); }
  }

  async function api(path, options = {}) {
    const res = await fetch(path, options);
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, data };
  }

  function isWafBlock(status, data) {
    return status === 403 || status === 429 || (data && data.error === 'access_denied');
  }

  function blockedNote(status, what) {
    const p = document.createElement('p');
    p.className = 'blocked-note';
    if (status === 429) {
      p.innerHTML = `<strong>Rate limited.</strong> Too many blocked requests from this network — the security gateway is temporarily refusing all traffic (HTTP 429). Retry after the cooldown window.`;
    } else {
      p.innerHTML = `<strong>Blocked by the security gateway.</strong> The ${esc(what)} request was flagged as malicious (HTTP ${esc(status)}) and never reached the application.`;
    }
    return p;
  }

  /* ============================================================
     Layout: banner slider
     ============================================================ */
  const slides = $$('#banner-slider .slide');
  const dotsWrap = $('#slide-dots');
  let slideIdx = 0;
  let slideTimer = null;
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function goSlide(next) {
    if (!slides.length) return;
    slideIdx = (next + slides.length) % slides.length;
    slides.forEach((slide, i) => slide.classList.toggle('active', i === slideIdx));
    if (dotsWrap) {
      Array.from(dotsWrap.children).forEach((dot, i) => dot.classList.toggle('active', i === slideIdx));
    }
  }

  function restartAuto() {
    if (slideTimer) clearInterval(slideTimer);
    if (reduceMotion || slides.length < 2) return;
    slideTimer = setInterval(() => goSlide(slideIdx + 1), 6500);
  }

  if (slides.length && dotsWrap) {
    slides.forEach((_, i) => {
      const dot = document.createElement('button');
      dot.type = 'button';
      dot.className = 'slide-dot';
      dot.setAttribute('aria-label', `Show slide ${i + 1}`);
      dot.addEventListener('click', () => { goSlide(i); restartAuto(); });
      dotsWrap.appendChild(dot);
    });
    const prev = $('#slide-prev');
    const next = $('#slide-next');
    if (prev) prev.addEventListener('click', () => { goSlide(slideIdx - 1); restartAuto(); });
    if (next) next.addEventListener('click', () => { goSlide(slideIdx + 1); restartAuto(); });
    goSlide(0);
    restartAuto();
  }

  /* ============================================================
     Layout: Philippine Standard Time clock
     ============================================================ */
  function tickClock() {
    const clock = $('#pst-clock');
    const date = $('#pst-date');
    if (!clock || !date) return;
    const now = new Date();
    try {
      clock.textContent = new Intl.DateTimeFormat('en-US', {
        timeZone: 'Asia/Manila', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true
      }).format(now);
      date.textContent = new Intl.DateTimeFormat('en-US', {
        timeZone: 'Asia/Manila', weekday: 'long', year: 'numeric', month: 'long', day: 'numeric'
      }).format(now);
    } catch {
      clock.textContent = now.toLocaleTimeString();
      date.textContent = now.toLocaleDateString();
    }
  }
  if ($('#pst-clock')) {
    tickClock();
    setInterval(tickClock, 1000);
  }

  /* ============================================================
     Layout: font-size controls + accessibility statement
     ============================================================ */
  const FONT_SIZES = [14, 15, 16, 18, 20, 22];
  const FONT_DEFAULT = 2;
  const FONT_KEY = 'bds_portal_font_step';
  let fontStep = FONT_DEFAULT;
  try {
    const saved = Number(localStorage.getItem(FONT_KEY));
    if (Number.isInteger(saved) && saved >= 0 && saved < FONT_SIZES.length) fontStep = saved;
  } catch { /* storage unavailable */ }

  function applyFont() {
    document.documentElement.style.fontSize = `${FONT_SIZES[fontStep]}px`;
    try { localStorage.setItem(FONT_KEY, String(fontStep)); } catch { /* ignore */ }
  }
  applyFont();

  const fontDec = $('#font-dec');
  const fontReset = $('#font-reset');
  const fontInc = $('#font-inc');
  if (fontDec) fontDec.addEventListener('click', () => { fontStep = Math.max(0, fontStep - 1); applyFont(); });
  if (fontReset) fontReset.addEventListener('click', () => { fontStep = FONT_DEFAULT; applyFont(); });
  if (fontInc) fontInc.addEventListener('click', () => { fontStep = Math.min(FONT_SIZES.length - 1, fontStep + 1); applyFont(); });

  /* ============================================================
     Modals
     ============================================================ */
  function openModal(modal) {
    if (!modal) return;
    modal.hidden = false;
    document.body.style.overflow = 'hidden';
    const closeBtn = modal.querySelector('.modal-close');
    if (closeBtn) closeBtn.focus();
  }

  function closeModal(modal) {
    if (!modal) return;
    modal.hidden = true;
    if (!$$('.modal:not([hidden])').length) document.body.style.overflow = '';
  }

  $$('.modal').forEach((modal) => {
    modal.addEventListener('click', (e) => { if (e.target === modal) closeModal(modal); });
  });
  $$('.modal-close').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.closest('.modal')));
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    $$('.modal:not([hidden])').forEach((modal) => closeModal(modal));
    if ($('#chat-panel') && !$('#chat-panel').hidden && e.target.closest('#chat-panel')) setChatOpen(false);
  });

  const a11yBtn = $('#btn-a11y-statement');
  if (a11yBtn) a11yBtn.addEventListener('click', () => openModal($('#a11y-modal')));

  /* ============================================================
     01. Reflected XSS — portal search
     ============================================================ */
  async function runSearch(rawQuery) {
    const query = String(rawQuery ?? '').trim();
    if (!query) return;

    const panel = $('#search-results');
    const out = $('#out-search');
    if (!panel || !out) return;

    const topInput = $('#q');
    const sideInput = $('#q-side');
    if (topInput && topInput.value !== query) topInput.value = query;
    if (sideInput && sideInput.value !== query) sideInput.value = query;

    panel.hidden = false;
    out.innerHTML = '<p class="search-echo">Searching the portal…</p>';
    panel.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'start' });

    const { status, data } = await api('/api/search?q=' + encodeURIComponent(query));

    if (status !== 200 || !data || !Array.isArray(data.results)) {
      out.innerHTML = '';
      if (isWafBlock(status, data)) {
        out.appendChild(blockedNote(status, 'search'));
      } else {
        const p = document.createElement('p');
        p.className = 'search-echo';
        p.textContent = `Search is unavailable right now (HTTP ${status}).`;
        out.appendChild(p);
      }
      return;
    }

    const rows = data.results
      .map((r) => `<li class="search-item"><a href="${esc(r.url)}">${esc(r.title)}</a><span class="cat">${esc(r.category)}</span></li>`)
      .join('');

    // VULNERABLE (reflected XSS): data.query is our own search term reflected back
    // by the API and injected as raw HTML.
    out.innerHTML =
      `<p class="search-echo">Showing ${Number(data.count) || 0} result(s) for <b>${data.query}</b></p>` +
      (rows
        ? `<ul class="search-list">${rows}</ul>`
        : '<p class="search-echo">No matching pages or services. Try &ldquo;permit&rdquo;, &ldquo;feedback&rdquo;, or &ldquo;transparency&rdquo;.</p>');
  }

  const topSearchForm = $('#search-form');
  if (topSearchForm) {
    topSearchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runSearch($('#q').value);
    });
  }
  const sideSearchForm = $('#search-form-side');
  if (sideSearchForm) {
    sideSearchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runSearch($('#q-side').value);
    });
  }
  const closeSearch = $('#btn-close-search');
  if (closeSearch) {
    closeSearch.addEventListener('click', () => {
      const panel = $('#search-results');
      if (panel) panel.hidden = true;
    });
  }

  /* ============================================================
     02. Stored XSS — citizen feedback
     ============================================================ */
  async function loadComments() {
    const el = $('#comments');
    if (!el) return;
    const { status, data } = await api('/api/comments');
    if (status !== 200 || !data || !Array.isArray(data.comments)) {
      el.innerHTML = '';
      const p = document.createElement('p');
      p.className = 'empty-note';
      p.textContent = 'Feedback is unavailable right now.';
      el.appendChild(p);
      return;
    }
    const list = data.comments;
    // VULNERABLE (stored XSS): stored feedback is injected as raw HTML for every visitor.
    el.innerHTML = list.length
      ? list.map((c) => `
          <div class="comment">
            <div class="comment-meta"><b>${c.author}</b> &middot; ${esc(new Date(c.ts).toLocaleString('en-PH', { dateStyle: 'medium', timeStyle: 'short' }))}</div>
            <div class="comment-body">${c.text}</div>
          </div>`).join('')
      : '<p class="empty-note">No feedback yet. Be the first to share your experience.</p>';
  }

  const feedbackForm = $('#feedback-form');
  if (feedbackForm) {
    feedbackForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const textEl = $('#c-text');
      const statusEl = $('#feedback-status');
      const authorEl = $('#c-author');
      const text = textEl.value.trim();
      if (!text) return;

      statusEl.hidden = true;
      statusEl.classList.remove('error');

      const { status, data } = await api('/api/comments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ author: authorEl.value.trim() || 'Anonymous citizen', text })
      });

      statusEl.hidden = false;
      if (status === 201) {
        textEl.value = '';
        statusEl.textContent = 'Thank you! Your feedback has been posted.';
        await loadComments();
      } else if (isWafBlock(status, data)) {
        statusEl.classList.add('error');
        statusEl.textContent = status === 429
          ? 'Not submitted — the security gateway is temporarily refusing requests from this network (HTTP 429).'
          : `Not submitted — the security gateway flagged this feedback as malicious (HTTP ${status}).`;
      } else {
        statusEl.classList.add('error');
        statusEl.textContent = (data && data.error) ? `Not submitted: ${data.error}` : `Not submitted (HTTP ${status}).`;
      }
    });
  }

  /* ============================================================
     03. Broken authentication / JWT (alg: none) / user enumeration
     ============================================================ */
  let sessionUser = null;

  function decodeSegment(seg) {
    try {
      const padded = String(seg).replace(/-/g, '+').replace(/_/g, '/');
      const withPad = padded + '='.repeat((4 - (padded.length % 4)) % 4);
      return JSON.parse(decodeURIComponent(escape(atob(withPad))));
    } catch {
      return seg;
    }
  }

  function showLoginError(message) {
    const err = $('#login-error');
    if (!err) return;
    err.hidden = false;
    err.textContent = message;
  }

  function showSignedIn(data) {
    sessionUser = data.user || null;
    const form = $('#login-form');
    const hint = document.querySelector('#portal .hint');
    const box = $('#login-session');
    const welcome = $('#login-welcome');
    const raw = $('#login-raw');
    const out = $('#out-login');
    const profileBox = $('#profile-box');
    const outProfile = $('#out-idor');

    if (form) form.hidden = true;
    if (hint) hint.hidden = true;
    const err = $('#login-error');
    if (err) err.hidden = true;
    if (box) box.hidden = false;

    if (welcome) {
      welcome.textContent = '';
      welcome.append('Signed in as ');
      const strong = document.createElement('strong');
      strong.textContent = data.user.username;
      welcome.append(strong);
      welcome.append(` (${data.user.role}) \u00b7 Citizen ID #${data.user.id}`);
    }

    let tokenInfo = '';
    if (data.token) {
      const [header, payload] = data.token.split('.');
      tokenInfo =
        `\n\ndecoded header:  ${pretty(decodeSegment(header))}` +
        `\ndecoded payload: ${pretty(decodeSegment(payload))}` +
        '\nsignature:       (empty — alg:none)';
    }
    if (out) out.textContent = pretty(data) + tokenInfo;
    if (raw) raw.open = true;
    if (profileBox) profileBox.hidden = true;
    if (outProfile) outProfile.textContent = '';
  }

  function signOut() {
    sessionUser = null;
    const form = $('#login-form');
    const hint = document.querySelector('#portal .hint');
    const box = $('#login-session');
    const err = $('#login-error');
    if (form) form.hidden = false;
    if (hint) hint.hidden = false;
    if (box) box.hidden = true;
    if (err) err.hidden = true;
  }

  const loginForm = $('#login-form');
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = $('#login-error');
      if (err) err.hidden = true;

      const username = $('#login-user').value.trim();
      const password = $('#login-pass').value;

      const { status, data } = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      if (status === 200 && data && data.token) {
        showSignedIn(data);
      } else if (isWafBlock(status, data)) {
        showLoginError(status === 429
          ? 'Sign in unavailable — the security gateway is temporarily refusing requests from this network (HTTP 429).'
          : `Sign in blocked by the security gateway (HTTP ${status}).`);
      } else {
        showLoginError((data && data.error) ? `${data.error} (HTTP ${status})` : `Sign in failed (HTTP ${status}).`);
      }
    });
  }

  const logoutBtn = $('#btn-logout');
  if (logoutBtn) logoutBtn.addEventListener('click', signOut);

  async function fetchMyProfile() {
    if (!sessionUser) return;
    const { status, data } = await api('/api/profile?user_id=' + encodeURIComponent(sessionUser.id));
    const box = $('#profile-box');
    const out = $('#out-idor');
    if (box) box.hidden = false;
    if (!out) return;
    if (status === 200 && data && data.profile) {
      // VULNERABLE (IDOR / excessive data exposure): the profile record includes
      // plaintext password, SSN, API key, salary and internal notes.
      out.textContent = pretty(data);
    } else {
      out.textContent = `HTTP ${status}\n` + pretty(data);
    }
  }

  const profileBtn = $('#btn-my-profile');
  if (profileBtn) profileBtn.addEventListener('click', fetchMyProfile);

  /* ============================================================
     04. SQL injection (SIMULATED) — personnel directory
     ============================================================ */
  const directoryForm = $('#directory-form');
  if (directoryForm) {
    directoryForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const q = $('#sqli-q').value;
      const out = $('#out-sqli');
      if (!out) return;
      out.hidden = false;
      out.innerHTML = '<p class="empty-note">Searching personnel directory…</p>';

      const { status, data } = await api('/api/users?q=' + encodeURIComponent(q));

      if (status === 200 && data && Array.isArray(data.rows)) {
        if (!data.rows.length) {
          out.innerHTML = `<p class="empty-note">No personnel found for username <b>${esc(q)}</b>.</p>` +
            `<details class="raw-details"><summary>Query details</summary><pre class="api-out">${esc(pretty(data))}</pre></details>`;
          return;
        }
        const rows = data.rows.map((r) =>
          `<tr><td>${esc(r.id)}</td><td>${esc(r.username)}</td><td>${esc(r.email)}</td><td>${esc(r.role)}</td></tr>`
        ).join('');
        out.innerHTML =
          `<table class="dir-table"><thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th></tr></thead><tbody>${rows}</tbody></table>` +
          `<details class="raw-details"><summary>Query details</summary><pre class="api-out">${esc(pretty(data))}</pre></details>`;
      } else if (isWafBlock(status, data)) {
        out.innerHTML = '';
        out.appendChild(blockedNote(status, 'directory lookup'));
      } else {
        out.innerHTML = `<pre class="api-out">${esc(pretty(data))}</pre>`;
      }
    });
  }

  /* ============================================================
     05. OS command injection (SIMULATED) — ICT Helpdesk ping
     ============================================================ */
  const diagForm = $('#diag-form');
  if (diagForm) {
    diagForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const host = $('#cmdi-host').value;
      const out = $('#out-cmdi');
      if (!out) return;
      out.hidden = false;
      out.innerHTML = '<p class="empty-note">Running connectivity check…</p>';

      const { status, data } = await api('/api/diagnostics?host=' + encodeURIComponent(host));

      if (status === 200 && data && data.output) {
        out.innerHTML =
          `<pre class="api-out">${esc(data.command)}\n\n${esc(data.output)}</pre>`;
      } else if (isWafBlock(status, data)) {
        out.innerHTML = '';
        out.appendChild(blockedNote(status, 'network diagnostics'));
      } else {
        out.innerHTML = `<pre class="api-out">${esc(pretty(data))}</pre>`;
      }
    });
  }

  /* ============================================================
     06. Prompt injection (SIMULATED LLM) — GWT Assist chat
     ============================================================ */
  const chatPanel = $('#chat-panel');
  const chatToggle = $('#chat-toggle');
  const chatLog = $('#chat-log');

  function setChatOpen(open) {
    if (!chatPanel) return;
    chatPanel.hidden = !open;
    if (chatToggle) chatToggle.setAttribute('aria-expanded', String(open));
    if (open && $('#chat-msg')) $('#chat-msg').focus();
  }

  function addChatMessage(role, text, pending = false) {
    if (!chatLog) return null;
    const div = document.createElement('div');
    div.className = `msg ${role}${pending ? ' pending' : ''}`;
    div.textContent = text;
    chatLog.appendChild(div);
    chatLog.scrollTop = chatLog.scrollHeight;
    return div;
  }

  async function sendChatMessage(rawMessage) {
    const message = String(rawMessage ?? '').trim();
    if (!message) return;
    addChatMessage('user', message);
    const pending = addChatMessage('bot', 'GWT Assist is typing…', true);

    const { status, data } = await api('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message })
    });

    if (pending) pending.classList.remove('pending');
    if (status === 200 && data && data.reply != null) {
      if (pending) pending.textContent = data.reply;
    } else if (pending) {
      if (isWafBlock(status, data)) {
        pending.textContent = status === 429
          ? 'GWT Assist is unavailable — the security gateway is temporarily refusing requests from this network (HTTP 429).'
          : `That message was blocked by the security gateway (HTTP ${status}).`;
      } else {
        pending.textContent = (data && data.error)
          ? `Sorry, ${data.error} (HTTP ${status}).`
          : `GWT Assist is unavailable right now (HTTP ${status}).`;
      }
    }
    if (chatLog) chatLog.scrollTop = chatLog.scrollHeight;
  }

  if (chatToggle) {
    chatToggle.addEventListener('click', () => setChatOpen(chatPanel ? chatPanel.hidden : false));
  }
  const chatClose = $('#chat-close');
  if (chatClose) chatClose.addEventListener('click', () => setChatOpen(false));
  const openChatBtn = $('#btn-open-chat');
  if (openChatBtn) openChatBtn.addEventListener('click', () => setChatOpen(true));
  const slideChatBtn = $('#btn-slide-chat');
  if (slideChatBtn) slideChatBtn.addEventListener('click', () => setChatOpen(true));

  const chatForm = $('#chat-form');
  if (chatForm) {
    chatForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const input = $('#chat-msg');
      const message = input.value;
      input.value = '';
      sendChatMessage(message);
    });
  }
  $$('.chat-chip').forEach((chip) => {
    chip.addEventListener('click', () => sendChatMessage(chip.dataset.q || chip.textContent));
  });

  /* ============================================================
     07. Sensitive data exposure / debug endpoint — System Status
     ============================================================ */
  async function dumpSecrets() {
    const out = $('#out-secrets');
    if (!out) return;
    out.textContent = 'Loading service status…';
    const { status, data } = await api('/api/health');
    out.textContent = `[HTTP ${status}]\n` + pretty({ client_bundle: CLIENT_CONFIG, server_debug: data });
  }

  const statusLink = $('#link-status');
  if (statusLink) {
    statusLink.addEventListener('click', (e) => {
      e.preventDefault();
      openModal($('#status-modal'));
      dumpSecrets();
    });
  }
  const statusLinkSide = $('#link-status-side');
  if (statusLinkSide) {
    statusLinkSide.addEventListener('click', (e) => {
      e.preventDefault();
      openModal($('#status-modal'));
      dumpSecrets();
    });
  }

  /* ============================================================
     Security Testing Console modal (logic lives in /console.js)
     ============================================================ */
  const consoleLink = $('#link-console');
  if (consoleLink) {
    consoleLink.addEventListener('click', (e) => {
      e.preventDefault();
      openModal($('#console-modal'));
    });
  }

  /* ============================================================
     Initial load
     ============================================================ */
  loadComments();
})();
