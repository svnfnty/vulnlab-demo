// VulnLab client. Several sinks below are INTENTIONALLY vulnerable (innerHTML with
// unsanitized input). Do not copy this code into anything real.

const $ = (sel) => document.querySelector(sel);

// VULNERABLE: secrets bundled into client-side JavaScript.
const CLIENT_CONFIG = {
  apiBase: '/api',
  analyticsKey: 'demo-analytics-key-not-real-0000',
  internalGraphql: 'https://internal.vulnlab.local/graphql',
  featureFlags: { debug: true, beta: true, exposeAdmin: true },
  adminPanel: '/admin'
};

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

function setOut(el, data, status) {
  el.textContent = (status ? `[HTTP ${status}]\n` : '') + pretty(data);
}

/* ---------- 01. Reflected XSS ---------- */
async function runSearch() {
  const q = $('#q').value;
  const { status, data } = await api('/api/search?q=' + encodeURIComponent(q));
  const out = $('#out-search');
  const rows = (data.results || [])
    .map((r) => `<li><a href="${r.url}">${r.title}</a></li>`)
    .join('');
  // VULNERABLE: data.query is user input and is injected as HTML.
  out.innerHTML =
    `<p class="echo">Results for <b>${data.query}</b> — ${(data.results || []).length} match(es)</p>` +
    `<ul class="results">${rows || '<li class="muted">nothing found</li>'}</ul>`;
  out.dataset.status = String(status);
}

/* ---------- 02. Stored XSS ---------- */
async function loadComments() {
  const { data } = await api('/api/comments');
  const el = $('#comments');
  const list = data.comments || [];
  // VULNERABLE: stored text is injected as HTML for every visitor.
  el.innerHTML = list.length
    ? list.map((c) => `
        <div class="comment">
          <div class="comment-meta"><b>${c.author}</b> · ${new Date(c.ts).toLocaleString()}</div>
          <div class="comment-body">${c.text}</div>
        </div>`).join('')
    : '<p class="muted">No comments yet.</p>';
}

async function postComment() {
  const text = $('#c-text').value;
  if (!text.trim()) return;
  await api('/api/comments', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ author: $('#c-author').value || 'guest', text })
  });
  $('#c-text').value = '';
  await loadComments();
}

/* ---------- 03. Broken auth / JWT ---------- */
function decodeSegment(seg) {
  try {
    return JSON.parse(atob(seg.replace(/-/g, '+').replace(/_/g, '/')));
  } catch {
    return seg;
  }
}

async function login(password) {
  const body = { username: $('#login-user').value, password };
  const { status, data } = await api('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  let extra = '';
  if (data && data.token) {
    const [header, payload] = data.token.split('.');
    extra = `\n\ndecoded header:  ${JSON.stringify(decodeSegment(header))}` +
            `\ndecoded payload: ${JSON.stringify(decodeSegment(payload))}` +
            `\nsignature:       (empty — alg:none)`;
  }
  setOut($('#out-login'), pretty(data) + extra, status);
}

/* ---------- 04. IDOR ---------- */
async function fetchProfile() {
  const id = $('#idor-id').value;
  const { status, data } = await api('/api/profile?user_id=' + encodeURIComponent(id));
  setOut($('#out-idor'), data, status);
}

/* ---------- 05. SQL injection (simulated) ---------- */
async function runSql() {
  const q = $('#sqli-q').value;
  const { status, data } = await api('/api/users?q=' + encodeURIComponent(q));
  setOut($('#out-sqli'), data, status);
}

/* ---------- 06. Command injection (simulated) ---------- */
async function runPing() {
  const host = $('#cmdi-host').value;
  const { status, data } = await api('/api/diagnostics?host=' + encodeURIComponent(host));
  setOut($('#out-cmdi'), data.output ? `${data.command}\n\n${data.output}` : data, status);
}

/* ---------- 07. Open redirect ---------- */
function redirectUrl() {
  return '/api/redirect?to=' + encodeURIComponent($('#redir-to').value);
}

function showRedirect() {
  const target = $('#redir-to').value;
  $('#out-redir').textContent =
    `GET ${redirectUrl()}\n\n→ HTTP 302\nLocation: ${target}\n\n(no allow-list, no same-origin check)`;
}

/* ---------- 08. Prompt injection (simulated) ---------- */
async function sendChat() {
  const message = $('#chat-msg').value;
  const { status, data } = await api('/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message })
  });
  setOut($('#out-chat'), data.reply != null ? data.reply : data, status);
}

/* ---------- 09. Secret exposure ---------- */
async function dumpSecrets() {
  const { status, data } = await api('/api/health');
  setOut($('#out-secrets'), pretty({ client_bundle: CLIENT_CONFIG, server_debug: data }), status);
}

/* ---------- wire up ---------- */
$('#btn-search').addEventListener('click', runSearch);
$('#q').addEventListener('keydown', (e) => { if (e.key === 'Enter') runSearch(); });

$('#btn-comment').addEventListener('click', postComment);
$('#c-text').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) postComment();
});

$('#btn-login').addEventListener('click', () => login($('#login-pass').value));
$('#btn-login-bypass').addEventListener('click', () => login({ $ne: null }));

$('#btn-idor').addEventListener('click', fetchProfile);
$('#btn-sqli').addEventListener('click', runSql);
$('#btn-cmdi').addEventListener('click', runPing);

$('#btn-redir').addEventListener('click', showRedirect);
$('#btn-redir-open').addEventListener('click', () => window.open(redirectUrl(), '_blank', 'noopener'));

$('#btn-chat').addEventListener('click', sendChat);
$('#btn-secrets').addEventListener('click', dumpSecrets);

loadComments();
