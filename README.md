# VulnLab — GWT Government Portal (intentionally vulnerable demo)

> ⚠️ **WARNING: THIS APPLICATION IS DELIBERATELY INSECURE.**
> It exists to teach and demo application-security concepts (and to act as a test target for security tooling).
> Never collect real credentials or data with it. Never copy these patterns into anything real.

**Live demo (WAF-protected):** https://app-vulnlabdemo-production.up.railway.app/ · **Source:** https://github.com/svnfnty/vulnlab-demo

The **Bureau of Digital Services (BDS)** is a *fictional* Philippine government agency portal styled after the
iGovPhil **Government Web Template (GWT)** WordPress theme (`iGovPhil/gwt-wordpress`): fixed GOVPH utility bar with
search and accessibility controls, navy masthead with agency seal and Transparency Seal / FOI badges, banner
slider, main content + right sidebar (Transparency Seal, Philippine Standard Time clock, quick links), navy agency
footer, GWT Assist chat widget, and an accessibility statement modal.

To a normal visitor it looks and behaves like a regular government portal. Behind each e-service is a classic
vulnerability ("hole") that maps to an attack rule in the AI-NGFW WAF: every exploit request carries a signature the
WAF flags and blocks, while normal visitor traffic passes through untouched.

It is a zero-dependency app designed for **Vercel**: a static frontend in `public/` and serverless API endpoints in
`api/`.

## Portal features → vulnerabilities → WAF rule

| # | Portal feature | Class | Where | How to trigger | Through the WAF URL |
|---|----------------|-------|-------|----------------|---------------------|
| 1 | Site search (top bar / sidebar) | Reflected XSS | `public/app.js` (`runSearch`), `api/search.js` | Search for `<img src=x onerror=alert(document.domain)>` or `<script>alert(1)</script>` | Blocked `403` (rule 200003) — reflected XSS fires on the bare origin / local dev |
| 2 | Citizen Feedback | Stored XSS | `api/comments.js`, `public/app.js` (`loadComments`) | Submit feedback containing `<img src=x onerror=alert(1)>` | Blocked `403` at submission (rule 200003); payload reaches storage only on the bare origin / local dev |
| 3 | Personnel Directory | SQL injection *(simulated)* | `api/users.js` | `alice` works normally; `' OR '1'='1` dumps every row and the SQL query is echoed | Blocked `403` (rule 200002) |
| 4 | ICT Helpdesk → ping | Command injection *(simulated)* | `api/diagnostics.js` | `hub.bds.gov.ph` works normally; `127.0.0.1; cat /etc/passwd` runs the fake shell | Blocked `403` (rules 200010 / 200001) |
| 5 | Document Request Tracking | NoSQL injection *(simulated)* | `api/track.js`, `public/app.js` | Submit `BDS-2026-0001` normally; enter/paste `{"$ne": null}` (or POST `/api/track` with `{"reference":{"$ne":null}}`) to dump every request | Operator payload blocked `403` (rule 200016) |
| 6 | Shared Link Opener form | Open redirect | `api/redirect.js` | Submit `/api/redirect?url=https://evil.example` (accepted params: `url`, `next`, `redirect`, `return`, `dest`, `target`, `r`, …) | Blocked `403` (rule 200017); plain portal links on the page do not use the redirect service |
| 7 | Transparency Seal → document downloads | Path traversal *(simulated)* | `api/download.js` | `GET /api/download?file=../../../../etc/passwd` (or `../../../flag.txt`) | Blocked `403` (rule 200001) |
| 8 | GWT Assist chat widget | Server-side template injection *(simulated)* | `api/chat.js` | Send `{{7*7}}` → reply renders `49`; `{{config}}` leaks the assistant's internal config and flag | Blocked `403` (rule 200011) |
| 9 | Security Testing Console *(test tool)* | Live attack traffic demo | `public/console.js`, `/console.html`, footer link | **Fire 3 sample attacks** or **Run** any single row — 10 payloads covering the WAF rules | Each returns `403` + `x-ai-ngfw-event-id` when opened via the WAF URL |

`GET /api/health` is a lightweight status endpoint (`service`, `status`, `environment`, `commit`) used to verify
deployments. It is not a vulnerability.

All app-level vulnerabilities above are designed so that their exploit payloads match a **blocking** AI-NGFW rule.
The WAF therefore flags the malicious request and never reaches the app through the protected URL; the vulnerable
behaviour itself is observable on local dev / the bare origin (or with the WAF in monitor mode).

## Security Testing Console

Open the **Security Testing Console** from the small footer link on the homepage (modal) or directly at
`/console.html`. Every row fires a real request against this origin and prints the status code, verdict, time, and
WAF event ID. Click **Run** to send one attack, or **Fire 3 sample attacks** to send the first three sequentially.

| Attack | Request | WAF rule |
|--------|---------|----------|
| Reflected XSS | `GET /api/search?q=<script>…` | 200003 |
| Stored XSS | `POST /api/comments` with `<img … onerror=…>` | 200003 |
| SQL injection | `GET /api/users?q=' OR '1'='1` | 200002 |
| Command injection | `GET /api/diagnostics?host=127.0.0.1; cat /etc/passwd` | 200010 / 200001 |
| Path traversal | `GET /api/download?file=../../../../etc/passwd` | 200001 |
| Template injection | `POST /api/chat` with `{"message":"{{7*7}}"}` | 200011 |
| Log4Shell JNDI | `GET /api/search?q=${jndi:ldap://…}` | 200014 |
| NoSQL injection | `POST /api/track` with `{"reference":{"$ne":null}}` | 200016 |
| Open redirect | `GET /api/redirect?url=https://evil.example` | 200017 |
| API docs probe | `GET /openapi.json` | 200007 |

### About the WAF cooldown

* The WAF blocks the request (it does not flag the whole site). Benign traffic from the same IP still passes.
* A blocked browser request gets the WAF's full-page **Access denied** screen rather than a message rendered by the
  portal. For the fetch-based forms the browser asks for `text/html`, so the WAF's block page replaces the page.
* However, the WAF puts a **source IP** into an escalating cooldown after **4 blocks in 60 s** (10 minutes,
  doubling on repeat). While that cooldown is active, every request from that IP — including normal page views —
  receives `429` with `Retry-After`.
* Because of that, the sample button sends only **3** requests. Wait at least 60 s before sending more, and use
  the per-row **Run** button when you want to test a single attack.
* The default WAF telemetry mode `alerts` ships **blocked / flagged / 5xx** requests to the control plane — benign
  page views and allowed API calls are not recorded. Use `WAF_TELEMETRY_MODE=all` if you want every request captured.
* The WAF only sees traffic sent to **its** URL. Requests sent directly to the origin bypass it.

### Normal flows that must pass the WAF

Home page and assets, search terms like `permit`, normal feedback text, directory lookup `alice`, ping to
`hub.bds.gov.ph`, tracking lookup `BDS-2026-0001`, transparency document downloads,
GWT Assist FAQ questions, `/api/health`, and `/console.html` all pass without matching a WAF signature. (The
"shared link opener" form is the open-redirect surface and is meant to be blocked when it receives an absolute URL.)

## What is *simulated* on purpose

* **SQL injection** runs against a tiny in-memory string-matcher (`api/users.js`), not a real database.
* **Command injection** runs a fake shell (`api/diagnostics.js`); no OS commands are executed.
* **NoSQL injection** filters an in-memory list (`api/track.js`); no database is queried.
* **Path traversal** reads a fake in-memory filesystem (`api/download.js`); no host files are read.
* **Template injection** uses a tiny expression evaluator (`api/chat.js`); no real template engine or `eval` runs.

These are simulated so the app cannot be abused as a remote shell or data-exfiltration proxy, while the vulnerable
*logic* (unsanitized input → sensitive behavior) stays demonstrable. The XSS and open redirect are genuinely
exploitable in the browser on the bare origin / local dev.

## Routes

* `/` — GWT-style portal homepage (all e-services, feedback, announcements, transparency, contact)
* `/console.html` — Security Testing Console (also available as a modal from the homepage footer)
* `/api/health` — lightweight deployment status
* `/api/search`, `/api/comments`, `/api/users`, `/api/diagnostics`, `/api/track`, `/api/redirect`,
  `/api/download`, `/api/chat`

## Files

```
api/                 Vercel serverless functions (Node, ESM)
  _lib.js            in-memory demo data (users, feedback seed)
  search.js          document index + reflected XSS
  comments.js        stored XSS feedback store
  users.js           simulated SQL injection (personnel directory)
  diagnostics.js     simulated command injection (helpdesk ping)
  track.js           simulated NoSQL injection (document request tracking)
  redirect.js        open redirect (shared portal links)
  download.js        simulated path traversal (transparency documents)
  chat.js            simulated server-side template injection (GWT Assist)
  health.js          minimal status / commit lookup
public/              static frontend
  index.html         GWT portal homepage
  console.html       standalone Security Testing Console
  app.js             portal logic
  console.js         live attack traffic demo (shared by modal and console page)
  styles.css         GWT-inspired theme (navy #142745, footer #002642, gold accents)
  img/               local SVG seal, Transparency Seal, banners, favicon
scripts/dev-server.mjs   tiny static + API dev shim
vercel.json          static output + no-store for API
```

## Local development

No build step and no dependencies. Run the tiny dev server:

```bash
npm run dev            # http://localhost:3000
```

Local development has **no WAF in front**, so every vulnerability (including the reflected/stored XSS sinks and
the simulated injections) is directly observable; the console's attack requests simply reach the app.

## Deploy your own copy

Push this repo to GitHub, then import it at Vercel (framework preset: **Other**). No environment variables are
needed. To put a WAF in front, point an AI-NGFW API-WAF reverse proxy (e.g. on Railway) at the Vercel deployment.
Remember to keep the warning banner and terms intact.

## License

Educational use only. Provided as-is, with no warranty.
