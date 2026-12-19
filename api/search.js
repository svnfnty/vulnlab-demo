// VULNERABLE: reflected XSS helper.
// Returns the search term verbatim; the browser renders it with innerHTML.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.q) ? req.query.q[0] : (req.query.q ?? '');
  const q = String(raw);

  const index = [
    { title: 'Getting started with VulnLab', url: '/docs/getting-started' },
    { title: 'Password policy (draft)', url: '/docs/password-policy' },
    { title: 'Incident response runbook', url: '/docs/ir-runbook' },
    { title: 'Backup and restore', url: '/docs/backups' }
  ];

  const term = q.toLowerCase();
  const results = term ? index.filter((d) => d.title.toLowerCase().includes(term)) : index;

  res.status(200).json({
    query: q,
    notice: 'Query is reflected verbatim and rendered with innerHTML on the client.',
    results
  });
}
