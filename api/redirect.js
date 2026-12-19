// VULNERABLE: open redirect.
// Redirects to whatever absolute URL is supplied in ?to= without any allow-list.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.to) ? req.query.to[0] : req.query.to;
  if (!raw) {
    return res.status(400).json({
      error: 'missing ?to= parameter',
      example: '/api/redirect?to=https://example.com',
      verbose: 'Location header is set to the raw parameter value.'
    });
  }

  const target = String(raw);

  // VULNERABLE: no validation that the destination is same-origin / allow-listed.
  res.writeHead(302, {
    Location: target,
    'X-Vulnlab-Note': 'open redirect: Location is attacker-controlled'
  });
  res.end();
}
