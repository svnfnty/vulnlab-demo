// VULNERABLE: open redirect.
// Redirects to whatever absolute URL is supplied in a query parameter without any allow-list.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const pick = (name) => {
    const v = req.query[name];
    return Array.isArray(v) ? v[0] : v;
  };
  const raw = pick('to') || pick('url') || pick('next') || pick('redirect') || pick('return');

  if (!raw) {
    return res.status(400).json({
      error: 'missing destination parameter',
      example: '/api/redirect?to=https://www.gov.ph'
    });
  }

  // VULNERABLE: no validation that the destination is same-origin / allow-listed.
  res.writeHead(302, { Location: String(raw) });
  res.end();
}
