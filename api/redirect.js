// VULNERABLE: open redirect.
// Redirects to whatever absolute URL is supplied in a query parameter without any allow-list.
// Accepted parameter names match the WAF's open-redirect indicator, so every exploit
// attempt carries a URL redirect parameter value that the WAF can flag.

const PARAMS = [
  'url',
  'next',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'returnUrl',
  'return_to',
  'continue',
  'dest',
  'destination',
  'target',
  'r'
];

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  let dest = '';
  for (const name of PARAMS) {
    const v = req.query[name];
    const value = Array.isArray(v) ? v[0] : v;
    if (value != null && value !== '') {
      dest = String(value);
      break;
    }
  }

  if (!dest) {
    return res.status(400).json({
      error: 'missing destination parameter',
      example: '/api/redirect?url=https://portal.bds.gov.ph/'
    });
  }

  // VULNERABLE: no validation that the destination is same-origin / allow-listed.
  res.writeHead(302, { Location: dest });
  res.end();
}
