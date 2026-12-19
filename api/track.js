// VULNERABLE: NoSQL-style operator injection (SIMULATED) — document request tracking.
// `reference` is used directly as a query against an in-memory collection. An object
// with an operator key such as { "$ne": null } matches every request, the same way
// a careless MongoDB filter would. No real database is used.
//
// A WAF rule (NoSQL injection indicator) blocks "$ne"/"$gt"/... operator payloads
// in transit when the demo is accessed through the AI-NGFW reverse proxy.

const REQUESTS = [
  {
    reference: 'BDS-2026-0001',
    applicant: 'Maria Santos',
    service: 'Business Permit Renewal',
    status: 'Ready for pickup',
    office: 'Quezon City Main Office'
  },
  {
    reference: 'BDS-2026-0002',
    applicant: 'Juan dela Cruz',
    service: 'Civil Registry Document Request',
    status: 'In processing',
    office: 'Quezon City Main Office'
  },
  {
    reference: 'BDS-2026-0003',
    applicant: 'Jose Rizal',
    service: 'Freedom of Information Request',
    status: 'Awaiting documents',
    office: 'Central Records Office'
  },
  {
    reference: 'BDS-2026-0100',
    applicant: 'Andres Bonifacio',
    service: 'Business Permit New Application',
    status: 'Approved',
    office: 'Manila Field Office'
  }
];

function hasOperator(value) {
  return value !== null && typeof value === 'object' && Object.keys(value).some((k) => k.startsWith('$'));
}

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  body = body || {};

  const reference = body.reference;
  if (reference == null || reference === '') {
    return res.status(400).json({ error: 'reference is required' });
  }

  // VULNERABLE: an object filter is trusted as a query operator (NoSQL injection).
  let results;
  let matchedBy = 'reference';
  if (hasOperator(reference)) {
    matchedBy = 'operator';
    const ops = Object.keys(reference);
    if (ops.some((k) => ['$ne', '$gt', '$gte', '$in', '$regex', '$exists', '$where'].includes(k))) {
      results = REQUESTS;
    } else {
      results = [];
    }
  } else {
    const target = String(typeof reference === 'object' ? reference.reference ?? '' : reference);
    results = REQUESTS.filter((r) => r.reference === target);
  }

  return res.status(200).json({
    query: { reference },
    matchedBy,
    count: results.length,
    results
  });
}
