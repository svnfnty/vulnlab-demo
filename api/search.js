// VULNERABLE: reflected XSS helper.
// Returns the search term verbatim; the browser renders it with innerHTML.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.q) ? req.query.q[0] : (req.query.q ?? '');
  const q = String(raw);

  const index = [
    { title: 'Business Permit & Licensing Renewal', url: '/#services', category: 'e-Service' },
    { title: 'Civil Registry Document Request', url: '/#services', category: 'e-Service' },
    { title: 'Personnel Directory', url: '/#directory', category: 'Directory' },
    { title: 'Citizen Feedback', url: '/#feedback', category: 'Service' },
    { title: 'Transparency Seal and People\'s Controllership Report', url: '/#transparency', category: 'Transparency' },
    { title: 'Freedom of Information (FOI) Requests', url: '/#transparency', category: 'Transparency' },
    { title: 'Citizen\'s Charter 2026', url: '/#transparency', category: 'Transparency' },
    { title: 'Public Advisory: Beware of Fake Government Websites', url: '/#news', category: 'Announcement' },
    { title: 'BDS Launches Online Permit Renewal Portal', url: '/#news', category: 'Announcement' },
    { title: 'GWT Assist Virtual Assistant Now Online', url: '/#services', category: 'Announcement' },
    { title: 'Contact Us and Citizens\' Hotline', url: '/#contact', category: 'Page' }
  ];

  const term = q.trim().toLowerCase();
  const results = term
    ? index.filter((d) => `${d.title} ${d.category}`.toLowerCase().includes(term))
    : index.slice(0, 6);

  res.status(200).json({
    query: q,
    count: results.length,
    results
  });
}
