// VULNERABLE: stored XSS sink.
// Comments are stored and returned exactly as submitted (no encoding, no sanitization).

import { COMMENTS } from './_lib.js';

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  if (req.method === 'GET') {
    return res.status(200).json({
      comments: COMMENTS,
      warning: 'Comments are rendered with innerHTML in the client.'
    });
  }

  if (req.method === 'POST') {
    let body = req.body;
    if (typeof body === 'string') {
      try { body = JSON.parse(body); } catch { body = {}; }
    }
    body = body || {};

    const text = body.text != null ? String(body.text) : '';
    if (!text.trim()) {
      return res.status(400).json({ error: 'text is required' });
    }

    const comment = {
      id: COMMENTS.reduce((m, c) => Math.max(m, c.id), 0) + 1,
      author: body.author ? String(body.author) : 'guest',
      text, // VULNERABLE: stored verbatim, rendered as HTML later.
      ts: new Date().toISOString()
    };

    COMMENTS.push(comment);
    if (COMMENTS.length > 50) COMMENTS.shift();

    return res.status(201).json({ comment, storedUnsanitized: true });
  }

  res.setHeader('Allow', 'GET, POST');
  res.status(405).json({ error: 'Method not allowed' });
}
