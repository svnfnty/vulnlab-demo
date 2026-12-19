// VULNERABLE: IDOR (insecure direct object reference) + sensitive data exposure.
// No session check whatsoever; any caller can read any profile by numeric id.

import { USERS } from './_lib.js';

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.user_id) ? req.query.user_id[0] : req.query.user_id;
  if (raw == null || raw === '') {
    return res.status(400).json({
      error: 'user_id query parameter is required',
      verbose: "SELECT * FROM profiles WHERE id = <user_id>  -- no authorization check is performed",
      hint: 'Try /api/profile?user_id=1'
    });
  }

  const id = Number(raw);
  const user = USERS.find((u) => u.id === id);
  if (!user) {
    return res.status(404).json({ error: `No profile with id ${raw}`, hint: 'Valid ids: 1-5' });
  }

  // VULNERABLE: returns PII + secrets + plaintext password for any id.
  return res.status(200).json({ authChecked: false, profile: user });
}
