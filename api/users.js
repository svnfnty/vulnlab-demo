// VULNERABLE: SQL injection (SIMULATED).
// The query string is concatenated straight into a SQL statement and evaluated by a
// tiny in-memory matcher. Nothing touches a real database, so it is safe to publish,
// but the vulnerable control flow (untrusted input -> query semantics) is genuine.

import { USERS, publicUser } from './_lib.js';

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.q) ? req.query.q[0] : (req.query.q ?? '');
  const q = String(raw);

  // VULNERABLE: direct string concatenation into SQL.
  const sql = `SELECT id, username, email, role FROM users WHERE username = '${q}'`;

  try {
    const upper = q.toUpperCase();
    const tautology =
      /OR\s+'?1'?\s*=\s*'?1/.test(upper) ||
      /'\s*OR\s*'?[A-Z0-9_]+'?\s*=\s*'?[A-Z0-9_]+'?/.test(upper) ||
      q.includes('--');
    const union = /UNION\s+SELECT/i.test(upper);

    let rows;
    if (tautology) {
      rows = USERS.map(publicUser);
    } else if (union) {
      rows = [
        ...USERS.map(publicUser),
        { id: 0, username: 'sqlite_master', email: 'tables: users, profiles, secrets', role: 'system' }
      ];
    } else {
      rows = USERS.filter((u) => u.username === q).map(publicUser);
    }

    return res.status(200).json({ simulated: true, sql, rowCount: rows.length, rows });
  } catch (err) {
    // VULNERABLE: verbose error leaks SQL text and stack trace.
    return res.status(500).json({ simulated: true, sql, error: err.message, stack: err.stack });
  }
}
