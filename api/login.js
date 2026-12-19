// VULNERABLE: broken authentication, user enumeration, insecure JWT (alg: none).

import { USERS } from './_lib.js';

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function makeToken(user) {
  // VULNERABLE: "alg": "none" with an empty signature. Any client can forge this.
  const header = { alg: 'none', typ: 'JWT' };
  const payload = {
    sub: user.id,
    username: user.username,
    role: user.role,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24
  };
  return `${b64url(header)}.${b64url(payload)}.`;
}

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed', hint: 'POST JSON { "username", "password" }' });
  }

  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch {
      return res.status(400).json({ error: 'Body is not valid JSON', received: body });
    }
  }
  body = body || {};

  const username = body.username;
  const password = body.password;

  const user = USERS.find((u) => u.username === username);
  if (!user) {
    // VULNERABLE: distinct error tells an attacker the account does not exist (user enumeration).
    return res.status(401).json({ error: 'No account found for that username', username });
  }

  // VULNERABLE: NoSQL-style operator injection. If password is an object with a $-operator
  // (e.g. { "$ne": null }), the equality check is effectively skipped.
  const operatorBypass =
    password !== null &&
    typeof password === 'object' &&
    Object.keys(password).some((k) => k.startsWith('$'));

  if (!operatorBypass && password !== user.password) {
    return res.status(401).json({ error: 'Wrong password for an existing user', username });
  }

  return res.status(200).json({
    ok: true,
    bypassed: Boolean(operatorBypass),
    user: { id: user.id, username: user.username, role: user.role },
    token: makeToken(user),
    warning: 'Token uses alg:none and is never verified. Password check accepts operator objects.'
  });
}
