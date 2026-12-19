// Shared in-memory "database" for the BDS portal demo.

export const USERS = [
  { id: 1, username: 'admin', email: 'admin@bds.gov.ph', role: 'admin' },
  { id: 2, username: 'alice', email: 'alice@bds.gov.ph', role: 'user' },
  { id: 3, username: 'bob', email: 'bob@bds.gov.ph', role: 'user' },
  { id: 4, username: 'carol', email: 'carol@bds.gov.ph', role: 'moderator' },
  { id: 5, username: 'dave', email: 'dave@bds.gov.ph', role: 'user' }
];

// Stored XSS sink: feedback entries are stored verbatim, no sanitization.
export const COMMENTS = [
  {
    id: 1,
    author: 'Maria Santos',
    text: 'Napakabilis po ng online permit renewal. Salamat, BDS!',
    ts: '2026-12-10T09:12:00Z'
  },
  {
    id: 2,
    author: 'Juan dela Cruz',
    text: 'Sana po madagdagan pa ang mga online services para sa mga probinsya.',
    ts: '2026-12-11T14:05:00Z'
  }
];

export function publicUser(u) {
  return { id: u.id, username: u.username, email: u.email, role: u.role };
}
