// Shared in-memory "database" for VulnLab.
// Intentionally bad practices live here: plaintext passwords, PII, API keys.

export const USERS = [
  {
    id: 1,
    username: 'admin',
    password: 'Password123!',
    email: 'admin@vulnlab.local',
    role: 'admin',
    ssn: '123-45-6789',
    apiKey: 'vl_live_51H8xQ2eZvKYlo2C9admin',
    salary: 240000,
    notes: 'Has access to the flag vault.'
  },
  {
    id: 2,
    username: 'alice',
    password: 'wonderland',
    email: 'alice@vulnlab.local',
    role: 'user',
    ssn: '234-56-7890',
    apiKey: 'vl_live_51H8xQ2eZvKYlo2C9alice',
    salary: 135000,
    notes: 'Support engineer.'
  },
  {
    id: 3,
    username: 'bob',
    password: 'builder',
    email: 'bob@vulnlab.local',
    role: 'user',
    ssn: '345-67-8901',
    apiKey: 'vl_live_51H8xQ2eZvKYlo2C9bob',
    salary: 120000,
    notes: 'Contractor.'
  },
  {
    id: 4,
    username: 'carol',
    password: 'changeme',
    email: 'carol@vulnlab.local',
    role: 'moderator',
    ssn: '456-78-9012',
    apiKey: 'vl_live_51H8xQ2eZvKYlo2C9carol',
    salary: 150000,
    notes: 'Moderator account shared with intern.'
  },
  {
    id: 5,
    username: 'dave',
    password: 'dave',
    email: 'dave@vulnlab.local',
    role: 'user',
    ssn: '567-89-0123',
    apiKey: 'vl_live_51H8xQ2eZvKYlo2C9dave',
    salary: 98000,
    notes: 'Test account (leftover from QA).'
  }
];

// Stored XSS sink: comments are stored verbatim, no sanitization.
export const COMMENTS = [
  { id: 1, author: 'alice', text: 'Love the new dashboard!', ts: '2026-01-08T09:12:00Z' },
  { id: 2, author: 'bob', text: 'Can someone reset my password?', ts: '2026-01-08T10:03:00Z' }
];

export function publicUser(u) {
  return { id: u.id, username: u.username, email: u.email, role: u.role };
}
