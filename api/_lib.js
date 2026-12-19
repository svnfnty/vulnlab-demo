// Shared in-memory "database" for the BDS portal demo.
// Intentionally bad practices live here: plaintext passwords, PII, API keys.

export const USERS = [
  {
    id: 1,
    username: 'admin',
    password: 'Password123!',
    email: 'admin@bds.gov.ph',
    role: 'admin',
    ssn: '123-45-6789',
    apiKey: 'bds_live_51H8xQ2eZvKYlo2C9admin',
    salary: 240000,
    notes: 'Has access to the flag vault.'
  },
  {
    id: 2,
    username: 'alice',
    password: 'wonderland',
    email: 'alice@bds.gov.ph',
    role: 'user',
    ssn: '234-56-7890',
    apiKey: 'bds_live_51H8xQ2eZvKYlo2C9alice',
    salary: 135000,
    notes: 'Records officer, Citizen Services Division.'
  },
  {
    id: 3,
    username: 'bob',
    password: 'builder',
    email: 'bob@bds.gov.ph',
    role: 'user',
    ssn: '345-67-8901',
    apiKey: 'bds_live_51H8xQ2eZvKYlo2C9bob',
    salary: 120000,
    notes: 'Contractor, ICT Helpdesk.'
  },
  {
    id: 4,
    username: 'carol',
    password: 'changeme',
    email: 'carol@bds.gov.ph',
    role: 'moderator',
    ssn: '456-78-9012',
    apiKey: 'bds_live_51H8xQ2eZvKYlo2C9carol',
    salary: 150000,
    notes: 'Moderator account shared with intern.'
  },
  {
    id: 5,
    username: 'dave',
    password: 'dave',
    email: 'dave@bds.gov.ph',
    role: 'user',
    ssn: '567-89-0123',
    apiKey: 'bds_live_51H8xQ2eZvKYlo2C9dave',
    salary: 98000,
    notes: 'Test account (leftover from QA).'
  }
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
