// VULNERABLE: path traversal (SIMULATED).
// `file` is appended to the document root and resolved without checking that the
// final path stays inside it. Files are served from an in-memory map, so nothing
// on the real server filesystem can be read.
//
// A WAF rule (path traversal indicator) blocks ../ and /etc/passwd payloads in
// transit when the demo is accessed through the AI-NGFW reverse proxy.

import path from 'node:path';

const DOC_ROOT = '/var/www/bds-docs';

const DOCUMENTS = {
  'annual-report-2026.txt':
    'Bureau of Digital Services — Annual Report 2026\n' +
    '=================================================\n' +
    'Program performance, accomplishments, and financial highlights.\n' +
    'Digital transactions processed: 12,480,113\n' +
    'Partner agencies onboarded: 47\n',
  'citizens-charter-2026.txt':
    'Bureau of Digital Services — Citizen\'s Charter 2026\n' +
    '====================================================\n' +
    'Service standards, requirements, and processing times for every BDS e-Service.\n',
  'peoples-controllership-report-2026.txt':
    'Bureau of Digital Services — People\'s Controllership Report 2026\n' +
    '=================================================================\n' +
    'How public funds are used to deliver digital services to every Filipino.\n',
  'bids-and-awards-2026.txt':
    'Bureau of Digital Services — Bids and Awards 2026\n' +
    '==================================================\n' +
    'Procurement notices and awarded contracts.\n'
};

// Simulated host files that a traversal can reach outside the document root.
const FAKE_FS = {
  '/etc/passwd': [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
    'bds:x:1000:1000:BDS Portal:/home/bds:/bin/bash'
  ].join('\n'),
  '/etc/hostname': 'bds-portal-fn-01\n',
  '/flag.txt': 'FLAG{path_traversal_simulated_docs_0x2}\n',
  '/home/bds/notes.txt': 'TODO: remove the diagnostics endpoint before launch\n'
};

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.file) ? req.query.file[0] : req.query.file;
  const requested = String(raw || 'annual-report-2026.txt');

  // VULNERABLE: path.join/normalize collapses ../ without a containment check.
  const resolved = path.posix.normalize(path.posix.join(DOC_ROOT, requested));

  if (resolved.startsWith(`${DOC_ROOT}/`)) {
    const name = resolved.slice(DOC_ROOT.length + 1);
    if (Object.prototype.hasOwnProperty.call(DOCUMENTS, name)) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', `inline; filename="${name}"`);
      return res.status(200).send(DOCUMENTS[name]);
    }
    return res.status(404).json({ error: 'document not found', file: name });
  }

  // Outside the document root: "read" from the simulated host filesystem.
  if (Object.prototype.hasOwnProperty.call(FAKE_FS, resolved)) {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.status(200).send(FAKE_FS[resolved]);
  }

  return res.status(404).json({ error: 'file not found', path: resolved });
}
