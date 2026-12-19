// VULNERABLE: OS command injection (SIMULATED).
// `host` is concatenated into a shell command. Instead of running a real shell we
// interpret a handful of commands against a fake filesystem, so this endpoint cannot
// be abused as a remote shell. The missing input validation is the point.

const FAKE_FS = {
  '/etc/passwd': [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
    'vulnlab:x:1000:1000:VulnLab:/home/vulnlab:/bin/bash'
  ].join('\n'),
  '/etc/hostname': 'vulnlab-fn-01\n',
  '/flag.txt': 'FLAG{command_injection_simulated_0x1}\n',
  '/home/vulnlab/notes.txt': 'TODO: remove the diagnostics endpoint before launch\n'
};

function fakeShell(cmd) {
  const c = cmd.trim();
  if (c === 'whoami') return ['vulnlab'];
  if (c === 'id') return ['uid=1000(vulnlab) gid=1000(vulnlab) groups=1000(vulnlab)'];
  if (c === 'pwd') return ['/var/task'];
  if (c === 'ls' || c === 'ls /' || c === 'ls -la') {
    return ['bin  etc  home  tmp  usr  var  flag.txt'];
  }
  if (c === 'env' || c === 'printenv') {
    return ['NODE_ENV=production', 'DATABASE_URL=postgres://admin:SuperSecret123@db.internal:5432/vulnlab', 'JWT_SECRET=hunter2'];
  }
  const cat = /^cat\s+(.+)$/.exec(c);
  if (cat) {
    const file = cat[1].trim();
    return file in FAKE_FS ? FAKE_FS[file].trimEnd().split('\n') : [`cat: ${file}: No such file or directory`];
  }
  if (/^(curl|wget|nc|ncat|bash|sh)\b/.test(c)) {
    return [`[simulated] outbound command "${c}" was NOT executed`];
  }
  return [`sh: 1: ${c.split(' ')[0]}: not found`];
}

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  const raw = Array.isArray(req.query.host) ? req.query.host[0] : (req.query.host ?? '');
  const host = String(raw || '127.0.0.1');

  // VULNERABLE: unescaped interpolation into a shell command.
  const command = `ping -c 1 ${host}`;

  // Split on command separators: ;  &&  ||  |  `  $(
  const parts = host.split(/\s*(?:;|&&|\|\||\||`|\$\()\s*/).filter(Boolean);
  const [primary, ...injected] = parts;

  const lines = [
    `PING ${primary} (127.0.0.1): 56 data bytes`,
    '64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.041 ms',
    `1 packets transmitted, 1 received, 0% packet loss`
  ];

  for (const cmd of injected) {
    lines.push('', `$ ${cmd}`);
    lines.push(...fakeShell(cmd));
  }

  return res.status(200).json({
    simulated: true,
    note: 'Fake shell for training. No real commands are executed.',
    command,
    output: lines.join('\n')
  });
}
