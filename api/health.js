// VULNERABLE: sensitive data exposure — debug endpoint left enabled in production.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Powered-By', 'VulnLab/1.0');

  return res.status(200).json({
    service: 'vulnlab-demo',
    status: 'ok',
    environment: process.env.VERCEL_ENV || process.env.NODE_ENV || 'development',
    region: process.env.VERCEL_REGION || 'local',
    commit: process.env.VERCEL_GIT_COMMIT_SHA || 'dev',
    debug: true,
    // VULNERABLE: credentials and internals exposed to anyone.
    config: {
      database_url: 'postgres://admin:SuperSecret123@db.internal:5432/vulnlab',
      redis_url: 'redis://:s3cr3tR3d1s@cache.internal:6379/0',
      jwt_secret: 'hunter2',
      jwt_algorithm: 'none',
      stripe_secret_key: 'demo-stripe-key-not-real-0000',
      aws_access_key_id: 'demo-aws-key-id-not-real',
      aws_secret_access_key: 'demo-aws-secret-not-real',
      admin_backup_code: '42-1337',
      flag: 'FLAG{debug_endpoint_left_enabled}'
    },
    stack: ['public', 'api', 'postgres', 'redis'],
    note: 'Intentionally exposed for training. All values are fake.'
  });
}
