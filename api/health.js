// Lightweight health check (no secrets) — used to confirm the deployed commit.

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');

  return res.status(200).json({
    service: 'bds-portal',
    status: 'ok',
    environment: process.env.VERCEL_ENV || process.env.NODE_ENV || 'development',
    commit: process.env.VERCEL_GIT_COMMIT_SHA || 'dev'
  });
}
