# VulnLab — intentionally vulnerable demo app

This is a **teaching target**. Every request here is meant to fail security review.

## ⚠️ Legal / ethical note

Only test this app. Do not point vulnerability scanners at systems you do not own.

## Deployed at

See the repository description or the Vercel project for the live URL.

## What's inside

A static single-page playground (`public/`) and zero-dependency serverless functions (`api/`)
covering XSS, broken auth, insecure JWT, IDOR, simulated SQLi/command injection, open redirect,
simulated LLM prompt injection and secret exposure.

## Disclaimer

Provided for education and AppSec tooling demos. The SQL/command/LLM injections are simulated
so the app cannot be used as an actual shell or exfiltration proxy. Do not reuse any of this code.
