# TenantFlow — Multi-Tenant SaaS Dashboard
Auth + organisations + role-based access + tenant-isolated projects + mock billing.
Built to show the patterns SaaS companies screen for: multi-tenancy, RBAC,
plan limits, admin stats.

## Features
- Register/login, scrypt password hashing, HMAC-signed expiring tokens
- Organisations with owner/admin/member roles; every project query is
  tenant-scoped (non-members get 403 — covered by tests)
- Invite members with seat limits per plan; project limits per plan
- Search + pagination, mock billing checkout + invoices, admin stats API
- Demo: `demo@tenantflow.dev / demo12345` on http://localhost:4101

## Architecture
`src/core.js` = domain logic (framework-free, unit-tested) ·
`src/server.js` = thin HTTP layer · `public/` = UI.
Production mapping: Next.js UI + NestJS API, PostgreSQL with `org_id` on
every tenant table, JWT auth, Stripe Billing webhooks, Redis rate limits.

## Tradeoffs
- In-memory store keeps the demo zero-setup but loses data on restart;
  the repository boundary in core.js is where Postgres would slot in.
- HMAC tokens avoid a JWT dependency; production should use short-lived
  JWT access + rotating refresh tokens.

## Run
```bash
npm test          # unit tests (node:test, zero dependencies)
npm start         # then open the URL printed in terminal
```
No external database or install step is needed for the demo: the data layer
is in-memory and seeded on boot, clearly marked in `src/core.js`.

## CI
`.github/workflows/ci.yml` runs `npm test` on every push/PR.

## Honest scope
This is an original portfolio build by Deepanshu Verma. Payments/billing are
mocked and data resets on restart; production swaps are listed below.
