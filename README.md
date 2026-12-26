# TenantFlow — Multi-Tenant SaaS Dashboard

Auth + organisations + RBAC + tenant-isolated projects + mock billing,
built to production *patterns* depth: audit log, notifications, analytics,
API keys, usage quotas, signed payment webhooks with idempotency, a
background job queue, and rate limiting. Original code, zero dependencies,
Node ≥ 20 ESM.

> **Honest scope:** the data layer is in-memory and seeded on boot — data
> resets on restart, billing is mocked (no real payment provider, no money
> moves), and job handlers simulate email/PDF effects. Everything else
> (auth, tenant isolation, quotas, webhook verification, queue mechanics)
> is real logic, covered by tests. Production swaps are mapped below.

## Demo

```bash
npm start          # http://localhost:4101  (PORT env respected)
npm test           # node:test, zero dependencies
```

| Account | Password | Role |
|---|---|---|
| `demo@tenantflow.dev` | `demo12345` | Owner of seeded org "Acme Studio" (pro plan, 5 projects) |
| `member@tenantflow.dev` | `member12345` | Member of the same org |

Deploy: any free Node host (e.g. Render) — build command none, start
command `npm start`, it binds `process.env.PORT`. Optional env:
`AUTH_SECRET`, `WEBHOOK_SECRET`, `RATE_LIMIT_MAX` (default 300/min/IP+user).

## Features

- **Auth** — register/login, scrypt password hashing, HMAC-signed expiring
  tokens, stricter rate limit on credential endpoints.
- **Organisations & RBAC** — owner/admin/member; every tenant query is
  org-scoped, non-members get 403, cross-tenant IDs look like 404.
- **Projects** — CRUD + search + status filter + pagination; status
  transitions are a checked state machine (`active → paused/completed/
  archived`, `archived` is terminal, illegal moves return 409).
- **Invites & plan limits** — seat/project/API-call quotas per plan
  (free/pro/enterprise), enforced with 402 + machine-readable codes.
- **Audit log** — every mutation records actor, action, org, timestamp,
  metadata; admin-only endpoint with action filter + pagination.
- **Notifications** — per-user inbox with unread count and mark-read,
  generated on invite, project create/update/delete, and billing events.
- **Analytics/KPIs** — members, projects by status, paid revenue, invoice
  counts, 14-day growth series (new + cumulative), plan usage %.
- **API keys** — create/list/revoke, `read`/`write` scopes, raw key shown
  once, only its SHA-256 hash stored; authenticate via `x-api-key`.
- **Usage metering** — per-org API-call counter incremented on every org
  request; `GET /usage` shows seats/projects/API-calls vs limits.
- **Mock billing + webhooks** — checkout creates a *pending* invoice; only
  a signed payment webhook (`x-webhook-signature`, HMAC-SHA256) marks it
  paid/failed/refunded, with `Idempotency-Key` dedupe (replays return the
  stored result without re-processing). A simulate-webhook helper in the
  UI delivers a correctly signed event for the demo.
- **Background jobs** — in-memory queue (`welcome_email`, `invoice_pdf`,
  `usage_report`), `processJobs()` + list/run endpoints, auto-drained
  every 15 s by the server; status/attempts/result tracked per job.
- **Rate limiting** — fixed-window per IP+user, 429 with `Retry-After`
  and `x-ratelimit-remaining`; unit-tested with an injected clock.
- **Validation & errors** — shared validators (string/email/enum/
  pagination); every error is structured `{ error, code }`.
- **API docs** — `GET /api/docs` (HTML) and `GET /api/openapi.json`
  (OpenAPI 3-ish), both generated from one endpoint table in core.
- **Dashboard UI** — single file, no CDN: login/register, KPI cards,
  CSS analytics/usage bars + growth chart, project CRUD/search, members/
  invite, billing + webhook simulation, audit log, notification bell,
  API-key management, job list/run, docs links.

## API

Auth column: `member+`/`admin+` = minimum org role; API keys act under
their creator's membership, scoped to their org (`read` keys cannot mutate).

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/health` | public | Health + seeded demo org id |
| GET | `/api/docs` | public | API documentation page (HTML) |
| GET | `/api/openapi.json` | public | OpenAPI 3-ish JSON description |
| POST | `/api/auth/register` | public | Register `{name,email,password}` → `{user,token}` |
| POST | `/api/auth/login` | public | Login `{email,password}` → `{user,token}` |
| GET | `/api/me` | bearer | Current user |
| GET | `/api/orgs` | bearer | Organisations I belong to (with my role) |
| POST | `/api/orgs` | bearer | Create org `{name,plan?}` (becomes owner) |
| GET | `/api/orgs/:id/members` | member+ | List members + roles |
| POST | `/api/orgs/:id/invite` | admin+ | Invite registered user `{email,role}` (seat limit) |
| GET | `/api/orgs/:id/projects?q=&status=&page=&limit=` | member+ / api-key | Search + paginate projects |
| POST | `/api/orgs/:id/projects` | member+ | Create project (plan limit) |
| PATCH | `/api/orgs/:id/projects/:projectId` | member+ | Update name/description/status (transition-checked) |
| DELETE | `/api/orgs/:id/projects/:projectId` | creator or admin+ | Delete project |
| POST | `/api/orgs/:id/billing/checkout` | owner | Mock checkout `{plan}` → pending invoice |
| GET | `/api/orgs/:id/billing/invoices` | admin+ | List invoices |
| POST | `/api/orgs/:id/billing/simulate-webhook` | admin+ | Demo helper: sign + deliver a payment webhook |
| POST | `/api/webhooks/payment` | HMAC signature | Payment webhook (`x-webhook-signature` + `Idempotency-Key`) |
| GET | `/api/orgs/:id/stats` | admin+ | Members/projects/revenue snapshot |
| GET | `/api/orgs/:id/analytics` | admin+ | KPIs: by-status, revenue, 14-day growth, usage % |
| GET | `/api/orgs/:id/usage` | member+ | Seats/projects/API-calls used vs plan limits |
| GET | `/api/orgs/:id/audit?action=&page=&limit=` | admin+ | Audit log (every mutation) |
| GET | `/api/notifications?unread=1` | bearer | My inbox + unread count |
| POST | `/api/notifications/:id/read` | bearer | Mark one notification read |
| POST | `/api/notifications/read-all` | bearer | Mark all notifications read |
| GET | `/api/orgs/:id/api-keys` | admin+ | List API keys (hashes never exposed) |
| POST | `/api/orgs/:id/api-keys` | admin+ | Create API key `{name,scope}` (raw key shown once) |
| DELETE | `/api/orgs/:id/api-keys/:keyId` | admin+ | Revoke API key |
| GET | `/api/orgs/:id/jobs` | admin+ | Background jobs for this org |
| POST | `/api/orgs/:id/jobs/run` | admin+ | Process queued jobs now (also runs on a timer) |

Plans: free $0 (3 seats / 2 projects / 1k API calls), pro $19 (20 / 50 /
50k), enterprise $99 (500 / 1000 / 1M).

## Architecture

```
public/index.html   Single-file dashboard (no CDN, no build step)
src/core.js         Domain logic, framework-free, fully unit-tested:
                    auth, RBAC/tenant isolation, projects, billing,
                    webhooks, audit, notifications, analytics, API keys,
                    usage quotas, job queue, rate limiter, endpoint table
src/server.js       Thin node:http layer: routing, body-size/JSON guards,
                    rate-limit + auth middleware (Bearer or x-api-key),
                    usage metering, structured errors, docs page,
                    15s job-drain timer. Exports createApp() for tests;
                    listens on PORT (default 4101) only when run directly.
test/core.test.js   node:test unit + HTTP integration tests
```

Request flow: security headers → body guard → identity resolution
(Bearer token or API key) → per-IP+user rate limit → route → core checks
(role, tenant scope, quotas) → mutation + audit entry + notifications +
queued jobs → JSON response.

## Production mapping

| Demo (here) | Production |
|---|---|
| In-memory `db` Maps, seeded on boot | PostgreSQL; `org_id` on every tenant table + **Row-Level Security** policies keyed to the request's org, so isolation holds even if app code forgets a filter |
| HMAC token (JWT-shaped) | Short-lived **JWT** access token + rotating refresh tokens, revocation list |
| Mock checkout + simulated webhook | **Stripe Billing** Checkout; webhook endpoint verifies `Stripe-Signature`, stores processed event IDs for idempotency (same dedupe pattern as here) |
| In-memory job queue + 15s timer | **Redis** + BullMQ/SQS workers; handlers call SES/Resend (email), a PDF renderer, analytics export |
| In-process fixed-window rate limiter | Redis `INCR`+`EXPIRE` (or API gateway) so limits are shared across instances |
| API-call counter in a Map | Redis counters / usage table with monthly reset + overage billing |
| Invite = instant membership of a registered user | Signed, expiring email invite links |
| Single Node process on a free tier | Stateless API instances behind a load balancer; UI as Next.js/React app |

## Tradeoffs

- **In-memory store** keeps the demo zero-setup and free to deploy, but
  loses data on restart and can't scale horizontally. The core/server
  split is the seam: core functions take `db` explicitly, so a Postgres
  repository layer slots in without touching routes or tests' shape.
- **Zero dependencies** means hand-rolled routing/validation instead of
  Express/Zod — more code, but nothing to install, audit, or break, and
  the patterns (middleware order, structured errors) stay visible.
- **Plan changes apply at checkout**, before the webhook confirms payment
  (invoice stays pending). Real Stripe flow would gate entitlement on
  `invoice.paid`; here that would make the demo feel broken, so the
  pending/paid split is shown honestly in the UI instead.
- **API keys act as their creator** — simple and auditable; production
  would give keys their own service identity + per-key rate limits.
- **Fixed-window rate limiting** can allow a 2× burst at window edges;
  sliding-window/token-bucket in Redis is the production answer.

## CI

`.github/workflows/ci.yml` runs `npm test` on every push/PR.

## Honest scope

Original portfolio build by Deepanshu Verma. Payments/billing are mocked,
email/PDF job effects are simulated, and data resets on restart — the
production swaps above are the path from this demo to a real deployment.
