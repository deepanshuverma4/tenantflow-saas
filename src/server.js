// TenantFlow HTTP layer: thin routing over src/core.js domain logic.
// Zero dependencies (node:http). Free-tier deploy: PORT env + `npm start`.
// Middleware order: security headers -> body-size/JSON guard -> rate limit
// (per IP+user) -> auth (Bearer token OR x-api-key) -> tenant/role checks
// and usage metering inside core -> structured errors { error, code }.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import * as core from './core.js';

const MAX_BODY = 100 * 1024;

function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}
function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) reject(core.err(413, 'request body too large', 'payload_too_large'));
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (!raw) return {};
  try { return JSON.parse(raw); }
  catch { throw core.err(400, 'request body must be valid JSON', 'invalid_json'); }
}
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function docsHtml() {
  const rows = core.ENDPOINTS.map(e =>
    `<tr><td><code>${e.method}</code></td><td><code>${esc(e.path)}</code></td><td>${esc(e.auth)}</td><td>${esc(e.description)}</td></tr>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>TenantFlow API Docs</title>
<style>body{font-family:system-ui;max-width:960px;margin:40px auto;padding:0 16px;color:#17202b}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e3e8ef;padding:8px;text-align:left;font-size:14px}code{background:#f1f4f8;padding:2px 6px;border-radius:6px}a{color:#2456d6}</style></head>
<body><h1>TenantFlow API</h1>
<p>Multi-tenant SaaS demo. Auth: <code>Authorization: Bearer &lt;token&gt;</code> from login, or
<code>x-api-key: tf_live_...</code> for read endpoints (write scope for mutations).
Errors are structured: <code>{ "error": "...", "code": "..." }</code>.
Machine-readable spec: <a href="/api/openapi.json">/api/openapi.json</a> · <a href="/">Dashboard</a></p>
<p>Demo: <code>demo@tenantflow.dev / demo12345</code>. Billing is mocked; invoices turn
<code>paid</code> only via a signed payment webhook. Data is in-memory and resets on restart.</p>
<table><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

export function createApp({ db = core.createDb(), seeded = null, rateLimitMax = Number(process.env.RATE_LIMIT_MAX || 300) } = {}) {
  const limiter = core.createRateLimiter({ windowMs: 60_000, max: rateLimitMax });
  const authLimiter = core.createRateLimiter({ windowMs: 60_000, max: 60 });

  const server = createServer(async (req, res) => {
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'no-referrer');
    try {
      const url = new URL(req.url, 'http://x');
      const p = url.pathname;
      const method = req.method;
      const ip = req.socket.remoteAddress || 'unknown';

      // Public / static
      if (p === '/' && method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(await readFile(new URL('../public/index.html', import.meta.url)));
      }
      if (p === '/api/health') return sendJson(res, 200, { ok: true, demo: seeded, plans: core.PLANS });
      if (p === '/api/docs') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(docsHtml());
      }
      if (p === '/api/openapi.json') return sendJson(res, 200, core.openApiSpec());

      // Signed payment webhook (no user auth; HMAC + idempotency instead)
      if (p === '/api/webhooks/payment' && method === 'POST') {
        const raw = await readRawBody(req);
        const result = core.handlePaymentWebhook(db, raw,
          req.headers['x-webhook-signature'], req.headers['idempotency-key']);
        return sendJson(res, 200, result);
      }

      // Resolve identity: Bearer token, else x-api-key.
      let userId = core.verifyToken((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
      let apiKey = null;
      if (!userId && req.headers['x-api-key']) {
        apiKey = core.authenticateApiKey(db, req.headers['x-api-key']);
        if (!apiKey) return sendJson(res, 401, { error: 'invalid or revoked API key', code: 'invalid_api_key' });
        userId = apiKey.createdBy; // acts under creator's membership, org-scoped below
      }

      // Rate limit per IP+user (stricter bucket for credential endpoints)
      const isAuthRoute = p.startsWith('/api/auth/');
      const bucket = (isAuthRoute ? authLimiter : limiter).check(`${ip}:${userId || 'anon'}${isAuthRoute ? ':auth' : ''}`);
      res.setHeader('x-ratelimit-remaining', String(bucket.remaining));
      if (!bucket.allowed)
        return sendJson(res, 429, { error: 'too many requests, slow down', code: 'rate_limited' },
          { 'retry-after': String(bucket.retryAfterSec) });

      if (p === '/api/auth/register' && method === 'POST') return sendJson(res, 201, core.register(db, await readJsonBody(req)));
      if (p === '/api/auth/login' && method === 'POST') return sendJson(res, 200, core.login(db, await readJsonBody(req)));
      if (!userId) return sendJson(res, 401, { error: 'login required', code: 'unauthenticated' });
      if (apiKey && apiKey.scope === 'read' && method !== 'GET')
        return sendJson(res, 403, { error: 'read-scope API key cannot mutate', code: 'insufficient_scope' });

      if (p === '/api/me' && method === 'GET') {
        const user = db.users.get(userId);
        return sendJson(res, 200, user ? core.publicUser(user) : null);
      }
      if (p === '/api/orgs' && method === 'GET') return sendJson(res, 200, core.myOrgs(db, userId));
      if (p === '/api/orgs' && method === 'POST') {
        if (apiKey) return sendJson(res, 403, { error: 'API keys are org-scoped', code: 'insufficient_scope' });
        return sendJson(res, 201, core.createOrg(db, userId, await readJsonBody(req)));
      }
      if (p === '/api/notifications' && method === 'GET')
        return sendJson(res, 200, core.listNotifications(db, userId, { unreadOnly: url.searchParams.get('unread') === '1' }));
      if (p === '/api/notifications/read-all' && method === 'POST')
        return sendJson(res, 200, core.markAllNotificationsRead(db, userId));
      let m = p.match(/^\/api\/notifications\/([\w-]+)\/read$/);
      if (m && method === 'POST') return sendJson(res, 200, core.markNotificationRead(db, userId, m[1]));

      // Org-scoped routes: /api/orgs/:orgId/<resource>[/:id]
      m = p.match(/^\/api\/orgs\/([\w-]+)(?:\/(.*))?$/);
      if (m) {
        const orgId = m[1];
        const rest = (m[2] || '').split('/').filter(Boolean);
        if (apiKey && apiKey.orgId !== orgId)
          return sendJson(res, 403, { error: 'API key belongs to a different organisation', code: 'tenant_isolation' });
        // Usage metering: every org API call counts; quota enforced except
        // on the usage endpoint itself (so you can always see the meter).
        core.recordApiCall(db, orgId, { enforce: rest[0] !== 'usage' });
        const q = Object.fromEntries(url.searchParams);

        if (rest.length === 0 && method === 'GET') {
          core.requireRole(db, orgId, userId, 'member');
          return sendJson(res, 200, db.orgs.get(orgId));
        }
        if (rest[0] === 'members' && method === 'GET') return sendJson(res, 200, core.listMembers(db, orgId, userId));
        if (rest[0] === 'invite' && method === 'POST') return sendJson(res, 201, core.invite(db, orgId, userId, await readJsonBody(req)));
        if (rest[0] === 'projects' && rest.length === 1) {
          if (method === 'GET') return sendJson(res, 200, core.listProjects(db, orgId, userId, q));
          if (method === 'POST') return sendJson(res, 201, core.createProject(db, orgId, userId, await readJsonBody(req)));
        }
        if (rest[0] === 'projects' && rest.length === 2) {
          if (method === 'PATCH' || method === 'PUT')
            return sendJson(res, 200, core.updateProject(db, orgId, userId, rest[1], await readJsonBody(req)));
          if (method === 'DELETE') return sendJson(res, 200, core.deleteProject(db, orgId, userId, rest[1]));
        }
        if (rest[0] === 'billing' && rest[1] === 'checkout' && method === 'POST')
          return sendJson(res, 200, core.checkoutMock(db, orgId, userId, await readJsonBody(req)));
        if (rest[0] === 'billing' && rest[1] === 'invoices' && method === 'GET')
          return sendJson(res, 200, core.listInvoices(db, orgId, userId));
        if (rest[0] === 'billing' && rest[1] === 'simulate-webhook' && method === 'POST') {
          // Demo helper: builds + signs a webhook exactly as a payment
          // provider would, then delivers it to the real receiver logic.
          core.requireRole(db, orgId, userId, 'admin');
          const input = await readJsonBody(req);
          const raw = JSON.stringify({ type: input.type || 'payment.succeeded', invoiceId: input.invoiceId });
          const result = core.handlePaymentWebhook(db, raw, core.signWebhook(raw), input.idempotencyKey || randomUUID());
          return sendJson(res, 200, { ...result, simulated: true });
        }
        if (rest[0] === 'stats' && method === 'GET') return sendJson(res, 200, core.orgStats(db, orgId, userId));
        if (rest[0] === 'analytics' && method === 'GET') return sendJson(res, 200, core.analytics(db, orgId, userId));
        if (rest[0] === 'usage' && method === 'GET') return sendJson(res, 200, core.getUsage(db, orgId, userId));
        if (rest[0] === 'audit' && method === 'GET') return sendJson(res, 200, core.listAudit(db, orgId, userId, q));
        if (rest[0] === 'api-keys' && rest.length === 1) {
          if (method === 'GET') return sendJson(res, 200, core.listApiKeys(db, orgId, userId));
          if (method === 'POST') return sendJson(res, 201, core.createApiKey(db, orgId, userId, await readJsonBody(req)));
        }
        if (rest[0] === 'api-keys' && rest.length === 2 && method === 'DELETE')
          return sendJson(res, 200, core.revokeApiKey(db, orgId, userId, rest[1]));
        if (rest[0] === 'jobs' && rest.length === 1 && method === 'GET')
          return sendJson(res, 200, core.listJobs(db, orgId, userId));
        if (rest[0] === 'jobs' && rest[1] === 'run' && method === 'POST') {
          core.requireRole(db, orgId, userId, 'admin');
          const { processed } = core.processJobs(db);
          core.recordAudit(db, { orgId, actorId: userId, action: 'jobs.run', meta: { processed } });
          return sendJson(res, 200, { processed, jobs: core.listJobs(db, orgId, userId) });
        }
      }
      return sendJson(res, 404, { error: 'not found', code: 'not_found' });
    } catch (e) {
      return sendJson(res, e.status || 500, { error: e.message || 'internal error', code: e.code || 'internal_error' });
    }
  });
  return server;
}

// Boot only when run directly (`npm start`), so tests can import createApp.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const db = core.createDb();
  const seeded = core.seed(db);
  const port = process.env.PORT || 4101;
  createApp({ db, seeded }).listen(port, () =>
    console.log(`TenantFlow http://localhost:${port}  demo: demo@tenantflow.dev / demo12345`));
  // Background worker simulation: drain the job queue every 15s.
  setInterval(() => core.processJobs(db), 15_000).unref();
}
