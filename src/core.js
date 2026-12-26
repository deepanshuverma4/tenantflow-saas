// TenantFlow core domain logic. Zero-dependency, framework-free, unit-tested.
//
// HONEST MOCK DATA LAYER: `db` is in-memory Maps/arrays seeded on boot.
// Data resets on restart. This is deliberate for a free, zero-setup demo.
// Production mapping (see README): PostgreSQL with org_id on every tenant
// table + Row-Level Security, JWT access/refresh tokens, Stripe Billing +
// signed webhooks, Redis for rate limiting / job queue, a real mail/PDF
// provider behind the job handlers.
import { createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';

const SECRET = process.env.AUTH_SECRET || 'dev-only-secret-change-me';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'whsec_dev_only_change_me';

export const ROLES = { owner: 3, admin: 2, member: 1 };
export const PLANS = {
  free:       { price: 0,  seats: 3,   projects: 2,    apiCalls: 1_000 },
  pro:        { price: 19, seats: 20,  projects: 50,   apiCalls: 50_000 },
  enterprise: { price: 99, seats: 500, projects: 1000, apiCalls: 1_000_000 },
};
export const PROJECT_STATUSES = ['active', 'paused', 'completed', 'archived'];
export const STATUS_TRANSITIONS = {
  active: ['paused', 'completed', 'archived'],
  paused: ['active', 'archived'],
  completed: ['active', 'archived'],
  archived: [],
};
export const API_KEY_SCOPES = ['read', 'write'];
export const JOB_TYPES = ['welcome_email', 'invoice_pdf', 'usage_report'];

// Structured errors everywhere: HTTP layer renders { error, code }.
export const err = (status, message, code = 'error') =>
  Object.assign(new Error(message), { status, code });

// ------------------------------------------------------------ validation ---
export function vString(value, field, { min = 1, max = 200 } = {}) {
  if (typeof value !== 'string' || value.trim().length < min)
    throw err(400, `${field} is required (min ${min} chars)`, 'validation_error');
  if (value.trim().length > max)
    throw err(400, `${field} must be <= ${max} chars`, 'validation_error');
  return value.trim();
}
export function vEmail(value, field = 'email') {
  const email = vString(value, field, { max: 254 }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    throw err(400, `${field} must be a valid email`, 'validation_error');
  return email;
}
export function vEnum(value, field, allowed) {
  if (!allowed.includes(value))
    throw err(400, `${field} must be one of: ${allowed.join(', ')}`, 'validation_error');
  return value;
}
export function parsePagination({ page = 1, limit = 10 } = {}) {
  const p = Math.max(1, Number.parseInt(page, 10) || 1);
  const l = Math.min(100, Math.max(1, Number.parseInt(limit, 10) || 10));
  return { page: p, limit: l };
}
const now = () => new Date().toISOString();
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

// ------------------------------------------------------------------- db ----
export function createDb() {
  return {
    users: new Map(), orgs: new Map(), memberships: [], projects: new Map(),
    invoices: [], audit: [], notifications: [], apiKeys: new Map(),
    jobs: [], usage: new Map(), webhookEvents: new Map(),
  };
}

// ------------------------------------------------- audit / notify / jobs ---
// Every mutation calls recordAudit; user-visible events call notifyUser;
// slow side-effects (mail, PDF, reports) are enqueued as jobs, never inline.
export function recordAudit(db, { orgId = null, actorId, action, meta = {} }) {
  const entry = { id: randomUUID(), orgId, actorId, action, meta, at: now() };
  db.audit.push(entry);
  return entry;
}
export function notifyUser(db, userId, { orgId = null, type, title, body = '' }) {
  const n = { id: randomUUID(), userId, orgId, type, title, body, read: false, at: now() };
  db.notifications.push(n);
  return n;
}
function notifyOrgMembers(db, orgId, note) {
  for (const m of db.memberships.filter(x => x.orgId === orgId))
    notifyUser(db, m.userId, { orgId, ...note });
}
export function enqueueJob(db, type, payload = {}, orgId = null) {
  vEnum(type, 'job type', JOB_TYPES);
  const job = { id: randomUUID(), type, orgId, payload, status: 'queued', attempts: 0, result: null, at: now(), processedAt: null };
  db.jobs.push(job);
  return job;
}
// Simulated handlers: production calls SES/Resend, a PDF renderer, an
// analytics exporter. Queue mechanics (status/attempts/failure) are real.
const JOB_HANDLERS = {
  welcome_email: (db, job) => ({ simulated: true, sentTo: job.payload.email, template: 'welcome' }),
  invoice_pdf: (db, job) => ({ simulated: true, filename: `invoice-${job.payload.invoiceId}.pdf`, bytes: 18_432 }),
  usage_report: (db, job) => ({ simulated: true, orgId: job.orgId, apiCalls: db.usage.get(job.orgId)?.apiCalls ?? 0 }),
};
export function processJobs(db, { limit = 50 } = {}) {
  const done = [];
  for (const job of db.jobs.filter(j => j.status === 'queued').slice(0, limit)) {
    job.attempts += 1;
    try { job.result = JOB_HANDLERS[job.type](db, job); job.status = 'completed'; }
    catch (e) { job.status = 'failed'; job.result = { error: e.message }; }
    job.processedAt = now();
    done.push(job);
  }
  return { processed: done.length, jobs: done };
}
export function listJobs(db, orgId, userId) {
  requireRole(db, orgId, userId, 'admin');
  return db.jobs.filter(j => j.orgId === orgId).slice().reverse();
}

// ------------------------------------------------------------------ auth ---
export const hashPw = (pw, salt = randomUUID()) =>
  `${salt}:${scryptSync(pw, salt, 32).toString('hex')}`;
export function verifyPw(pw, stored) {
  const [salt, hex] = String(stored || '').split(':');
  if (!salt || !hex) return false;
  const a = Buffer.from(hex, 'hex'), b = scryptSync(pw, salt, 32);
  return a.length === b.length && timingSafeEqual(a, b);
}
// HMAC-signed expiring token (JWT-shaped, no dependency). Production: JWT
// access token (short-lived) + rotating refresh token.
export function signToken(userId) {
  const body = Buffer.from(JSON.stringify({ sub: userId, exp: Date.now() + 864e5 })).toString('base64url');
  return `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`;
}
export function verifyToken(token) {
  try {
    const [body, sig] = String(token || '').split('.');
    if (!body || !safeEqual(createHmac('sha256', SECRET).update(body).digest('base64url'), sig || '')) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    return payload.exp > Date.now() ? payload.sub : null;
  } catch { return null; }
}
export const publicUser = u => ({ id: u.id, name: u.name, email: u.email });

export function register(db, input = {}) {
  const name = vString(input.name, 'name', { max: 80 });
  const email = vEmail(input.email);
  if (typeof input.password !== 'string' || input.password.length < 8)
    throw err(400, 'password must be >= 8 chars', 'validation_error');
  if ([...db.users.values()].some(u => u.email === email))
    throw err(409, 'email already registered', 'email_taken');
  const user = { id: randomUUID(), name, email, passwordHash: hashPw(input.password), createdAt: now() };
  db.users.set(user.id, user);
  recordAudit(db, { actorId: user.id, action: 'user.registered', meta: { email } });
  notifyUser(db, user.id, { type: 'welcome', title: 'Welcome to TenantFlow', body: 'Create an organisation to get started.' });
  enqueueJob(db, 'welcome_email', { userId: user.id, email });
  return { user: publicUser(user), token: signToken(user.id) };
}
export function login(db, input = {}) {
  const email = vEmail(input.email);
  const user = [...db.users.values()].find(u => u.email === email);
  if (!user || !verifyPw(input.password || '', user.passwordHash))
    throw err(401, 'invalid credentials', 'invalid_credentials');
  recordAudit(db, { actorId: user.id, action: 'user.login', meta: { email } });
  return { user: publicUser(user), token: signToken(user.id) };
}

// ------------------------------------------------------------ orgs / RBAC --
export function membership(db, orgId, userId) {
  return db.memberships.find(m => m.orgId === orgId && m.userId === userId) || null;
}
export function requireRole(db, orgId, userId, minRole) {
  if (!db.orgs.has(orgId)) throw err(404, 'organisation not found', 'org_not_found');
  const m = membership(db, orgId, userId);
  if (!m) throw err(403, 'not a member of this organisation', 'tenant_isolation');
  if (ROLES[m.role] < ROLES[minRole]) throw err(403, `requires ${minRole} role`, 'insufficient_role');
  return m;
}
export function createOrg(db, userId, input = {}) {
  const name = vString(input.name, 'name', { max: 80 });
  const plan = vEnum(input.plan ?? 'free', 'plan', Object.keys(PLANS));
  const org = { id: randomUUID(), name, plan, createdAt: now() };
  db.orgs.set(org.id, org);
  db.memberships.push({ orgId: org.id, userId, role: 'owner', joinedAt: now() });
  db.usage.set(org.id, { apiCalls: 0 });
  recordAudit(db, { orgId: org.id, actorId: userId, action: 'org.created', meta: { name, plan } });
  notifyUser(db, userId, { orgId: org.id, type: 'org', title: `Organisation "${name}" created`, body: `Plan: ${plan}` });
  return org;
}
export function myOrgs(db, userId) {
  return db.memberships.filter(m => m.userId === userId)
    .map(m => ({ ...db.orgs.get(m.orgId), role: m.role }));
}
export function listMembers(db, orgId, userId) {
  requireRole(db, orgId, userId, 'member');
  return db.memberships.filter(m => m.orgId === orgId)
    .map(m => ({ ...publicUser(db.users.get(m.userId)), role: m.role, joinedAt: m.joinedAt }));
}
export function invite(db, orgId, actorId, input = {}) {
  requireRole(db, orgId, actorId, 'admin');
  const email = vEmail(input.email);
  const role = vEnum(input.role ?? 'member', 'role', ['admin', 'member']);
  const org = db.orgs.get(orgId);
  if (db.memberships.filter(m => m.orgId === orgId).length >= PLANS[org.plan].seats)
    throw err(402, 'seat limit reached, upgrade plan', 'seat_limit_reached');
  const target = [...db.users.values()].find(u => u.email === email);
  if (!target) throw err(404, 'invited user must register first (demo flow)', 'user_not_found');
  if (membership(db, orgId, target.id)) throw err(409, 'already a member', 'already_member');
  const m = { orgId, userId: target.id, role, joinedAt: now() };
  db.memberships.push(m);
  recordAudit(db, { orgId, actorId, action: 'member.invited', meta: { email, role } });
  notifyUser(db, target.id, { orgId, type: 'invite', title: `You joined "${org.name}"`, body: `Role: ${role}` });
  notifyUser(db, actorId, { orgId, type: 'invite', title: `Invited ${email}`, body: `Role: ${role}` });
  return m;
}

// --------------------------------------------------------------- projects --
const orgProjects = (db, orgId) => [...db.projects.values()].filter(p => p.orgId === orgId);
function getProjectOr404(db, orgId, projectId) {
  const p = db.projects.get(projectId);
  if (!p || p.orgId !== orgId) throw err(404, 'project not found', 'project_not_found');
  return p;
}
export function createProject(db, orgId, userId, input = {}) {
  requireRole(db, orgId, userId, 'member');
  const name = vString(input.name, 'name', { max: 120 });
  const description = input.description == null ? '' : vString(input.description, 'description', { min: 0, max: 500 });
  const status = vEnum(input.status ?? 'active', 'status', PROJECT_STATUSES);
  const org = db.orgs.get(orgId);
  if (orgProjects(db, orgId).length >= PLANS[org.plan].projects)
    throw err(402, 'project limit reached, upgrade plan', 'project_limit_reached');
  const project = { id: randomUUID(), orgId, name, description, status, createdBy: userId, createdAt: now(), updatedAt: now() };
  db.projects.set(project.id, project);
  recordAudit(db, { orgId, actorId: userId, action: 'project.created', meta: { projectId: project.id, name } });
  notifyOrgMembers(db, orgId, { type: 'project', title: `Project "${name}" created`, body: `Status: ${status}` });
  return project;
}
export function listProjects(db, orgId, userId, { q = '', status, page, limit } = {}) {
  requireRole(db, orgId, userId, 'member');
  if (status) vEnum(status, 'status', PROJECT_STATUSES);
  const pg = parsePagination({ page, limit });
  let rows = orgProjects(db, orgId)
    .filter(p => p.name.toLowerCase().includes(String(q).toLowerCase()))
    .filter(p => !status || p.status === status)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  const total = rows.length;
  rows = rows.slice((pg.page - 1) * pg.limit, pg.page * pg.limit);
  return { data: rows, total, ...pg };
}
export function updateProject(db, orgId, userId, projectId, input = {}) {
  requireRole(db, orgId, userId, 'member');
  const project = getProjectOr404(db, orgId, projectId);
  if (input.name !== undefined) project.name = vString(input.name, 'name', { max: 120 });
  if (input.description !== undefined)
    project.description = vString(input.description, 'description', { min: 0, max: 500 });
  if (input.status !== undefined && input.status !== project.status) {
    vEnum(input.status, 'status', PROJECT_STATUSES);
    if (!STATUS_TRANSITIONS[project.status].includes(input.status))
      throw err(409, `cannot move project from ${project.status} to ${input.status}`, 'invalid_transition');
    project.status = input.status;
  }
  project.updatedAt = now();
  recordAudit(db, { orgId, actorId: userId, action: 'project.updated', meta: { projectId, status: project.status } });
  notifyOrgMembers(db, orgId, { type: 'project', title: `Project "${project.name}" updated`, body: `Status: ${project.status}` });
  return project;
}
export function deleteProject(db, orgId, userId, projectId) {
  const m = requireRole(db, orgId, userId, 'member');
  const project = getProjectOr404(db, orgId, projectId);
  if (project.createdBy !== userId && ROLES[m.role] < ROLES.admin)
    throw err(403, 'only the creator or an admin can delete this project', 'insufficient_role');
  db.projects.delete(projectId);
  recordAudit(db, { orgId, actorId: userId, action: 'project.deleted', meta: { projectId, name: project.name } });
  notifyOrgMembers(db, orgId, { type: 'project', title: `Project "${project.name}" deleted`, body: '' });
  return { deleted: true, id: projectId };
}

// ------------------------------------------------- billing + webhook sim ---
// Mock checkout creates a PENDING invoice; a signed payment webhook (the
// Stripe pattern) marks it paid. No real money moves, ever.
export function checkoutMock(db, orgId, userId, input = {}) {
  requireRole(db, orgId, userId, 'owner');
  const plan = vEnum(input.plan, 'plan', Object.keys(PLANS));
  const org = db.orgs.get(orgId);
  org.plan = plan;
  const invoice = { id: randomUUID(), orgId, plan, amount: PLANS[plan].price, status: 'pending', at: now() };
  db.invoices.push(invoice);
  recordAudit(db, { orgId, actorId: userId, action: 'billing.checkout', meta: { plan, invoiceId: invoice.id, amount: invoice.amount } });
  notifyOrgMembers(db, orgId, { type: 'billing', title: `Plan changed to ${plan}`, body: `Invoice $${invoice.amount} pending payment confirmation` });
  enqueueJob(db, 'invoice_pdf', { invoiceId: invoice.id }, orgId);
  return { org, invoice, note: 'Mock checkout: invoice stays pending until a signed payment webhook confirms it.' };
}
export function listInvoices(db, orgId, userId) {
  requireRole(db, orgId, userId, 'admin');
  return db.invoices.filter(i => i.orgId === orgId).slice().reverse();
}
export const signWebhook = (rawBody, secret = WEBHOOK_SECRET) =>
  createHmac('sha256', secret).update(rawBody).digest('hex');
// Signed webhook receiver with idempotency-key dedupe (Stripe semantics:
// same key delivered twice = processed once, second returns stored result).
export function handlePaymentWebhook(db, rawBody, signature, idempotencyKey) {
  if (!idempotencyKey) throw err(400, 'Idempotency-Key header required', 'missing_idempotency_key');
  if (!safeEqual(signWebhook(rawBody), signature || ''))
    throw err(401, 'invalid webhook signature', 'invalid_signature');
  if (db.webhookEvents.has(idempotencyKey))
    return { ...db.webhookEvents.get(idempotencyKey), duplicate: true };
  let event;
  try { event = JSON.parse(rawBody); } catch { throw err(400, 'webhook body must be JSON', 'invalid_json'); }
  const invoice = db.invoices.find(i => i.id === event.invoiceId);
  if (!invoice) throw err(404, 'invoice not found', 'invoice_not_found');
  const status = { 'payment.succeeded': 'paid', 'payment.failed': 'failed', 'invoice.refunded': 'refunded' }[event.type];
  if (!status) throw err(400, `unsupported event type: ${event.type}`, 'unsupported_event');
  invoice.status = status;
  recordAudit(db, { orgId: invoice.orgId, actorId: 'webhook', action: `billing.${event.type}`, meta: { invoiceId: invoice.id, status } });
  notifyOrgMembers(db, invoice.orgId, { type: 'billing', title: `Invoice ${status}`, body: `$${invoice.amount} (${invoice.plan})` });
  if (status === 'paid') enqueueJob(db, 'invoice_pdf', { invoiceId: invoice.id }, invoice.orgId);
  const result = { received: true, duplicate: false, invoiceId: invoice.id, status };
  db.webhookEvents.set(idempotencyKey, result);
  return result;
}

// ------------------------------------------------------------ usage/quota --
export function usageSnapshot(db, org) {
  const limits = PLANS[org.plan];
  const used = {
    seats: db.memberships.filter(m => m.orgId === org.id).length,
    projects: orgProjects(db, org.id).length,
    apiCalls: db.usage.get(org.id)?.apiCalls ?? 0,
  };
  const pct = Object.fromEntries(Object.keys(used).map(k =>
    [k, limits[k] ? Math.min(100, Math.round((used[k] / limits[k]) * 1000) / 10) : 0]));
  return { plan: org.plan, used, limits: { seats: limits.seats, projects: limits.projects, apiCalls: limits.apiCalls }, pct };
}
export function getUsage(db, orgId, userId) {
  requireRole(db, orgId, userId, 'member');
  return usageSnapshot(db, db.orgs.get(orgId));
}
export function recordApiCall(db, orgId, { enforce = true } = {}) {
  const org = db.orgs.get(orgId);
  if (!org) return null;
  const counter = db.usage.get(orgId) ?? { apiCalls: 0 };
  counter.apiCalls += 1;
  db.usage.set(orgId, counter);
  if (enforce && counter.apiCalls > PLANS[org.plan].apiCalls) {
    counter.apiCalls = PLANS[org.plan].apiCalls;
    throw err(402, 'API call limit reached for this plan, upgrade to continue', 'usage_limit_exceeded');
  }
  return counter.apiCalls;
}

// -------------------------------------------------------------- analytics --
export function analytics(db, orgId, userId, { days = 14 } = {}) {
  requireRole(db, orgId, userId, 'admin');
  const org = db.orgs.get(orgId);
  const projects = orgProjects(db, orgId);
  const projectsByStatus = Object.fromEntries(PROJECT_STATUSES.map(s =>
    [s, projects.filter(p => p.status === s).length]));
  const invoices = db.invoices.filter(i => i.orgId === orgId);
  const revenue = invoices.filter(i => i.status === 'paid' || i.status === 'paid_mock')
    .reduce((s, i) => s + i.amount, 0);
  const growth = [];
  let cumulative = projects.filter(p =>
    p.createdAt.slice(0, 10) < new Date(Date.now() - (days - 1) * 864e5).toISOString().slice(0, 10)).length;
  for (let i = days - 1; i >= 0; i--) {
    const date = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10);
    const newProjects = projects.filter(p => p.createdAt.slice(0, 10) === date).length;
    const newMembers = db.memberships.filter(m => m.orgId === orgId && (m.joinedAt || '').slice(0, 10) === date).length;
    cumulative += newProjects;
    growth.push({ date, newProjects, newMembers, cumulativeProjects: cumulative });
  }
  return {
    org: { id: org.id, name: org.name, plan: org.plan },
    members: db.memberships.filter(m => m.orgId === orgId).length,
    projects: projects.length, projectsByStatus, revenue,
    invoices: { total: invoices.length, paid: invoices.filter(i => i.status === 'paid').length, pending: invoices.filter(i => i.status === 'pending').length },
    growth, usage: usageSnapshot(db, org),
  };
}
export function orgStats(db, orgId, userId) {
  requireRole(db, orgId, userId, 'admin');
  const a = analytics(db, orgId, userId);
  return { members: a.members, projects: a.projects, revenueMock: a.revenue, projectsByStatus: a.projectsByStatus, usage: a.usage };
}

// ---------------------------------------------------- audit/notifications --
export function listAudit(db, orgId, userId, { action, page, limit } = {}) {
  requireRole(db, orgId, userId, 'admin');
  const pg = parsePagination({ page, limit: limit ?? 50 });
  let rows = db.audit.filter(a => a.orgId === orgId && (!action || a.action === action)).slice().reverse();
  const total = rows.length;
  rows = rows.slice((pg.page - 1) * pg.limit, pg.page * pg.limit)
    .map(a => ({ ...a, actorEmail: db.users.get(a.actorId)?.email ?? a.actorId }));
  return { data: rows, total, ...pg };
}
export function listNotifications(db, userId, { unreadOnly = false } = {}) {
  const rows = db.notifications.filter(n => n.userId === userId && (!unreadOnly || !n.read)).slice().reverse();
  return { data: rows, unread: db.notifications.filter(n => n.userId === userId && !n.read).length };
}
export function markNotificationRead(db, userId, notificationId) {
  const n = db.notifications.find(x => x.id === notificationId && x.userId === userId);
  if (!n) throw err(404, 'notification not found', 'notification_not_found');
  n.read = true;
  return n;
}
export function markAllNotificationsRead(db, userId) {
  let count = 0;
  for (const n of db.notifications) if (n.userId === userId && !n.read) { n.read = true; count += 1; }
  return { markedRead: count };
}

// --------------------------------------------------------------- API keys --
// Raw key shown exactly once at creation; only its SHA-256 hash is stored.
const hashApiKey = raw => createHash('sha256').update(raw).digest('hex');
export const publicApiKey = k => ({
  id: k.id, orgId: k.orgId, name: k.name, scope: k.scope, prefix: k.prefix,
  createdBy: k.createdBy, createdAt: k.createdAt, lastUsedAt: k.lastUsedAt, revokedAt: k.revokedAt,
});
export function createApiKey(db, orgId, userId, input = {}) {
  requireRole(db, orgId, userId, 'admin');
  const name = vString(input.name ?? 'default', 'name', { max: 60 });
  const scope = vEnum(input.scope ?? 'read', 'scope', API_KEY_SCOPES);
  const raw = `tf_live_${randomBytes(24).toString('hex')}`;
  const key = { id: randomUUID(), orgId, name, scope, prefix: raw.slice(0, 12), keyHash: hashApiKey(raw), createdBy: userId, createdAt: now(), lastUsedAt: null, revokedAt: null };
  db.apiKeys.set(key.id, key);
  recordAudit(db, { orgId, actorId: userId, action: 'apikey.created', meta: { keyId: key.id, name, scope } });
  return { ...publicApiKey(key), key: raw, note: 'Store this key now: it is shown once and only its hash is kept.' };
}
export function listApiKeys(db, orgId, userId) {
  requireRole(db, orgId, userId, 'admin');
  return [...db.apiKeys.values()].filter(k => k.orgId === orgId).map(publicApiKey);
}
export function revokeApiKey(db, orgId, userId, keyId) {
  requireRole(db, orgId, userId, 'admin');
  const key = db.apiKeys.get(keyId);
  if (!key || key.orgId !== orgId) throw err(404, 'API key not found', 'apikey_not_found');
  key.revokedAt = now();
  recordAudit(db, { orgId, actorId: userId, action: 'apikey.revoked', meta: { keyId } });
  return publicApiKey(key);
}
export function authenticateApiKey(db, rawKey) {
  if (!rawKey) return null;
  const hash = hashApiKey(rawKey);
  const key = [...db.apiKeys.values()].find(k => safeEqual(k.keyHash, hash));
  if (!key || key.revokedAt) return null;
  key.lastUsedAt = now();
  return key;
}

// ------------------------------------------------------------ rate limiter -
// Fixed-window limiter, unit-testable with injected clock. Production: same
// interface backed by Redis INCR+EXPIRE (shared across instances).
export function createRateLimiter({ windowMs = 60_000, max = 300 } = {}) {
  const buckets = new Map();
  return {
    check(key, at = Date.now()) {
      let b = buckets.get(key);
      if (!b || at >= b.resetAt) { b = { count: 0, resetAt: at + windowMs }; buckets.set(key, b); }
      b.count += 1;
      const allowed = b.count <= max;
      return { allowed, remaining: Math.max(0, max - b.count), retryAfterSec: allowed ? 0 : Math.max(1, Math.ceil((b.resetAt - at) / 1000)), resetAt: b.resetAt };
    },
    reset() { buckets.clear(); },
  };
}

// ------------------------------------------------------------- API surface -
export const ENDPOINTS = [
  ['GET', '/api/health', 'public', 'Health + seeded demo org id'],
  ['GET', '/api/docs', 'public', 'API documentation page (HTML)'],
  ['GET', '/api/openapi.json', 'public', 'OpenAPI 3-ish JSON description'],
  ['POST', '/api/auth/register', 'public', 'Register {name,email,password} -> {user,token}'],
  ['POST', '/api/auth/login', 'public', 'Login {email,password} -> {user,token}'],
  ['GET', '/api/me', 'bearer', 'Current user'],
  ['GET', '/api/orgs', 'bearer', 'Organisations I belong to (with my role)'],
  ['POST', '/api/orgs', 'bearer', 'Create org {name,plan?} (becomes owner)'],
  ['GET', '/api/orgs/:id/members', 'member+', 'List members + roles'],
  ['POST', '/api/orgs/:id/invite', 'admin+', 'Invite registered user {email,role} (seat limit)'],
  ['GET', '/api/orgs/:id/projects?q=&status=&page=&limit=', 'member+ / api-key', 'Search + paginate projects'],
  ['POST', '/api/orgs/:id/projects', 'member+', 'Create project {name,description?} (plan limit)'],
  ['PATCH', '/api/orgs/:id/projects/:projectId', 'member+', 'Update name/description/status (transition-checked)'],
  ['DELETE', '/api/orgs/:id/projects/:projectId', 'creator or admin+', 'Delete project'],
  ['POST', '/api/orgs/:id/billing/checkout', 'owner', 'Mock checkout {plan} -> pending invoice'],
  ['GET', '/api/orgs/:id/billing/invoices', 'admin+', 'List invoices'],
  ['POST', '/api/orgs/:id/billing/simulate-webhook', 'admin+', 'Demo helper: sign + deliver a payment webhook'],
  ['POST', '/api/webhooks/payment', 'HMAC signature', 'Payment webhook (x-webhook-signature + Idempotency-Key)'],
  ['GET', '/api/orgs/:id/stats', 'admin+', 'Members/projects/revenue snapshot'],
  ['GET', '/api/orgs/:id/analytics', 'admin+', 'KPIs: by-status, revenue, 14-day growth, usage %'],
  ['GET', '/api/orgs/:id/usage', 'member+', 'Seats/projects/API-calls used vs plan limits'],
  ['GET', '/api/orgs/:id/audit?action=&page=&limit=', 'admin+', 'Audit log (every mutation)'],
  ['GET', '/api/notifications?unread=1', 'bearer', 'My inbox + unread count'],
  ['POST', '/api/notifications/:id/read', 'bearer', 'Mark one notification read'],
  ['POST', '/api/notifications/read-all', 'bearer', 'Mark all notifications read'],
  ['GET', '/api/orgs/:id/api-keys', 'admin+', 'List API keys (hashes never exposed)'],
  ['POST', '/api/orgs/:id/api-keys', 'admin+', 'Create API key {name,scope} (raw key shown once)'],
  ['DELETE', '/api/orgs/:id/api-keys/:keyId', 'admin+', 'Revoke API key'],
  ['GET', '/api/orgs/:id/jobs', 'admin+', 'Background jobs for this org'],
  ['POST', '/api/orgs/:id/jobs/run', 'admin+', 'Process queued jobs now (also runs on a timer)'],
].map(([method, path, auth, description]) => ({ method, path, auth, description }));

export function openApiSpec() {
  const paths = {};
  for (const e of ENDPOINTS) {
    const path = e.path.split('?')[0].replace(/:(\w+)/g, '{$1}');
    paths[path] ??= {};
    paths[path][e.method.toLowerCase()] = {
      summary: e.description,
      security: e.auth === 'public' ? [] : [{ bearerAuth: [] }, { apiKeyAuth: [] }],
      responses: {
        200: { description: 'OK' }, 400: { description: 'Validation error {error, code}' },
        401: { description: 'Unauthenticated' }, 402: { description: 'Plan limit reached' },
        403: { description: 'Tenant isolation / insufficient role' }, 404: { description: 'Not found' },
        409: { description: 'Conflict (duplicate / invalid transition)' },
        429: { description: 'Rate limited (Retry-After header)' },
      },
    };
  }
  return {
    openapi: '3.0.3',
    info: { title: 'TenantFlow API', version: '2.0.0', description: 'Multi-tenant SaaS demo API. Mock data layer; see README for production mapping.' },
    paths,
    components: { securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer' },
      apiKeyAuth: { type: 'apiKey', in: 'header', name: 'x-api-key' },
    } },
  };
}

// -------------------------------------------------------------------- seed -
export function seed(db) {
  const { user } = register(db, { name: 'Demo Owner', email: 'demo@tenantflow.dev', password: 'demo12345' });
  register(db, { name: 'Demo Member', email: 'member@tenantflow.dev', password: 'member12345' });
  const org = createOrg(db, user.id, { name: 'Acme Studio', plan: 'pro' });
  invite(db, org.id, user.id, { email: 'member@tenantflow.dev', role: 'member' });
  db.invoices.push({ id: randomUUID(), orgId: org.id, plan: 'pro', amount: PLANS.pro.price, status: 'paid', at: now() });
  const samples = [
    ['Website Redesign', 'Marketing site revamp', 'active', 9],
    ['Mobile App', 'Customer app v2', 'active', 6],
    ['Brand Refresh', 'Logo + guidelines', 'completed', 4],
    ['SEO Sprint', 'Technical SEO fixes', 'paused', 2],
    ['Client Portal', 'Self-serve dashboard', 'active', 0],
  ];
  for (const [name, description, status, daysAgo] of samples) {
    const p = createProject(db, org.id, user.id, { name, description, status });
    p.createdAt = new Date(Date.now() - daysAgo * 864e5).toISOString();
  }
  enqueueJob(db, 'usage_report', { reason: 'seed' }, org.id);
  processJobs(db);
  return { demoEmail: 'demo@tenantflow.dev', demoPassword: 'demo12345', orgId: org.id };
}
