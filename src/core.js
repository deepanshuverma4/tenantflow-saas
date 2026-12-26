// TenantFlow core domain logic. In-memory store = mock data layer.
// Production mapping: replace `db` Maps with PostgreSQL (org_id on every
// tenant table + row-level checks), tokens with JWT, billing with Stripe.
import { createHmac, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';

const SECRET = process.env.AUTH_SECRET || 'dev-only-secret-change-me';
export const ROLES = { owner: 3, admin: 2, member: 1 };
export const PLANS = {
  free: { price: 0, seats: 3, projects: 2 },
  pro: { price: 19, seats: 20, projects: 50 },
  enterprise: { price: 99, seats: 500, projects: 1000 },
};

export function createDb() {
  return { users: new Map(), orgs: new Map(), memberships: [], projects: new Map(), invoices: [] };
}
export const hashPw = (pw, salt = randomUUID()) =>
  `${salt}:${scryptSync(pw, salt, 32).toString('hex')}`;
export function verifyPw(pw, stored) {
  const [salt, hex] = stored.split(':');
  const a = Buffer.from(hex, 'hex'), b = scryptSync(pw, salt, 32);
  return a.length === b.length && timingSafeEqual(a, b);
}
export function signToken(userId) {
  const body = Buffer.from(JSON.stringify({ sub: userId, exp: Date.now() + 864e5 })).toString('base64url');
  return `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`;
}
export function verifyToken(token) {
  const [body, sig] = String(token || '').split('.');
  if (!body || createHmac('sha256', SECRET).update(body).digest('base64url') !== sig) return null;
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
  return payload.exp > Date.now() ? payload.sub : null;
}
const err = (status, message) => Object.assign(new Error(message), { status });

export function register(db, { name, email, password }) {
  if (!name || !/.+@.+\..+/.test(email || '') || (password || '').length < 8)
    throw err(400, 'name, valid email and password >= 8 chars required');
  if ([...db.users.values()].some(u => u.email === email)) throw err(409, 'email already registered');
  const user = { id: randomUUID(), name, email, passwordHash: hashPw(password) };
  db.users.set(user.id, user);
  return { user: publicUser(user), token: signToken(user.id) };
}
export const publicUser = u => ({ id: u.id, name: u.name, email: u.email });
export function login(db, { email, password }) {
  const user = [...db.users.values()].find(u => u.email === email);
  if (!user || !verifyPw(password || '', user.passwordHash)) throw err(401, 'invalid credentials');
  return { user: publicUser(user), token: signToken(user.id) };
}
export function createOrg(db, userId, { name, plan = 'free' }) {
  if (!name || !PLANS[plan]) throw err(400, 'name and valid plan required');
  const org = { id: randomUUID(), name, plan, createdAt: new Date().toISOString() };
  db.orgs.set(org.id, org);
  db.memberships.push({ orgId: org.id, userId, role: 'owner' });
  return org;
}
export function membership(db, orgId, userId) {
  return db.memberships.find(m => m.orgId === orgId && m.userId === userId) || null;
}
export function requireRole(db, orgId, userId, minRole) {
  const m = membership(db, orgId, userId);
  if (!m) throw err(403, 'not a member of this organisation'); // tenant isolation
  if (ROLES[m.role] < ROLES[minRole]) throw err(403, `requires ${minRole} role`);
  return m;
}
export function invite(db, orgId, actorId, { email, role = 'member' }) {
  requireRole(db, orgId, actorId, 'admin');
  if (!ROLES[role] || role === 'owner') throw err(400, 'role must be admin or member');
  const org = db.orgs.get(orgId);
  const members = db.memberships.filter(m => m.orgId === orgId);
  if (members.length >= PLANS[org.plan].seats) throw err(402, 'seat limit reached, upgrade plan');
  const target = [...db.users.values()].find(u => u.email === email);
  if (!target) throw err(404, 'invited user must register first (demo flow)');
  if (membership(db, orgId, target.id)) throw err(409, 'already a member');
  const m = { orgId, userId: target.id, role };
  db.memberships.push(m);
  return m;
}
export function createProject(db, orgId, userId, { name, description = '' }) {
  requireRole(db, orgId, userId, 'member');
  if (!name) throw err(400, 'name required');
  const org = db.orgs.get(orgId);
  const count = [...db.projects.values()].filter(p => p.orgId === orgId).length;
  if (count >= PLANS[org.plan].projects) throw err(402, 'project limit reached, upgrade plan');
  const project = { id: randomUUID(), orgId, name, description, status: 'active', createdBy: userId, createdAt: new Date().toISOString() };
  db.projects.set(project.id, project);
  return project;
}
export function listProjects(db, orgId, userId, { q = '', page = 1, limit = 10 } = {}) {
  requireRole(db, orgId, userId, 'member');
  let rows = [...db.projects.values()].filter(p => p.orgId === orgId &&
    p.name.toLowerCase().includes(q.toLowerCase()));
  const total = rows.length;
  rows = rows.slice((page - 1) * limit, page * limit);
  return { data: rows, total, page: Number(page), limit: Number(limit) };
}
export function checkoutMock(db, orgId, userId, { plan }) {
  requireRole(db, orgId, userId, 'owner');
  if (!PLANS[plan]) throw err(400, 'invalid plan');
  const org = db.orgs.get(orgId);
  org.plan = plan;
  const invoice = { id: randomUUID(), orgId, plan, amount: PLANS[plan].price, status: 'paid_mock', at: new Date().toISOString() };
  db.invoices.push(invoice);
  return { org, invoice };
}
export function orgStats(db, orgId, userId) {
  requireRole(db, orgId, userId, 'admin');
  return {
    members: db.memberships.filter(m => m.orgId === orgId).length,
    projects: [...db.projects.values()].filter(p => p.orgId === orgId).length,
    revenueMock: db.invoices.filter(i => i.orgId === orgId).reduce((s, i) => s + i.amount, 0),
  };
}
export function seed(db) {
  const { user } = register(db, { name: 'Demo Owner', email: 'demo@tenantflow.dev', password: 'demo12345' });
  const org = createOrg(db, user.id, { name: 'Acme Studio', plan: 'pro' });
  createProject(db, org.id, user.id, { name: 'Website Redesign', description: 'Marketing site revamp' });
  createProject(db, org.id, user.id, { name: 'Mobile App', description: 'Customer app v2' });
  return { demoEmail: 'demo@tenantflow.dev', demoPassword: 'demo12345', orgId: org.id };
}
