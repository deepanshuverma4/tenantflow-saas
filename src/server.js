import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import * as core from './core.js';

const db = core.createDb(); const seeded = core.seed(db);
const json = (res, status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
const body = req => new Promise(r => { let d = ''; req.on('data', c => d += c); req.on('end', () => r(d ? JSON.parse(d) : {})); });

createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'); const p = url.pathname;
    if (p === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(await readFile(new URL('../public/index.html', import.meta.url))); }
    if (p === '/api/health') return json(res, 200, { ok: true, demo: seeded });
    const userId = core.verifyToken((req.headers.authorization || '').replace('Bearer ', ''));
    if (p === '/api/auth/register' && req.method === 'POST') return json(res, 201, core.register(db, await body(req)));
    if (p === '/api/auth/login' && req.method === 'POST') return json(res, 200, core.login(db, await body(req)));
    if (!userId) return json(res, 401, { error: 'login required' });
    let m;
    if (p === '/api/orgs' && req.method === 'POST') return json(res, 201, core.createOrg(db, userId, await body(req)));
    if ((m = p.match(/^\/api\/orgs\/([\w-]+)\/projects$/))) {
      if (req.method === 'POST') return json(res, 201, core.createProject(db, m[1], userId, await body(req)));
      return json(res, 200, core.listProjects(db, m[1], userId, Object.fromEntries(url.searchParams)));
    }
    if ((m = p.match(/^\/api\/orgs\/([\w-]+)\/invite$/)) && req.method === 'POST')
      return json(res, 201, core.invite(db, m[1], userId, await body(req)));
    if ((m = p.match(/^\/api\/orgs\/([\w-]+)\/billing\/checkout$/)) && req.method === 'POST')
      return json(res, 200, core.checkoutMock(db, m[1], userId, await body(req)));
    if ((m = p.match(/^\/api\/orgs\/([\w-]+)\/stats$/)))
      return json(res, 200, core.orgStats(db, m[1], userId));
    json(res, 404, { error: 'not found' });
  } catch (e) { json(res, e.status || 500, { error: e.message }); }
}).listen(process.env.PORT || 4101, () => console.log('TenantFlow http://localhost:' + (process.env.PORT || 4101)));
