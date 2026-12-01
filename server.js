'use strict';
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const PORT = process.env.PORT || 10000;
const PASSCODE = String(process.env.EDIT_PASSCODE || '');
// Per-person codes: USER_CODES='{"1000":"Anmol","1001":"Prashant"}' — each can edit only tasks they own.
let USER_CODES = {};
try { USER_CODES = JSON.parse(process.env.USER_CODES || '{}') || {}; } catch (e) { console.warn('USER_CODES is not valid JSON'); }
const norm = n => String(n || '').trim().toLowerCase();
if (!process.env.DATABASE_URL) console.warn('DATABASE_URL is not set');
if (!PASSCODE) console.warn('EDIT_PASSCODE is not set — editing is disabled');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false },
  max: 5,
});

async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY, data JSONB NOT NULL, updated_at BIGINT NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS config (
    key TEXT PRIMARY KEY, value JSONB NOT NULL, updated_at BIGINT NOT NULL)`);
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'no-referrer');
  next();
});

// ---- passcode check with simple brute-force throttling ----
const fails = new Map(); // ip -> {n, until}
function ipOf(req) { return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
function same(x, y) {
  const a = crypto.createHash('sha256').update(String(x || '')).digest();
  const b = crypto.createHash('sha256').update(String(y || '')).digest();
  return crypto.timingSafeEqual(a, b);
}
function whoIs(given) {
  if (!given) return null;
  let who = null;
  if (PASSCODE && same(given, PASSCODE)) who = { admin: true, name: '' };
  for (const [code, name] of Object.entries(USER_CODES)) if (same(given, code) && !who) who = { admin: false, name: String(name) };
  return who;
}
const mayEdit = (who, owner) => who.admin || norm(owner) === norm(who.name);
function requireEdit(req, res, next) {
  const ip = ipOf(req), f = fails.get(ip);
  if (f && f.until > Date.now()) return res.status(429).json({ error: 'Too many wrong attempts. Try again in a few minutes.' });
  const who = whoIs(req.get('x-passcode'));
  if (!who) {
    const n = (f && f.until > Date.now() - 15 * 60e3 ? f.n : 0) + 1;
    fails.set(ip, { n, until: n >= 8 ? Date.now() + 10 * 60e3 : 0 });
    return res.status(401).json({ error: 'Wrong passcode.' });
  }
  fails.delete(ip);
  req.who = who;
  next();
}

// ---- validation ----
const STATUSES = ['Not started', 'In progress', 'Blocked', 'Done'];
const str = (v, max) => String(v ?? '').trim().slice(0, max);
function cleanTask(b, prev) {
  const now = Date.now();
  const title = str(b.title, 140);
  if (!title) return null;
  const status = STATUSES.includes(b.status) ? b.status : 'Not started';
  const due = /^\d{4}-\d{2}-\d{2}$/.test(b.due || '') ? b.due : '';
  const updates = (Array.isArray(b.updates) ? b.updates : []).slice(-40).map(u => {
    const text = str(u && u.text, 300);
    if (!text) return null;
    let at = Number(u.at); if (!Number.isFinite(at) || at < 1.5e12 || at > now + 6e4) at = now;
    const done = !!(u && u.done);
    let doneAt = Number(u.doneAt); if (!done) doneAt = null; else if (!Number.isFinite(doneAt) || doneAt < 1.5e12 || doneAt > now + 6e4) doneAt = now;
    const due = /^\d{4}-\d{2}-\d{2}$/.test((u && u.due) || '') ? u.due : '';
    return { text, at, done, doneAt, due };
  }).filter(Boolean);
  const note = updates.length ? '' : str(b.note, 600);
  const links = (Array.isArray(b.links) ? b.links : []).slice(0, 6)
    .map(l => ({ url: str(l && l.url, 600), label: str(l && l.label, 60) }))
    .filter(l => /^https:\/\/\S+$/i.test(l.url));
  return {
    title, owner: str(b.owner, 40), status, due,
    priority: b.priority === 'High' ? 'High' : 'Normal',
    note, links, updates,
    noteAt: !prev || note !== (prev.note || '') ? now : (prev.noteAt || prev.updatedAt || now),
    doneAt: status === 'Done' ? (prev && prev.status === 'Done' ? prev.doneAt || now : now) : null,
    createdAt: prev ? prev.createdAt || now : now,
    updatedAt: now,
  };
}

// ---- API ----
app.get('/healthz', (req, res) => res.send('ok'));

app.get('/api/state', async (req, res) => {
  try {
    const [t, c] = await Promise.all([
      pool.query('SELECT id, data FROM tasks'),
      pool.query("SELECT value FROM config WHERE key='team'"),
    ]);
    res.set('Cache-Control', 'no-store');
    res.json({
      team: c.rows[0] ? c.rows[0].value.members || [] : [],
      tasks: t.rows.map(r => ({ ...r.data, id: r.id })),
      editable: !!PASSCODE || Object.keys(USER_CODES).length > 0,
    });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not load.' }); }
});

app.post('/api/unlock', requireEdit, (req, res) => res.json({ ok: true, admin: req.who.admin, name: req.who.name }));

app.post('/api/tasks', requireEdit, async (req, res) => {
  const data = cleanTask(req.body || {}, null);
  if (!data) return res.status(400).json({ error: 'Give the task a name.' });
  if (!req.who.admin) data.owner = req.who.name;
  const id = crypto.randomBytes(9).toString('base64url');
  try {
    const n = await pool.query('SELECT count(*)::int AS n FROM tasks');
    if (n.rows[0].n >= 2000) return res.status(400).json({ error: 'The board is full. Delete old tasks first.' });
    await pool.query('INSERT INTO tasks (id, data, updated_at) VALUES ($1, $2, $3)', [id, data, data.updatedAt]);
    res.json({ id });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not save.' }); }
});

app.put('/api/tasks/:id', requireEdit, async (req, res) => {
  try {
    const cur = await pool.query('SELECT data FROM tasks WHERE id=$1', [req.params.id]);
    if (!cur.rows[0]) return res.status(404).json({ error: 'That task no longer exists.' });
    if (!mayEdit(req.who, cur.rows[0].data.owner)) return res.status(403).json({ error: 'You can only edit your own tasks.' });
    const data = cleanTask(req.body || {}, cur.rows[0].data);
    if (!data) return res.status(400).json({ error: 'Give the task a name.' });
    if (!req.who.admin) data.owner = cur.rows[0].data.owner;
    await pool.query('UPDATE tasks SET data=$2, updated_at=$3 WHERE id=$1', [req.params.id, data, data.updatedAt]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not save.' }); }
});

app.delete('/api/tasks/:id', requireEdit, async (req, res) => {
  try {
    const cur = await pool.query('SELECT data FROM tasks WHERE id=$1', [req.params.id]);
    if (cur.rows[0] && !mayEdit(req.who, cur.rows[0].data.owner)) return res.status(403).json({ error: 'You can only delete your own tasks.' });
    await pool.query('DELETE FROM tasks WHERE id=$1', [req.params.id]); res.json({ ok: true });
  }
  catch (e) { console.error(e); res.status(500).json({ error: 'Could not delete.' }); }
});

app.put('/api/team', requireEdit, async (req, res) => {
  if (!req.who.admin) return res.status(403).json({ error: 'Only the admin code can change team names.' });
  const names = (Array.isArray(req.body && req.body.members) ? req.body.members : [])
    .map(n => str(n, 40)).filter(Boolean).slice(0, 4);
  if (!names.length) return res.status(400).json({ error: 'Add at least one name.' });
  if (new Set(names).size !== names.length) return res.status(400).json({ error: 'Each name must be different.' });
  try {
    await pool.query(`INSERT INTO config (key, value, updated_at) VALUES ('team', $1, $2)
      ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at`, [{ members: names }, Date.now()]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not save the team.' }); }
});

app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0 }));

init()
  .then(() => app.listen(PORT, () => console.log('Live Tracks on port ' + PORT)))
  .catch(e => { console.error('Database setup failed', e); process.exit(1); });
