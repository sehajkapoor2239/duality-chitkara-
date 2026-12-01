// DAYONE backend — zero-dependency Node 22 (node:sqlite, crypto, http)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dir = path.dirname(fileURLToPath(import.meta.url));
if (fs.existsSync(path.join(__dir, '.env'))) for (const l of fs.readFileSync(path.join(__dir, '.env'), 'utf8').split('\n')) {
  const m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/); if (m && !(m[1] in process.env)) process.env[m[1]] = m[2];
}
const PORT = +process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'dev-secret-' + crypto.createHash('sha256').update(__dir).digest('hex');
const LOCK_MS = (parseFloat(process.env.LOCK_HOURS) || 24) * 3600e3;
const UP = path.join(__dir, 'uploads'); fs.mkdirSync(UP, { recursive: true });
const EMOJI = ['❤️', '✨', '🥹', '😂', '🫶'];

const db = new DatabaseSync(process.env.DB_FILE || path.join(__dir, 'dayone.db'));
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, displayName TEXT NOT NULL, email TEXT UNIQUE NOT NULL COLLATE NOCASE, passwordHash TEXT NOT NULL, createdAt INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS walls(id TEXT PRIMARY KEY, title TEXT NOT NULL, participantOneId TEXT NOT NULL REFERENCES users(id), participantTwoId TEXT REFERENCES users(id), p1Name TEXT NOT NULL, p2Name TEXT NOT NULL, invitationCode TEXT UNIQUE NOT NULL, coverImage TEXT, description TEXT, firstDay TEXT, createdAt INTEGER NOT NULL, lockAt INTEGER NOT NULL, isLocked INTEGER NOT NULL DEFAULT 0, CHECK(participantTwoId IS NULL OR participantTwoId<>participantOneId));
CREATE TABLE IF NOT EXISTS memories(id TEXT PRIMARY KEY, wallId TEXT NOT NULL REFERENCES walls(id) ON DELETE CASCADE, userId TEXT NOT NULL REFERENCES users(id), text TEXT, caption TEXT, imageUrl TEXT, mood TEXT, createdAt INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reactions(id TEXT PRIMARY KEY, memoryId TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE, userId TEXT NOT NULL REFERENCES users(id), emoji TEXT NOT NULL, createdAt INTEGER NOT NULL, UNIQUE(memoryId,userId,emoji));
CREATE INDEX IF NOT EXISTS idx_mem_wall ON memories(wallId,createdAt);`);
const q = (s, ...a) => db.prepare(s).all(...a), one = (s, ...a) => db.prepare(s).get(...a), run = (s, ...a) => db.prepare(s).run(...a);
const uid = () => crypto.randomUUID();

// ---- auth helpers
const b64 = b => Buffer.from(b).toString('base64url');
const sign = p => { const body = b64(JSON.stringify(p)); return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url'); };
const verify = t => { try { const [b, s] = t.split('.'); const e = crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  const p = JSON.parse(Buffer.from(b, 'base64url')); return p.exp > Date.now() ? p : null; } catch { return null; } };
const hash = pw => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(pw, s, 64).toString('hex'); };
const check = (pw, h) => { const [s, k] = h.split(':'); const d = crypto.scryptSync(pw, s, 64); return crypto.timingSafeEqual(d, Buffer.from(k, 'hex')); };
const cookie = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(c => c[0]));
const authUser = req => { const t = cookie(req).token || (req.headers.authorization || '').replace('Bearer ', ''); const p = t && verify(t);
  return p ? one('SELECT id,username,displayName,email,createdAt FROM users WHERE id=?', p.sub) : null; };

class HttpError extends Error { constructor(s, m) { super(m); this.status = s; } }
const bad = (s, m) => { throw new HttpError(s, m); };

// ---- wall logic (server is the source of truth for locking)
const now = () => Date.now();
function wall(id) {
  const w = one('SELECT * FROM walls WHERE id=?', id); if (!w) bad(404, 'Wall not found');
  if (!w.isLocked && now() >= w.lockAt) { run('UPDATE walls SET isLocked=1 WHERE id=?', id); w.isLocked = 1; }
  return w;
}
const isMember = (w, u) => u && (w.participantOneId === u.id || w.participantTwoId === u.id);
const view = w => { const { invitationCode, ...r } = w;
  const u = id => id ? one('SELECT id,displayName,username FROM users WHERE id=?', id) : null;
  return { ...r, isLocked: !!r.isLocked, serverTime: now(), remainingMs: Math.max(0, w.lockAt - now()), participantOne: u(w.participantOneId), participantTwo: u(w.participantTwoId), memoryCount: one('SELECT COUNT(*) c FROM memories WHERE wallId=?', w.id).c }; };
const needMember = (w, u) => { if (!u) bad(401, 'Please log in'); if (!isMember(w, u)) bad(403, 'You are not a participant of this wall'); };
const needOpen = w => { if (w.isLocked) bad(423, 'This memory wall is locked. No more changes can be made.'); };
function memories(wallId) {
  const ms = q('SELECT m.*,u.displayName author FROM memories m JOIN users u ON u.id=m.userId WHERE wallId=? ORDER BY createdAt', wallId);
  const rs = q('SELECT r.memoryId,r.emoji,r.userId FROM reactions r JOIN memories m ON m.id=r.memoryId WHERE m.wallId=?', wallId);
  return ms.map(m => { const mine = rs.filter(r => r.memoryId === m.id), counts = {}; mine.forEach(r => counts[r.emoji] = (counts[r.emoji] || 0) + 1);
    return { ...m, reactions: counts, reactionTotal: mine.length, reactedBy: mine.map(r => r.userId + '|' + r.emoji) }; });
}
function saveImage(data) {
  if (!data) return null;
  const m = /^data:(image\/(png|jpeg|webp|gif));base64,([A-Za-z0-9+/=]+)$/.exec(data); if (!m) bad(400, 'Only PNG, JPEG, WebP or GIF images are allowed');
  const buf = Buffer.from(m[3], 'base64'); if (buf.length > 5 * 1024 * 1024) bad(413, 'Image must be under 5 MB');
  const sig = buf.subarray(0, 4).toString('hex'); // verify magic bytes
  if (!['89504e47', 'ffd8ffe0', 'ffd8ffe1', 'ffd8ffdb', 'ffd8ffe2', '52494646', '47494638'].includes(sig) && !sig.startsWith('ffd8ff')) bad(400, 'File content is not a valid image');
  const f = uid() + '.' + (m[2] === 'jpeg' ? 'jpg' : m[2]); fs.writeFileSync(path.join(UP, f), buf); return '/uploads/' + f;
}
const str = (v, max, name, req = false) => { v = (v ?? '').toString().trim(); if (req && !v) bad(400, name + ' is required'); if (v.length > max) bad(400, `${name} must be at most ${max} characters`); return v; };

// ---- routes
const routes = [];
const route = (m, p, fn) => routes.push([m, new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), fn]);
const setCookie = (res, v, maxAge) => res.setHeader('Set-Cookie', `token=${v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`);

route('POST', '/api/auth/register', ({ body, res }) => {
  const username = str(body.username, 24, 'Username', true), displayName = str(body.displayName, 40, 'Display name', true), email = str(body.email, 120, 'Email', true), pw = body.password || '';
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) bad(400, 'Username: 3–24 letters, numbers or underscores');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) bad(400, 'Enter a valid email');
  if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) bad(400, 'Password needs 8+ characters with a letter and a number');
  if (one('SELECT 1 FROM users WHERE username=?', username)) bad(409, 'That username is taken');
  if (one('SELECT 1 FROM users WHERE email=?', email)) bad(409, 'That email is already registered');
  const id = uid(); run('INSERT INTO users VALUES(?,?,?,?,?,?)', id, username, displayName, email, hash(pw), now());
  setCookie(res, sign({ sub: id, exp: now() + 7 * 864e5 }), 604800);
  return { user: { id, username, displayName, email } };
});
route('POST', '/api/auth/login', ({ body, res }) => {
  const u = one('SELECT * FROM users WHERE username=? OR email=?', body.username || '', body.username || '');
  if (!u || !check(body.password || '', u.passwordHash)) bad(401, 'Invalid username or password');
  setCookie(res, sign({ sub: u.id, exp: now() + 7 * 864e5 }), 604800);
  return { user: { id: u.id, username: u.username, displayName: u.displayName, email: u.email } };
});
route('POST', '/api/auth/logout', ({ res }) => { setCookie(res, '', 0); return { ok: true }; });
route('GET', '/api/auth/me', ({ user }) => { if (!user) bad(401, 'Not logged in'); return { user }; });

route('POST', '/api/walls', ({ user, body }) => {
  if (!user) bad(401, 'Please log in');
  const title = str(body.title, 80, 'Title', true), p1 = str(body.p1Name, 40, 'Participant 1 name', true), p2 = str(body.p2Name, 40, 'Participant 2 name', true),
    desc = str(body.description, 400, 'Description'), firstDay = str(body.firstDay, 20, 'First-day date');
  const id = crypto.randomBytes(6).toString('hex'), code = crypto.randomBytes(12).toString('base64url'), t = now();
  run('INSERT INTO walls(id,title,participantOneId,p1Name,p2Name,invitationCode,coverImage,description,firstDay,createdAt,lockAt) VALUES(?,?,?,?,?,?,?,?,?,?,?)', id, title, user.id, p1, p2, code, saveImage(body.coverImage), desc, firstDay, t, t + LOCK_MS);
  return { wall: view(wall(id)), invitePath: `#/join/${id}/${code}` };
});
route('GET', '/api/walls', ({ user }) => {
  if (!user) bad(401, 'Please log in');
  return { walls: q('SELECT id FROM walls WHERE participantOneId=? OR participantTwoId=? ORDER BY createdAt DESC', user.id, user.id).map(r => view(wall(r.id))) };
});
route('GET', '/api/walls/:id', ({ user, params }) => {
  const w = wall(params.id);
  if (!isMember(w, user) && !(w.isLocked)) bad(user ? 403 : 401, 'This wall is private to its two participants');
  return { wall: view(w), isMember: !!isMember(w, user), memories: memories(w.id) };
});
route('GET', '/api/walls/:id/invite', ({ user, params, req }) => {
  const w = wall(params.id); needMember(w, user); if (w.participantOneId !== user.id) bad(403, 'Only the creator can view the invite');
  return { invitePath: `#/join/${w.id}/${w.invitationCode}`, joined: !!w.participantTwoId };
});
route('POST', '/api/walls/:id/join', ({ user, params, body }) => {
  if (!user) bad(401, 'Please log in to join');
  const w = wall(params.id);
  if (!body.code || body.code !== w.invitationCode) bad(403, 'Invalid invitation code');
  if (w.participantOneId === user.id || w.participantTwoId === user.id) return { wall: view(w), already: true };
  if (w.participantTwoId) bad(409, 'This wall already has two participants');
  needOpen(w);
  const r = run('UPDATE walls SET participantTwoId=? WHERE id=? AND participantTwoId IS NULL', user.id, w.id);
  if (!r.changes) bad(409, 'This wall already has two participants');
  return { wall: view(wall(w.id)) };
});
route('POST', '/api/walls/:id/memories', ({ user, params, body }) => {
  const w = wall(params.id); needMember(w, user); needOpen(w);
  const text = str(body.text, 1000, 'Memory'), caption = str(body.caption, 120, 'Caption'), mood = str(body.mood, 8, 'Mood');
  if (!text && !body.image) bad(400, 'Write a memory or add a photo');
  const id = uid(); run('INSERT INTO memories VALUES(?,?,?,?,?,?,?,?)', id, w.id, user.id, text, caption, saveImage(body.image), mood, now());
  return { memory: memories(w.id).find(m => m.id === id) };
});
route('GET', '/api/walls/:id/memories', ({ user, params, query }) => {
  const w = wall(params.id); if (!isMember(w, user) && !w.isLocked) bad(user ? 403 : 401, 'Private wall');
  const all = memories(w.id); return { memories: all, wall: view(w), since: query.get('since') ? all.filter(m => m.createdAt > +query.get('since')) : undefined };
});
route('DELETE', '/api/memories/:id', ({ user, params }) => {
  const m = one('SELECT * FROM memories WHERE id=?', params.id); if (!m) bad(404, 'Memory not found');
  const w = wall(m.wallId); needMember(w, user); needOpen(w);
  if (m.userId !== user.id) bad(403, 'You can only delete your own memories');
  run('DELETE FROM memories WHERE id=?', m.id); return { ok: true };
});
route('POST', '/api/memories/:id/reactions', ({ user, params, body }) => {
  const m = one('SELECT * FROM memories WHERE id=?', params.id); if (!m) bad(404, 'Memory not found');
  const w = wall(m.wallId); needMember(w, user); needOpen(w);
  if (!EMOJI.includes(body.emoji)) bad(400, 'Unsupported reaction');
  const ex = one('SELECT id FROM reactions WHERE memoryId=? AND userId=? AND emoji=?', m.id, user.id, body.emoji);
  if (ex) run('DELETE FROM reactions WHERE id=?', ex.id); else run('INSERT INTO reactions VALUES(?,?,?,?,?)', uid(), m.id, user.id, body.emoji, now());
  return { memory: memories(w.id).find(x => x.id === m.id), toggled: ex ? 'off' : 'on' };
});
route('GET', '/api/walls/:id/keepsake', ({ user, params }) => {
  const w = wall(params.id);
  if (!w.isLocked) { needMember(w, user); bad(425, 'The keepsake unlocks when the 24 hours end'); }
  const ms = memories(w.id), top = [...ms].sort((a, b) => b.reactionTotal - a.reactionTotal)[0];
  return { wall: view(w), memories: ms, gallery: ms.filter(m => m.imageUrl).map(m => ({ id: m.id, imageUrl: m.imageUrl, caption: m.caption })),
    highlights: ms.filter(m => m.reactionTotal > 0).sort((a, b) => b.reactionTotal - a.reactionTotal).slice(0, 3), topMemoryId: top && top.reactionTotal ? top.id : null,
    message: '24 hours. A thousand little memories. One story worth keeping.' };
});
route('GET', '/api/stats', () => ({ walls: one('SELECT COUNT(*) c FROM walls').c, lockedWalls: one('SELECT COUNT(*) c FROM walls WHERE isLocked=1 OR lockAt<=?', now()).c, memories: one('SELECT COUNT(*) c FROM memories').c, reactions: one('SELECT COUNT(*) c FROM reactions').c, users: one('SELECT COUNT(*) c FROM users').c }));

// ---- server
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp', '.gif': 'image/gif', '.svg': 'image/svg+xml' };
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    if (url.pathname.startsWith('/api/')) {
      const r = routes.find(([m, re]) => m === req.method && re.test(url.pathname)); if (!r) bad(404, 'Not found');
      let raw = ''; for await (const c of req) { raw += c; if (raw.length > 8e6) bad(413, 'Request too large'); }
      let body = {}; if (raw) try { body = JSON.parse(raw); } catch { bad(400, 'Invalid JSON'); }
      const out = r[2]({ req, res, user: authUser(req), body, params: url.pathname.match(r[1]).groups || {}, query: url.searchParams });
      res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); return res.end(JSON.stringify(out));
    }
    const base = url.pathname.startsWith('/uploads/') ? UP : path.join(__dir, 'public');
    const rel = url.pathname.startsWith('/uploads/') ? url.pathname.slice(9) : (url.pathname === '/' ? 'index.html' : url.pathname);
    const f = path.normalize(path.join(base, rel));
    if (!f.startsWith(base) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.statusCode = 404; return res.end('Not found'); }
    res.setHeader('Content-Type', MIME[path.extname(f)] || 'application/octet-stream'); fs.createReadStream(f).pipe(res);
  } catch (e) {
    res.statusCode = e.status || 500; if (!e.status) console.error(e);
    res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ error: e.status ? e.message : 'Server error' }));
  }
});
server.listen(PORT, () => console.log(`DAYONE running → http://localhost:${PORT}  (lock window ${LOCK_MS / 3600e3}h)`));
