const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const multer = require('multer');

const config = require('./config');
const store = require('./store');
const bot = require('./bot');

store.load();
bot.start();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cors({ origin: true, allowedHeaders: ['Authorization', 'Content-Type', 'X-HWID'] }));
app.use(express.json({ limit: '2mb' }));

// ───────────────────────── helpers ─────────────────────────
const DISCORD_API = 'https://discord.com/api/v10';

function avatarUrl(user) {
  if (user.avatar) {
    const ext = user.avatar.startsWith('a_') ? 'gif' : 'png';
    return `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.${ext}?size=256`;
  }
  const idx = Number((BigInt(user.id) >> 22n) % 6n);
  return `https://cdn.discordapp.com/embed/avatars/${idx}.png`;
}

function isSuperOwner(uid) { return config.ownerIds.includes(uid); }
function isOwner(uid, member) {
  return isSuperOwner(uid) || store.db.admins.some((a) => a.id === uid) || !!(member && member.isOwnerRole);
}

function signSession(u, hwid, epoch) {
  return jwt.sign({ typ: 'session', sub: u.id, username: u.username, avatar: u.avatar, hw: hwid, ep: epoch }, config.jwtSecret, { expiresIn: '30d' });
}

const REASONS = {
  not_member: 'You are not a member of the Living Luxury Discord server.',
  missing_role: 'Your Discord account does not have the role required to use this launcher.',
  bot_offline: 'The verification service is temporarily unavailable. Please try again shortly.',
  hwid_mismatch: 'This Discord account is locked to a different PC. Ask an owner to reset your PC lock.',
};

// ───────────────────────── members, PC lock & activity log ─────────────────────────
const HWID_RE = /^LL-[A-F0-9]{5}-[A-F0-9]{5}-[A-F0-9]{5}-[A-F0-9]{5}$/;
function userRecord(u) {
  let r = store.db.users[u.id];
  if (!r) r = store.db.users[u.id] = { id: u.id, firstSeen: store.now(), epoch: 1, hwid: null, lockedAt: null, roles: [], activity: [] };
  if (u.username) Object.assign(r, { username: u.username, handle: u.handle || r.handle, avatar: u.avatar });
  return r;
}
function logActivity(uid, type, text) {
  const r = store.db.users[uid];
  if (!r) return;
  r.activity.unshift({ at: store.now(), type, text: String(text).slice(0, 200) });
  if (r.activity.length > 300) r.activity.length = 300;
  r.lastSeen = store.now();
  store.save();
}
const exemptFromLock = (uid) => isSuperOwner(uid); // full owners can use several PCs

// ───────────────────────── auth ─────────────────────────
const pending = new Map(); // state -> { at, result? }
setInterval(() => {
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [k, v] of pending) if (v.at < cutoff) pending.delete(k);
}, 60 * 1000).unref();

function authPage(title, message, ok) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
<style>body{margin:0;height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 30% 20%,#2a2c30,#0d0e10 70%);font-family:Segoe UI,system-ui,sans-serif;color:#e9e9ea}
.c{max-width:420px;padding:36px 40px;border-radius:18px;background:linear-gradient(180deg,#1e2023,#151618);border:1px solid #2e3034;text-align:center;box-shadow:0 20px 60px #0008}
h1{font-size:20px;margin:0 0 10px}p{color:#a3a5aa;line-height:1.5;margin:0}.d{width:46px;height:46px;border-radius:50%;margin:0 auto 18px;display:grid;place-items:center;font-size:22px;background:${ok ? '#e9e9ea' : '#3a2a2a'};color:${ok ? '#111' : '#ff9b9b'}}</style></head>
<body><div class="c"><div class="d">${ok ? '✓' : '!'}</div><h1>${title}</h1><p>${message}</p></div></body></html>`;
}

app.get('/auth/login', (req, res) => {
  const state = String(req.query.state || '');
  if (!/^[a-f0-9]{64}$/.test(state)) return res.status(400).send(authPage('Invalid request', 'Please start sign-in from the launcher.', false));
  if (pending.size > 5000) return res.status(503).send(authPage('Busy', 'Please try again in a minute.', false));
  pending.set(state, { at: Date.now() });
  if (config.devLoginUserId) return res.redirect(`/auth/dev?state=${state}`);
  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: `${config.publicUrl}/auth/callback`,
    response_type: 'code',
    // identify = username/avatar; connections = connected accounts; guilds.members.read = server roles
    scope: 'identify connections guilds.members.read',
    state,
    // 'none' = Discord skips the "Authorize" screen if this person already approved the launcher once.
    prompt: 'none',
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

// oauthMember: undefined = not available (dev login), null = not in the server, else { roles: [ids], nick }
async function finishLogin(state, discordUser, oauthMember) {
  const user = { id: discordUser.id, username: discordUser.global_name || discordUser.username, handle: discordUser.username, avatar: avatarUrl(discordUser) };
  let member;
  if (oauthMember === undefined) {
    member = await bot.checkMember(user.id, { force: true });
  } else if (!oauthMember) {
    member = { allowed: false, reason: 'not_member' };
  } else if (!oauthMember.roles.includes(config.requiredRoleId)) {
    member = { allowed: false, reason: 'missing_role' };
  } else {
    // Role confirmed from Discord directly. Ask the bot too (for role names) and hand re-checks to it.
    const viaBot = await bot.checkMember(user.id, { force: true });
    member = viaBot.allowed ? viaBot : {
      allowed: true, reason: 'ok', nick: oauthMember.nick || null, roles: [],
      isOwnerRole: !!(config.ownerRoleId && oauthMember.roles.includes(config.ownerRoleId)),
    };
    bot.prime(user.id, member);
  }
  if (!member.allowed) {
    pending.set(state, { at: Date.now(), result: { ok: false, reason: member.reason, message: REASONS[member.reason] } });
    return { ok: false, reason: member.reason };
  }
  // The session token is issued in /auth/claim, once the launcher reports which PC it is on.
  pending.set(state, { at: Date.now(), result: { ok: true, user, roles: member.roles || [] } });
  return { ok: true };
}

app.get('/auth/callback', async (req, res) => {
  const { code, state, error } = req.query;
  const entry = pending.get(String(state || ''));
  if (!entry) return res.status(400).send(authPage('Sign-in expired', 'Please go back to the launcher and try again.', false));
  if (error || !code) {
    pending.set(state, { at: Date.now(), result: { ok: false, reason: 'cancelled', message: 'Discord sign-in was cancelled.' } });
    return res.redirect(`/auth/done?state=${state}`);
  }
  try {
    const tokenRes = await fetch(`${DISCORD_API}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.clientId, client_secret: config.clientSecret,
        grant_type: 'authorization_code', code: String(code),
        redirect_uri: `${config.publicUrl}/auth/callback`,
      }),
    });
    if (!tokenRes.ok) throw new Error('token exchange failed ' + tokenRes.status);
    const tok = await tokenRes.json();
    const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${tok.access_token}` } });
    if (!meRes.ok) throw new Error('user fetch failed');
    const memRes = await fetch(`${DISCORD_API}/users/@me/guilds/${config.guildId}/member`, { headers: { Authorization: `Bearer ${tok.access_token}` } });
    let oauthMember = null;
    if (memRes.ok) oauthMember = await memRes.json();
    else if (memRes.status !== 404) oauthMember = undefined; // rate-limited etc. → fall back to the bot
    await finishLogin(state, await meRes.json(), oauthMember);
  } catch (e) {
    console.error('[auth]', e.message);
    pending.set(state, { at: Date.now(), result: { ok: false, reason: 'error', message: 'Could not complete Discord sign-in. Please try again.' } });
  }
  res.redirect(`/auth/done?state=${state}`);
});

// Local testing only: signs in as DEV_LOGIN_USER_ID without Discord.
app.get('/auth/dev', async (req, res) => {
  if (!config.devLoginUserId) return res.status(404).end();
  const state = String(req.query.state || '');
  if (!pending.has(state)) return res.status(400).end();
  await finishLogin(state, { id: config.devLoginUserId, username: 'devtester', global_name: 'Dev Tester', avatar: null });
  res.redirect(`/auth/done?state=${state}`);
});

app.get('/auth/done', (req, res) => {
  const entry = pending.get(String(req.query.state || ''));
  const r = entry && entry.result;
  if (r && r.ok) return res.send(authPage('You\'re signed in', 'You can close this tab and return to the Living Luxury Launcher.', true));
  res.send(authPage('Access denied', (r && r.message) || 'Sign-in failed.', false));
});

// The launcher claims the result of its own sign-in exactly once.
app.post('/auth/claim', (req, res) => {
  const state = String((req.body && req.body.state) || '');
  const entry = pending.get(state);
  if (!entry || !entry.result) return res.status(404).json({ ok: false, reason: 'pending' });
  pending.delete(state);
  const r = entry.result;
  if (!r.ok) return res.json(r);

  const hwid = String((req.body && req.body.hwid) || '');
  if (!HWID_RE.test(hwid)) return res.json({ ok: false, reason: 'hwid', message: 'Could not identify this PC. Please update the launcher.' });
  const rec = userRecord(r.user);
  rec.roles = r.roles.length ? r.roles : rec.roles;
  if (rec.hwid && rec.hwid !== hwid && !exemptFromLock(r.user.id)) {
    logActivity(r.user.id, 'blocked', `Blocked sign-in from another PC (${hwid})`);
    return res.json({ ok: false, reason: 'hwid_mismatch', message: REASONS.hwid_mismatch });
  }
  logActivity(r.user.id, 'signin', 'Signed in with Discord');
  if (!rec.hwid) {
    rec.hwid = hwid; rec.lockedAt = store.now();
    logActivity(r.user.id, 'lock', `Locked to PC ${hwid}`);
  }
  res.json({ ok: true, user: r.user, token: signSession(r.user, hwid, rec.epoch) });
});

// ───────────────────────── middleware ─────────────────────────
async function authenticate(token, hwid) {
  let payload;
  try { payload = jwt.verify(token, config.jwtSecret); } catch { return { status: 401, error: 'session_expired' }; }
  if (payload.typ !== 'session') return { status: 401, error: 'session_expired' };
  const rec = store.db.users[payload.sub];
  // Token copied to another PC, or PC lock reset by an owner → session no longer valid.
  if (!rec || rec.epoch !== payload.ep) return { status: 401, error: 'session_expired' };
  if (hwid !== payload.hw || (rec.hwid && rec.hwid !== payload.hw && !exemptFromLock(payload.sub))) {
    return { status: 403, error: 'hwid_mismatch', message: REASONS.hwid_mismatch };
  }
  const member = await bot.checkMember(payload.sub);
  if (!member.allowed) return { status: 403, error: member.reason, message: REASONS[member.reason] };
  if (member.roles && member.roles.length) rec.roles = member.roles;
  if (!rec.lastSeen || Date.now() - new Date(rec.lastSeen).getTime() > 60000) { rec.lastSeen = store.now(); store.save(); }
  return { user: { id: payload.sub, username: payload.username, avatar: payload.avatar, hwid: payload.hw }, member, issuedAt: payload.iat, epoch: payload.ep };
}

async function requireAuth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  const r = await authenticate(token, String(req.headers['x-hwid'] || ''));
  if (r.error) return res.status(r.status).json({ error: r.error, message: r.message });
  req.user = r.user;
  req.member = r.member;
  req.session = { issuedAt: r.issuedAt, epoch: r.epoch };
  req.isOwner = isOwner(r.user.id, r.member);
  next();
}
function requireOwner(req, res, next) {
  if (!req.isOwner) return res.status(403).json({ error: 'not_owner' });
  next();
}

// ───────────────────────── live updates (SSE) ─────────────────────────
const streams = new Set();
function broadcast(type) {
  for (const s of streams) s.write(`event: ${type}\ndata: ${Date.now()}\n\n`);
}
app.get('/api/events', async (req, res) => {
  const r = await authenticate(String(req.query.token || ''), String(req.query.hwid || ''));
  if (r.error) return res.status(r.status).end();
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.flushHeaders();
  res.write('event: hello\ndata: 1\n\n');
  streams.add(res);
  const ping = setInterval(() => res.write(': ping\n\n'), 25000);
  req.on('close', () => { clearInterval(ping); streams.delete(res); });
});

// ───────────────────────── member API ─────────────────────────
function publicFiles() {
  const out = {};
  for (const f of store.db.files) out[f.id] = { name: f.originalName, size: f.size };
  return out;
}

app.get('/api/bootstrap', requireAuth, (req, res) => {
  const d = store.db;
  res.json({
    me: { ...req.user, isOwner: req.isOwner, isSuperOwner: isSuperOwner(req.user.id), nick: req.member.nick || null, roles: req.member.roles || [] },
    settings: d.settings,
    announcements: d.announcements,
    cards: d.cards.filter((c) => c.visible !== false || req.isOwner),
    categories: d.categories,
    tutorials: d.tutorials,
    downloads: d.downloads,
    updates: d.updates,
    files: publicFiles(),
    prefs: d.prefs[req.user.id] || null,
    server: { guildCheck: bot.isReady() },
    // Sliding sign-in: hand out a fresh 30-day session (at most twice a day) so members who use
    // the launcher never get sent back to the Discord sign-in screen.
    token: Date.now() / 1000 - (req.session.issuedAt || 0) > 12 * 3600
      ? signSession({ id: req.user.id, username: req.user.username, avatar: req.user.avatar }, req.user.hwid, req.session.epoch)
      : undefined,
  });
});

app.put('/api/me/prefs', requireAuth, (req, res) => {
  const p = req.body || {};
  const json = JSON.stringify(p);
  if (json.length > 8000) return res.status(413).json({ error: 'too_large' });
  store.db.prefs[req.user.id] = p;
  store.save();
  res.json({ ok: true });
});

app.post('/api/me/reverify', requireAuth, async (req, res) => {
  const m = await bot.checkMember(req.user.id, { force: true });
  res.json({ allowed: m.allowed, reason: m.reason });
});

// Activity reported by the launcher (shown to owners in Members).
const lastActivity = new Map();
app.post('/api/activity', requireAuth, (req, res) => {
  const { type, ref, name } = req.body || {};
  let text = null;
  if (type === 'launch') text = 'Opened the launcher';
  if (type === 'tutorial') { const t = store.db.tutorials.find((x) => x.id === ref); if (t) text = `Opened tutorial “${t.title}”`; }
  if (type === 'recorder') text = `Tutorials blocked: ${String(name || 'recording software').slice(0, 80)} was open`;
  if (!text) return res.status(400).json({ error: 'bad_type' });
  const key = `${req.user.id}|${text}`;
  if (Date.now() - (lastActivity.get(key) || 0) > 60000) { lastActivity.set(key, Date.now()); logActivity(req.user.id, type, text); }
  res.json({ ok: true });
});

// Short-lived signed link so the launcher can download a protected file.
app.post('/api/files/:id/link', requireAuth, (req, res) => {
  const f = store.db.files.find((x) => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'not_found' });
  const t = jwt.sign({ typ: 'dl', fid: f.id, sub: req.user.id }, config.jwtSecret, { expiresIn: '10m' });
  logActivity(req.user.id, 'download', `Downloaded “${f.originalName}”`);
  res.json({ url: `${config.publicUrl}/dl/${f.id}?t=${t}`, name: f.originalName, size: f.size });
});

// Video streaming for tutorials (played inside the launcher, never saved to disk).
app.post('/api/files/:id/stream', requireAuth, (req, res) => {
  const f = store.db.files.find((x) => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'not_found' });
  const t = jwt.sign({ typ: 'st', fid: f.id, sub: req.user.id }, config.jwtSecret, { expiresIn: '6h' });
  res.json({ url: `${config.publicUrl}/stream/${f.id}?t=${t}` });
});
app.get('/stream/:id', (req, res) => {
  let p;
  try { p = jwt.verify(String(req.query.t || ''), config.jwtSecret); } catch { return res.status(401).end(); }
  if (p.typ !== 'st' || p.fid !== req.params.id) return res.status(401).end();
  const f = store.db.files.find((x) => x.id === req.params.id);
  if (!f) return res.status(404).end();
  res.sendFile(path.join(config.uploadsDir, f.storedName), { headers: { 'Content-Type': f.mime || 'video/mp4', 'Content-Disposition': 'inline', 'Cache-Control': 'no-store' } });
});

app.get('/dl/:id', (req, res) => {
  let p;
  try { p = jwt.verify(String(req.query.t || ''), config.jwtSecret); } catch { return res.status(401).send('Link expired'); }
  if (p.typ !== 'dl' || p.fid !== req.params.id) return res.status(401).send('Invalid link');
  const f = store.db.files.find((x) => x.id === req.params.id);
  if (!f) return res.status(404).send('Not found');
  res.download(path.join(config.uploadsDir, f.storedName), f.originalName);
});

// Public images used in announcements / tutorials (random unguessable names).
app.use('/media', express.static(config.mediaDir, { maxAge: '7d', fallthrough: false }));

// ───────────────────────── owner API ─────────────────────────
const URL_RE = /^(https?:\/\/|\/media\/)/i;
const str = (max = 300) => (v) => String(v ?? '').trim().slice(0, max);
const text = str(50000);
const url = (v) => { v = String(v ?? '').trim(); return !v || URL_RE.test(v) ? v.slice(0, 2000) : ''; };
const bool = (v) => v === true || v === 'true';
const oneOf = (list) => (v) => (list.includes(v) ? v : list[0]);
const idRef = (v) => String(v ?? '').replace(/[^a-f0-9]/g, '').slice(0, 32);
const ids = (v) => (Array.isArray(v) ? v.map(idRef).filter(Boolean).slice(0, 50) : []);

const SCHEMAS = {
  announcements: { title: str(), body: text, image: url, tag: str(40) },
  cards: { title: str(80), description: str(240), icon: str(30), target: oneOf(['tutorials', 'downloads', 'updates', 'profile', 'settings', 'home', 'link']), url, visible: bool },
  categories: { name: str(60), type: oneOf(['tutorial', 'download']) },
  tutorials: { title: str(), description: str(500), categoryId: idRef, videoFileId: idRef, videoUrl: url, thumbnail: url, content: text, attachments: ids },
  downloads: { title: str(), description: str(1000), categoryId: idRef, version: str(40), fileId: idRef, externalUrl: url, image: url },
  updates: { title: str(), version: str(40), body: text },
};

function clean(col, body, partial) {
  const schema = SCHEMAS[col];
  const out = {};
  for (const [k, fn] of Object.entries(schema)) {
    if (partial && !(k in body)) continue;
    out[k] = fn(body[k]);
  }
  return out;
}

const admin = express.Router();
admin.use(requireAuth, requireOwner);

admin.put('/settings', (req, res) => {
  const b = req.body || {};
  const s = store.db.settings;
  const fields = {
    brandName: str(60), welcomeTitle: str(120), welcomeSubtitle: str(300), featuredAnnouncementId: idRef, cardsTitle: str(60),
    discordUrl: url, youtubeUrl: url, credits: str(120), recorderBlocklist: str(4000),
  };
  for (const [k, fn] of Object.entries(fields)) if (k in b) s[k] = fn(b[k]);
  store.save(); broadcast('content');
  res.json(s);
});

admin.post('/:col/reorder', (req, res) => {
  const col = req.params.col;
  if (!SCHEMAS[col]) return res.status(404).end();
  const order = ids(req.body && req.body.ids);
  const list = store.db[col];
  list.sort((a, b) => {
    const ia = order.indexOf(a.id), ib = order.indexOf(b.id);
    return (ia < 0 ? 1e9 : ia) - (ib < 0 ? 1e9 : ib);
  });
  store.save(); broadcast('content');
  res.json({ ok: true });
});

admin.post('/:col', (req, res) => {
  const col = req.params.col;
  if (!SCHEMAS[col]) return res.status(404).end();
  const item = { id: store.id(), ...clean(col, req.body || {}, false), createdAt: store.now(), updatedAt: store.now() };
  if (!item.title && !item.name) return res.status(400).json({ error: 'A title is required.' });
  // newest content first for feeds, appended for structural lists
  if (['announcements', 'updates', 'tutorials', 'downloads'].includes(col)) store.db[col].unshift(item); else store.db[col].push(item);
  store.save(); broadcast('content');
  res.json(item);
});

admin.put('/:col/:id', (req, res) => {
  const col = req.params.col;
  if (!SCHEMAS[col]) return res.status(404).end();
  const item = store.db[col].find((x) => x.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'not_found' });
  Object.assign(item, clean(col, req.body || {}, true), { updatedAt: store.now() });
  store.save(); broadcast('content');
  res.json(item);
});

admin.delete('/:col/:id', (req, res) => {
  const col = req.params.col;
  if (!SCHEMAS[col]) return res.status(404).end();
  const before = store.db[col].length;
  store.db[col] = store.db[col].filter((x) => x.id !== req.params.id);
  if (store.db[col].length === before) return res.status(404).json({ error: 'not_found' });
  if (col === 'categories') {
    for (const t of [...store.db.tutorials, ...store.db.downloads]) if (t.categoryId === req.params.id) t.categoryId = '';
  }
  store.save(); broadcast('content');
  res.json({ ok: true });
});

const adminRoot = express.Router();
adminRoot.use(requireAuth, requireOwner);

// File uploads: kind=file → protected download, kind=media → public image
const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, req.query.kind === 'media' ? config.mediaDir : config.uploadsDir),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 10);
      cb(null, crypto.randomBytes(16).toString('hex') + ext);
    },
  }),
  limits: { fileSize: config.maxUploadBytes },
});

adminRoot.post('/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file received.' });
  if (req.query.kind === 'media') {
    if (!/^image\//.test(req.file.mimetype)) { fs.unlink(req.file.path, () => {}); return res.status(400).json({ error: 'Images only.' }); }
    return res.json({ url: `/media/${req.file.filename}` });
  }
  const rec = {
    id: store.id(), originalName: Buffer.from(req.file.originalname, 'latin1').toString('utf8').slice(0, 200),
    storedName: req.file.filename, size: req.file.size, mime: req.file.mimetype, uploadedAt: store.now(),
  };
  store.db.files.unshift(rec);
  store.save(); broadcast('content');
  res.json(rec);
});

adminRoot.get('/files', (req, res) => res.json(store.db.files));
adminRoot.delete('/files/:id', (req, res) => {
  const f = store.db.files.find((x) => x.id === req.params.id);
  if (!f) return res.status(404).end();
  store.db.files = store.db.files.filter((x) => x.id !== f.id);
  for (const d of store.db.downloads) if (d.fileId === f.id) d.fileId = '';
  for (const t of store.db.tutorials) t.attachments = (t.attachments || []).filter((a) => a !== f.id);
  fs.unlink(path.join(config.uploadsDir, f.storedName), () => {});
  store.save(); broadcast('content');
  res.json({ ok: true });
});

// Members: who uses the launcher, their locked PC and activity
adminRoot.get('/members', (req, res) => {
  const list = Object.values(store.db.users)
    .map((u) => ({ ...u, activity: u.activity.slice(0, 60), downloads: u.activity.filter((a) => a.type === 'download').length, isFullOwner: isSuperOwner(u.id) }))
    .sort((a, b) => String(b.lastSeen || '').localeCompare(String(a.lastSeen || '')));
  res.json(list);
});
adminRoot.post('/members/:id/reset-hwid', (req, res) => {
  const u = store.db.users[req.params.id];
  if (!u) return res.status(404).json({ error: 'not_found' });
  const old = u.hwid;
  u.hwid = null; u.lockedAt = null; u.epoch = (u.epoch || 1) + 1; // also signs them out everywhere
  logActivity(u.id, 'reset', `PC lock reset by ${req.user.username}${old ? ` (was ${old})` : ''}`);
  res.json({ ok: true });
});

// Who can open the Owner Panel (only full owners from OWNER_IDS can change this)
adminRoot.get('/admins', (req, res) => res.json({ owners: config.ownerIds, admins: store.db.admins, ownerRoleId: config.ownerRoleId }));
adminRoot.post('/admins', async (req, res) => {
  if (!isSuperOwner(req.user.id)) return res.status(403).json({ error: 'Only full owners can grant access.' });
  const uid = String((req.body && req.body.id) || '').replace(/\D/g, '');
  if (!uid) return res.status(400).json({ error: 'Enter a Discord user ID.' });
  if (store.db.admins.some((a) => a.id === uid)) return res.status(409).json({ error: 'Already authorized.' });
  const info = (await bot.lookupUser(uid)) || { id: uid, username: 'Unknown user', avatar: '' };
  store.db.admins.push({ ...info, addedAt: store.now() });
  store.save();
  res.json(store.db.admins);
});
adminRoot.delete('/admins/:id', (req, res) => {
  if (!isSuperOwner(req.user.id)) return res.status(403).json({ error: 'Only full owners can remove access.' });
  store.db.admins = store.db.admins.filter((a) => a.id !== req.params.id);
  store.save();
  res.json(store.db.admins);
});

app.use('/api/admin', adminRoot);
app.use('/api/admin', admin);

// ───────────────────────── launcher updates & installer link ─────────────────────────
// Put the files from launcher/dist (latest.yml, *.exe, *.blockmap) into server/updates.
app.use('/updates', express.static(config.updatesDir, { maxAge: 0 }));
app.get('/download', (req, res) => {
  try {
    const yml = fs.readFileSync(path.join(config.updatesDir, 'latest.yml'), 'utf8');
    const m = yml.match(/^path:\s*(.+)$/m);
    if (!m) throw new Error();
    res.redirect(`/updates/${encodeURIComponent(m[1].trim().replace(/^['"]|['"]$/g, ''))}`);
  } catch {
    res.status(404).send(authPage('No release yet', 'The installer has not been published yet.', false));
  }
});

app.get('/health', (req, res) => res.json({ ok: true, bot: bot.isReady() }));

app.use((err, req, res, next) => {
  if (err && err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File is too large.' });
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

app.listen(config.port, () => {
  console.log(`Luxury Launcher server running on ${config.publicUrl} (port ${config.port})`);
  if (config.devLoginUserId) console.warn('⚠  DEV LOGIN ENABLED – Discord checks are skipped for the dev user. Never use this in production.');
});
