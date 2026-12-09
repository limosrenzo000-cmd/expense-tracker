const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'),
  cookieParser = require('cookie-parser'), path = require('path'), crypto = require('crypto');

const SECRET = process.env.JWT_SECRET;
if (!SECRET) { console.error('Missing JWT_SECRET environment variable'); process.exit(1); }
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const BASE = (process.env.BASE_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const CATEGORIES = ['Food', 'Transport', 'Bills', 'Shopping', 'Other'];
const url = process.env.DATABASE_URL || '';
const pool = new Pool({
  connectionString: url,
  ssl: url && !/localhost|127\.0\.0\.1/.test(url) ? { rejectUnauthorized: false } : false
});
const q = (sql, p) => pool.query(sql, p);
const log = (uid, action, detail) =>
  q('insert into activity(user_id,action,detail) values($1,$2,$3)', [uid, action, detail || null]).catch(console.error);
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const rnd = n => Array.from(crypto.randomBytes(n), b => ALPHA[b % ALPHA.length]).join('');
const hits = new Map();
function limited(key, max = 10, ms = 9e5) {
  const n = Date.now(), a = (hits.get(key) || []).filter(t => n - t < ms);
  a.push(n); hits.set(key, a); return a.length > max;
}
const TOO_MANY = { error: 'Too many attempts. Try again in 15 minutes.' };

// Email through Brevo's web API (Render's free plan blocks normal SMTP ports)
async function sendMail(to, subject, text) {
  const key = process.env.BREVO_API_KEY, from = process.env.MAIL_FROM;
  if (!key) return { ok: false, error: 'BREVO_API_KEY is missing in the Render Environment settings.' };
  if (!from) return { ok: false, error: 'MAIL_FROM is missing in the Render Environment settings.' };
  try {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': key.trim(), 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ sender: { name: process.env.MAIL_FROM_NAME || 'Expense Tracker', email: from.trim() }, to: [{ email: to }], subject, textContent: text })
    });
    const body = await r.text();
    if (!r.ok) {
      console.error('Email failed', r.status, body);
      let m = body; try { m = JSON.parse(body).message || body; } catch (e) {}
      return { ok: false, error: `Brevo said (${r.status}): ${m}` };
    }
    return { ok: true };
  } catch (e) {
    console.error('Email error', e);
    return { ok: false, error: 'Could not reach Brevo: ' + e.message };
  }
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

const PAGES = ['index.html', 'app.html', 'admin.html', 'app.css', 'pwa.js', 'sw.js', 'manifest.webmanifest',
  'admin.webmanifest', 'icon-192.png', 'icon-512.png'];
app.get(['/', '/:file'], (req, res, next) => {
  const f = req.params.file || 'index.html';
  if (!PAGES.includes(f)) return next();
  res.sendFile(path.join(__dirname, f), err => { if (err && !res.headersSent) next(); });
});

// Website users and the admin use two separate logins (separate cookies)
function setCookie(res, u, name, days) {
  const t = jwt.sign({ id: u.id, name: u.name, role: u.role }, SECRET, { expiresIn: days + 'd' });
  res.cookie(name, t, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: days * 864e5 });
}
function auth(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.token, SECRET);
    if (req.user.role === 'admin') throw new Error('admin');
    q("update users set last_seen=now() where id=$1 and (last_seen is null or last_seen < now() - interval '1 minute')", [req.user.id]).catch(() => {});
    next();
  } catch (e) { res.status(401).json({ error: 'Please log in' }); }
}
function admin(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.admin_token, SECRET);
    if (req.user.role !== 'admin') throw new Error('no');
    next();
  } catch (e) { res.status(401).json({ error: 'Admin login required' }); }
}

// ---------- website users ----------
app.post('/api/signup', wrap(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  const email = String(req.body.email || '').trim().toLowerCase().slice(0, 120);
  const pw = String(req.body.password || '');
  if (!name || !/^\S+@\S+\.\S+$/.test(email) || pw.length < 8)
    return res.status(400).json({ error: 'Enter your name, a valid email and a password of at least 8 characters.' });
  try {
    const r = await q("insert into users(name,email,password_hash,role,last_login) values($1,$2,$3,'user',now()) returning id,name,role",
      [name, email, await bcrypt.hash(pw, 10)]);
    setCookie(res, r.rows[0], 'token', 7); log(r.rows[0].id, 'signup'); res.json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'That email is already registered.' });
    throw e;
  }
}));

app.post('/api/login', wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (limited('l:' + req.ip + email)) return res.status(429).json(TOO_MANY);
  const u = (await q('select * from users where email=$1', [email])).rows[0];
  if (!u || u.role === 'admin' || !(await bcrypt.compare(String(req.body.password || ''), u.password_hash)))
    return res.status(401).json({ error: 'Wrong email or password.' });
  await q('update users set last_login=now() where id=$1', [u.id]);
  setCookie(res, u, 'token', 7); log(u.id, 'login'); res.json({ id: u.id, name: u.name, role: u.role });
}));

app.post('/api/logout', (req, res) => {
  try { log(jwt.verify(req.cookies.token, SECRET).id, 'logout'); } catch (e) {}
  res.clearCookie('token'); res.json({ ok: true });
});
app.get('/api/me', auth, (req, res) => res.json({ id: req.user.id, name: req.user.name, role: req.user.role }));

app.post('/api/me/password', auth, wrap(async (req, res) => {
  const np = String(req.body.newPassword || '');
  if (np.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters.' });
  const u = (await q('select password_hash from users where id=$1', [req.user.id])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.password_hash)))
    return res.status(401).json({ error: 'Current password is wrong.' });
  await q('update users set password_hash=$1 where id=$2', [await bcrypt.hash(np, 10), req.user.id]);
  log(req.user.id, 'change_password'); res.json({ ok: true });
}));

app.get('/api/expenses', auth, wrap(async (req, res) => {
  const r = await q('select id,amount::float as amount,category,note,created_at from expenses where user_id=$1 order by id desc limit 500', [req.user.id]);
  res.json(r.rows);
}));
app.post('/api/expenses', auth, wrap(async (req, res) => {
  const amount = Number(req.body.amount), category = req.body.category;
  const note = String(req.body.note || '').trim().slice(0, 60);
  if (!(amount > 0) || amount > 1e9 || !CATEGORIES.includes(category))
    return res.status(400).json({ error: 'Enter a valid amount and category.' });
  const r = await q('insert into expenses(user_id,amount,category,note) values($1,$2,$3,$4) returning id,amount::float as amount,category,note,created_at',
    [req.user.id, amount, category, note]);
  log(req.user.id, 'add_expense', `${category} ${amount}${note ? ' - ' + note : ''}`);
  res.json(r.rows[0]);
}));
app.delete('/api/expenses/:id', auth, wrap(async (req, res) => {
  const r = await q('delete from expenses where id=$1 and user_id=$2 returning category,amount::float as amount', [req.params.id, req.user.id]);
  if (r.rowCount) log(req.user.id, 'delete_expense', `${r.rows[0].category} ${r.rows[0].amount}`);
  res.json({ ok: true });
}));

app.post('/api/visit', wrap(async (req, res) => {
  const id = String(req.body.id || '');
  if (/^[a-z0-9]{8,40}$/.test(id)) await q('insert into visits(visitor,day) values($1,current_date) on conflict do nothing', [id]);
  res.json({ ok: true });
}));

// ---------- forgot password (by email) ----------
const forgot = role => wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (limited('f:' + req.ip, 10)) return res.status(429).json(TOO_MANY);
  const u = (await q('select id,name from users where email=$1 and role=$2', [email, role])).rows[0];
  if (!u) log(null, 'forgot_unknown_email', email.slice(0, 120));
  else if (role === 'user') {
    log(u.id, 'forgot_password', 'Asked for a reset link');
    if (ADMIN_EMAIL) sendMail(ADMIN_EMAIL, 'A user asked to reset their password',
      `${u.name} (${email}) asked to reset their password on ${new Date().toUTCString()}.\n\nYou can also see it in the admin panel under Recent activity.`).catch(console.error);
  }
  if (u && BASE) {
    const token = crypto.randomBytes(32).toString('hex');
    await q('delete from resets where user_id=$1', [u.id]);
    await q("insert into resets(token_hash,user_id,expires_at) values($1,$2,now() + interval '30 minutes')", [sha(token), u.id]);
    const page = role === 'admin' ? '/admin.html' : '/app.html';
    sendMail(email, 'Reset your password',
      `Hi ${u.name},\n\nUse this link to choose a new password. It works for 30 minutes:\n${BASE}${page}?reset=${token}\n\nIf you did not ask for this, you can ignore this email.`)
      .then(r => { if (!r.ok) console.error('Reset email not sent:', r.error); }).catch(console.error);
  } else if (u) console.error('Cannot send reset email: BASE_URL is missing');
  res.json({ ok: true });
});
app.post('/api/forgot', forgot('user'));
app.post('/api/admin/forgot', forgot('admin'));

app.post('/api/reset', wrap(async (req, res) => {
  if (limited('r:' + req.ip)) return res.status(429).json(TOO_MANY);
  const pw = String(req.body.password || ''), token = String(req.body.token || '');
  if (pw.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters.' });
  const r = await q('select user_id from resets where token_hash=$1 and expires_at>now()', [sha(token)]);
  if (!r.rowCount) return res.status(400).json({ error: 'This reset link is not valid or has expired. Please ask for a new one.' });
  const uid = r.rows[0].user_id;
  await q('update users set password_hash=$1 where id=$2', [await bcrypt.hash(pw, 10), uid]);
  await q('delete from resets where user_id=$1', [uid]);
  log(uid, 'password_reset'); res.json({ ok: true });
}));

// ---------- admin panel (separate login) ----------
app.post('/api/admin/login', wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (limited('al:' + req.ip + email)) return res.status(429).json(TOO_MANY);
  const u = (await q("select * from users where email=$1 and role='admin'", [email])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.password_hash)))
    return res.status(401).json({ error: 'Wrong email or password.' });
  await q('update users set last_login=now() where id=$1', [u.id]);
  setCookie(res, u, 'admin_token', 1); log(u.id, 'admin_login'); res.json({ id: u.id, name: u.name, role: u.role });
}));
app.post('/api/admin/logout', (req, res) => { res.clearCookie('admin_token'); res.json({ ok: true }); });
app.get('/api/admin/me', admin, (req, res) => res.json({ id: req.user.id, name: req.user.name, role: req.user.role }));

app.post('/api/admin/test-email', admin, wrap(async (req, res) => {
  const u = (await q('select email from users where id=$1', [req.user.id])).rows[0];
  if (!BASE) return res.json({ ok: false, to: u.email, error: 'The site address is unknown. Add a variable named BASE_URL with your full site address, like https://your-site.onrender.com' });
  const r = await sendMail(u.email, 'Test email from Expense Tracker', 'This is a test. Your email setup works.');
  res.json({ ...r, to: u.email });
}));

app.get('/api/admin/stats', admin, wrap(async (req, res) => {
  const r = await q(`select
    (select count(*) from users)::int as users,
    (select count(*) from users where created_at >= current_date)::int as new_today,
    (select count(*) from users where last_seen > now() - interval '5 minutes')::int as online_now,
    (select count(*) from users where last_seen > now() - interval '24 hours')::int as active_24h,
    (select count(*) from users where last_seen > now() - interval '7 days')::int as active_7d,
    (select count(*) from visits where day = current_date)::int as visitors_today,
    (select count(distinct visitor) from visits)::int as visitors_total,
    (select count(*) from activity where action='login' and created_at >= current_date)::int as logins_today,
    (select count(*) from activity where action='forgot_password' and created_at >= current_date)::int as resets_today,
    (select count(*) from expenses)::int as purchases,
    (select coalesce(sum(amount),0) from expenses)::float as total`);
  res.json(r.rows[0]);
}));
app.get('/api/admin/users', admin, wrap(async (req, res) => {
  const r = await q(`select u.id,u.name,u.email,u.role,u.created_at,u.last_login,u.last_seen,
    count(e.id)::int as purchases, coalesce(sum(e.amount),0)::float as total
    from users u left join expenses e on e.user_id=u.id group by u.id order by u.created_at desc`);
  res.json(r.rows);
}));
app.get('/api/admin/activity', admin, wrap(async (req, res) => {
  const r = await q(`select a.id,a.action,a.detail,a.created_at,u.name,u.email
    from activity a left join users u on u.id=a.user_id order by a.id desc limit 200`);
  res.json(r.rows);
}));
app.post('/api/admin/users/:id/reset', admin, wrap(async (req, res) => {
  const temp = rnd(10);
  const r = await q("update users set password_hash=$1 where id=$2 and role='user' returning name,email", [await bcrypt.hash(temp, 10), req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'User not found' });
  log(req.user.id, 'admin_reset_password', r.rows[0].email);
  res.json({ temp, name: r.rows[0].name, email: r.rows[0].email });
}));

async function init() {
  await q(`create table if not exists users(
    id serial primary key, name text not null, email text unique not null, password_hash text not null,
    role text not null default 'user', created_at timestamptz default now(), last_login timestamptz)`);
  await q('alter table users add column if not exists last_seen timestamptz');
  await q(`create table if not exists expenses(
    id serial primary key, user_id int references users(id) on delete cascade, amount numeric(14,2) not null,
    category text not null, note text, created_at timestamptz default now())`);
  await q(`create table if not exists activity(
    id serial primary key, user_id int references users(id) on delete set null, action text not null,
    detail text, created_at timestamptz default now())`);
  await q('create table if not exists visits(visitor text not null, day date not null default current_date, primary key(visitor, day))');
  await q('create table if not exists resets(token_hash text primary key, user_id int references users(id) on delete cascade, expires_at timestamptz not null)');
  if (ADMIN_EMAIL && ADMIN_PASSWORD.length >= 8) {
    const e = (await q('select id from users where email=$1', [ADMIN_EMAIL])).rows[0];
    const h = await bcrypt.hash(ADMIN_PASSWORD, 10);
    if (!e) await q("insert into users(name,email,password_hash,role) values('Admin',$1,$2,'admin')", [ADMIN_EMAIL, h]);
    else if (process.env.ADMIN_PASSWORD_FORCE === 'true') await q("update users set password_hash=$1, role='admin' where id=$2", [h, e.id]);
    else await q("update users set role='admin' where id=$1", [e.id]);
  } else console.log('No admin created: set ADMIN_EMAIL and ADMIN_PASSWORD (8+ characters)');
}
init().then(() => app.listen(process.env.PORT || 3000, () => console.log('Running')))
  .catch(e => { console.error('Database setup failed:', e.message); process.exit(1); });
