const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), cookieParser = require('cookie-parser'), crypto = require('crypto');
const SECRET = process.env.JWT_SECRET;
if (!SECRET) { console.error('Missing JWT_SECRET in .env'); process.exit(1); }

const PUBLIC = ['/auth/signup', '/auth/login', '/auth/forgot', '/auth/reset'];
const PW_MSG = 'Password needs 6+ characters with one capital letter, one number and one special character';
const pwOk = p => typeof p === 'string' && p.length >= 6 && /[A-Z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p);
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const newCode = () => 'TT-' + Array.from(crypto.randomBytes(6), b => ALPHA[b % ALPHA.length]).join('');
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

// Email: uses SMTP if configured, otherwise prints to the server console (handy for local testing)
let tx = null;
if (process.env.SMTP_HOST) tx = require('nodemailer').createTransport({
    host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 587,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
});
async function mail(to, subject, text) {
    if (!tx) { console.log(`\n[email not configured] To: ${to}\nSubject: ${subject}\n${text}\n`); return; }
    try { await tx.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to, subject, text }); }
    catch (e) { console.error('Email failed:', e.message); }
}

// Simple brute-force protection: 10 failed attempts per 15 minutes
const tries = new Map();
const limited = k => { const n = Date.now(), a = (tries.get(k) || []).filter(t => n - t < 9e5); tries.set(k, a); return a.length >= 10; };
const fail = k => tries.set(k, [...(tries.get(k) || []), Date.now()]);

module.exports = (app, { q, h, bad, gate, uid }) => {
    app.use(cookieParser());
    // Every /api route except sign up / log in / password reset needs a valid login cookie
    app.use('/api', (req, res, next) => {
        try { const t = req.cookies.tt_token; if (t) req.userId = jwt.verify(t, SECRET).id; } catch (e) { }
        if (!req.userId && !PUBLIC.includes(req.path)) return bad(res, 401, 'Please log in');
        next();
    });
    const setLogin = (res, id) => res.cookie('tt_token', jwt.sign({ id }, SECRET, { expiresIn: '7d' }),
        { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 864e5 });
    const pub = u => ({ id: u.id, name: u.name, email: u.email, user_code: u.user_code });

    /* ---------- Sign up / log in ---------- */
    app.post('/api/auth/signup', h(async (req, res) => {
        const name = (req.body.name || '').trim(), email = (req.body.email || '').trim().toLowerCase(), pw = req.body.password;
        if (name.length < 2) return bad(res, 400, 'Please enter your full name');
        if (!emailOk(email)) return bad(res, 400, 'Please enter a valid email');
        if (!pwOk(pw)) return bad(res, 400, PW_MSG);
        if ((await q('select 1 from users where lower(email)=$1', [email])).length) return bad(res, 409, 'An account with this email already exists');
        const hash = await bcrypt.hash(pw, 10);
        for (let i = 0; i < 5; i++) {
            try {
                const [u] = await q('insert into users(name,email,password_hash,user_code) values($1,$2,$3,$4) returning id,name,email,user_code', [name, email, hash, newCode()]);
                setLogin(res, u.id); return res.json(u);
            } catch (e) { if (e.code !== '23505') throw e; } // user ID collision: try another
        }
        bad(res, 500, 'Could not create the account, please try again');
    }));

    // identifier = email OR user ID (TT-XXXXXX)
    app.post('/api/auth/login', h(async (req, res) => {
        const id = String(req.body.identifier || '').trim(), pw = String(req.body.password || ''), key = req.ip + id.toLowerCase();
        if (limited(key)) return bad(res, 429, 'Too many attempts. Try again in 15 minutes');
        const [u] = id.includes('@')
            ? await q('select * from users where lower(email)=$1', [id.toLowerCase()])
            : await q('select * from users where upper(user_code)=$1', [id.toUpperCase()]);
        if (!u || !u.password_hash || !(await bcrypt.compare(pw, u.password_hash))) { fail(key); return bad(res, 401, 'Incorrect email / user ID or password'); }
        tries.delete(key); setLogin(res, u.id); res.json(pub(u));
    }));
    app.post('/api/auth/logout', (req, res) => { res.clearCookie('tt_token'); res.json({ ok: true }); });
    app.get('/api/auth/me', h(async (req, res) => {
        const [u] = await q('select id,name,email,user_code from users where id=$1', [uid(req)]);
        u ? res.json(u) : bad(res, 401, 'Please log in');
    }));

    /* ---------- Change / forgot / reset password ---------- */
    app.post('/api/auth/password', h(async (req, res) => {
        const [u] = await q('select password_hash from users where id=$1', [uid(req)]);
        if (!(await bcrypt.compare(String(req.body.current || ''), u.password_hash))) return bad(res, 400, 'Current password is incorrect');
        if (!pwOk(req.body.password)) return bad(res, 400, PW_MSG);
        await q('update users set password_hash=$1 where id=$2', [await bcrypt.hash(req.body.password, 10), uid(req)]);
        res.json({ ok: true });
    }));
    app.post('/api/auth/forgot', h(async (req, res) => {
        const email = String(req.body.email || '').trim().toLowerCase();
        const [u] = await q('select id,name from users where lower(email)=$1', [email]);
        if (u) {
            const code = String(crypto.randomInt(100000, 1000000));
            await q("update users set reset_hash=$1, reset_expires=now()+interval '15 minutes' where id=$2", [sha(code), u.id]);
            mail(email, 'TeamTrack password reset code', `Hi ${u.name},\n\nYour reset code is ${code}. It expires in 15 minutes.\nIf you did not ask for this, ignore this email.`);
        }
        res.json({ ok: true }); // same answer either way, so emails cannot be guessed
    }));
    app.post('/api/auth/reset', h(async (req, res) => {
        const email = String(req.body.email || '').trim().toLowerCase(), code = String(req.body.code || '').trim(), key = 'reset' + req.ip + email;
        if (limited(key)) return bad(res, 429, 'Too many attempts. Try again later');
        if (!pwOk(req.body.password)) return bad(res, 400, PW_MSG);
        const [u] = await q('select id,reset_hash,reset_expires from users where lower(email)=$1', [email]);
        if (!u || !u.reset_hash || new Date(u.reset_expires) < new Date() || u.reset_hash !== sha(code)) { fail(key); return bad(res, 400, 'Invalid or expired code'); }
        await q('update users set password_hash=$1, reset_hash=null, reset_expires=null where id=$2', [await bcrypt.hash(req.body.password, 10), u.id]);
        res.json({ ok: true });
    }));

    /* ---------- Find people (exact email or user ID only) ---------- */
    // People you share a group with (used to show names). Emails are never returned.
    app.get('/api/users', h(async (req, res) => res.json(await q(`
    select distinct u.id,u.name,u.user_code from users u
    where u.id=$1 or u.id in (select user_id from project_members where project_id in
      (select project_id from project_members where user_id=$1)) order by u.id`, [uid(req)]))));
    app.get('/api/users/search', h(async (req, res) => {
        const s = String(req.query.q || '').trim();
        if (!s) return bad(res, 400, 'Type an email or user ID');
        const [u] = s.includes('@')
            ? await q('select id,name,user_code from users where lower(email)=$1', [s.toLowerCase()])
            : await q('select id,name,user_code from users where upper(user_code)=$1', [s.toUpperCase()]);
        u ? res.json(u) : bad(res, 404, 'No user found');
    }));

    /* ---------- Group invites ---------- */
    async function notifyInvites(pid, ids, by) {
        if (!ids.length) return;
        const [p] = await q('select name from projects where id=$1', [pid]), [b] = await q('select name from users where id=$1', [by]);
        for (const u of await q('select name,email from users where id=any($1)', [ids]))
            mail(u.email, `${b.name} invited you to "${p.name}" on TeamTrack`,
                `Hi ${u.name},\n\n${b.name} invited you to join the group "${p.name}".\nLog in to TeamTrack and open the Invites tab to accept or decline.`);
    }
    app.get('/api/invites', h(async (req, res) => res.json(await q(`
    select i.id,i.project_id,p.name project_name,p.description,u.name invited_by_name
    from project_invites i join projects p on p.id=i.project_id join users u on u.id=i.invited_by
    where i.user_id=$1 and i.status='pending' order by i.id desc`, [uid(req)]))));
    app.post('/api/invites/:id/:act(accept|decline)', h(async (req, res) => {
        const [i] = await q("select project_id from project_invites where id=$1 and user_id=$2 and status='pending'", [+req.params.id, uid(req)]);
        if (!i) return bad(res, 404, 'Invite not found');
        const ok = req.params.act === 'accept';
        if (ok) await q('insert into project_members values($1,$2) on conflict do nothing', [i.project_id, uid(req)]);
        await q('update project_invites set status=$1 where id=$2', [ok ? 'accepted' : 'declined', +req.params.id]);
        res.json({ ok: true });
    }));
    app.post('/api/projects/:id/invites', h(async (req, res) => {
        const pid = +req.params.id, t = +req.body.user_id;
        if (!await gate(req, res, pid, 'leader')) return;
        if (!(await q('select 1 from users where id=$1', [t])).length) return bad(res, 404, 'User not found');
        if ((await q('select 1 from project_members where project_id=$1 and user_id=$2', [pid, t])).length) return bad(res, 400, 'Already a member');
        await q("insert into project_invites(project_id,user_id,invited_by) values($1,$2,$3) on conflict (project_id,user_id) do update set status='pending', invited_by=$3", [pid, t, uid(req)]);
        notifyInvites(pid, [t], uid(req)).catch(() => { });
        res.json({ ok: true });
    }));
    app.get('/api/projects/:id/invites', h(async (req, res) => {
        const pid = +req.params.id;
        if (!await gate(req, res, pid, 'leader')) return;
        res.json(await q("select u.name,u.user_code from project_invites i join users u on u.id=i.user_id where i.project_id=$1 and i.status='pending'", [pid]));
    }));

    return { notifyInvites };
};