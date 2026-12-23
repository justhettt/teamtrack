require('dotenv').config();
const express = require('express'), { Pool } = require('pg'), multer = require('multer');
const path = require('path'), fs = require('fs'), crypto = require('crypto');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: false } : undefined
});
// New attachments are stored in PostgreSQL so they persist across instances.
const UP = path.join(__dirname, 'uploads'); // legacy local attachments
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }
});
const q = async (t, p) => (await pool.query(t, p)).rows;
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Initialize once per process. Static pages can still load if the database is unavailable.
let initialization;
function initializeDatabase() {
  if (!initialization) {
    initialization = pool.connect().then(async client => {
      try {
        await client.query('begin');
        await client.query('select pg_advisory_xact_lock(73482109)');
        await client.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
        await client.query('commit');
      } catch (error) {
        await client.query('rollback').catch(() => {});
        throw error;
      } finally {
        client.release();
      }
    }).catch(error => {
      initialization = undefined;
      throw error;
    });
  }
  return initialization;
}
app.use('/api', (req, res, next) => {
  initializeDatabase().then(() => next()).catch(error => {
    console.error('Database initialization failed:', error.message);
    res.status(503).json({ error: 'Database unavailable' });
  });
});

const uid = r => r.userId || 0; // set by the login check in auth.js
const bad = (res, c, m) => res.status(c).json({ error: m });
const h = f => (req, res) => f(req, res).catch(e => {
  console.error(e);
  e.code === '23503' ? bad(res, 409, 'This record is still in use') : bad(res, 500, 'Server error');
});
async function gate(req, res, pid, lvl) {
  const [p] = await q('select leader_id from projects where id=$1', [pid]);
  if (!p) { bad(res, 404, 'Project not found'); return null; }
  const u = uid(req);
  const m = await q('select 1 from project_members where project_id=$1 and user_id=$2', [pid, u]);
  const r = { leader: p.leader_id === u, member: m.length > 0 };
  if (lvl === 'leader' && !r.leader) { bad(res, 403, 'Only the group leader can do this'); return null; }
  if (lvl === 'member' && !r.member) { bad(res, 403, 'Only group members can do this'); return null; }
  return r;
}
const { notifyInvites } = require('./auth')(app, { q, h, bad, gate, uid });
app.get('/api/projects', h(async (req, res) => res.json(await q(`
  select p.id,p.name,p.description,p.leader_id,
   (select count(*) from project_members m where m.project_id=p.id)::int members,
   (select count(*) from tasks t where t.project_id=p.id)::int total,
   (select count(*) from tasks t where t.project_id=p.id and t.done)::int done
  from projects p
  where p.id in (select project_id from project_members where user_id=$1)
  order by p.id desc`, [uid(req)]))));

/* ---------- Projects ---------- */
app.get('/api/projects', h(async (req, res) => res.json(await q(`
  select p.id,p.name,p.description,p.leader_id,
   (select count(*) from project_members m where m.project_id=p.id)::int members,
   (select count(*) from tasks t where t.project_id=p.id)::int total,
   (select count(*) from tasks t where t.project_id=p.id and t.done)::int done
  from projects p order by p.id desc`))));

app.post('/api/projects', h(async (req, res) => {
  const { name, description, member_ids } = req.body, me = uid(req);
  if (!name || !name.trim()) return bad(res, 400, 'Project name is required');
  const invited = [...new Set((member_ids || []).map(Number))].filter(m => m && m !== me);
  const c = await pool.connect();
  try {
    await c.query('begin');
    const { rows: [p] } = await c.query('insert into projects(name,description,leader_id) values($1,$2,$3) returning id', [name.trim(), (description || '').trim(), me]);
    await c.query('insert into project_members values($1,$2)', [p.id, me]);
    for (const m of invited) await c.query('insert into project_invites(project_id,user_id,invited_by) select $1::int,$2::int,$3::int where exists(select 1 from users where id=$2::int)', [p.id, m, me]);
    let i = 0;
    for (const t of ['Plan', 'Build', 'Review', 'Submit']) await c.query('insert into steps(project_id,title,position) values($1,$2,$3)', [p.id, t, i++]);
    await c.query('commit');
    notifyInvites(p.id, invited, me).catch(() => { });
    res.json({ id: p.id });
  } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
}));

app.get('/api/projects/:id', h(async (req, res) => {
  const id = +req.params.id;
  if (!await gate(req, res, id, 'member')) return;
  const [p] = await q('select id,name,description,leader_id from projects where id=$1', [id]);
  if (!p) return bad(res, 404, 'Project not found');
  p.members = await q('select u.id,u.name from project_members m join users u on u.id=m.user_id where m.project_id=$1 order by u.id', [id]);
  p.steps = await q('select id,title from steps where project_id=$1 order by position,id', [id]);
  p.tasks = await q(`select id,title,step_id,assignee_id,to_char(due_date,'YYYY-MM-DD') due_date,done from tasks where project_id=$1 order by id`, [id]);
  res.json(p);
}));

app.delete('/api/projects/:id', h(async (req, res) => {
  if (!await gate(req, res, +req.params.id, 'leader')) return;
  const files = await q('select file_path from messages where project_id=$1 and file_path is not null and file_data is null', [+req.params.id]);
  await q('delete from projects where id=$1', [+req.params.id]);
  files.forEach(f => fs.unlink(path.join(UP, f.file_path), () => { }));
  res.json({ ok: true });
}));

app.post('/api/projects/:id/members', h(async (req, res) => {
  if (!await gate(req, res, +req.params.id, 'leader')) return;
  await q('insert into project_members values($1,$2) on conflict do nothing', [+req.params.id, +req.body.user_id]);
  res.json({ ok: true });
}));
app.delete('/api/projects/:id/members/:uid', h(async (req, res) => {
  const pid = +req.params.id, m = +req.params.uid;
  if (!await gate(req, res, pid, 'leader')) return;
  const [p] = await q('select leader_id from projects where id=$1', [pid]);
  if (p.leader_id === m) return bad(res, 400, 'The leader cannot be removed');
  if ((await q('select 1 from tasks where project_id=$1 and assignee_id=$2', [pid, m])).length) return bad(res, 409, 'Reassign or delete their tasks first');
  await q('delete from project_members where project_id=$1 and user_id=$2', [pid, m]);
  res.json({ ok: true });
}));

/* ---------- Steps ---------- */
app.post('/api/projects/:id/steps', h(async (req, res) => {
  const pid = +req.params.id;
  if (!await gate(req, res, pid, 'leader')) return;
  const [r] = await q('insert into steps(project_id,title,position) values($1,$2,(select coalesce(max(position)+1,0) from steps where project_id=$1)) returning id', [pid, (req.body.title || '').trim() || 'New step']);
  res.json(r);
}));
app.put('/api/steps/:id', h(async (req, res) => {
  const [s] = await q('select project_id from steps where id=$1', [+req.params.id]);
  if (!s) return bad(res, 404, 'Step not found');
  if (!await gate(req, res, s.project_id, 'leader')) return;
  await q('update steps set title=$1 where id=$2', [(req.body.title || '').trim() || 'Step', +req.params.id]);
  res.json({ ok: true });
}));
app.delete('/api/steps/:id', h(async (req, res) => {
  const [s] = await q('select project_id from steps where id=$1', [+req.params.id]);
  if (!s) return bad(res, 404, 'Step not found');
  if (!await gate(req, res, s.project_id, 'leader')) return;
  if ((await q('select 1 from tasks where step_id=$1', [+req.params.id])).length) return bad(res, 409, 'Move or delete this step\u2019s tasks first');
  await q('delete from steps where id=$1', [+req.params.id]);
  res.json({ ok: true });
}));

/* ---------- Tasks ---------- */
app.post('/api/projects/:id/tasks', h(async (req, res) => {
  const pid = +req.params.id;
  if (!await gate(req, res, pid, 'leader')) return;
  const { title, step_id, assignee_id, due_date } = req.body;
  if (!title || !title.trim()) return bad(res, 400, 'Task title is required');
  if (!(await q('select 1 from steps where id=$1 and project_id=$2', [step_id, pid])).length) return bad(res, 400, 'Invalid step');
  const members = (await q('select user_id from project_members where project_id=$1', [pid])).map(m => m.user_id);
  const targets = assignee_id === 'all' ? members : [+assignee_id];
  if (!targets.length || targets.some(t => !members.includes(t))) return bad(res, 400, 'Assignee must be a group member');
  for (const a of targets) await q('insert into tasks(project_id,step_id,title,assignee_id,due_date) values($1,$2,$3,$4,$5)', [pid, step_id, title.trim(), a, due_date || null]);
  res.json({ created: targets.length });
}));
app.put('/api/tasks/:id', h(async (req, res) => {
  const [t] = await q('select project_id from tasks where id=$1', [+req.params.id]);
  if (!t) return bad(res, 404, 'Task not found');
  if (!await gate(req, res, t.project_id, 'leader')) return;
  const { title, step_id, assignee_id, due_date } = req.body;
  if (!title || !title.trim()) return bad(res, 400, 'Task title is required');
  if (!(await q('select 1 from steps where id=$1 and project_id=$2', [step_id, t.project_id])).length) return bad(res, 400, 'Invalid step');
  if (!(await q('select 1 from project_members where project_id=$1 and user_id=$2', [t.project_id, +assignee_id])).length) return bad(res, 400, 'Assignee must be a group member');
  await q('update tasks set title=$1,step_id=$2,assignee_id=$3,due_date=$4 where id=$5', [title.trim(), step_id, +assignee_id, due_date || null, +req.params.id]);
  res.json({ ok: true });
}));
app.delete('/api/tasks/:id', h(async (req, res) => {
  const [t] = await q('select project_id from tasks where id=$1', [+req.params.id]);
  if (!t) return bad(res, 404, 'Task not found');
  if (!await gate(req, res, t.project_id, 'leader')) return;
  await q('delete from tasks where id=$1', [+req.params.id]);
  res.json({ ok: true });
}));
// Members tick their own tasks; the leader can tick any
app.patch('/api/tasks/:id/done', h(async (req, res) => {
  const [t] = await q('select project_id,assignee_id from tasks where id=$1', [+req.params.id]);
  if (!t) return bad(res, 404, 'Task not found');
  const r = await gate(req, res, t.project_id, 'member');
  if (!r) return;
  if (t.assignee_id !== uid(req) && !r.leader) return bad(res, 403, 'You can only tick your own tasks');
  const done = !!req.body.done;
  await q('update tasks set done=$1,done_at=case when $1 then now() else null end where id=$2', [done, +req.params.id]);
  res.json({ ok: true });
}));

/* ---------- Chat (one isolated thread per project) ---------- */
app.get('/api/projects/:id/messages', h(async (req, res) => {
  const pid = +req.params.id;
  if (!await gate(req, res, pid, 'member')) return;
  res.json(await q(`select * from (
    select id,user_id,body,file_name,file_type,file_size,created_at from messages
    where project_id=$1 and id>$2 order by id desc limit 200) s order by id`, [pid, +req.query.after || 0]));
}));
const up = (req, res, next) => upload.single('file')(req, res, e =>
  e ? bad(res, 400, e.code === 'LIMIT_FILE_SIZE' ? 'File too large (max 10 MB)' : 'Upload failed') : next());
app.post('/api/projects/:id/messages', up, h(async (req, res) => {
  const f = req.file;
  const r = await gate(req, res, +req.params.id, 'member');
  if (!r) return;
  const body = (req.body.text || '').trim();
  if (!body && !f) return bad(res, 400, 'Message is empty');
  const name = f ? Buffer.from(f.originalname, 'latin1').toString('utf8') : null;
  const [m] = await q('insert into messages(project_id,user_id,body,file_name,file_path,file_type,file_size,file_data) values($1,$2,$3,$4,$5,$6,$7,$8) returning id',
    [+req.params.id, uid(req), body, name, f ? crypto.randomBytes(16).toString('hex') : null, f ? f.mimetype : null, f ? f.size : null, f ? f.buffer : null]);
  res.json(m);
}));
app.get('/api/files/:mid', h(async (req, res) => {
  const [m] = await q('select project_id,file_name,file_path,file_type,file_data from messages where id=$1 and file_path is not null', [+req.params.mid]);
  if (!m) return bad(res, 404, 'File not found');
  if (!await gate(req, res, m.project_id, 'member')) return;
  res.set('X-Content-Type-Options', 'nosniff');
  if (m.file_data) {
    if (/^image\/(png|jpeg|gif|webp)$/.test(m.file_type)) return res.type(m.file_type).send(m.file_data);
    return res.type('application/octet-stream').attachment(m.file_name).send(m.file_data);
  }
  const abs = path.join(UP, m.file_path);
  /^image\/(png|jpeg|gif|webp)$/.test(m.file_type) ? res.type(m.file_type).sendFile(abs) : res.download(abs, m.file_name);
}));

require('./profile')(app, { q, h, bad, uid });

module.exports = app;
if (require.main === module && !process.env.VERCEL) {
  const PORT = process.env.PORT || 3000;
  initializeDatabase().then(() => app.listen(PORT, () => console.log(`TeamTrack running at http://localhost:${PORT}`)))
    .catch(error => { console.error('Database initialization failed:', error.message); process.exitCode = 1; pool.end(); });
}
