module.exports = (app, { q, h, bad, uid }) => {
  const clip = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
  const own = async id => (await q(`select u.id,u.name,u.email,u.user_code,p.college,p.course,p.year,p.enrollment_no,p.age,p.phone,p.city,p.skills,p.about,p.github,p.linkedin
    from users u left join user_profiles p on p.user_id=u.id where u.id=$1`, [id]))[0];

  // My full profile
  app.get('/api/profile/me', h(async (req, res) => res.json(await own(uid(req)))));

  // Save my profile (every field is checked here, not just in the browser)
  app.put('/api/profile/me', h(async (req, res) => {
    const b = req.body, name = clip(b.name, 80);
    if (name.length < 2) return bad(res, 400, 'Please enter your full name');
    let age = null;
    if (String(b.age == null ? '' : b.age).trim() !== '') {
      age = parseInt(b.age, 10);
      if (!(age >= 10 && age <= 100)) return bad(res, 400, 'Age must be a number between 10 and 100');
    }
    const phone = clip(b.phone, 20);
    if (phone && !/^[0-9+()\-\s]{6,20}$/.test(phone)) return bad(res, 400, 'Phone can only contain digits, spaces and + - ( )');
    const github = clip(b.github, 200), linkedin = clip(b.linkedin, 200), okLink = s => !s || /^https?:\/\/\S+$/i.test(s);
    if (!okLink(github) || !okLink(linkedin)) return bad(res, 400, 'Links must start with http:// or https://');
    const skills = clip(b.skills, 200).split(',').map(s => s.trim()).filter(Boolean).slice(0, 12).join(', ');
    await q('update users set name=$1 where id=$2', [name, uid(req)]);
    await q(`insert into user_profiles(user_id,college,course,year,enrollment_no,age,phone,city,skills,about,github,linkedin,updated_at)
      values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
      on conflict (user_id) do update set college=$2,course=$3,year=$4,enrollment_no=$5,age=$6,phone=$7,city=$8,skills=$9,about=$10,github=$11,linkedin=$12,updated_at=now()`,
      [uid(req), clip(b.college, 120), clip(b.course, 120), clip(b.year, 40), clip(b.enrollment_no, 40), age, phone, clip(b.city, 80), skills, clip(b.about, 500), github, linkedin]);
    res.json(await own(uid(req)));
  }));

  // Someone else's profile: only people who share a group, and only the public fields
  app.get('/api/profile/:id(\\d+)', h(async (req, res) => {
    const id = +req.params.id;
    if (id === uid(req)) return res.json(await own(id));
    const common = await q(`select p.name from projects p
      join project_members a on a.project_id=p.id and a.user_id=$1
      join project_members b on b.project_id=p.id and b.user_id=$2 order by p.name`, [uid(req), id]);
    if (!common.length) return bad(res, 403, 'You can only view profiles of people in your groups');
    const r = await own(id);
    if (!r) return bad(res, 404, 'User not found');
    const { email, enrollment_no, age, phone, ...pub } = r; // private fields are removed here
    res.json({ ...pub, common: common.map(c => c.name) });
  }));
};
