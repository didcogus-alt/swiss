const NAMES = { u1:'양채현', u2:'민수진', u3:'이사님' };
const pw = (env,u) => (env['PW_'+u.toUpperCase()] || '');
async function sign(text, secret) {
  const e = new TextEncoder(), k = await crypto.subtle.importKey('raw', e.encode(secret), { name:'HMAC', hash:'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', k, e.encode(text)))].map(b => b.toString(16).padStart(2,'0')).join('');
}
async function session(req, env) {
  const [u,exp,sig] = ((req.headers.get('cookie')||'').match(/(?:^|; )s=([^;]+)/)?.[1] || '').split('.');
  if (NAMES[u] && +exp > Date.now() && pw(env,u).length >= 8 && sig === await sign(u+'.'+exp, pw(env,u))) return u;
}
const page = msg => new Response(`<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OUR WORKSPACE</title><body style="font:16px sans-serif;max-width:320px;margin:15vh auto;padding:16px;color:#25332b"><h2>OUR WORKSPACE</h2><form method="post" action="/login"><p><select name="u" style="width:100%;padding:10px">${Object.entries(NAMES).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select><p><input name="p" type="password" placeholder="비밀번호" required style="width:100%;padding:10px;box-sizing:border-box"><p><button style="width:100%;padding:10px;background:#3f8f62;color:#fff;border:0;border-radius:8px">들어가기</button></form><p>${msg}`, { headers:{ 'content-type':'text/html; charset=utf-8', 'cache-control':'no-store' } });
const go = cookie => new Response(null, { status:303, headers:{ location:'/', 'set-cookie':cookie+'; Path=/; HttpOnly; Secure; SameSite=Lax' } });
let ready;
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/login' && req.method === 'POST') {
      const f = await req.formData(), u = f.get('u');
      if (NAMES[u] && pw(env,u).length >= 8 && f.get('p') === pw(env,u)) {
        const exp = Date.now() + 30*864e5;
        return go(`s=${u}.${exp}.${await sign(u+'.'+exp, pw(env,u))}; Max-Age=2592000`);
      }
      await new Promise(r => setTimeout(r, 1500));
      return page('비밀번호가 맞지 않습니다.');
    }
    if (url.pathname === '/logout') return go('s=; Max-Age=0');
    const who = await session(req, env);
    if (!who) return url.pathname === '/api/data' ? new Response('login', { status:401 }) : page('');
    if (url.pathname !== '/api/data') return env.ASSETS.fetch(req);
    const db = env.DB;
    if (!ready) { await db.batch([
      db.prepare('CREATE TABLE IF NOT EXISTS rows(kind TEXT,id TEXT,owner TEXT,data TEXT,PRIMARY KEY(kind,id))'),
      db.prepare('CREATE TABLE IF NOT EXISTS meta(k INTEGER PRIMARY KEY,rev INTEGER)'),
      db.prepare('INSERT OR IGNORE INTO meta VALUES(1,1)')]); ready = true; }
    if (req.method === 'POST') {
      if (req.headers.get('origin') !== url.origin) return new Response('forbidden', { status: 403 });
      const { ops } = await req.json(), q = [];
      for (const { kind, id, data } of ops.slice(0, 20)) {
        if (!['user','item','todo','noti'].includes(kind) || !/^[\w|:.\-]{1,150}$/.test(id) || JSON.stringify(data).length > 20000) continue;
        let owner = kind === 'todo' ? who : 'all';
        if (data) {
          if (kind === 'user' && (!['u1','u2','u3','all'].includes(id) || !/^#[0-9a-f]{6}$/i.test(data.color))) continue;
          if (kind === 'item' && ![data.s, data.e].every(d => /^\d{4}-\d\d-\d\d$/.test(d))) continue;
          if (kind === 'noti') { if (!['u1','u2','u3'].includes(data.to)) continue; owner = data.to; data.key = id; } else data.id = id;
        }
        if (kind === 'noti') {
          q.push(db.prepare('INSERT OR IGNORE INTO rows VALUES(?,?,?,?)').bind(kind, id, owner, data && JSON.stringify(data)));
          q.push(db.prepare('UPDATE rows SET data=? WHERE kind=? AND id=? AND owner=?').bind(data && JSON.stringify(data), kind, id, who));
        } else q.push(db.prepare("INSERT INTO rows VALUES(?1,?2,?3,?4) ON CONFLICT(kind,id) DO UPDATE SET data=?4 WHERE owner=?3").bind(kind, id, owner, data && JSON.stringify(data)));
      }
      if (q.length) await db.batch([...q, db.prepare('UPDATE meta SET rev=rev+1')]);
      return Response.json({ ok: true });
    }
    const { rev } = await db.prepare('SELECT rev FROM meta').first();
    if (+url.searchParams.get('rev') === rev) return Response.json({ same: true });
    const { results } = await db.prepare("SELECT kind,id,data FROM rows WHERE owner='all' OR owner=?").bind(who).all();
    return Response.json({ me: who, rev, rows: results });
  }
};
