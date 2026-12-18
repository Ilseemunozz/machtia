// MachtIA · servidor para Vercel (cuentas, avances y grupos escolares)
// Usa Upstash Redis conectado desde el Marketplace de Vercel. No necesita paquetes extra.
const crypto = require('crypto');

const R_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '';
const R_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('machtia:' + R_TOKEN).digest('hex');
const PROTOTIPO = (process.env.PROTOTIPO || 'true') !== 'false';
const MES = 60 * 60 * 24 * 30;

class Err extends Error { constructor(msg, code) { super(msg); this.code = code || 400; } }

/* ---------- Redis por REST ---------- */
async function rcmd(...args) {
  const r = await fetch(R_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + R_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify(args) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Err('Error de la base de datos: ' + (j.error || r.status), 500);
  return j.result;
}
const getJ = async k => { const v = await rcmd('GET', k); return v ? JSON.parse(v) : null; };
const setJ = (k, o) => rcmd('SET', k, JSON.stringify(o));
const uk = u => 'mt:u:' + u, gk = c => 'mt:g:' + c, gmk = c => 'mt:gm:' + c, ck = c => 'mt:curp:' + c;

/* ---------- contraseñas y sesión ---------- */
function hashPw(p, salt) { salt = salt || crypto.randomBytes(16).toString('hex'); return { salt, hash: crypto.scryptSync(String(p), salt, 32).toString('hex') }; }
function checkPw(p, o) { if (!o || !o.salt || !o.hash) return false; const h = crypto.scryptSync(String(p), o.salt, 32); const b = Buffer.from(o.hash, 'hex'); return b.length === h.length && crypto.timingSafeEqual(b, h); }
const b64 = s => Buffer.from(s).toString('base64url');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
function readSess(req) {
  const m = String(req.headers.cookie || '').match(/(?:^|;\s*)mt=([^;]+)/); if (!m) return {};
  const [p, s] = m[1].split('.'); if (!p || !s) return {};
  const good = sign(p); if (good.length !== s.length || !crypto.timingSafeEqual(Buffer.from(good), Buffer.from(s))) return {};
  try { const o = JSON.parse(Buffer.from(p, 'base64url').toString()); return o.exp > Date.now() / 1000 ? o : {}; } catch (e) { return {}; }
}
function setSess(res, o) {
  if (!o) { res.setHeader('Set-Cookie', 'mt=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'); return; }
  const p = b64(JSON.stringify({ ...o, exp: Math.floor(Date.now() / 1000) + MES }));
  res.setHeader('Set-Cookie', `mt=${p}.${sign(p)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MES}`);
}
const wait = ms => new Promise(r => setTimeout(r, ms));
const gpub = g => ({ code: g.codigo, nombre: g.nombre, escuela: g.escuela, docente: g.docente, plan: g.plan });

async function setGrupo(user, rec, code) {
  const old = rec.grupo || '';
  if (old === code) return;
  if (old) await rcmd('SREM', gmk(old), user);
  if (code) await rcmd('SADD', gmk(code), user);
  rec.grupo = code;
}

/* ---------- acciones ---------- */
async function handle(a, b, req, res) {
  const S = readSess(req);
  const yo = async () => { if (!S.u) throw new Err('Tu sesión terminó. Vuelve a entrar.', 401); const r = await getJ(uk(S.u)); if (!r) throw new Err('Tu sesión terminó. Vuelve a entrar.', 401); return r; };
  switch (a) {
    case 'ping':
      await rcmd('PING');
      return { ok: true, prototipo: PROTOTIPO };

    case 'exists': {
      const u = String(b.user || '').trim().toLowerCase();
      const r = { user: !!(await rcmd('EXISTS', uk(u))), curp: false };
      if (!PROTOTIPO && b.curp) r.curp = !!(await rcmd('EXISTS', ck((b.pais || 'MX') + ':' + String(b.curp).toUpperCase())));
      return r;
    }

    case 'register': {
      let d; try { d = JSON.parse(b.datos); } catch (e) { d = null; }
      const p = String(b.pass || '');
      if (!d || typeof d !== 'object') throw new Err('Datos incompletos.');
      const u = String(d.user || '').trim().toLowerCase();
      if (!/^[a-z0-9._]{4,20}$/.test(u)) throw new Err('El usuario debe tener de 4 a 20 letras, números, punto o guion bajo.');
      if (p.length < 8) throw new Err('La contraseña necesita al menos 8 caracteres.');
      const curpKey = ck((d.country || 'MX') + ':' + String(d.id || '').toUpperCase().trim());
      if (!PROTOTIPO && await rcmd('EXISTS', curpKey)) throw new Err('Ya existe una cuenta con esa identificación.', 409);
      delete d.pass;
      const rec = { ...hashPw(p), correo: String(d.email || ''), datos: JSON.stringify(d), grupo: '', creado: new Date().toISOString() };
      const ok = await rcmd('SET', uk(u), JSON.stringify(rec), 'NX');
      if (!ok) throw new Err('Ese usuario ya existe; prueba otro.', 409);
      if (!PROTOTIPO) await rcmd('SET', curpKey, u);
      setSess(res, { u });
      return { ok: true, user: d };
    }

    case 'login': {
      const u = String(b.user || '').trim().toLowerCase(); const r = await getJ(uk(u));
      if (!r || !checkPw(b.pass || '', r)) { await wait(400); throw new Err('Usuario o contraseña incorrectos.', 401); }
      setSess(res, { u });
      return { ok: true, user: JSON.parse(r.datos) };
    }

    case 'me': {
      if (!S.u) return { user: null };
      const r = await getJ(uk(S.u));
      return { user: r ? JSON.parse(r.datos) : null };
    }

    case 'save': {
      const r = await yo(); let d; try { d = JSON.parse(b.datos); } catch (e) { d = null; }
      if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Err('Datos inválidos.');
      delete d.pass; const json = JSON.stringify(d);
      if (json.length > 900000) throw new Err('Los datos son demasiado grandes.', 413);
      let g = String(d.grupo || '').toUpperCase().trim(); if (g && !(await rcmd('EXISTS', gk(g)))) g = '';
      await setGrupo(S.u, r, g); r.datos = json; r.correo = String(d.email || r.correo || '');
      await setJ(uk(S.u), r);
      return { ok: true };
    }

    case 'changepw': {
      const r = await yo(); const p = String(b.pass || '');
      if (p.length < 8) throw new Err('Mínimo 8 caracteres.');
      Object.assign(r, hashPw(p)); await setJ(uk(S.u), r);
      return { ok: true };
    }

    case 'reset': {
      const u = String(b.user || '').trim().toLowerCase(), c = String(b.email || '').trim().toLowerCase(), p = String(b.pass || '');
      const r = await getJ(uk(u));
      if (!r || String(r.correo).toLowerCase() !== c) { await wait(400); throw new Err('El usuario y el correo de control parental no coinciden.'); }
      if (p.length < 8) throw new Err('La contraseña necesita al menos 8 caracteres.');
      Object.assign(r, hashPw(p)); await setJ(uk(u), r);
      return { ok: true };
    }

    case 'logout': setSess(res, null); return { ok: true };

    case 'delete': {
      const r = await yo(); if (r.grupo) await rcmd('SREM', gmk(r.grupo), S.u);
      await rcmd('DEL', uk(S.u)); setSess(res, null);
      return { ok: true };
    }

    /* ---------- panel docente ---------- */
    case 'group_create': {
      const n = String(b.nombre || '').trim(), e = String(b.escuela || '').trim(), dn = String(b.docente || '').trim(), p = String(b.pass || '');
      const plan = b.plan === 'privados' ? 'privados' : 'publicas';
      if (!n || !e || !dn) throw new Err('Llena el nombre del grupo, la escuela y tu nombre.');
      if (p.length < 8) throw new Err('La contraseña necesita al menos 8 caracteres.');
      const AL = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let c, g;
      for (let t = 0; t < 20; t++) {
        let s = ''; for (let i = 0; i < 8; i++) s += AL[crypto.randomInt(AL.length)];
        c = s.slice(0, 4) + '-' + s.slice(4);
        g = { codigo: c, nombre: n.slice(0, 60), escuela: e.slice(0, 120), docente: dn.slice(0, 120), plan, ...hashPw(p), creado: new Date().toISOString() };
        if (await rcmd('SET', gk(c), JSON.stringify(g), 'NX')) break; g = null;
      }
      if (!g) throw new Err('No se pudo crear el grupo, intenta de nuevo.', 500);
      setSess(res, { g: c });
      return { ok: true, grupo: gpub(g) };
    }

    case 'group_login': {
      const c = String(b.code || '').trim().toUpperCase(); const g = await getJ(gk(c));
      if (!g || !checkPw(b.pass || '', g)) { await wait(400); throw new Err('Código o contraseña incorrectos.', 401); }
      setSess(res, { g: c });
      return { ok: true, grupo: gpub(g) };
    }

    case 'group_me': {
      if (!S.g) return { grupo: null };
      const g = await getJ(gk(S.g)); return { grupo: g ? gpub(g) : null };
    }

    case 'group_report': {
      if (!S.g) throw new Err('Tu sesión de docente terminó. Vuelve a entrar.', 401);
      const L = (await rcmd('SMEMBERS', gmk(S.g))) || []; const out = [];
      if (L.length) {
        const vals = await rcmd('MGET', ...L.slice(0, 300).map(uk));
        vals.forEach((v, i) => {
          if (!v) return; let r, d; try { r = JSON.parse(v); d = JSON.parse(r.datos); } catch (e) { return; }
          if (r.grupo !== S.g) return;
          delete d.journal; delete d.chat; delete d.pass; delete d.padPin; delete d.padMsg;
          out.push({ user: L[i], datos: d });
        });
      }
      out.sort((x, y) => x.user.localeCompare(y.user));
      return { ok: true, alumnos: out };
    }

    case 'group_join': {
      const r = await yo(); const c = String(b.code || '').trim().toUpperCase(); const g = await getJ(gk(c));
      if (!g) { await wait(300); throw new Err('No encontramos ese código. Revísalo con tu maestra o maestro.', 404); }
      await setGrupo(S.u, r, c); await setJ(uk(S.u), r);
      return { ok: true, grupo: gpub(g) };
    }

    case 'group_leave': { const r = await yo(); await setGrupo(S.u, r, ''); await setJ(uk(S.u), r); return { ok: true }; }

    case 'group_logout': setSess(res, null); return { ok: true };

    default: throw new Err('Acción no válida.');
  }
}

module.exports = async (req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  const send = (code, o) => { res.statusCode = code; res.end(JSON.stringify(o)); };
  if (!R_URL || !R_TOKEN) return send(500, { error: 'Falta conectar la base de datos (Upstash Redis) en Vercel.' });
  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = {}; } }
  if (!b || typeof b !== 'object') b = {};
  const url = new URL(req.url, 'http://x');
  const a = url.searchParams.get('action') || b.action || '';
  try { send(200, await handle(a, b, req, res)); }
  catch (e) { send(e instanceof Err ? e.code : 500, { error: e instanceof Err ? e.message : 'Error del servidor.' }); if (!(e instanceof Err)) console.error(e); }
};
