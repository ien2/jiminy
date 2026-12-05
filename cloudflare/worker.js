// Jiminy, version privée de la famille.
// Sert la page publique (GitHub Pages) derrière Cloudflare Access et stocke les données de la famille dans D1.
// Sans en-tête Access valide, tout est refusé.
const ORIGIN = "https://ien2.github.io/jiminy/";
const DOC = "famille";

function json(o, status) {
  return new Response(JSON.stringify(o), { status: status || 200, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
}
function b64urlBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out;
}
function b64urlJSON(s) { return JSON.parse(new TextDecoder().decode(b64urlBytes(s))); }
let CERTS = null, CERTS_AT = 0;
async function certs(team) {
  if (CERTS && Date.now() - CERTS_AT < 3600e3) return CERTS;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`); CERTS = await r.json(); CERTS_AT = Date.now(); return CERTS;
}
async function identify(req, env) {
  const token = req.headers.get("Cf-Access-Jwt-Assertion");
  if (!token || !env.ACCESS_TEAM || !env.ACCESS_AUD) return null;
  const parts = token.split("."); if (parts.length !== 3) return null;
  let header, payload;
  try { header = b64urlJSON(parts[0]); payload = b64urlJSON(parts[1]); } catch (e) { return null; }
  const c = await certs(env.ACCESS_TEAM);
  const jwk = (c.keys || []).find(k => k.kid === header.kid); if (!jwk) return null;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlBytes(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!ok) return null;
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.ACCESS_AUD)) return null;
  if (!payload.exp || payload.exp * 1000 < Date.now()) return null;
  if (payload.iss !== `https://${env.ACCESS_TEAM}`) return null;
  return payload.email ? { email: String(payload.email).toLowerCase() } : null;
}
function members(env) { try { return JSON.parse(env.MEMBERS || "{}"); } catch (e) { return {}; } }

// Ce qu'un enfant reçoit : seulement ce qui le concerne, sans notes ni identifiants.
function forKid(d, kidId) {
  const out = Object.assign({}, d);
  out.kids = (d.kids || []).filter(k => k.id === kidId);
  out.use = {};
  Object.keys(d.use || {}).forEach(it => { const x = (d.use[it] || {})[kidId]; if (x) { out.use[it] = {}; const y = { s: x.s, ok: x.ok, set: x.set, via: x.via, acct: x.acct, pa: x.pa, who: x.who }; Object.keys(x).forEach(f => { if (f.indexOf("p_") === 0) y[f] = x[f]; }); out.use[it][kidId] = y; } });
  const pids = (d.parents || []).map(p => p.id);
  Object.keys(out.use).forEach(it => { pids.forEach(pid => { const x = (d.use[it] || {})[pid]; if (x && x.s) out.use[it][pid] = { s: x.s }; }); });
  out.requests = (d.requests || []).filter(r => r.kid === kidId);
  out.checks = {}; Object.keys(d.checks || {}).forEach(k => { if (k.indexOf(kidId + ":") === 0) out.checks[k] = d.checks[k]; });
  out.journal = []; out.reviews = []; out.parent = {}; out.parents = (d.parents || []).map(p => ({ id: p.id, name: p.name })); out.na = {}; out.ack = {}; out.libEdits = {}; out.admin = false;
  return out;
}

async function readDoc(env) {
  const row = await env.DB.prepare("SELECT data, version FROM docs WHERE id = ?").bind(DOC).first();
  return row ? { data: JSON.parse(row.data), version: row.version } : { data: null, version: 0 };
}
async function writeDoc(env, data, version, email) {
  if (version === 0) {
    const r = await env.DB.prepare("INSERT OR IGNORE INTO docs (id, data, version, updated_at, updated_by) VALUES (?, ?, 1, ?, ?)").bind(DOC, JSON.stringify(data), new Date().toISOString(), email).run();
    return r.meta.changes === 1;
  }
  const r = await env.DB.prepare("UPDATE docs SET data = ?, version = version + 1, updated_at = ?, updated_by = ? WHERE id = ? AND version = ?").bind(JSON.stringify(data), new Date().toISOString(), email, DOC, version).run();
  return r.meta.changes === 1;
}

async function page(path, env) {
  const target = path === "/" || path === "" ? "index.html" : path.replace(/^\//, "");
  if (!/^[a-z0-9._-]+$/i.test(target)) return new Response("Introuvable", { status: 404 });
  const r = await fetch(ORIGIN + target, { cf: { cacheTtl: 120, cacheEverything: true } });
  if (!r.ok) return new Response("Introuvable", { status: r.status });
  const h = new Headers(r.headers); h.set("cache-control", "no-store"); h.delete("access-control-allow-origin");
  if (target === "index.html") {
    let html = await r.text();
    html = html.replace("connect-src 'none'", "connect-src 'self'").replace("<script>window.EC_SITE=true;</script>", "<script>window.EC_SITE=true;window.EC_PREMIUM=true;</script>").replace("<title>Jiminy", "<title>Jiminy · famille");
    h.set("content-type", "text/html; charset=utf-8");
    return new Response(html, { status: 200, headers: h });
  }
  return new Response(r.body, { status: 200, headers: h });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const who = await identify(req, env);
    const m = who && members(env)[who.email];
    if (!who || !m) return new Response("Accès réservé à la famille.", { status: 403, headers: { "content-type": "text/plain; charset=utf-8" } });

    if (url.pathname === "/api/me") {
      const all = members(env);
      const parents = m.role === "parent" ? Object.keys(all).filter(e => all[e].role === "parent").map(e => ({ email: e, name: all[e].name || "" })) : undefined;
      return json({ email: who.email, role: m.role, kid: m.kid || null, name: m.name || "", parents });
    }

    if (url.pathname === "/api/data") {
      if (req.method === "GET") {
        const d = await readDoc(env);
        if (m.role !== "parent" && d.data) d.data = forKid(d.data, m.kid);
        return json(d);
      }
      if (req.method === "PUT") {
        let body; try { body = await req.json(); } catch (e) { return json({ error: "Requête invalide" }, 400); }
        if (!body || typeof body.data !== "object") return json({ error: "Requête invalide" }, 400);
        const cur = await readDoc(env);
        if (m.role === "parent") {
          if ((body.version || 0) !== cur.version) return json(cur, 409);
          const ok = await writeDoc(env, body.data, cur.version, who.email);
          if (!ok) { const again = await readDoc(env); return json(again, 409); }
          return json({ version: cur.version + 1 });
        }
        // Enfant : seules ses propres demandes sont enregistrées.
        if (!cur.data) return json({ error: "Rien à mettre à jour" }, 409);
        const mine = (body.data.requests || []).filter(r => r && r.kid === m.kid).slice(0, 200);
        const next = Object.assign({}, cur.data, { requests: (cur.data.requests || []).filter(r => r.kid !== m.kid).concat(mine) });
        const ok = await writeDoc(env, next, cur.version, who.email);
        const after = await readDoc(env);
        after.data = forKid(after.data, m.kid);
        return json(ok ? { version: after.version } : after, ok ? 200 : 409);
      }
      return json({ error: "Méthode non permise" }, 405);
    }
    return page(url.pathname, env);
  }
};
