import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

// ── config ──────────────────────────────────────────────────────────────────
const PORT            = parseInt(process.env.PORT || "4190", 10);
const NODE_ENV        = process.env.NODE_ENV || "development";
const IS_PROD         = NODE_ENV === "production";
const DATABASE_URL    = process.env.DATABASE_URL || "";
const OPENAI_API_KEY  = process.env.OPENAI_API_KEY || "";
const SESSION_SECRET  = process.env.SOMNIA_SESSION_SECRET || "";
const MODEL           = process.env.SOMNIA_MODEL || "gpt-4o-mini";
const USE_POSTGRES    = Boolean(DATABASE_URL);
const SIMULATED       = !OPENAI_API_KEY;
const __dirname       = path.dirname(new URL(import.meta.url).pathname);
const DATA_FILE       = path.join(__dirname, "data", "somnia-individual.json");

// Production guard
if (IS_PROD) {
  if (!DATABASE_URL) throw new Error("Missing DATABASE_URL");
  if (!OPENAI_API_KEY) throw new Error("Missing OPENAI_API_KEY");
  if (!SESSION_SECRET || SESSION_SECRET.length < 32) throw new Error("Missing SOMNIA_SESSION_SECRET (min 32 chars)");
  if (SIMULATED) throw new Error("Simulated mode not allowed in production");
}

// ── MIME types ───────────────────────────────────────────────────────────────
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js":   "application/javascript; charset=utf-8",
  ".css":  "text/css; charset=utf-8",
};

// ── security helpers ──────────────────────────────────────────────────────────
function uid() { return crypto.randomBytes(12).toString("base64url"); }
function tokenRaw() { return crypto.randomBytes(32).toString("base64url"); }
function tokenHash(t) { return crypto.createHash("sha256").update(t).digest("hex"); }

function scryptHash(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return salt + ":" + hash;
}
function scryptVerify(password, stored) {
  const [salt, hash] = stored.split(":");
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(derived, "hex"));
}

function signCookie(value) {
  if (!SESSION_SECRET) return value;
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
  return value + "." + sig;
}
function verifyCookie(signed) {
  if (!SESSION_SECRET) return signed;
  const dot = signed.lastIndexOf(".");
  if (dot < 0) return null;
  const value = signed.slice(0, dot);
  const sig = signed.slice(dot + 1);
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return value;
}

// ── rate limiting ─────────────────────────────────────────────────────────────
const rateMap = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  let entry = rateMap.get(key);
  if (!entry || now > entry.reset) entry = { count: 0, reset: now + windowMs };
  entry.count++;
  rateMap.set(key, entry);
  return entry.count > limit;
}

// ── storage ───────────────────────────────────────────────────────────────────
let pool = null;
if (USE_POSTGRES) {
  const { Pool } = require("pg");
  pool = new Pool({ connectionString: DATABASE_URL, ssl: IS_PROD ? { rejectUnauthorized: false } : false });
}

function readDb() {
  if (!fs.existsSync(DATA_FILE)) return { users: [], sessions: [], dreams: [], readings: [] };
  return JSON.parse(fs.readFileSync(DATA_FILE, "utf-8"));
}
function writeDb(db) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
}

// ── Postgres init ─────────────────────────────────────────────────────────────
async function initPostgres() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      display_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW(), verified_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS user_sessions (
      id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id) NOT NULL,
      token_hash TEXT UNIQUE NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(), revoked_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS dreams (
      id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id) NOT NULL,
      date DATE, title TEXT, text TEXT NOT NULL, context TEXT,
      is_origin BOOLEAN DEFAULT FALSE, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS readings (
      id TEXT PRIMARY KEY, dream_id TEXT REFERENCES dreams(id) NOT NULL,
      user_id TEXT NOT NULL, model TEXT, mode TEXT,
      interpretation TEXT, usage JSONB, cost_usd NUMERIC DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      FOREIGN KEY (dream_id) REFERENCES dreams(id)
    );
    CREATE INDEX IF NOT EXISTS idx_dreams_user ON dreams(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_readings_user ON readings(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sessions_hash ON user_sessions(token_hash);
  `);
}

// ── auth helpers ───────────────────────────────────────────────────────────────
async function getUserByEmail(email) {
  if (pool) {
    const { rows } = await pool.query("SELECT * FROM users WHERE email=$1", [email.toLowerCase()]);
    return rows[0] || null;
  }
  return readDb().users.find(u => u.email === email.toLowerCase()) || null;
}
async function createUser(id, email, passwordHash, displayName) {
  if (pool) {
    await pool.query("INSERT INTO users(id,email,password_hash,display_name) VALUES($1,$2,$3,$4)",
      [id, email.toLowerCase(), passwordHash, displayName]);
    return;
  }
  const db = readDb(); db.users.push({ id, email: email.toLowerCase(), password_hash: passwordHash, display_name: displayName, status: "active", created_at: new Date().toISOString() }); writeDb(db);
}
async function createSession(id, userId, tokenHash, expiresAt) {
  if (pool) {
    await pool.query("INSERT INTO user_sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,$4)",
      [id, userId, tokenHash, expiresAt]);
    return;
  }
  const db = readDb(); db.sessions.push({ id, user_id: userId, token_hash: tokenHash, expires_at: expiresAt.toISOString(), created_at: new Date().toISOString() }); writeDb(db);
}
async function getSession(hash) {
  if (pool) {
    const { rows } = await pool.query("SELECT s.*, u.id as uid, u.email, u.display_name, u.status FROM user_sessions s JOIN users u ON s.user_id=u.id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at > NOW()", [hash]);
    return rows[0] || null;
  }
  const db = readDb();
  const s = db.sessions.find(x => x.token_hash === hash && !x.revoked_at && new Date(x.expires_at) > new Date());
  if (!s) return null;
  const u = db.users.find(x => x.id === s.user_id);
  return u ? { ...s, uid: u.id, email: u.email, display_name: u.display_name, status: u.status } : null;
}
async function revokeSession(hash) {
  if (pool) { await pool.query("UPDATE user_sessions SET revoked_at=NOW() WHERE token_hash=$1", [hash]); return; }
  const db = readDb(); const s = db.sessions.find(x => x.token_hash === hash); if (s) s.revoked_at = new Date().toISOString(); writeDb(db);
}

async function requireAuth(cookies) {
  const signed = cookies.somnia_user || "";
  const raw = verifyCookie(signed);
  if (!raw) return null;
  return getSession(tokenHash(raw));
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(";").forEach(p => { const [k, ...v] = p.trim().split("="); out[k.trim()] = v.join("=").trim(); });
  return out;
}

// ── security headers ──────────────────────────────────────────────────────────
const SEC = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'",
};
function setSec(res, noStore=false) { Object.entries(SEC).forEach(([k,v]) => res.setHeader(k,v)); if (noStore) res.setHeader("Cache-Control","no-store"); }

// ── body parser ───────────────────────────────────────────────────────────────
function readBody(req, limit=65536) {
  return new Promise((ok, fail) => {
    let buf = Buffer.alloc(0);
    req.on("data", c => { buf = Buffer.concat([buf, c]); if (buf.length > limit) { fail(new Error("body_too_large")); req.destroy(); } });
    req.on("end", () => { try { ok(JSON.parse(buf.toString("utf-8"))); } catch { ok({}); } });
    req.on("error", fail);
  });
}

// ── OpenAI call ───────────────────────────────────────────────────────────────
const SYSTEM_PROMPT = fs.readFileSync(path.join(__dirname, "prompts", "system_individual.md"), "utf-8");
const BASE_PROMPT   = fs.readFileSync(path.join(__dirname, "prompts", "base_teorica.md"), "utf-8");

async function callOpenAI(messages) {
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + OPENAI_API_KEY },
    body: JSON.stringify({ model: MODEL, messages, max_tokens: 2000 }),
  });
  if (!res.ok) throw new Error("openai_error_" + res.status);
  return res.json();
}

function simulateReading(dreamText) {
  return {
    choices: [{ message: { content: "[SIMULADO] Observação: você relatou um sonho. Hipóteses: pode haver conexão com seu momento atual. Investigação: o que esses elementos significam para você?" } }],
    usage: { prompt_tokens: dreamText.length, completion_tokens: 80, total_tokens: dreamText.length + 80 },
    model: "simulated",
  };
}

async function generateReading(user, dream, history) {
  const histText = history.length > 0
    ? "\n\nSonhos anteriores desta usuária (somente como contexto):\n" + history.map(d => `- ${d.date || ""}: ${d.title || ""} — ${d.text.slice(0,200)}`).join("\n")
    : "";
  const messages = [
    { role: "system", content: SYSTEM_PROMPT + "\n\n" + BASE_PROMPT },
    { role: "user", content: `Sonho:\n${dream.text}\nContexto ao acordar: ${dream.context || "não informado"}\nEmoções: ${dream.emotions || "não informadas"}${histText}` },
  ];
  const data = SIMULATED ? simulateReading(dream.text) : await callOpenAI(messages);
  const interpretation = data.choices[0].message.content;
  const usage = { input_tokens: data.usage.prompt_tokens, output_tokens: data.usage.completion_tokens, total_tokens: data.usage.total_tokens };
  const costUsd = SIMULATED ? 0 : ((usage.input_tokens * 0.15 + usage.output_tokens * 0.6) / 1_000_000);
  return { interpretation, usage, costUsd, mode: SIMULATED ? "simulated" : "openai", model: data.model || MODEL };
}

// ── dream helpers ──────────────────────────────────────────────────────────────
async function getUserDreams(userId, limit=20) {
  if (pool) {
    const { rows } = await pool.query("SELECT * FROM dreams WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2", [userId, limit]);
    return rows;
  }
  return readDb().dreams.filter(d => d.user_id === userId).sort((a,b) => new Date(b.created_at)-new Date(a.created_at)).slice(0, limit);
}
async function createDream(id, userId, data) {
  const d = { id, user_id: userId, date: data.date || null, title: (data.title||"").slice(0,120), text: data.text.slice(0,8000), context: (data.context||"").slice(0,2000), is_origin: Boolean(data.isOrigin), created_at: new Date().toISOString() };
  if (pool) {
    await pool.query("INSERT INTO dreams(id,user_id,date,title,text,context,is_origin) VALUES($1,$2,$3,$4,$5,$6,$7)", [d.id, d.user_id, d.date, d.title, d.text, d.context, d.is_origin]);
  } else {
    const db = readDb(); db.dreams.push(d); writeDb(db);
  }
  return d;
}
async function getDream(id, userId) {
  if (pool) {
    const { rows } = await pool.query("SELECT * FROM dreams WHERE id=$1 AND user_id=$2", [id, userId]);
    return rows[0] || null;
  }
  return readDb().dreams.find(d => d.id === id && d.user_id === userId) || null;
}
async function saveReading(id, dreamId, userId, r) {
  const rec = { id, dream_id: dreamId, user_id: userId, model: r.model, mode: r.mode, interpretation: r.interpretation, usage: r.usage, cost_usd: r.costUsd, created_at: new Date().toISOString() };
  if (pool) {
    await pool.query("INSERT INTO readings(id,dream_id,user_id,model,mode,interpretation,usage,cost_usd) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
      [rec.id, rec.dream_id, rec.user_id, rec.model, rec.mode, rec.interpretation, JSON.stringify(rec.usage), rec.cost_usd]);
  } else {
    const db = readDb(); db.readings.push(rec); writeDb(db);
  }
  return rec;
}
async function getReading(dreamId, userId) {
  if (pool) {
    const { rows } = await pool.query("SELECT * FROM readings WHERE dream_id=$1 AND user_id=$2 ORDER BY created_at DESC LIMIT 1", [dreamId, userId]);
    return rows[0] || null;
  }
  return readDb().readings.filter(r => r.dream_id === dreamId && r.user_id === userId).sort((a,b)=>new Date(b.created_at)-new Date(a.created_at))[0] || null;
}

// ── escapeHtml ─────────────────────────────────────────────────────────────────
function escapeHtml(s) { return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }

// ── server ─────────────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const { pathname } = url;
  const method = req.method;
  const cookies = parseCookies(req.headers.cookie);
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown";

  function json(status, data) {
    setSec(res, true);
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify(data));
  }
  function err(status, msg) { return json(status, { error: msg }); }

  try {
    // Static files
    if (method === "GET" && !pathname.startsWith("/api/")) {
      const filePath = pathname === "/" ? "/index.html" : pathname;
      const abs = path.join(__dirname, "public", path.normalize(filePath).replace(/^\/+/, ""));
      if (!abs.startsWith(path.join(__dirname, "public"))) return err(403, "Forbidden");
      if (fs.existsSync(abs)) {
        setSec(res);
        res.writeHead(200, { "Content-Type": MIME[path.extname(abs)] || "text/plain" });
        return res.end(fs.readFileSync(abs));
      }
      return err(404, "Not found");
    }

    // Health check
    if (pathname === "/healthz" && method === "GET") {
      if (pool) { await pool.query("SELECT 1"); }
      return json(200, { ok: true, storage: USE_POSTGRES ? "postgres" : "json" });
    }

    // POST /api/register
    if (pathname === "/api/register" && method === "POST") {
      if (rateLimit("reg:" + ip, 5, 60_000)) return err(429, "Muitas tentativas. Tente em 1 minuto.");
      const body = await readBody(req, 8192);
      const email = (body.email || "").trim().toLowerCase();
      const password = body.password || "";
      const name = (body.displayName || body.name || "").trim().slice(0, 80);
      if (!email || !password || !name) return err(400, "Email, senha e nome são obrigatórios.");
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return err(400, "Email inválido.");
      if (password.length < 8) return err(400, "Senha deve ter ao menos 8 caracteres.");
      if (await getUserByEmail(email)) return err(409, "Este email já está cadastrado.");
      const id = uid();
      await createUser(id, email, scryptHash(password), name);
      return json(201, { ok: true });
    }

    // POST /api/login
    if (pathname === "/api/login" && method === "POST") {
      if (rateLimit("login:" + ip, 10, 60_000)) return err(429, "Muitas tentativas. Tente em 1 minuto.");
      const body = await readBody(req, 4096);
      const user = await getUserByEmail(body.email || "");
      if (!user || !scryptVerify(body.password || "", user.password_hash)) return err(401, "Email ou senha incorretos.");
      if (user.status !== "active") return err(403, "Conta inativa.");
      const raw = tokenRaw();
      const hash = tokenHash(raw);
      const exp = new Date(Date.now() + 30 * 24 * 3600_000);
      await createSession(uid(), user.id, hash, exp);
      const signed = signCookie(raw);
      setSec(res, true);
      res.setHeader("Set-Cookie", `somnia_user=${signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30*24*3600}`);
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      return res.end(JSON.stringify({ ok: true, name: user.display_name }));
    }

    // POST /api/logout
    if (pathname === "/api/logout" && method === "POST") {
      const raw = verifyCookie(cookies.somnia_user || "");
      if (raw) await revokeSession(tokenHash(raw));
      setSec(res, true);
      res.setHeader("Set-Cookie", "somnia_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
      return json(200, { ok: true });
    }

    // GET /api/me (requires auth)
    if (pathname === "/api/me" && method === "GET") {
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      const dreams = await getUserDreams(session.uid, 50);
      return json(200, {
        user: { id: session.uid, name: session.display_name, email: session.email },
        dreams: dreams.map(d => ({ id: d.id, date: d.date, title: d.title, is_origin: d.is_origin, created_at: d.created_at })),
      });
    }

    // POST /api/dreams
    if (pathname === "/api/dreams" && method === "POST") {
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      const body = await readBody(req, 65536);
      if (!body.text || body.text.trim().length < 20) return err(400, "O sonho deve ter ao menos 20 caracteres.");
      const dream = await createDream(uid(), session.uid, body);
      return json(201, { id: dream.id, title: dream.title, created_at: dream.created_at });
    }

    // POST /api/dreams/:id/read
    const dreamReadMatch = pathname.match(/^\/api\/dreams\/([A-Za-z0-9_-]+)\/read$/);
    if (dreamReadMatch && method === "POST") {
      if (rateLimit("read:" + ip, 15, 30 * 24 * 3_600_000)) return err(429, "Você atingiu o limite de 15 leituras do beta. Entre em contato para saber mais.");
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      const dream = await getDream(dreamReadMatch[1], session.uid);
      if (!dream) return err(404, "Sonho não encontrado.");
      const history = (await getUserDreams(session.uid, 5)).filter(d => d.id !== dream.id).slice(0, 4);
      const r = await generateReading(session, dream, history);
      const rec = await saveReading(uid(), dream.id, session.uid, r);
      return json(200, { id: rec.id, interpretation: rec.interpretation, mode: rec.mode, model: rec.model, usage: rec.usage, created_at: rec.created_at });
    }

    // GET /api/dreams/:id/reading
    const dreamGetReadingMatch = pathname.match(/^\/api\/dreams\/([A-Za-z0-9_-]+)\/reading$/);
    if (dreamGetReadingMatch && method === "GET") {
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      const dream = await getDream(dreamGetReadingMatch[1], session.uid);
      if (!dream) return err(404, "Sonho não encontrado.");
      const reading = await getReading(dream.id, session.uid);
      if (!reading) return err(404, "Nenhuma leitura encontrada.");
      return json(200, { interpretation: reading.interpretation, mode: reading.mode, model: reading.model, usage: reading.usage, created_at: reading.created_at });
    }


    // GET /api/account/export
    if (pathname === "/api/account/export" && method === "GET") {
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      const dreams = await getUserDreams(session.uid, 500);
      // Export as JSON
      const exportData = {
        exportedAt: new Date().toISOString(),
        user: { email: session.email, name: session.display_name },
        dreams: dreams.map(d => ({ date: d.date, title: d.title, text: d.text, context: d.context, is_origin: d.is_origin })),
        note: "Este arquivo contém todos os seus registros na Somnia. Guarde em lugar seguro.",
      };
      setSec(res, true);
      res.setHeader("Content-Disposition", 'attachment; filename="somnia-meu-diario.json"');
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      return res.end(JSON.stringify(exportData, null, 2));
    }

    // DELETE /api/account
    if (pathname === "/api/account" && method === "DELETE") {
      const session = await requireAuth(cookies);
      if (!session) return err(401, "Autenticação necessária.");
      if (pool) {
        await pool.query("DELETE FROM readings WHERE user_id=$1", [session.uid]);
        await pool.query("DELETE FROM dreams WHERE user_id=$1", [session.uid]);
        await pool.query("DELETE FROM user_sessions WHERE user_id=$1", [session.uid]);
        await pool.query("DELETE FROM users WHERE id=$1", [session.uid]);
      } else {
        const db = readDb();
        db.readings = db.readings.filter(r => r.user_id !== session.uid);
        db.dreams   = db.dreams.filter(d => d.user_id !== session.uid);
        db.sessions = db.sessions.filter(s => s.user_id !== session.uid);
        db.users    = db.users.filter(u => u.id !== session.uid);
        writeDb(db);
      }
      setSec(res, true);
      res.setHeader("Set-Cookie", "somnia_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
      return json(200, { ok: true });
    }

    err(404, "Rota não encontrada.");
  } catch (e) {
    if (e.message === "body_too_large") return err(413, "Requisição muito grande.");
    console.error("[error]", e.message);
    err(500, "Erro interno.");
  }
});

await initPostgres();
server.listen(PORT, () => { console.log(`Somnia Individual rodando em http://localhost:${PORT}`); console.log(`Modo: ${SIMULATED ? "simulado" : "OpenAI"} | Storage: ${USE_POSTGRES ? "postgres" : "json"}`); });
