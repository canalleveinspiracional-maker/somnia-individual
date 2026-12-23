import { test } from "node:test";
import assert from "node:assert/strict";
import process from "node:process";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const PORT = 4191;
const BASE_URL = `http://127.0.0.1:${PORT}`;

// Two server instances: one without email (EMAIL_ENABLED=false, EMAIL_INTERCEPT=false)
// and one with intercepted email (EMAIL_ENABLED=true via RESEND_API_KEY stub, SOMNIA_EMAIL_INTERCEPT=1)
let serverNo, serverYes, tmpNoEmail, tmpWithEmail;

async function waitForServer(port, retries = 50) {
  for (let i = 0; i < retries; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (r.ok) return;
    } catch {}
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error(`Server on port ${port} did not start in time`);
}

test.before(async () => {
  tmpNoEmail = await mkdtemp(path.join(os.tmpdir(), "somnia-no-email-"));
  tmpWithEmail = await mkdtemp(path.join(os.tmpdir(), "somnia-with-email-"));

  // Server A: no email (EMAIL_ENABLED=false)
  serverNo = spawn(process.execPath, ["server.js"], {
    cwd: path.resolve(import.meta.dirname, ".."),
    env: {
      ...process.env,
      PORT: String(PORT),
      SOMNIA_DATA_DIR: tmpNoEmail,
      SOMNIA_SESSION_SECRET: "test-secret-32-chars-xxxxxxxxxxx",
      NODE_ENV: "test",
      // No RESEND_API_KEY => EMAIL_ENABLED=false => accounts auto-verified
    },
    stdio: ["ignore", "pipe", "pipe"]
  });

  // Server B: email intercepted
  serverYes = spawn(process.execPath, ["server.js"], {
    cwd: path.resolve(import.meta.dirname, ".."),
    env: {
      ...process.env,
      PORT: String(PORT + 1),
      SOMNIA_DATA_DIR: tmpWithEmail,
      SOMNIA_SESSION_SECRET: "test-secret-32-chars-xxxxxxxxxxx",
      NODE_ENV: "test",
      RESEND_API_KEY: "re_stub_test_key",
      EMAIL_FROM: "test@example.com",
      APP_URL: `http://127.0.0.1:${PORT + 1}`,
      SOMNIA_EMAIL_INTERCEPT: "1",
    },
    stdio: ["ignore", "pipe", "pipe"]
  });

  await Promise.all([waitForServer(PORT), waitForServer(PORT + 1)]);
});

test.after(async () => {
  serverNo?.kill("SIGTERM");
  serverYes?.kill("SIGTERM");
  await rm(tmpNoEmail, { recursive: true, force: true }).catch(() => {});
  await rm(tmpWithEmail, { recursive: true, force: true }).catch(() => {});
});

async function req(port, method, path, body, cookie) {
  const h = { "Content-Type": "application/json" };
  if (cookie) h.Cookie = cookie;
  const r = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: h,
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => ({})), headers: r.headers };
}

function cookieFrom(r) {
  return r.headers.get("set-cookie")?.split(";")[0] || "";
}

// ── Server A (no email) tests ──────────────────────────────────────────────

test("rotas não autenticadas retornam 401", async () => {
  const r = await req(PORT, "GET", "/api/me");
  assert.equal(r.status, 401);
});

test("registro e login e logout (sem email, conta auto-verificada)", async () => {
  const email = `test+${Date.now()}@somnia.test`;
  const reg = await req(PORT, "POST", "/api/register", { email, password: "senha-teste-123", displayName: "Beta" });
  assert.equal(reg.status, 201);
  assert.equal(reg.data.verificationRequired, false);

  const login = await req(PORT, "POST", "/api/login", { email, password: "senha-teste-123" });
  assert.equal(login.status, 200);
  const ck = cookieFrom(login);
  assert.ok(ck, "cookie deve estar presente");
  const setCookie = login.headers.get("set-cookie");
  assert.ok(setCookie?.includes("HttpOnly"), "deve ser HttpOnly");
  assert.ok(setCookie?.includes("SameSite=Lax"), "deve ser SameSite=Lax");

  const me = await req(PORT, "GET", "/api/me", null, ck);
  assert.equal(me.status, 200);
  assert.equal(me.data.user.email, email.toLowerCase());

  const logout = await req(PORT, "POST", "/api/logout", null, ck);
  assert.equal(logout.status, 200);
  const meAfter = await req(PORT, "GET", "/api/me", null, ck);
  assert.equal(meAfter.status, 401, "após logout sessão deve ser inválida");
});

test("isolamento: usuária A não vê sonho de usuária B", async () => {
  const eA = `a+${Date.now()}@test.test`, eB = `b+${Date.now()}@test.test`;
  for (const e of [eA, eB]) await req(PORT, "POST", "/api/register", { email: e, password: "senha123!", displayName: "X" });
  const rA = await req(PORT, "POST", "/api/login", { email: eA, password: "senha123!" });
  const ckA = cookieFrom(rA);
  const rB = await req(PORT, "POST", "/api/login", { email: eB, password: "senha123!" });
  const ckB = cookieFrom(rB);
  const dA = await req(PORT, "POST", "/api/dreams", { text: "Sonho da usuária A com mais de vinte caracteres." }, ckA);
  assert.equal(dA.status, 201);
  const readB = await req(PORT, "POST", `/api/dreams/${dA.data.id}/read`, {}, ckB);
  assert.equal(readB.status, 404, "Usuária B não deve acessar sonho de A");
});

test("recuperação não revela se o email existe", async () => {
  const r = await req(PORT, "POST", "/api/request-password-reset", { email: `inexistente+${Date.now()}@test.test` });
  assert.equal(r.status, 200);
  assert.match(r.data.message, /cadastrado/i);
});

test("exclusão exige senha atual e é efetiva", async () => {
  const email = `delete+${Date.now()}@test.test`;
  await req(PORT, "POST", "/api/register", { email, password: "senha-correta-123", displayName: "Excluir" });
  const login = await req(PORT, "POST", "/api/login", { email, password: "senha-correta-123" });
  const ck = cookieFrom(login);

  const denied = await req(PORT, "DELETE", "/api/account", { password: "senha-errada" }, ck);
  assert.equal(denied.status, 403, "senha errada deve ser rejeitada");
  assert.equal((await req(PORT, "GET", "/api/me", null, ck)).status, 200, "conta ainda deve existir");

  const deleted = await req(PORT, "DELETE", "/api/account", { password: "senha-correta-123" }, ck);
  assert.equal(deleted.status, 200);
  assert.equal((await req(PORT, "GET", "/api/me", null, ck)).status, 401, "sessão deve ser inválida após exclusão");
});

// ── Server B (email intercepted) tests ────────────────────────────────────

test("registro com email: verificationRequired=true e email interceptado", async () => {
  const email = `verify+${Date.now()}@somnia.test`;
  const reg = await req(PORT + 1, "POST", "/api/register", { email, password: "senha-teste-123", displayName: "Verif" });
  assert.equal(reg.status, 201);
  assert.equal(reg.data.verificationRequired, true);

  // Login deve falhar antes da verificação
  const loginBefore = await req(PORT + 1, "POST", "/api/login", { email, password: "senha-teste-123" });
  assert.equal(loginBefore.status, 403, "não deve entrar antes de verificar email");

  // Recuperar email interceptado
  const emails = await req(PORT + 1, "GET", "/api/_test/emails");
  assert.equal(emails.status, 200);
  const sent = emails.data.emails.find(m => m.to === email);
  assert.ok(sent, "email de verificação deve ter sido interceptado");

  // Extrair token do link no HTML
  const match = sent.html.match(/verify-email\?token=([A-Za-z0-9%_-]+)/);
  assert.ok(match, "link de verificação deve estar no HTML");
  const token = decodeURIComponent(match[1]);

  // Confirmar e-mail via redirect
  const verifyR = await fetch(`http://127.0.0.1:${PORT + 1}/api/verify-email?token=${encodeURIComponent(token)}`, { redirect: "manual" });
  assert.ok([301, 302].includes(verifyR.status), "deve redirecionar");
  assert.match(verifyR.headers.get("location") || "", /verified=1/);

  // Agora login deve funcionar
  const loginAfter = await req(PORT + 1, "POST", "/api/login", { email, password: "senha-teste-123" });
  assert.equal(loginAfter.status, 200, "deve entrar após verificação");
});

test("token de verificação expirado/inválido redireciona para verified=invalid", async () => {
  const verifyR = await fetch(`http://127.0.0.1:${PORT + 1}/api/verify-email?token=invalid-token-xyz`, { redirect: "manual" });
  assert.ok([301, 302].includes(verifyR.status));
  assert.match(verifyR.headers.get("location") || "", /verified=invalid/);
});

test("replay do mesmo token de verificação falha", async () => {
  const email = `replay+${Date.now()}@somnia.test`;
  await req(PORT + 1, "POST", "/api/register", { email, password: "replay-pass-123", displayName: "Replay" });
  const emails = await req(PORT + 1, "GET", "/api/_test/emails");
  const sent = emails.data.emails.filter(m => m.to === email).at(-1);
  const match = sent.html.match(/verify-email\?token=([A-Za-z0-9%_-]+)/);
  const token = decodeURIComponent(match[1]);

  // Primeira vez deve funcionar
  const r1 = await fetch(`http://127.0.0.1:${PORT + 1}/api/verify-email?token=${encodeURIComponent(token)}`, { redirect: "manual" });
  assert.match(r1.headers.get("location") || "", /verified=1/);

  // Segunda vez (replay) deve falhar
  const r2 = await fetch(`http://127.0.0.1:${PORT + 1}/api/verify-email?token=${encodeURIComponent(token)}`, { redirect: "manual" });
  assert.match(r2.headers.get("location") || "", /verified=invalid/);
});

test("reset de senha: fluxo completo com email interceptado", async () => {
  const email = `reset+${Date.now()}@somnia.test`;
  await req(PORT + 1, "POST", "/api/register", { email, password: "senha-original-123", displayName: "Reset" });
  // Verificar conta
  const emails1 = await req(PORT + 1, "GET", "/api/_test/emails");
  const verifyEmail = emails1.data.emails.filter(m => m.to === email).at(-1);
  const vm = verifyEmail.html.match(/verify-email\?token=([A-Za-z0-9%_-]+)/);
  await fetch(`http://127.0.0.1:${PORT + 1}/api/verify-email?token=${decodeURIComponent(vm[1])}`, { redirect: "manual" });

  // Solicitar reset
  const resetReq = await req(PORT + 1, "POST", "/api/request-password-reset", { email });
  assert.equal(resetReq.status, 200);

  // Recuperar token de reset
  const emails2 = await req(PORT + 1, "GET", "/api/_test/emails");
  const resetEmail = emails2.data.emails.filter(m => m.to === email && m.subject.includes("senha")).at(-1);
  assert.ok(resetEmail, "email de reset deve ter sido interceptado");
  const rm = resetEmail.html.match(/reset=([A-Za-z0-9%_-]+)/);
  assert.ok(rm, "link de reset deve estar no HTML");
  const resetToken = decodeURIComponent(rm[1]);

  // Login com senha antiga ainda deve funcionar antes do reset
  const loginOld = await req(PORT + 1, "POST", "/api/login", { email, password: "senha-original-123" });
  assert.equal(loginOld.status, 200);
  const ckOld = cookieFrom(loginOld);

  // Executar reset
  const resetResult = await req(PORT + 1, "POST", "/api/reset-password", { token: resetToken, password: "nova-senha-456" });
  assert.equal(resetResult.status, 200);

  // Sessão antiga deve ser revogada após reset
  const meOld = await req(PORT + 1, "GET", "/api/me", null, ckOld);
  assert.equal(meOld.status, 401, "sessão antiga deve ser invalidada pelo reset");

  // Login com senha antiga deve falhar
  const loginBad = await req(PORT + 1, "POST", "/api/login", { email, password: "senha-original-123" });
  assert.equal(loginBad.status, 401, "senha antiga deve ser rejeitada");

  // Login com nova senha deve funcionar
  const loginNew = await req(PORT + 1, "POST", "/api/login", { email, password: "nova-senha-456" });
  assert.equal(loginNew.status, 200, "nova senha deve funcionar");

  // Replay do token de reset deve falhar
  const resetReplay = await req(PORT + 1, "POST", "/api/reset-password", { token: resetToken, password: "outra-senha-789" });
  assert.equal(resetReplay.status, 400, "replay do token de reset deve falhar");
});
