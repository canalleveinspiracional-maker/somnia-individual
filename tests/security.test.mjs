import http from "node:http";
import { test } from "node:test";
import assert from "node:assert/strict";
import process from "node:process";

const BASE = `http://127.0.0.1:${process.env.PORT || 4190}`;
async function req(method, path, body, cookie) {
  const h = { "Content-Type": "application/json" };
  if (cookie) h["Cookie"] = cookie;
  const r = await fetch(BASE + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => ({})), headers: r.headers };
}

test("rotas não autenticadas retornam 401", async () => {
  const { status } = await req("GET", "/api/me");
  assert.equal(status, 401);
});

test("registro e login e logout", async () => {
  const email = `test+${Date.now()}@somnia.test`;
  const { status: s1 } = await req("POST", "/api/register", { email, password: "senha-teste-123", displayName: "Beta" });
  assert.equal(s1, 201);
  const r2 = await req("POST", "/api/login", { email, password: "senha-teste-123" });
  assert.equal(r2.status, 200);
  const cookie = r2.headers.get("set-cookie");
  assert.ok(cookie?.includes("HttpOnly"));
  assert.ok(cookie?.includes("SameSite=Lax"));
  const me = await req("GET", "/api/me", null, cookie.split(";")[0]);
  assert.equal(me.status, 200);
  assert.equal(me.data.user.email, email.toLowerCase());
  const logout = await req("POST", "/api/logout", null, cookie.split(";")[0]);
  assert.equal(logout.status, 200);
});

test("isolamento: usuária A não vê sonho de usuária B", async () => {
  const eA = `a+${Date.now()}@test.test`, eB = `b+${Date.now()}@test.test`;
  for (const e of [eA, eB]) await req("POST", "/api/register", { email: e, password: "senha123!", displayName: "X" });
  const rA = await req("POST", "/api/login", { email: eA, password: "senha123!" });
  const ckA = rA.headers.get("set-cookie").split(";")[0];
  const rB = await req("POST", "/api/login", { email: eB, password: "senha123!" });
  const ckB = rB.headers.get("set-cookie").split(";")[0];
  const dA = await req("POST", "/api/dreams", { text: "Sonho da usuária A com mais de vinte caracteres." }, ckA);
  assert.equal(dA.status, 201);
  const readB = await req("POST", `/api/dreams/${dA.data.id}/read`, {}, ckB);
  assert.equal(readB.status, 404, "Usuária B não deve acessar sonho de A");
});

test("recuperação não revela se o email existe", async () => {
  const r = await req("POST", "/api/request-password-reset", { email: `inexistente+${Date.now()}@test.test` });
  assert.equal(r.status, 200);
  assert.match(r.data.message, /cadastrado/i);
});

test("exclusão exige senha atual", async () => {
  const email = `delete+${Date.now()}@test.test`;
  await req("POST", "/api/register", { email, password: "senha-correta-123", displayName: "Excluir" });
  const login = await req("POST", "/api/login", { email, password: "senha-correta-123" });
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const denied = await req("DELETE", "/api/account", { password: "senha-errada" }, cookie);
  assert.equal(denied.status, 403);
  assert.equal((await req("GET", "/api/me", null, cookie)).status, 200);
  const deleted = await req("DELETE", "/api/account", { password: "senha-correta-123" }, cookie);
  assert.equal(deleted.status, 200);
  assert.equal((await req("GET", "/api/me", null, cookie)).status, 401);
});
