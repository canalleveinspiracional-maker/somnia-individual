import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const system = fs.readFileSync(path.join(root, "prompts/system_individual.md"), "utf8");
const base = fs.readFileSync(path.join(root, "prompts/base_teorica.md"), "utf8");
const server = fs.readFileSync(path.join(root, "server.js"), "utf8");

test("prompt exige profundidade personalizada e perguntas ancoradas", () => {
  assert.match(system, /4 a 7 elementos centrais/i);
  assert.match(system, /Leitura integrativa/);
  assert.match(system, /exatamente 3 perguntas personalizadas/i);
  assert.match(system, /900 a 1\.500 palavras/i);
});

test("prompt mantém limites absolutos de segurança", () => {
  assert.match(system, /sem terapia/i);
  assert.match(system, /Nunca diagnostique/i);
  assert.match(system, /Nunca faça previsão/i);
  assert.match(system, /Não transforme hipótese em fato/i);
  assert.match(base, /não diagnóstico nem comprovação científica/i);
});

test("primeira leitura não recebe histórico de outros sonhos", () => {
  assert.doesNotMatch(server, /Sonhos anteriores desta usuária/);
  assert.match(server, /Sonho atual \(analise isoladamente\)/);
});

test("usa Responses API e tem espaço suficiente para leitura aprofundada", () => {
  assert.match(server, /v1\/responses/);
  assert.match(server, /max_output_tokens: 3500/);
  assert.match(server, /output\[0\]\.content\[0\]\.text/);
});
