import { test } from "node:test";
import assert from "node:assert/strict";
import rules from "../rules/rules.json" with { type: "json" };
import worker from "../src/worker.js";
import { makeFormMatchers, summarizeForm, sanitizeQuery } from "../src/forms.js";
import { redactText } from "../src/redact.js";

const m = makeFormMatchers(rules);
const ctx = { waitUntil() {} };
const env = { DASHBOARD_PATH: "/_dashboard", DASHBOARD_PASSWORD: "senha-ficticia-ção" };
const get = (path, auth, e = env) => worker.fetch(new Request(`https://x.example${path}`, { headers: auth ? { authorization: "Basic " + Buffer.from(auth).toString("base64") } : {} }), e, ctx);

test("painel exige senha e fica fechado sem secret", async () => {
  for (const p of ["/_dashboard", "/_dashboard/", "/_dashboard/api/live", "/_dashboard/api/stats"]) {
    assert.equal((await get(p)).status, 401, p);
    assert.equal((await get(p, "admin:errada")).status, 401, p);
    assert.equal((await get(p, "admin:undefined", { DASHBOARD_PATH: "/_dashboard" })).status, 503, p);
  }
  const ok = await get("/_dashboard/api/rules", `admin:${env.DASHBOARD_PASSWORD}`);
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get("cache-control"), /no-store/);
  assert.equal(ok.headers.get("access-control-allow-origin"), null);
});

test("painel em hostname próprio também exige senha", async () => {
  assert.equal((await get("/", null, { ...env, DASHBOARD_HOSTS: "x.example" })).status, 401);
});

test("a armadilha continua aberta", async () => {
  assert.equal((await get("/")).status, 200);
  assert.equal((await get("/.env")).status, 200);
});

// Número de teste público da Stripe.
test("cartões nunca são guardados, em nenhum formato", () => {
  for (const s of ["4242424242424242", "4242 4242 4242 4242", "4242-4242-4242-4242", "4242+4242+4242+4242", "4242%204242%204242%204242", "cc4242424242424242x"]) {
    assert.doesNotMatch(redactText(s), /4242/, s);
    assert.doesNotMatch(sanitizeQuery(`q=${s}`, m), /4242/, s);
  }
});

test("CVV, validade e dados pessoais são escondidos pelo nome do campo", () => {
  const values = { cvv: "987", "card[exp_month]": "11", expiry: "11/39", "your-name": "Fulana Ficticia", author: "Fulano", cpf: "12345", first_name: "Beltrana" };
  const call = (contentType, bodyText) => summarizeForm({ method: "POST", path: "/checkout", query: "", contentType, bodyText }, m, 4096).body;
  const form = call("application/x-www-form-urlencoded", new URLSearchParams(values).toString());
  const raw = call("application/json", '{"cvv":"987","expiry":"11/39","name":"Fulana Ficticia","cpf":"12345"');
  for (const out of [form, raw]) assert.doesNotMatch(out, /987|11\/39|Fulan|12345|Beltrana/);
  assert.doesNotMatch(sanitizeQuery("cvv=987&cpf=12345", m), /987|12345/);
});
