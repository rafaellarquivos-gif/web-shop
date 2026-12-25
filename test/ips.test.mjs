import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { handle } from "../src/app.js";
import { resetCachesForTests, ensureSchema } from "../src/store.js";
import { SCHEMA } from "../src/schema.js";
import { openD1 } from "../selfhost/d1-sqlite.mjs";

const NOW = Date.UTC(2026, 0, 10, 12, 0, 0);
let env;
beforeEach(() => {
  resetCachesForTests();
  env = { DB: openD1(), LAUNCH_TIME: new Date(NOW).toISOString(), DASHBOARD_HOSTS: "dash.test", STATS_CACHE_SECONDS: "0", STORE_IPS: "true" };
});
const hit = (path, ip, init = {}) => handle(new Request(`https://trap.test${path}`, init), env, null, { ip, country: "NL", asOrg: "Example Hosting", now: NOW + 60000 }, null);
const api = async (name) => (await handle(new Request(`https://dash.test/api/${name}`), env, null, { now: NOW + 120000 }, null)).json();
const login = { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "log=admin&pwd=Ficticia-1" };

test("IPs aparecem no feed, nos ataques, nos formulários e no ranking", async () => {
  await hit("/.env", "203.0.113.5");
  await hit("/?file=../../etc/passwd", "203.0.113.5");
  await hit("/wp-login.php", "2001:db8::7", login);
  assert.deepEqual((await api("live")).events.map((e) => e.ip), ["2001:db8::7", "203.0.113.5", "203.0.113.5"]);
  const s = await api("stats");
  assert.deepEqual(s.topIps.map((r) => [r.ip, r.n, r.exploits, r.logins]), [["203.0.113.5", 2, 1, 0], ["2001:db8::7", 1, 0, 1]]);
  assert.equal(s.exploits[0].ip, "203.0.113.5");
  assert.equal(s.forms.recent[0].ip, "2001:db8::7");
});

test("com STORE_IPS desligado nada é guardado nem mostrado", async () => {
  env.STORE_IPS = "false";
  await hit("/.env", "203.0.113.5");
  assert.equal((await api("live")).events[0].ip, undefined);
  assert.equal((await api("stats")).topIps, null);
  assert.equal((await env.DB.prepare("SELECT ip FROM events").first()).ip, null);
});

test("um banco antigo ganha a coluna sem perder eventos", async () => {
  const old = SCHEMA.map((sql) => sql.replace("form TEXT,\n    ip TEXT", "form TEXT"));
  assert.notDeepEqual(old, SCHEMA);
  await env.DB.batch(old.map((sql) => env.DB.prepare(sql)));
  await env.DB.prepare("INSERT INTO events (ts, method, path, bot, prefix, category) VALUES (?1, 'GET', '/antigo', 'abcdef123', '198.51.100.0/24', 'unknown')").bind(NOW).run();
  await ensureSchema(env.DB);
  await hit("/novo", "203.0.113.9");
  assert.deepEqual((await api("live")).events.map((e) => [e.path, e.ip]), [["/novo", "203.0.113.9"], ["/antigo", "198.51.100.0/24"]]);
});
