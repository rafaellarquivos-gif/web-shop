import { test } from "node:test";
import assert from "node:assert/strict";
import { fakeResponse } from "../src/responses.js";
import { AWS_ID } from "../src/lures.js";

test("trap pages are marked noindex and never cached", async () => {
  for (const path of ["/", "/wp-login.php", "/.env", "/nope", "/phpmyadmin/"]) {
    const r = fakeResponse("GET", path, "", "Site");
    assert.match(r.headers.get("x-robots-tag"), /noindex/);
    assert.equal(r.headers.get("cache-control"), "no-store");
  }
});

test("the fake .env looks real but cannot work anywhere", async () => {
  const r = fakeResponse("GET", "/.env", "", "Site");
  assert.equal(r.status, 200);
  const body = await r.text();
  assert.doesNotMatch(body, /honeypot|fake|trap/i);
  // AWS key ids are base32: 0, 1, 8 and 9 never appear in a real one.
  assert.match(AWS_ID, /^AKIA[A-Z]{15}9$/);
  for (const [, h] of body.matchAll(/_HOST=(.+)/g)) assert.match(h, /\.internal$/);
  for (const p of ["/.env.production", "/api/.env", "/backend/.env.local"]) assert.equal(fakeResponse("GET", p, "", "Site").status, 200, p);
});

test("request data is never reflected into responses", async () => {
  const evil = "/<script>alert(1)</script>";
  const r = fakeResponse("GET", evil, "?q=<img src=x onerror=alert(1)>", "Site");
  assert.equal(r.status, 404);
  const body = await r.text();
  assert.ok(!body.includes("<script>alert"));
  assert.ok(!body.includes("onerror"));
});

test("fake login pages answer like the real ones", async () => {
  const get = await fakeResponse("GET", "/wp-login.php", "", "Site").text();
  assert.ok(get.includes('name="pwd"'));
  assert.ok(!get.includes('id="login_error"'));
  const post = await fakeResponse("POST", "/wp-login.php", "", "Site").text();
  assert.ok(post.includes('id="login_error"'));
  const pma = await fakeResponse("POST", "/phpmyadmin/index.php", "", "Site").text();
  assert.ok(pma.includes("Cannot log in to the MySQL server"));
  const xmlrpc = await fakeResponse("POST", "/xmlrpc.php", "", "Site").text();
  assert.ok(xmlrpc.includes("Incorrect username or password"));
  const admin = fakeResponse("GET", "/wp-admin/", "", "Site");
  assert.equal(admin.status, 302);
  assert.ok(admin.headers.get("location").startsWith("/wp-login.php"));
});

test("HEAD requests get headers without a body", async () => {
  const r = fakeResponse("HEAD", "/", "", "Site");
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "");
});
