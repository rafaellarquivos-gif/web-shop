// The request handler shared by the Cloudflare Worker and the self-hosted server.

import rules from "../rules/rules.json" with { type: "json" };
import ranges from "../rules/verified-ranges.json" with { type: "json" };
import { loadConfig } from "./config.js";
import { compileRules, classify } from "./classify.js";
import { makeFormMatchers, summarizeForm, sanitizeQuery } from "./forms.js";
import { hashIp, ipPrefix } from "./privacy.js";
import { hideHost, redactText, redactUserAgent, sanitizeHeaders, truncate } from "./redact.js";
import { fakeResponse } from "./responses.js";
import { ensureSchema, getLaunch, getSalt, localGate, countDropped, flushDropped, recordEvent, maintenance } from "./store.js";
import { computeStats, liveEvents } from "./stats.js";

const compiled = compileRules(rules, ranges);
const formMatchers = makeFormMatchers(rules);

let statsCache = { at: 0, body: null };
let lastMaintenance = 0;

/**
 * @param {Request} request
 * @param {object} env   bindings: DB (D1 compatible), plus string settings
 * @param {object} ctx   { waitUntil(promise) }
 * @param {object} client { ip, country, asn, asOrg, proto, tls }
 * @param {object} assets { fetch(request) } serving the dashboard files
 */
export async function handle(request, env, ctx, client, assets) {
  const cfg = loadConfig(env);
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  // client.now lets the demo builder and the tests replay events at chosen times.
  const now = client && Number.isFinite(client.now) ? client.now : Date.now();

  if (cfg.dashboardHosts.includes(host)) return dashboard(request, url, url.pathname, env, cfg, assets, now);
  if (cfg.dashboardPath && (url.pathname === cfg.dashboardPath || url.pathname.startsWith(cfg.dashboardPath + "/"))) {
    if (url.pathname === cfg.dashboardPath) return Response.redirect(`${url.origin}${cfg.dashboardPath}/`, 301);
    const sub = url.pathname.slice(cfg.dashboardPath.length) || "/";
    return dashboard(request, url, sub, env, cfg, assets, now);
  }
  return trap(request, url, env, ctx, client, cfg, now);
}

async function trap(request, url, env, ctx, client, cfg, now) {
  const method = request.method.toUpperCase();
  const response = fakeResponse(method, url.pathname, url.search, escapeHtml(cfg.siteName));

  // Your own checks can skip recording with a secret header.
  if (env.IGNORE_TOKEN && request.headers.get("x-trap-ignore") === env.IGNORE_TOKEN) {
    response.headers.set("x-trap-ignored", "1");
    return response;
  }
  if (!env.DB) return response;

  let bodyText = "";
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && request.body) bodyText = await readLimited(request, Math.max(cfg.maxBodyBytes * 4, 8192));

  const work = (async () => {
    await ensureSchema(env.DB);
    const launch = await getLaunch(env.DB, cfg, now);
    const salt = await getSalt(env.DB, now);
    const bot = await hashIp(client.ip || "unknown", salt);
    const headers = [...request.headers];
    const ua = request.headers.get("user-agent") || "";
    const query = url.search.slice(1);
    const form = summarizeForm({ method, path: url.pathname, query, contentType: request.headers.get("content-type"), bodyText }, formMatchers, cfg.maxBodyBytes);
    const result = classify({ method, path: url.pathname, query, ua, headers, bodyText, ip: client.ip, asn: client.asn }, form, compiled);

    if (!localGate(bot, now)) {
      countDropped(now, result.category);
      await flushDropped(env.DB, now);
      return;
    }
    if (form && form.body) form.body = hideHost(form.body, url.hostname);
    const ev = {
      ts: now,
      method: truncate(method, 12),
      path: truncate(hideHost(redactText(url.pathname), url.hostname), 512),
      query: truncate(hideHost(sanitizeQuery(query, formMatchers), url.hostname), 1024),
      ua: truncate(redactUserAgent(ua), 400),
      headers: sanitizeHeaders(headers),
      bot,
      prefix: ipPrefix(client.ip || ""),
      ip: cfg.storeIps ? truncate(client.ip || "", 45) : null,
      country: client.country || null,
      asn: client.asn ? Number(client.asn) : null,
      asOrg: client.asOrg ? truncate(client.asOrg, 120) : null,
      proto: client.proto || null,
      tls: client.tls || null,
      category: result.category,
      tags: result.tags,
      botName: result.botName,
      verification: result.verification,
      status: response.status,
      form,
    };
    await recordEvent(env.DB, cfg, ev, launch);
    await flushDropped(env.DB, now);
    if (now - lastMaintenance > 6 * 3600000) {
      lastMaintenance = now;
      await maintenance(env.DB, cfg, now);
    }
  })().catch((err) => console.error("record failed", err && err.message));

  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
  else await work;
  return response;
}

async function readLimited(request, max) {
  try {
    const reader = request.body.getReader();
    const chunks = [];
    let size = 0;
    while (size < max) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
    reader.cancel().catch(() => {});
    const buf = new Uint8Array(Math.min(size, max));
    let off = 0;
    for (const c of chunks) {
      const part = c.subarray(0, Math.min(c.byteLength, buf.length - off));
      buf.set(part, off);
      off += part.byteLength;
      if (off >= buf.length) break;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(buf);
  } catch {
    return "";
  }
}

export const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "cross-origin-opener-policy": "same-origin",
};

function json(data, maxAge) {
  return new Response(JSON.stringify(data), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": `public, max-age=${maxAge}`,
      "access-control-allow-origin": "*",
      ...SECURITY_HEADERS,
    },
  });
}

async function dashboard(request, url, path, env, cfg, assets, now) {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  if (path === "/api/stats") {
    if (!env.DB) return json({ error: "no database bound" }, 5);
    const ttl = cfg.statsCacheSeconds * 1000;
    const fresh = (c) => c && c.body && now >= c.at && now - c.at < ttl;
    if (fresh(statsCache)) return json(statsCache.body, cfg.statsCacheSeconds);
    // A shared copy in the database keeps the expensive queries to about one per minute,
    // no matter how many isolates or visitors there are.
    let shared = null;
    if (ttl > 0) {
      await ensureSchema(env.DB);
      const row = await env.DB.prepare("SELECT value FROM meta WHERE key = 'stats_cache'").first();
      try {
        shared = row ? JSON.parse(row.value) : null;
      } catch {
        shared = null;
      }
    }
    if (fresh(shared)) {
      statsCache = shared;
      return json(shared.body, cfg.statsCacheSeconds);
    }
    const body = await computeStats(env.DB, cfg, compiled, now);
    statsCache = { at: now, body };
    if (ttl > 0) await env.DB.prepare("INSERT INTO meta (key, value) VALUES ('stats_cache', ?1) ON CONFLICT(key) DO UPDATE SET value = ?1").bind(JSON.stringify(statsCache)).run();
    return json(body, cfg.statsCacheSeconds);
  }
  if (path === "/api/live") {
    if (!env.DB) return json({ events: [] }, 5);
    const after = Number.parseInt(url.searchParams.get("after") || "0", 10);
    const events = await liveEvents(env.DB, cfg, Number.isFinite(after) && after > 0 ? after : 0);
    return json({ events, now }, 3);
  }
  if (path === "/api/rules") return json({ version: rules.version, categories: rules.categories, probes: rules.probes.map(({ tag, label }) => ({ tag, label })), payloads: rules.payloads.map(({ tag, label }) => ({ tag, label })) }, 3600);
  if (path === "/robots.txt") {
    const base = cfg.dashboardPath ? `${url.origin}${cfg.dashboardPath}` : url.origin;
    return new Response(`User-agent: *\nAllow: /\n\nSitemap: ${base}/sitemap.xml\n`, { headers: { "content-type": "text/plain; charset=utf-8" } });
  }
  if (path === "/sitemap.xml") {
    const base = cfg.dashboardPath ? `${url.origin}${cfg.dashboardPath}` : url.origin;
    return new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc><changefreq>hourly</changefreq></url></urlset>\n`, { headers: { "content-type": "application/xml; charset=utf-8" } });
  }
  if (!assets) return new Response("Dashboard files are not available", { status: 404 });
  const assetUrl = new URL(url);
  assetUrl.pathname = path === "/" ? "/index.html" : path;
  const res = await assets.fetch(new Request(assetUrl.toString(), { method: request.method, headers: request.headers }));
  let out = new Response(res.body, res);
  if (res.ok && assetUrl.pathname === "/index.html") {
    // Fill in absolute URLs for the canonical link and the social preview image.
    const base = `${url.origin}${cfg.dashboardPath}`;
    const html = (await res.text()).replaceAll("{{CANONICAL}}", `${base}/`).replaceAll("{{ORIGIN}}", base);
    out = new Response(html, { status: 200, headers: res.headers });
    out.headers.set("content-type", "text/html; charset=utf-8");
    out.headers.set("cache-control", "public, max-age=60");
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) out.headers.set(k, v);
  if (!out.headers.has("cache-control")) out.headers.set("cache-control", "public, max-age=300");
  return out;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

export { compiled as compiledRules, maintenance };
