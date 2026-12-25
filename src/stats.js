// Statistics for the dashboard: never a password or an unmasked username.
// IP addresses are included only when STORE_IPS is "true".

import { ensureSchema, getLaunch } from "./store.js";

const all = async (db, sql, ...args) => (await db.prepare(sql).bind(...args).all()).results || [];
const one = async (db, sql, ...args) => (await db.prepare(sql).bind(...args).first()) || {};

const HOUR = 3600000;
const EARLY_MS = 12 * HOUR;
const EARLY_BUCKET = 10 * 60000;

export async function computeStats(db, cfg, compiled, now) {
  await ensureSchema(db);
  const launch = await getLaunch(db, cfg, now);
  const sinceHour = Math.floor(launch / HOUR);

  const fromHour = Math.max(sinceHour, Math.floor(now / HOUR) - 24 * 14 + 1);
  const [totals, daily, botsAgg, delays, firsts, hours, paths, uas, countries, asns, tags, botnames, forms, users] = await Promise.all([
    one(db, "SELECT COALESCE(SUM(seen), 0) + COALESCE(SUM(dropped), 0) AS requests FROM daily"),
    one(db, "SELECT COALESCE(SUM(stored), 0) AS stored, COALESCE(SUM(limited), 0) AS limited, COALESCE(SUM(dropped), 0) AS dropped FROM daily"),
    one(db, "SELECT n AS bots, sum_delay FROM bot_totals WHERE id = 1"),
    all(db, "SELECT bucket, n FROM agg_delay ORDER BY bucket"),
    all(db, "SELECT category, ts, path, bot_name, country, asn, as_org FROM agg_first WHERE ts >= ?1 ORDER BY ts", launch),
    all(db, "SELECT hour, category, n FROM agg_hour WHERE hour >= ?1 ORDER BY hour", fromHour),
    all(db, "SELECT path, n, tag FROM agg_path ORDER BY n DESC LIMIT 15"),
    all(db, "SELECT ua, n, category FROM agg_ua ORDER BY n DESC LIMIT 15"),
    all(db, "SELECT country, n FROM agg_country ORDER BY n DESC LIMIT 20"),
    all(db, "SELECT asn, as_org, n FROM agg_asn ORDER BY n DESC LIMIT 15"),
    all(db, "SELECT tag, n, first_ts FROM agg_tag ORDER BY n DESC"),
    all(db, "SELECT name, verification, n FROM agg_botname ORDER BY n DESC LIMIT 40"),
    all(db, "SELECT kind, n, pw_common FROM agg_form ORDER BY n DESC"),
    all(db, "SELECT user, n FROM agg_user ORDER BY n DESC LIMIT 12"),
  ]);

  // Median delay between launch and the first visit of each bot, from the bucketed histogram.
  const count = botsAgg.bots || 0;
  let median = null;
  if (count > 0) {
    let seen = 0;
    const half = Math.ceil(count / 2);
    for (const d of delays) {
      seen += d.n;
      if (seen >= half) {
        median = d.bucket * 60000;
        break;
      }
    }
  }

  const recentForms = await all(db, "SELECT id, ts, path, form_kind, form, category, country, ip, prefix FROM events WHERE form_kind IS NOT NULL ORDER BY id DESC LIMIT 15");
  const recentExploits = await all(db, "SELECT id, ts, method, path, query, tags, country, asn, as_org, ip, prefix FROM events WHERE category = 'exploit_attempt' ORDER BY id DESC LIMIT 12");

  // Só as visitas guardadas mais recentes, para caber no plano gratuito do D1.
  const topIps = cfg.storeIps
    ? await all(db, `SELECT ip, COUNT(*) AS n, MAX(ts) AS last_ts, MAX(country) AS country, MAX(as_org) AS as_org, SUM(category = 'exploit_attempt') AS exploits, SUM(category = 'credential_stuffer') AS logins
        FROM (SELECT ip, ts, country, as_org, category FROM events ORDER BY id DESC LIMIT 2000) WHERE ip IS NOT NULL GROUP BY ip ORDER BY n DESC, last_ts DESC LIMIT 20`)
    : null;

  const categories = {};
  const byHour = new Map();
  for (const h of hours) {
    categories[h.category] = (categories[h.category] || 0) + h.n;
    if (!byHour.has(h.hour)) byHour.set(h.hour, {});
    byHour.get(h.hour)[h.category] = h.n;
  }
  const allCats = await all(db, "SELECT category, SUM(n) AS n FROM agg_hour WHERE hour >= ?1 GROUP BY category ORDER BY n DESC", sinceHour);

  const first = firsts.length ? firsts.reduce((a, b) => (b.ts < a.ts ? b : a)) : null;
  const labels = compiled.labels;

  // A young trap has only an hour or two of data, so its timeline uses 10 minute
  // buckets read from the stored events instead of the hourly totals.
  let early = null;
  if (now - launch < EARLY_MS) {
    const rows = await all(db, "SELECT (ts - ?1) / ?2 AS b, category, COUNT(*) AS n FROM events WHERE ts >= ?1 GROUP BY b, category", launch, EARLY_BUCKET);
    early = { size: EARLY_BUCKET, rows: rows.map((r) => ({ b: Math.floor(r.b), category: r.category, n: r.n })) };
  }

  return {
    generatedAt: now,
    launch,
    title: cfg.dashboardTitle,
    totals: {
      requests: totals.requests || 0,
      bots: count,
      stored: daily.stored || 0,
      rateLimited: (daily.limited || 0) + (daily.dropped || 0),
    },
    firstBot: first ? { ts: first.ts, delayMs: first.ts - launch, category: first.category, botName: first.bot_name, path: first.path, country: first.country, asn: first.asn, asOrg: first.as_org } : null,
    firstByCategory: firsts.map((f) => ({ category: f.category, delayMs: f.ts - launch, botName: f.bot_name, path: f.path, country: f.country, asOrg: f.as_org })),
    delays: { count, medianMs: median, avgMs: count ? Math.round(botsAgg.sum_delay / count) : null },
    hourlyFrom: fromHour * HOUR,
    early,
    categories: allCats.map((c) => ({ category: c.category, label: compiled.categories[c.category]?.label || c.category, good: !!compiled.categories[c.category]?.good, n: c.n })),
    hourly: [...byHour.entries()].map(([hour, cats]) => ({ t: hour * HOUR, c: cats })),
    topPaths: paths.map((p) => ({ path: p.path, n: p.n, tag: p.tag, label: p.tag ? labels[p.tag] || p.tag : null })),
    topUserAgents: uas.map((u) => ({ ua: u.ua, n: u.n, category: u.category })),
    countries: countries.map((c) => ({ country: c.country, n: c.n })),
    asns: asns.map((a) => ({ asn: a.asn, org: a.as_org, n: a.n })),
    topIps: topIps ? topIps.map((r) => ({ ip: r.ip, n: r.n, lastTs: r.last_ts, country: r.country, asOrg: r.as_org, exploits: r.exploits, logins: r.logins })) : null,
    attacks: tags.filter((t) => compiled.payloads.some((p) => p.tag === t.tag)).map((t) => ({ tag: t.tag, label: labels[t.tag] || t.tag, n: t.n, firstDelayMs: t.first_ts - launch })),
    probes: tags.filter((t) => compiled.probes.some((p) => p.tag === t.tag)).map((t) => ({ tag: t.tag, label: labels[t.tag] || t.tag, good: !!compiled.probes.find((p) => p.tag === t.tag)?.good, n: t.n, firstDelayMs: t.first_ts - launch })),
    goodBots: summarizeBotNames(botnames),
    forms: {
      byKind: forms.map((f) => ({ kind: f.kind, n: f.n, commonPasswords: f.pw_common })),
      usernames: users.map((u) => ({ user: u.user, n: u.n })),
      recent: recentForms.map((r) => ({ ...publicForm(r), ip: shownIp(r, cfg) })),
    },
    exploits: recentExploits.map((e) => ({ id: e.id, ts: e.ts, method: e.method, path: e.path, query: e.query ? e.query.slice(0, 240) : "", tags: e.tags ? e.tags.split(",") : [], country: e.country, asOrg: e.as_org, ip: shownIp(e, cfg) })),
    categoryLabels: Object.fromEntries(Object.entries(compiled.categories).map(([k, v]) => [k, { label: v.label, good: !!v.good }])),
  };
}

function summarizeBotNames(rows) {
  const map = new Map();
  for (const r of rows) {
    if (!map.has(r.name)) map.set(r.name, { name: r.name, verified: 0, claims: 0 });
    map.get(r.name)[r.verification === "verified" ? "verified" : "claims"] += r.n;
  }
  return [...map.values()].sort((a, b) => b.verified + b.claims - (a.verified + a.claims)).slice(0, 20);
}

// Visitas antigas, de antes de STORE_IPS, só têm a rede (/24 ou /48).
function shownIp(r, cfg) {
  return cfg.storeIps ? r.ip || r.prefix || undefined : undefined;
}

function publicForm(r) {
  let f = {};
  try {
    f = JSON.parse(r.form || "{}");
  } catch {
    f = {};
  }
  return {
    id: r.id,
    ts: r.ts,
    path: r.path,
    kind: r.form_kind,
    category: r.category,
    country: r.country,
    user: f.user || null,
    passwordLength: f.pwLen ?? null,
    commonPassword: !!f.pwCommon,
    links: f.links || 0,
    preview: (f.body || "").slice(0, 300),
  };
}

export async function liveEvents(db, cfg, afterId, limit = 40) {
  await ensureSchema(db);
  const rows = afterId
    ? await all(db, "SELECT id, ts, method, path, query, ua, bot, prefix, country, asn, as_org, category, tags, bot_name, verification, status, form_kind, ip FROM events WHERE id > ?1 ORDER BY id DESC LIMIT ?2", afterId, limit)
    : await all(db, "SELECT id, ts, method, path, query, ua, bot, prefix, country, asn, as_org, category, tags, bot_name, verification, status, form_kind, ip FROM events ORDER BY id DESC LIMIT ?1", limit);
  return rows.map((r) => ({
    id: r.id,
    ts: r.ts,
    method: r.method,
    path: r.path.slice(0, 160),
    query: r.query ? r.query.slice(0, 160) : "",
    ua: (r.ua || "").slice(0, 160),
    // Short pseudonymous id, derived from the salted hash. Lets you follow one bot in the feed.
    bot: r.bot.slice(0, 6),
    ip: shownIp(r, cfg),
    prefix: cfg.publicPrefixes ? r.prefix : undefined,
    country: r.country,
    asn: r.asn,
    asOrg: r.as_org,
    category: r.category,
    tags: r.tags ? r.tags.split(",").filter(Boolean) : [],
    botName: r.bot_name,
    verification: r.verification,
    status: r.status,
    form: r.form_kind,
  }));
}
