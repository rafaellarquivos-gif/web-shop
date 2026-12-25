// Writes to the database: schema, salts, rate limits, events and aggregates.

import { SCHEMA } from "./schema.js";
import { monthKey, randomSalt } from "./privacy.js";

const schemaReady = new WeakMap();
const saltCache = new Map();
let launchCache = null;

export async function ensureSchema(db) {
  if (schemaReady.get(db)) return;
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
  // Bancos criados antes da coluna "ip": acrescenta-a sem mexer nos dados.
  if (!(await db.prepare("SELECT 1 AS found FROM pragma_table_info('events') WHERE name = 'ip'").first())) {
    try {
      await db.prepare("ALTER TABLE events ADD COLUMN ip TEXT").run();
    } catch (err) {
      // Outra instância pode ter acrescentado a coluna ao mesmo tempo.
      if (!/duplicate column/i.test(String(err && err.message))) throw err;
    }
  }
  schemaReady.set(db, true);
}

export async function getSalt(db, ts) {
  const month = monthKey(ts);
  const cached = saltCache.get(month);
  if (cached) return cached;
  const key = `salt:${month}`;
  await db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)").bind(key, randomSalt()).run();
  const row = await db.prepare("SELECT value FROM meta WHERE key = ?1").bind(key).first();
  saltCache.clear();
  saltCache.set(month, row.value);
  return row.value;
}

export async function getLaunch(db, cfg, now) {
  if (cfg.launchTime) return cfg.launchTime;
  if (launchCache) return launchCache;
  await db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('launch', ?1)").bind(String(now)).run();
  const row = await db.prepare("SELECT value FROM meta WHERE key = 'launch'").first();
  launchCache = Number(row.value);
  return launchCache;
}

// Higher rank wins when a bot shows several behaviours.
const RANK = ["search_crawler", "ai_crawler", "seo_bot", "uptime_monitor", "link_preview", "feed_reader", "unknown", "http_client", "internet_scanner", "vulnerability_scanner", "spam_bot", "credential_stuffer", "exploit_attempt"];
const rankSql = (expr) => `(CASE ${expr} ${RANK.map((c, i) => `WHEN '${c}' THEN ${i}`).join(" ")} ELSE -1 END)`;

export function dayKey(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

// Requests over the limits never touch the database. They are counted in memory
// and flushed as a few aggregate rows about once a minute per isolate.
const LOCAL_LIMIT_PER_MIN = 120;
const FLUSH_EVERY_MS = 60000;
const local = { window: 0, perBot: new Map(), dropped: new Map(), lastFlush: 0, muted: new Map(), budgetDay: null };

export function localGate(botId, ts) {
  if (local.budgetDay === dayKey(ts)) return false;
  const until = local.muted.get(botId);
  if (until !== undefined) {
    if (ts < until) return false;
    local.muted.delete(botId);
  }
  const minute = Math.floor(ts / 60000);
  if (minute !== local.window) {
    local.window = minute;
    local.perBot.clear();
    if (local.muted.size > 5000) local.muted.clear();
  }
  const n = (local.perBot.get(botId) || 0) + 1;
  local.perBot.set(botId, n);
  return n <= LOCAL_LIMIT_PER_MIN;
}

export function countDropped(ts, category) {
  const key = `${Math.floor(ts / 3600000)}|${category}`;
  local.dropped.set(key, (local.dropped.get(key) || 0) + 1);
}

export async function flushDropped(db, now, force = false) {
  if (!local.dropped.size) return;
  if (!force && now - local.lastFlush < FLUSH_EVERY_MS) return;
  local.lastFlush = now;
  const entries = [...local.dropped.entries()];
  local.dropped.clear();
  const stmts = [];
  let total = 0;
  for (const [key, n] of entries) {
    const [hour, category] = key.split("|");
    total += n;
    stmts.push(db.prepare("INSERT INTO agg_hour (hour, category, n) VALUES (?1, ?2, ?3) ON CONFLICT(hour, category) DO UPDATE SET n = n + ?3").bind(Number(hour), category, n));
  }
  stmts.push(db.prepare("INSERT INTO daily (day, dropped) VALUES (?1, ?2) ON CONFLICT(day) DO UPDATE SET dropped = dropped + ?2").bind(dayKey(now), total));
  await db.batch(stmts);
}

// Delay buckets for the median: exact minute in the first hour, 10 minutes in
// the first day, then hours.
export function delayBucket(ms) {
  const m = Math.max(0, Math.floor(ms / 60000));
  if (m < 60) return m;
  if (m < 1440) return Math.floor(m / 10) * 10;
  return Math.floor(m / 60) * 60;
}

/**
 * Stores one classified event. Returns "stored" or "limited".
 * @param {object} ev  event fields, already redacted
 * @param {number} launch  launch time in ms
 */
export async function recordEvent(db, cfg, ev, launch) {
  const day = dayKey(ev.ts);
  const hour = Math.floor(ev.ts / 3600000);
  const [botRes, dayRes] = await db.batch([
    db.prepare(`INSERT INTO bots (id, first_ts, last_ts, hits, win_start, win_n, day, day_n, category, country, asn)
      VALUES (?1, ?2, ?2, 1, ?2, 1, ?3, 1, ?4, ?5, ?6)
      ON CONFLICT(id) DO UPDATE SET
        last_ts = ?2,
        hits = hits + 1,
        win_n = CASE WHEN ?2 - win_start >= 60000 THEN 1 ELSE win_n + 1 END,
        win_start = CASE WHEN ?2 - win_start >= 60000 THEN ?2 ELSE win_start END,
        day_n = CASE WHEN day = ?3 THEN day_n + 1 ELSE 1 END,
        day = ?3,
        category = CASE WHEN ${rankSql("?4")} > ${rankSql("category")} THEN ?4 ELSE category END
      RETURNING first_ts, hits, win_start, win_n, day_n`).bind(ev.bot, ev.ts, day, ev.category, ev.country, ev.asn),
    db.prepare("INSERT INTO daily (day, seen) VALUES (?1, 1) ON CONFLICT(day) DO UPDATE SET seen = seen + 1 RETURNING stored").bind(day),
  ]);
  const b = botRes.results[0];
  const storedToday = dayRes.results[0].stored;
  const overMinute = b.win_n > cfg.perBotPerMinute;
  const overDay = b.day_n > cfg.perBotPerDay;
  const overBudget = storedToday >= cfg.dailyBudget;

  const hourStmt = db.prepare("INSERT INTO agg_hour (hour, category, n) VALUES (?1, ?2, 1) ON CONFLICT(hour, category) DO UPDATE SET n = n + 1").bind(hour, ev.category);
  const extra = [];
  if (b.hits === 1 && ev.ts >= launch) {
    // A new bot: keep running totals so the dashboard never scans the bots table.
    extra.push(db.prepare("INSERT INTO bot_totals (id, n, sum_delay) VALUES (1, 1, ?1) ON CONFLICT(id) DO UPDATE SET n = n + 1, sum_delay = sum_delay + ?1").bind(ev.ts - launch));
    extra.push(db.prepare("INSERT INTO agg_delay (bucket, n) VALUES (?1, 1) ON CONFLICT(bucket) DO UPDATE SET n = n + 1").bind(delayBucket(ev.ts - launch)));
  }
  if (overMinute || overDay || overBudget) {
    // Remember the verdict in memory, so the next requests of this bot cost nothing.
    if (overBudget) local.budgetDay = day;
    else if (overDay) local.muted.set(ev.bot, Date.parse(`${day}T00:00:00Z`) + 86400000);
    else local.muted.set(ev.bot, b.win_start + 60000);
    await db.batch([hourStmt, db.prepare("UPDATE daily SET limited = limited + 1 WHERE day = ?1").bind(day), ...extra]);
    return "limited";
  }

  const stmts = [
    db.prepare(`INSERT INTO events (ts, method, path, query, ua, headers, bot, prefix, country, asn, as_org, proto, tls, category, tags, bot_name, verification, status, form_kind, form, ip)
      VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)`).bind(
      ev.ts, ev.method, ev.path, ev.query, ev.ua, JSON.stringify(ev.headers), ev.bot, ev.prefix, ev.country, ev.asn, ev.asOrg,
      ev.proto, ev.tls, ev.category, ev.tags.join(","), ev.botName, ev.verification, ev.status, ev.form ? ev.form.kind : null, ev.form ? JSON.stringify(ev.form) : null, ev.ip || null,
    ),
    hourStmt,
    db.prepare("INSERT INTO agg_path (path, n, tag, first_ts) VALUES (?1, 1, ?2, ?3) ON CONFLICT(path) DO UPDATE SET n = n + 1").bind(ev.path.slice(0, 200), ev.tags[0] || null, ev.ts),
    db.prepare("INSERT INTO agg_ua (ua, n, category) VALUES (?1, 1, ?2) ON CONFLICT(ua) DO UPDATE SET n = n + 1").bind((ev.ua || "(empty)").slice(0, 300), ev.category),
    db.prepare("INSERT INTO agg_country (country, n) VALUES (?1, 1) ON CONFLICT(country) DO UPDATE SET n = n + 1").bind(ev.country || "??"),
    db.prepare("UPDATE daily SET stored = stored + 1 WHERE day = ?1").bind(day),
    // Keeps the earliest request per kind, even when two arrive at once and finish out of order.
    db.prepare("INSERT INTO agg_first (category, ts, path, bot_name, country, asn, as_org) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(category) DO UPDATE SET ts = excluded.ts, path = excluded.path, bot_name = excluded.bot_name, country = excluded.country, asn = excluded.asn, as_org = excluded.as_org WHERE excluded.ts < agg_first.ts").bind(ev.category, ev.ts, ev.path.slice(0, 200), ev.botName, ev.country, ev.asn, ev.asOrg),
  ];
  // Cloudflare names networks per address block, so one ASN can carry several names
  // (AS16509 is "Amazon" for most blocks and a customer's name for others). When the
  // names disagree the label becomes "" and the dashboard shows only the number.
  if (ev.asn) stmts.push(db.prepare("INSERT INTO agg_asn (asn, as_org, n) VALUES (?1, ?2, 1) ON CONFLICT(asn) DO UPDATE SET n = n + 1, as_org = CASE WHEN excluded.as_org IS NULL THEN as_org WHEN as_org IS NULL THEN excluded.as_org WHEN as_org = excluded.as_org THEN as_org ELSE '' END").bind(ev.asn, ev.asOrg));
  for (const tag of ev.tags.slice(0, 6)) stmts.push(db.prepare("INSERT INTO agg_tag (tag, n, first_ts) VALUES (?1, 1, ?2) ON CONFLICT(tag) DO UPDATE SET n = n + 1").bind(tag, ev.ts));
  if (ev.botName && ev.verification) stmts.push(db.prepare("INSERT INTO agg_botname (name, verification, n) VALUES (?1, ?2, 1) ON CONFLICT(name, verification) DO UPDATE SET n = n + 1").bind(ev.botName, ev.verification));
  stmts.push(...extra);
  if (ev.form) {
    stmts.push(db.prepare("INSERT INTO agg_form (kind, n, pw_common) VALUES (?1, 1, ?2) ON CONFLICT(kind) DO UPDATE SET n = n + 1, pw_common = pw_common + ?2").bind(ev.form.kind, ev.form.pwCommon ? 1 : 0));
    if (ev.form.user && !ev.form.user.startsWith("[")) stmts.push(db.prepare("INSERT INTO agg_user (user, n) VALUES (?1, 1) ON CONFLICT(user) DO UPDATE SET n = n + 1").bind(ev.form.user));
  }
  await db.batch(stmts);
  return "stored";
}

// Retention: delete old raw events, enforce the cap, trim long tail aggregates, drop old salts.
export async function maintenance(db, cfg, now) {
  await ensureSchema(db);
  const cutoff = now - cfg.retentionDays * 86400000;
  const stmts = [
    db.prepare("DELETE FROM events WHERE ts < ?1").bind(cutoff),
    db.prepare("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)").bind(cfg.maxEvents),
    db.prepare("DELETE FROM agg_path WHERE path NOT IN (SELECT path FROM agg_path ORDER BY n DESC LIMIT 5000)"),
    db.prepare("DELETE FROM agg_ua WHERE ua NOT IN (SELECT ua FROM agg_ua ORDER BY n DESC LIMIT 3000)"),
    db.prepare("DELETE FROM agg_user WHERE user NOT IN (SELECT user FROM agg_user ORDER BY n DESC LIMIT 500)"),
    db.prepare("DELETE FROM meta WHERE key LIKE 'salt:%' AND key < ?1").bind(`salt:${monthKey(now)}`),
    // Bot ids from earlier months can never match again (the salt changed), so their rows can go.
    db.prepare("DELETE FROM bots WHERE last_ts < ?1").bind(Date.parse(`${monthKey(now)}-01T00:00:00Z`)),
    db.prepare("INSERT INTO meta (key, value) VALUES ('maintenance', ?1) ON CONFLICT(key) DO UPDATE SET value = ?1").bind(String(now)),
  ];
  await db.batch(stmts);
  await flushDropped(db, now, true);
}

export function resetCachesForTests() {
  saltCache.clear();
  launchCache = null;
  local.window = 0;
  local.perBot.clear();
  local.dropped.clear();
  local.lastFlush = 0;
  local.muted.clear();
  local.budgetDay = null;
}
