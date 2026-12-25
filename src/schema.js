// Database schema (SQLite, used by Cloudflare D1 and by the self-hosted server).
// Applied lazily with CREATE IF NOT EXISTS, so no migration step is needed.

export const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
  // Raw events, rotated after RAW_RETENTION_DAYS and capped at MAX_EVENTS.
  `CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT,
    ua TEXT,
    headers TEXT,
    bot TEXT NOT NULL,
    prefix TEXT,
    country TEXT,
    asn INTEGER,
    as_org TEXT,
    proto TEXT,
    tls TEXT,
    category TEXT NOT NULL,
    tags TEXT,
    bot_name TEXT,
    verification TEXT,
    status INTEGER,
    form_kind TEXT,
    form TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS events_ts ON events(ts)`,
  `CREATE INDEX IF NOT EXISTS events_form ON events(form_kind) WHERE form_kind IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS events_exploit ON events(category) WHERE category = 'exploit_attempt'`,
  // One row per bot per month (the IP hash salt rotates monthly).
  `CREATE TABLE IF NOT EXISTS bots (
    id TEXT PRIMARY KEY,
    first_ts INTEGER NOT NULL,
    last_ts INTEGER NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    win_start INTEGER NOT NULL DEFAULT 0,
    win_n INTEGER NOT NULL DEFAULT 0,
    day TEXT,
    day_n INTEGER NOT NULL DEFAULT 0,
    category TEXT,
    country TEXT,
    asn INTEGER
  )`,
  // Aggregates, kept forever.
  `CREATE TABLE IF NOT EXISTS agg_hour (hour INTEGER NOT NULL, category TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour, category))`,
  `CREATE TABLE IF NOT EXISTS agg_path (path TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, tag TEXT, first_ts INTEGER)`,
  `CREATE INDEX IF NOT EXISTS agg_path_n ON agg_path(n)`,
  `CREATE TABLE IF NOT EXISTS agg_ua (ua TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, category TEXT)`,
  `CREATE INDEX IF NOT EXISTS agg_ua_n ON agg_ua(n)`,
  `CREATE TABLE IF NOT EXISTS agg_country (country TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS agg_asn (asn INTEGER PRIMARY KEY, as_org TEXT, n INTEGER NOT NULL DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS agg_asn_n ON agg_asn(n)`,
  `CREATE TABLE IF NOT EXISTS agg_tag (tag TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, first_ts INTEGER)`,
  `CREATE TABLE IF NOT EXISTS agg_botname (name TEXT NOT NULL, verification TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (name, verification))`,
  `CREATE TABLE IF NOT EXISTS agg_form (kind TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, pw_common INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS agg_user (user TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS agg_first (category TEXT PRIMARY KEY, ts INTEGER NOT NULL, path TEXT, bot_name TEXT, country TEXT, asn INTEGER, as_org TEXT)`,
  `CREATE TABLE IF NOT EXISTS bot_totals (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL DEFAULT 0, sum_delay INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS agg_delay (bucket INTEGER PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS daily (day TEXT PRIMARY KEY, seen INTEGER NOT NULL DEFAULT 0, stored INTEGER NOT NULL DEFAULT 0, limited INTEGER NOT NULL DEFAULT 0, dropped INTEGER NOT NULL DEFAULT 0)`,
];
