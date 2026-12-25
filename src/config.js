// Runtime settings. Every value can be overridden with an environment variable
// (Worker "vars" in wrangler.jsonc, or the environment of the self-hosted server).

const DEFAULTS = {
  // Hostnames that serve the dashboard instead of the trap (comma separated).
  DASHBOARD_HOSTS: "",
  // Optional path prefix that serves the dashboard on the trap host, for single host setups.
  DASHBOARD_PATH: "",
  // ISO time of the launch. If empty, the first request ever seen becomes the launch time.
  LAUNCH_TIME: "",
  // Site name shown on the fake pages.
  SITE_NAME: "Northwind Studio",
  // Raw events older than this many days are deleted. Aggregates are kept forever.
  RAW_RETENTION_DAYS: "30",
  // Hard cap on stored raw events. The oldest are deleted first.
  MAX_EVENTS: "200000",
  // Per bot (IP hash) limit of stored events per minute. Extra requests are only counted.
  PER_BOT_PER_MINUTE: "20",
  // Per bot limit of stored events per day.
  PER_BOT_PER_DAY: "500",
  // Global limit of fully stored events per day. About 15 rows are written per stored event,
  // so 5000 keeps a busy day under the D1 free tier of 100,000 rows written.
  DAILY_EVENT_BUDGET: "5000",
  // Bytes of request body that are read and kept (after redaction).
  MAX_BODY_BYTES: "4096",
  // Seconds the public stats are cached.
  STATS_CACHE_SECONDS: "120",
  // Show the /24 or /48 network prefix on the public dashboard. Off by default.
  PUBLIC_PREFIXES: "false",
  // Guarda o IP completo de cada visita e mostra-o no painel. Apagado junto com o evento.
  STORE_IPS: "false",
  // Title of the dashboard.
  DASHBOARD_TITLE: "Live bot trap",
};

export function loadConfig(env = {}) {
  const v = (k) => (env[k] !== undefined && env[k] !== null && env[k] !== "" ? String(env[k]) : DEFAULTS[k]);
  const int = (k) => {
    const n = Number.parseInt(v(k), 10);
    return Number.isFinite(n) && n >= 0 ? n : Number.parseInt(DEFAULTS[k], 10);
  };
  const dashPath = v("DASHBOARD_PATH").replace(/\/+$/, "");
  return {
    dashboardHosts: v("DASHBOARD_HOSTS").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean),
    dashboardPath: dashPath && !dashPath.startsWith("/") ? "/" + dashPath : dashPath,
    launchTime: parseTime(v("LAUNCH_TIME")),
    siteName: v("SITE_NAME"),
    retentionDays: int("RAW_RETENTION_DAYS"),
    maxEvents: int("MAX_EVENTS"),
    perBotPerMinute: int("PER_BOT_PER_MINUTE"),
    perBotPerDay: int("PER_BOT_PER_DAY"),
    dailyBudget: int("DAILY_EVENT_BUDGET"),
    maxBodyBytes: Math.min(int("MAX_BODY_BYTES"), 16384),
    statsCacheSeconds: int("STATS_CACHE_SECONDS"),
    publicPrefixes: v("PUBLIC_PREFIXES") === "true",
    storeIps: v("STORE_IPS") === "true",
    dashboardTitle: v("DASHBOARD_TITLE"),
  };
}

function parseTime(s) {
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}
