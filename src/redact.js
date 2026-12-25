// Redaction of anything personal or secret before it is stored.
// Bots often replay leaked data, so we treat every submitted value as sensitive.

const RULES = [
  // Private keys and JWTs first, they are long and contain other patterns.
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[private-key]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, "[jwt]"],
  // Well known token formats.
  [/\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}/g, "[api-key]"],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, "[api-key]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/g, "[api-key]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "[api-key]"],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}/g, "[api-key]"],
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, "[api-key]"],
  [/\bAIza[0-9A-Za-z_-]{30,}/g, "[api-key]"],
  [/\bglpat-[A-Za-z0-9_-]{16,}/g, "[api-key]"],
  [/\bnpm_[A-Za-z0-9]{30,}/g, "[api-key]"],
  [/\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{12,}/gi, "$1 [token]"],
  // Emails.
  [/[A-Za-z0-9._%+-]+(@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email]"],
  // IP addresses (bots put their own or their victims' addresses in payloads).
  [/\b(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, "[ip]"],
  [/\b([0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}\b/gi, "[ip]"],
  // Long hex or base64 secrets (32+ chars).
  [/\b[A-Fa-f0-9]{32,}\b/g, "[secret]"],
];

// Long random looking tokens (base64 and friends). Path segments such as
// "phpunit-src-util" are left alone: a secret mixes digits, upper and lower case.
const LONG_TOKEN = /[A-Za-z0-9+_-]{32,}={0,2}/g;
const looksRandom = (t) => /\d/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t) && !/^[A-Za-z]+(-[A-Za-z]+)*$/.test(t);

// Card numbers and phone numbers are matched as digit runs (with spaces or dashes).
const DIGIT_RUN = /(?<![\w.])\+?\d[\d ()-]{6,22}\d(?![\w.])/g;

// Any other run of 13+ digits, also when URL encoded or glued to text: treated as a possible card.
const LONG_NUMBER = /\d(?:(?:%20|%2D|[ +-])?\d){12,}/gi;

function luhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// User agents carry version numbers such as Chrome/131.0.0.0 that look like IPv4
// addresses. Keep "Name/1.2.3.4" product tokens, redact everything else as usual.
export function redactUserAgent(input) {
  if (input === null || input === undefined) return "";
  const kept = [];
  const masked = String(input).replace(/([A-Za-z]\/)((?:\d{1,3}\.){3}\d{1,3})(?![\d.])/g, (m, name, version) => {
    kept.push(version);
    return `${name}\u0000${kept.length - 1}\u0000`;
  });
  return redactText(masked).replace(/\u0000(\d+)\u0000/g, (m, i) => kept[Number(i)] ?? "");
}

export function redactText(input) {
  if (input === null || input === undefined) return "";
  let s = String(input);
  for (const [re, rep] of RULES) s = s.replace(re, rep);
  s = s.replace(LONG_TOKEN, (t) => (looksRandom(t) ? "[secret]" : t));
  s = s.replace(DIGIT_RUN, (m) => {
    const digits = m.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) return "[card]";
    if (digits.length >= 8 && /[ ()+-]/.test(m)) return "[phone]";
    if (digits.length >= 10 && digits.length <= 15) return "[phone]";
    return m;
  });
  return s.replace(LONG_NUMBER, "[long-number]");
}

export function truncate(s, max) {
  if (!s) return "";
  return s.length > max ? s.slice(0, max) + "…[truncated]" : s;
}

// Headers we never store because they carry the client address or are noise.
const DROP_HEADERS = new Set([
  "cf-connecting-ip", "cf-connecting-ipv6", "cf-pseudo-ipv4", "true-client-ip", "x-real-ip",
  "x-forwarded-for", "forwarded", "x-client-ip", "x-originating-ip", "x-cluster-client-ip",
  "cf-ray", "cf-visitor", "cf-ipcountry", "cf-ew-via", "cf-worker", "cdn-loop", "x-forwarded-proto",
  "x-forwarded-host", "x-forwarded-port", "via", "cf-ipcity", "cf-iplatitude", "cf-iplongitude",
  "cf-region", "cf-region-code", "cf-postal-code", "cf-timezone", "cf-metro-code", "cf-ipcontinent",
]);
// Headers whose value is replaced with its length only.
const SECRET_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"]);

export function sanitizeHeaders(headers, maxTotal = 2048) {
  const out = {};
  let total = 0;
  for (const [rawName, rawValue] of headers) {
    const name = rawName.toLowerCase();
    if (DROP_HEADERS.has(name)) continue;
    let value;
    if (SECRET_HEADERS.has(name)) {
      const scheme = /^\s*(basic|bearer|digest|token)\b/i.exec(rawValue);
      value = `[redacted ${rawValue.length} chars${scheme ? ", " + scheme[1].toLowerCase() : ""}]`;
    } else {
      value = truncate(name === "user-agent" ? redactUserAgent(rawValue) : redactText(rawValue), 300);
    }
    total += name.length + value.length;
    if (total > maxTotal) {
      out["…"] = "more headers dropped";
      break;
    }
    out[name] = value;
  }
  return out;
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Replaces the trap's own hostname (and names derived from it, such as the
// backup file /example.zip that scanners try) with [host] or [domain], so the
// public dashboard never advertises the trap and real people do not visit it.
export function hideHost(text, hostname) {
  if (text === null || text === undefined) return "";
  let out = String(text);
  if (!hostname) return out;
  const host = String(hostname).toLowerCase().replace(/\.$/, "");
  const labels = host.split(".").filter(Boolean);
  out = out.replace(new RegExp(escapeRe(host), "gi"), "[host]");
  const base = labels.length >= 2 ? labels[labels.length - 2] : "";
  if (labels.length > 2 && base.length >= 4) out = out.replace(new RegExp(escapeRe(labels.slice(-2).join(".")), "gi"), "[domain]");
  const words = [];
  if (labels.length > 2 && labels[0].length >= 4) words.push([labels[0], "[host]"]);
  if (base.length >= 4) words.push([base, "[domain]"]);
  for (const [word, rep] of words) out = out.replace(new RegExp(`(^|[/=._-])${escapeRe(word)}(?=[._-])`, "gi"), `$1${rep}`);
  return out;
}
