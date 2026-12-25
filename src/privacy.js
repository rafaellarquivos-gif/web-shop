// IP handling: a salted hash (for counting unique bots) and a coarse network prefix.
// The full address is stored only when STORE_IPS is "true" (see app.js).

export function parseIPv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

export function parseIPv6(ip) {
  if (!ip || !ip.includes(":")) return null;
  let s = ip.split("%")[0];
  // IPv4 mapped tail, for example ::ffff:192.0.2.1
  const tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (tail) {
    const v4 = parseIPv4(tail[1]);
    if (v4 === null) return null;
    s = s.slice(0, -tail[1].length) + ((v4 >>> 16) & 0xffff).toString(16) + ":" + (v4 & 0xffff).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...rest];
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) + BigInt(Number.parseInt(g, 16));
  }
  return n;
}

// Coarse prefix: /24 for IPv4, /48 for IPv6.
export function ipPrefix(ip) {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return `${v4 >>> 24}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.0/24`;
  const v6 = parseIPv6(ip);
  if (v6 !== null) {
    const top = v6 >> 80n;
    const g = [(top >> 32n) & 0xffffn, (top >> 16n) & 0xffffn, top & 0xffffn].map((x) => x.toString(16));
    return `${g.join(":")}::/48`;
  }
  return "unknown";
}

// Compile a list of CIDR strings into fast matchers.
export function compileRanges(prefixes) {
  const v4 = [];
  const v6 = [];
  for (const p of prefixes) {
    const [addr, lenStr] = p.split("/");
    const len = Number(lenStr);
    const a4 = parseIPv4(addr);
    if (a4 !== null) {
      const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
      v4.push([(a4 & mask) >>> 0, mask]);
      continue;
    }
    const a6 = parseIPv6(addr);
    if (a6 !== null) {
      const shift = BigInt(128 - len);
      v6.push([a6 >> shift, shift]);
    }
  }
  return { v4, v6 };
}

export function inRanges(ip, compiled) {
  if (!compiled) return false;
  const a4 = parseIPv4(ip);
  if (a4 !== null) return compiled.v4.some(([net, mask]) => ((a4 & mask) >>> 0) === net);
  const a6 = parseIPv6(ip);
  if (a6 !== null) return compiled.v6.some(([net, shift]) => a6 >> shift === net);
  return false;
}

export function monthKey(ts) {
  const d = new Date(ts);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

export function randomSalt() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// Salted SHA-256, shortened. The salt rotates every month, so the same IP gets
// a different id next month and old ids cannot be linked to new ones.
export async function hashIp(ip, salt) {
  const data = new TextEncoder().encode(`${salt}|${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].slice(0, 10).map((x) => x.toString(16).padStart(2, "0")).join("");
}
