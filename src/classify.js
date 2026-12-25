// Classification of a single request. All rules live in rules/rules.json.

import { compileRanges, inRanges } from "./privacy.js";

export function compileRules(rules, ranges) {
  const rx = (p) => new RegExp(p, "i");
  const compiledRanges = {};
  for (const [name, entry] of Object.entries(ranges?.bots || {})) compiledRanges[name] = compileRanges(entry.prefixes);
  return {
    raw: rules,
    categories: rules.categories,
    userAgents: rules.userAgents.map((r) => ({ ...r, re: rx(r.pattern) })),
    probes: rules.probes.map((r) => ({ ...r, re: rx(r.pattern) })),
    payloads: rules.payloads.map((r) => ({ ...r, re: rx(r.pattern) })),
    headerFingerprints: rules.headerFingerprints.map((r) => ({ ...r, re: rx(r.pattern) })),
    ranges: compiledRanges,
    labels: Object.fromEntries([...rules.probes, ...rules.payloads, ...rules.headerFingerprints].map((r) => [r.tag, r.label])),
  };
}

export function safeDecode(s) {
  let out = s || "";
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out.replace(/\+/g, " "));
      if (next === out) break;
      out = next;
    } catch {
      out = out.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(Number.parseInt(h, 16)));
      break;
    }
  }
  return out;
}

export function matchUserAgent(ua, compiled) {
  if (!ua) return null;
  for (const r of compiled.userAgents) if (r.re.test(ua)) return r;
  return null;
}

export function verifyBot(rule, ip, asn, compiled) {
  if (!rule || !rule.verify) return "claims";
  const v = rule.verify;
  if (v.ranges && ip && inRanges(ip, compiled.ranges[v.ranges])) return "verified";
  if (Array.isArray(v.asn) && asn && v.asn.includes(Number(asn))) return "verified";
  return "claims";
}

/**
 * @param {object} req  { method, path, query, ua, headers: Array<[name, value]>, bodyText, ip, asn }
 * @param {object|null} form  result of summarizeForm
 */
export function classify(req, form, compiled) {
  const tags = new Set();
  const path = req.path || "/";
  const decodedPath = safeDecode(path);
  const decodedQuery = safeDecode(req.query || "");
  const headerText = (req.headers || []).map(([k, v]) => `${k}: ${v}`).join("\n");
  const haystack = `${path}\n${decodedPath}\n${req.query || ""}\n${decodedQuery}\n${req.bodyText || ""}\n${safeDecode(req.bodyText || "")}\n${headerText}`;

  for (const p of compiled.payloads) if (p.re.test(haystack)) tags.add(p.tag);
  let badProbe = false;
  for (const p of compiled.probes) {
    if (p.re.test(decodedPath.toLowerCase())) {
      tags.add(p.tag);
      if (!p.good) badProbe = true;
    }
  }
  const headerMap = new Map((req.headers || []).map(([k, v]) => [k.toLowerCase(), v]));
  for (const h of compiled.headerFingerprints) {
    const value = h.header === "user-agent" ? req.ua || "" : headerMap.get(h.header);
    if (value !== undefined && h.re.test(value)) tags.add(h.tag);
  }

  const uaRule = matchUserAgent(req.ua, compiled);
  const verification = uaRule && compiled.categories[uaRule.category]?.good ? verifyBot(uaRule, req.ip, req.asn, compiled) : null;

  const payloadHit = compiled.payloads.some((p) => tags.has(p.tag));
  let category;
  if (payloadHit) category = "exploit_attempt";
  else if (form && (form.kind === "login" || form.kind === "xmlrpc") && form.pwLen !== null) category = "credential_stuffer";
  else if (form && (form.spam || form.kind === "comment" || form.kind === "contact")) category = "spam_bot";
  else if (verification === "verified") category = uaRule.category;
  else if (badProbe) category = "vulnerability_scanner";
  else if (uaRule) category = uaRule.category;
  else category = "unknown";

  return {
    category,
    tags: [...tags],
    botName: uaRule ? uaRule.name : null,
    verification,
  };
}
