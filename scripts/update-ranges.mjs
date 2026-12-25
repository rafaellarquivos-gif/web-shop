// Refreshes rules/verified-ranges.json from the IP lists that crawler operators publish.
// Run it by hand now and then: node scripts/update-ranges.mjs
// (The trap itself never makes outbound requests; this script is a maintenance tool.)
import { readFileSync, writeFileSync } from "node:fs";

const file = new URL("../rules/verified-ranges.json", import.meta.url);
const data = JSON.parse(readFileSync(file, "utf8"));

for (const [name, entry] of Object.entries(data.bots)) {
  try {
    const res = await fetch(entry.source, { headers: { "user-agent": "web-honeypot range updater" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    const prefixes = [...new Set((json.prefixes || []).map((p) => p.ipv4Prefix || p.ipv6Prefix).filter(Boolean))].sort();
    if (!prefixes.length) throw new Error("no prefixes in the response");
    console.log(`${name}: ${entry.prefixes.length} -> ${prefixes.length}`);
    entry.prefixes = prefixes;
  } catch (err) {
    console.error(`${name}: kept the old list (${err.message})`);
  }
}
data.updated = new Date().toISOString().slice(0, 10);
writeFileSync(file, JSON.stringify(data, null, 1) + "\n");
