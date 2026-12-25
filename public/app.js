// Dashboard client. Every value from the API is untrusted (it comes from bots),
// so it is only ever inserted with textContent, never as HTML.

const API = document.body.dataset.api || "api";
const SUFFIX = document.body.dataset.suffix || "";
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const FAMILY = {
  search_crawler: "good", ai_crawler: "good", seo_bot: "good", uptime_monitor: "good", link_preview: "good", feed_reader: "good",
  http_client: "script", unknown: "script",
  internet_scanner: "scan", vulnerability_scanner: "scan",
  exploit_attempt: "attack", credential_stuffer: "attack", spam_bot: "attack",
};
const FAMILIES = [
  ["good", "Good bots"],
  ["script", "Scripts and unknown"],
  ["scan", "Scanners"],
  ["attack", "Attacks and abuse"],
];
const famColor = (f) => `var(--${f})`;
const catFamily = (c) => FAMILY[c] || "script";

let stats = null;
let labels = {};
let lastLiveId = 0;
let firstRender = true;
// In demo mode the data is a frozen snapshot, so "now" is the moment it was generated.
const nowMs = () => (SUFFIX && stats ? stats.generatedAt : Date.now());

const $ = (id) => document.getElementById(id);

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    // Through the CSSOM, because the page's CSP blocks style attributes.
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("data-")) el.setAttribute(k, v);
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const SVGNS = "http://www.w3.org/2000/svg";
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

const nf = new Intl.NumberFormat("en");
const fmt = (n) => nf.format(n || 0);

function dur(ms, precise = false) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "waiting";
  const sec = Math.max(0, Math.round(ms / 1000));
  const d = Math.floor(sec / 86400);
  const hr = Math.floor((sec % 86400) / 3600);
  const min = Math.floor((sec % 3600) / 60);
  const ss = sec % 60;
  if (d) return `${d} d ${hr} h`;
  if (hr) return precise ? `${hr} h ${min} min ${ss} s` : `${hr} h ${min} min`;
  if (min) return `${min} min ${ss} s`;
  return `${ss} s`;
}

const regionNames = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    return null;
  }
})();
function countryName(cc) {
  if (!cc || cc === "??" || cc === "XX" || cc === "T1") return cc === "T1" ? "Tor network" : "Unknown";
  try {
    return regionNames ? regionNames.of(cc) : cc;
  } catch {
    return cc;
  }
}
function flag(cc) {
  if (!cc || !/^[A-Z]{2}$/.test(cc) || cc === "XX" || cc === "T1") return "";
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}

function catLabel(c) {
  return (labels[c] && labels[c].label) || c;
}

function clockUTC(ts) {
  return new Date(ts).toISOString().slice(11, 19);
}

async function getJSON(name, query = "") {
  const res = await fetch(`${API}/${name}${SUFFIX}${query}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`${name} ${res.status}`);
  return res.json();
}

function setStatus(state, text) {
  const el = $("status");
  el.className = `status ${state}`;
  el.lastElementChild.textContent = text;
}

// Hero story --------------------------------------------------------------

function renderStory() {
  const el = $("story");
  el.replaceChildren();
  if (!stats) return;
  const since = nowMs() - stats.launch;
  el.append("Launched ", h("strong", { id: "since" }, dur(since, true)), " ago. ");
  const f = stats.firstBot;
  if (!f) {
    el.append("No visitor has found it yet. This page refreshes by itself.");
    return;
  }
  // "Unknown or browser-like" becomes "an unknown or browser-like visitor"; acronyms keep their case.
  const label = catLabel(f.category).replace(/\b([A-Z])(?=[a-z])/g, (c) => c.toLowerCase());
  const what = /(bot|crawler|scanner|monitor|preview|reader|stuffer|attempt|library)$/.test(label) ? label : `${label} visitor`;
  const article = /^[aeiou]/i.test(what) ? "an" : "a";
  el.append("The first visitor showed up after ", h("strong", {}, dur(f.delayMs)), `: ${article} ${what}${f.botName ? ` (${f.botName})` : ""} asking for `, h("code", {}, f.path || "/"), ". ");
  el.append("Since then ", h("strong", {}, fmt(stats.totals.bots)), " different bots have sent ", h("strong", {}, fmt(stats.totals.requests)), " requests.");
}

function tickSince() {
  const el = $("since");
  if (el && stats) el.textContent = dur(nowMs() - stats.launch, true);
}

// Totals ------------------------------------------------------------------

function countUp(el, to, formatter) {
  if (reduceMotion || !firstRender || !Number.isFinite(to)) {
    el.textContent = formatter(to);
    return;
  }
  const start = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - start) / 900);
    el.textContent = formatter(Math.round(to * (1 - Math.pow(1 - p, 3))));
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function renderTotals() {
  const dd = (k) => document.querySelector(`#totals dd[data-k="${k}"]`);
  countUp(dd("requests"), stats.totals.requests, fmt);
  countUp(dd("bots"), stats.totals.bots, fmt);
  dd("first").textContent = stats.firstBot ? dur(stats.firstBot.delayMs) : "waiting";
  dd("median").textContent = dur(stats.delays.medianMs);
  dd("avg").textContent = dur(stats.delays.avgMs);
}

// Timeline ----------------------------------------------------------------

function buckets() {
  const HOUR = 3600000;
  if (stats.early && nowMs() - stats.launch < 12 * HOUR) {
    // Young trap: 10 minute buckets since the exact launch time.
    const size = stats.early.size;
    const n = Math.max(1, Math.ceil((nowMs() - stats.launch) / size));
    const out = [];
    for (let i = 0; i < n; i++) out.push({ t: stats.launch + i * size, size: size / HOUR, good: 0, script: 0, scan: 0, attack: 0 });
    for (const r of stats.early.rows) if (out[r.b]) out[r.b][catFamily(r.category)] += r.n;
    return out;
  }
  const start = Math.max(Math.floor(stats.launch / HOUR) * HOUR, stats.hourlyFrom || 0);
  const end = Math.floor(nowMs() / HOUR) * HOUR;
  const hours = Math.max(1, Math.round((end - start) / HOUR) + 1);
  const size = hours > 24 * 21 ? 24 : hours > 24 * 7 ? 6 : 1;
  const map = new Map();
  for (const row of stats.hourly) {
    const k = Math.floor((row.t - start) / (size * HOUR));
    if (k < 0) continue;
    if (!map.has(k)) map.set(k, { good: 0, script: 0, scan: 0, attack: 0 });
    const b = map.get(k);
    for (const [cat, n] of Object.entries(row.c)) b[catFamily(cat)] += n;
  }
  const n = Math.ceil(hours / size);
  const out = [];
  for (let i = 0; i < n; i++) out.push({ t: start + i * size * HOUR, size, ...(map.get(i) || { good: 0, script: 0, scan: 0, attack: 0 }) });
  return out;
}

// Top of the y axis: four whole-number grid steps that fit the peak.
function niceMax(v) {
  const q = Math.max(1, v / 4);
  const p = Math.pow(10, Math.floor(Math.log10(q)));
  for (const m of p >= 10 ? [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10] : [1, 2, 3, 4, 5, 6, 8, 10]) if (m * p >= q) return 4 * m * p;
  return 4 * Math.ceil(q);
}

function renderLegend() {
  const el = $("legend");
  el.replaceChildren(...FAMILIES.map(([f, name]) => h("span", {}, h("i", { style: `background:${famColor(f)}` }), name)));
}

function renderTimeline() {
  const box = $("timeline");
  const data = buckets();
  const launchHour = Math.floor(stats.launch / 3600000) * 3600000;
  const W = Math.max(320, box.clientWidth);
  const H = 240;
  const m = { l: 44, r: 8, t: 34, b: 26 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;
  const totals = data.map((d) => d.good + d.script + d.scan + d.attack);
  const max = niceMax(Math.max(1, ...totals));
  const bw = iw / data.length;
  const gap = bw > 6 ? 2 : bw > 3 ? 1 : 0;
  const y = (v) => m.t + ih - (v / max) * ih;

  const early = data[0].size < 1;
  const unit = early ? "10 minutes" : data[0].size === 1 ? "hour" : `${data[0].size} hours`;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `${early ? "Stored requests" : "Requests"} per ${unit} since launch, stacked by kind of visitor. Peak ${fmt(Math.max(...totals))}.` });
  const grid = s("g", { class: "grid" });
  for (let i = 0; i <= 4; i++) {
    const v = (max / 4) * i;
    grid.append(s("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v) }));
    grid.append(s("text", { x: m.l - 8, y: y(v) + 4, "text-anchor": "end" }, fmt(v)));
  }
  svg.append(grid);

  const cols = s("g", { class: firstRender && !reduceMotion ? "grow" : "" });
  data.forEach((d, i) => {
    const g = s("g", { class: "col", style: `--i:${Math.min(i, 160)}` });
    let acc = 0;
    for (const [f] of FAMILIES) {
      const v = d[f];
      if (!v) continue;
      const y0 = y(acc);
      const y1 = y(acc + v);
      const hgt = Math.max(1, y0 - y1 - (acc > 0 ? 2 : 0));
      g.append(s("rect", { x: m.l + i * bw + gap / 2, y: y1, width: Math.max(1, bw - gap), height: hgt, rx: Math.min(4, (bw - gap) / 2), fill: famColor(f) }));
      acc += v;
    }
    cols.append(g);
  });
  svg.append(cols);
  svg.append(s("line", { class: "base", x1: m.l, x2: W - m.r, y1: m.t + ih, y2: m.t + ih }));

  // x axis: a few time labels
  // About one label per 110 px, so labels never collide on a phone.
  const ticks = Math.max(1, Math.min(6, data.length, Math.floor(iw / 110)));
  const sinceLaunch = early || data[0].t <= launchHour;
  const origin = early ? stats.launch : launchHour;
  for (let k = 0; k < ticks; k++) {
    const i = Math.round((k / Math.max(1, ticks - 1)) * (data.length - 1));
    const t = data[i].t;
    const label = !sinceLaunch || data[0].size >= 24 ? new Date(t).toISOString().slice(5, 13).replace("T", " ") + "h" : `+${dur(t - origin).replace(/ 0 (min|s)$/, "")}`;
    svg.append(s("text", { x: m.l + i * bw + bw / 2, y: H - 6, "text-anchor": k === 0 ? "start" : k === ticks - 1 ? "end" : "middle" }, i === 0 && sinceLaunch ? "launch" : label));
  }

  // Milestone: first visitor of all, directly labelled.
  $("timeline-cap").firstElementChild.textContent = early ? "Stored requests per 10 minutes since launch" : data[0].t > launchHour ? "Requests per hour, last 14 days" : "Requests per hour since launch";
  if (stats.firstBot && stats.firstBot.ts >= data[0].t) {
    const HOUR = 3600000;
    const start = data[0].t;
    const x = m.l + ((stats.firstBot.ts - start) / (data.length * data[0].size * HOUR)) * iw;
    const g = s("g", { class: "milestone" });
    g.append(s("line", { x1: x, x2: x, y1: 14, y2: m.t + ih }));
    g.append(s("text", { x: Math.min(x + 6, W - 150), y: 14 }, `first bot after ${dur(stats.firstBot.delayMs)}`));
    svg.append(g);
  }

  // Hover layer: one wide hit target per column.
  const hits = s("g");
  data.forEach((d, i) => {
    const r = s("rect", { class: "hit", x: m.l + i * bw, y: m.t, width: bw, height: ih, tabindex: data.length <= 72 ? 0 : null });
    const show = (ev) => {
      box.classList.add("hovering");
      cols.children[i]?.classList.add("active");
      const end = new Date(d.t + d.size * 3600000);
      tip(ev, [
        h("b", {}, `${new Date(d.t).toISOString().slice(5, 16).replace("T", " ")} to ${end.toISOString().slice(11, 16)} UTC`),
        ...FAMILIES.map(([f, name]) => h("div", { class: "row" }, h("span", {}, h("i", { class: "sw", style: `background:${famColor(f)}` }), name), fmt(d[f]))),
        h("div", { class: "row" }, h("span", {}, "Total"), fmt(totals[i])),
      ]);
    };
    const hide = () => {
      box.classList.remove("hovering");
      cols.children[i]?.classList.remove("active");
      untip();
    };
    r.addEventListener("pointermove", show);
    r.addEventListener("focus", show);
    r.addEventListener("pointerleave", hide);
    r.addEventListener("blur", hide);
    hits.append(r);
  });
  svg.append(hits);
  box.replaceChildren(svg);

  // Table view.
  const rows = data.filter((_, i) => totals[i] > 0);
  $("timeline-table").replaceChildren(
    rows.length
      ? h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Start (UTC)"), ...FAMILIES.map(([, n]) => h("th", {}, n)), h("th", {}, "Total"))),
          h("tbody", {}, rows.map((d) => h("tr", {}, h("td", {}, new Date(d.t).toISOString().slice(0, 16).replace("T", " ")), ...FAMILIES.map(([f]) => h("td", {}, fmt(d[f]))), h("td", {}, fmt(d.good + d.script + d.scan + d.attack))))))
      : h("p", { class: "empty" }, "No requests yet."),
  );
}

// Tooltip -----------------------------------------------------------------

function tip(ev, nodes) {
  const el = $("tip");
  el.replaceChildren(...nodes);
  el.hidden = false;
  let x;
  let y;
  if (ev.clientX !== undefined && ev.type !== "focus") {
    x = ev.clientX;
    y = ev.clientY;
  } else {
    const r = ev.target.getBoundingClientRect();
    x = r.left + r.width / 2;
    y = r.top;
  }
  const w = el.offsetWidth;
  const hgt = el.offsetHeight;
  el.style.left = `${Math.max(8, Math.min(window.innerWidth - w - 8, x + 14))}px`;
  el.style.top = `${Math.max(8, y - hgt - 12)}px`;
}
function untip() {
  $("tip").hidden = true;
}

// Heatmap -----------------------------------------------------------------

function renderHeatmap() {
  const HOUR = 3600000;
  const DAY = 86400000;
  const counts = new Map();
  for (const row of stats.hourly) counts.set(row.t, Object.values(row.c).reduce((a, b) => a + b, 0));
  const firstDay = Math.floor(stats.launch / DAY) * DAY;
  const today = Math.floor(nowMs() / DAY) * DAY;
  const days = [];
  for (let d = today; d >= firstDay && days.length < 14; d -= DAY) days.push(d);
  days.reverse();
  const max = Math.max(1, ...counts.values());
  const step = (n) => (n <= 0 ? 0 : Math.min(5, 1 + Math.floor((Math.log(n) / Math.log(max + 1)) * 5)));
  const head = h("tr", {}, h("th", {}, ""), ...Array.from({ length: 24 }, (_, i) => h("th", { scope: "col" }, i % 3 === 0 ? String(i).padStart(2, "0") : "")));
  const body = days.map((d) =>
    h("tr", {}, h("th", { scope: "row" }, new Date(d).toISOString().slice(5, 10)),
      Array.from({ length: 24 }, (_, hr) => {
        const t = d + hr * HOUR;
        const outside = t + HOUR <= Math.floor(stats.launch / HOUR) * HOUR || t > nowMs();
        const n = counts.get(t) || 0;
        const cell = h("td", { class: outside ? "none" : null, "data-s": outside ? null : String(step(n)), tabindex: outside ? null : 0, "aria-label": outside ? "outside the trap's lifetime" : `${new Date(t).toISOString().slice(0, 13).replace("T", " ")}:00 UTC, ${n} requests` });
        if (!outside) {
          const show = (ev) => tip(ev, [h("b", {}, `${new Date(t).toISOString().slice(0, 13).replace("T", " ")}:00 UTC`), h("div", {}, `${fmt(n)} requests`)]);
          cell.addEventListener("pointermove", show);
          cell.addEventListener("focus", show);
          cell.addEventListener("pointerleave", untip);
          cell.addEventListener("blur", untip);
        }
        return cell;
      })));
  const scale = h("div", { class: "heatscale" }, "fewer", ...[0, 1, 2, 3, 4, 5].map((i) => h("i", { style: `background:var(--seq-${i})` })), "more");
  const cols = h("colgroup", {}, h("col", { class: "day" }), ...Array.from({ length: 24 }, () => h("col", {})));
  $("heatmap").replaceChildren(h("table", {}, cols, h("thead", {}, head), h("tbody", {}, body)), scale);

  const rows = [...counts.entries()].sort((a, b) => a[0] - b[0]).filter(([, n]) => n > 0);
  $("heat-table").replaceChildren(rows.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Hour (UTC)"), h("th", {}, "Requests"))), h("tbody", {}, rows.map(([t, n]) => h("tr", {}, h("td", {}, new Date(t).toISOString().slice(0, 13).replace("T", " ") + ":00"), h("td", {}, fmt(n)))))) : h("p", { class: "empty" }, "No requests yet."));
}

// Bar lists ---------------------------------------------------------------

function barList(el, rows, { label, value, color, extra, empty = "Nothing yet.", title } = {}) {
  if (!rows.length) {
    el.replaceChildren(h("p", { class: "empty" }, empty));
    return;
  }
  const max = Math.max(...rows.map(value), 1);
  el.replaceChildren(
    ...rows.map((r) => {
      const v = value(r);
      const lab = label(r);
      return h("div", { class: "bar" },
        h("span", { class: "label", title: title ? title(r) : typeof lab === "string" ? lab : null }, typeof lab === "string" ? h("span", {}, lab) : lab, extra ? extra(r) : null),
        h("span", { class: "val" }, fmt(v)),
        h("span", { class: "track", "aria-hidden": "true" }, h("span", { class: "fill", style: `width:${(v / max) * 100}%;background:${color ? color(r) : "var(--ink-2)"}` })));
    }),
  );
}

function renderBars() {
  barList($("cats"), stats.categories, {
    label: (r) => h("span", { class: "label" }, h("i", { class: "sw", style: `background:${famColor(catFamily(r.category))}` }), h("span", {}, r.label)),
    value: (r) => r.n,
    color: (r) => famColor(catFamily(r.category)),
    title: (r) => r.label,
  });
  barList($("paths"), stats.topPaths, {
    label: (r) => h("span", { class: "label" }, h("span", { class: "mono" }, r.path)),
    value: (r) => r.n,
    extra: (r) => (r.label ? h("span", { class: "tag" }, r.label) : null),
    title: (r) => r.path,
  });
  barList($("attacks"), stats.attacks, { label: (r) => r.label, value: (r) => r.n, color: () => famColor("attack"), empty: "No exploit payloads yet." });
  barList($("probes"), stats.probes.filter((p) => !p.good).slice(0, 15), { label: (r) => r.label, value: (r) => r.n, color: () => famColor("scan"), empty: "No probes yet." });
  barList($("uas"), stats.topUserAgents, { label: (r) => r.ua, value: (r) => r.n, title: (r) => r.ua });
  barList($("countries"), stats.countries, { label: (r) => `${flag(r.country)} ${countryName(r.country)}`.trim(), value: (r) => r.n });
  barList($("asns"), stats.asns, { label: (r) => (r.org ? `${r.org} (AS${r.asn})` : `AS${r.asn}`), value: (r) => r.n });
  barList($("form-kinds"), stats.forms.byKind, {
    label: (r) => ({ login: "Login attempts", xmlrpc: "XML-RPC logins", contact: "Contact form", comment: "Comments", other: "Other posts" })[r.kind] || r.kind,
    value: (r) => r.n,
    color: () => famColor("attack"),
    empty: "No form submissions yet.",
  });

  // IPs mais ativos (só existe quando STORE_IPS está ligado).
  $("p-ips").hidden = !stats.topIps;
  if (stats.topIps) {
    barList($("ips"), stats.topIps, {
      label: (r) => h("span", {}, h("b", {}, r.ip), " ",
        h("small", {}, [`${flag(r.country)} ${r.asOrg || countryName(r.country)}`.trim(), r.exploits ? `${fmt(r.exploits)} exploits` : "", r.logins ? `${fmt(r.logins)} logins` : "", `último: ${clockUTC(r.lastTs)} UTC`].filter(Boolean).join(" · "))),
      value: (r) => r.n,
      title: (r) => r.ip,
      empty: "Ainda sem IPs. Aparecem a partir das próximas visitas.",
    });
  }

  // Good bots: verified and claimed, as two segments on one track.
  const good = $("good");
  if (!stats.goodBots.length) good.replaceChildren(h("p", { class: "empty" }, "No known bots yet."));
  else {
    const max = Math.max(...stats.goodBots.map((b) => b.verified + b.claims), 1);
    good.replaceChildren(
      h("p", { class: "keyline" }, h("span", {}, h("i", { class: "sw", style: "background:var(--good)" }), "verified"), h("span", {}, h("i", { class: "sw", style: "background:repeating-linear-gradient(135deg,var(--good) 0 2px,transparent 2px 5px);box-shadow:inset 0 0 0 1px var(--good)" }), "only claims the name")),
      ...stats.goodBots.map((b) =>
        h("div", { class: "bar" },
          h("span", { class: "label" }, h("span", {}, b.name)),
          h("span", { class: "val" }, b.verified ? `${fmt(b.verified)} verified` : "", b.verified && b.claims ? ", " : "", b.claims ? `${fmt(b.claims)} claimed` : ""),
          h("span", { class: "track", "aria-hidden": "true" },
            b.verified ? h("span", { class: "fill", style: `width:${(b.verified / max) * 100}%;background:var(--good)` }) : null,
            b.claims ? h("span", { class: "fill claims", style: `width:${(b.claims / max) * 100}%` }) : null))),
    );
  }

  // First arrivals per category.
  const firsts = [...stats.firstByCategory].sort((a, b) => a.delayMs - b.delayMs);
  $("firsts").replaceChildren(
    ...(firsts.length
      ? firsts.map((f) =>
          h("li", {},
            h("span", { class: "when" }, dur(f.delayMs)),
            h("span", { class: "who" }, h("i", { class: "sw", style: `background:${famColor(catFamily(f.category))}` }), catLabel(f.category)),
            h("span", { class: "what" }, `${f.botName ? f.botName + ", " : ""}asked for `, h("code", {}, f.path || "/"), f.country ? ` from ${countryName(f.country)}` : ""),
          ))
      : [h("li", { class: "empty" }, "Nobody yet.")]),
  );

  // Exploit payloads.
  $("payloads").replaceChildren(
    ...(stats.exploits.length
      ? stats.exploits.map((e) =>
          h("li", {},
            h("div", {}, `${e.method} ${e.path}${e.query ? "?" + e.query : ""}`),
            h("div", { class: "meta" }, h("span", {}, `${clockUTC(e.ts)} UTC`), e.ip ? h("b", {}, e.ip) : null, h("span", {}, e.tags.map((t) => stats.attacks.find((a) => a.tag === t)?.label || stats.probes.find((p) => p.tag === t)?.label || t).join(", ")), e.country ? h("span", {}, countryName(e.country)) : null, e.asOrg ? h("span", {}, e.asOrg) : null)))
      : [h("li", { class: "empty", style: "border:0" }, "No exploit payloads yet.")]),
  );

  // Forms.
  $("users").replaceChildren(...(stats.forms.usernames.length ? stats.forms.usernames.map((u) => h("li", {}, u.user, h("b", {}, fmt(u.n)))) : [h("li", { class: "empty", style: "border:0;background:none" }, "None yet.")]));
  $("form-recent").replaceChildren(
    ...(stats.forms.recent.length
      ? stats.forms.recent.slice(0, 8).map((f) =>
          h("li", {},
            h("div", { class: "meta" }, h("span", {}, `${clockUTC(f.ts)} UTC`), f.ip ? h("b", {}, f.ip) : null, h("span", {}, f.path), f.user ? h("span", {}, `user: ${f.user}`) : null, f.passwordLength !== null ? h("span", {}, `password: ${f.passwordLength} chars${f.commonPassword ? ", a common default" : ""}`) : null, f.links ? h("span", {}, `${f.links} links`) : null),
            f.preview ? h("div", { class: "preview" }, f.preview) : null))
      : [h("li", { class: "empty", style: "border:0" }, "No form submissions yet.")]),
  );
}

// Live feed ---------------------------------------------------------------

function feedRow(e, animate) {
  const fam = catFamily(e.category);
  return h("li", { class: animate && !reduceMotion ? "enter" : null },
    h("span", { class: "t" }, clockUTC(e.ts)),
    h("span", { class: "m" }, e.method),
    h("span", { class: "p", title: `${e.path}${e.query ? "?" + e.query : ""}` }, `${e.path}${e.query ? "?" + e.query : ""}`, h("small", {}, e.ua || "(no user agent)")),
    h("span", { class: "c" }, h("i", { class: "sw", style: `background:${famColor(fam)}` }), e.botName ? `${e.botName}` : catLabel(e.category), e.verification === "verified" ? h("span", { class: "badge ok" }, "verified") : e.verification === "claims" ? h("span", { class: "badge" }, "claims") : null),
    h("span", { class: "w", title: `${e.ip ? e.ip + " | " : ""}Bot id ${e.bot}` }, e.ip ? h("b", { class: "ip" }, e.ip) : null, `${flag(e.country)} ${e.asOrg || countryName(e.country)}`.trim()),
  );
}

async function pollLive() {
  try {
    const data = await getJSON("live", lastLiveId && !SUFFIX ? `?after=${lastLiveId}` : "");
    const events = (data.events || []).filter((e) => e.id > lastLiveId);
    if (events.length) {
      const list = $("feed");
      const animate = lastLiveId > 0;
      const rows = events.map((e) => feedRow(e, animate));
      list.prepend(...rows);
      while (list.children.length > 60) list.lastElementChild.remove();
      lastLiveId = Math.max(lastLiveId, ...events.map((e) => e.id));
    } else if (!lastLiveId) {
      $("feed").replaceChildren(h("li", { class: "empty" }, "No requests yet. New ones appear here within seconds."));
    }
  } catch {
    // stats polling reports connection problems
  }
}

async function pollStats() {
  try {
    stats = await getJSON("stats");
    labels = stats.categoryLabels || {};
    if (stats.title) $("title").textContent = stats.title;
    renderStory();
    renderTotals();
    renderTimeline();
    renderHeatmap();
    renderBars();
    $("updated").textContent = `Numbers updated ${new Date(stats.generatedAt).toISOString().slice(0, 16).replace("T", " ")} UTC.`;
    setStatus("live", SUFFIX ? "Demo data" : "Live");
    firstRender = false;
  } catch {
    setStatus("error", "Reconnecting");
  }
}

renderLegend();
await pollStats();
await pollLive();
setInterval(tickSince, 1000);
if (!SUFFIX) {
  // Poll only while the tab is visible, to keep the request count low.
  const visible = () => document.visibilityState === "visible";
  setInterval(() => visible() && pollStats(), 60000);
  setInterval(() => visible() && pollLive(), 10000);
  document.addEventListener("visibilitychange", () => {
    if (visible()) {
      pollStats();
      pollLive();
    }
  });
}
let resizeTimer = 0;
new ResizeObserver(() => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => stats && renderTimeline(), 120);
}).observe($("timeline"));
