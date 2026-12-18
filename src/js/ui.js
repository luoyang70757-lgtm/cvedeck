// Visual building blocks: generated cover art, cards, shelves, track lists, filters.

import { html, raw, icon, iconId, esc, hash, cat, store, fmtDate, ago, pct, $, $$, go, fmtNum } from "./core.js";

export const SEV_COLOR = {
  CRITICAL: "var(--sev-critical)", HIGH: "var(--sev-high)", MEDIUM: "var(--sev-medium)",
  LOW: "var(--sev-low)", NONE: "var(--sev-none)", "": "var(--sev-none)",
};
const SEV_HEX = { CRITICAL: "#ff5d73", HIGH: "#f2a477", MEDIUM: "#f9e2af", LOW: "#a6e3a1" };

/** Primary category of a card (first domain/class/lang that exists). */
export function primaryCat(c) {
  for (const s of c.cats || []) { const k = cat(s); if (k) return k; }
  return null;
}
export const hueOf = (c) => primaryCat(c)?.hue ?? (hash(c.id || "") % 360);

export function gradient(hue, a = 52, b = 18) {
  return `linear-gradient(135deg, hsl(${hue} 58% ${a}%) 0%, hsl(${(hue + 32) % 360} 62% ${b + 12}%) 55%, hsl(${(hue + 55) % 360} 70% ${b}%) 100%)`;
}

/** Deterministic album-style cover for a vulnerability, as inline SVG. */
export function cover(c, { big = false } = {}) {
  const h = hash(c.id || "x");
  const k = primaryCat(c);
  const hue = k?.hue ?? h % 360;
  const hue2 = (hue + 28 + (h % 40)) % 360;
  const gid = "g" + (h % 1e9).toString(36) + (big ? "b" : "");
  const pat = h % 4;
  const sev = c.severity || "";
  const score = c.cvss != null ? Number(c.cvss).toFixed(1) : "—";
  const ico = iconId(k?.icon || "lucide:shield-alert");
  const vendor = (c.vendor || c.product || "").slice(0, 26);
  let deco = "";
  const W = "rgba(255,255,255,";
  if (pat === 0) for (let i = 0; i < 7; i++) deco += `<circle cx="168" cy="40" r="${18 + i * 22}" fill="none" stroke="${W}${0.10 - i * 0.012})" stroke-width="1.5"/>`;
  else if (pat === 1) for (let i = -4; i < 12; i++) deco += `<line x1="${i * 26}" y1="0" x2="${i * 26 + 200}" y2="200" stroke="${W}0.06)" stroke-width="9"/>`;
  else if (pat === 2) for (let y = 14; y < 200; y += 18) for (let x = 14; x < 200; x += 18) deco += `<circle cx="${x}" cy="${y}" r="1.3" fill="${W}0.13)"/>`;
  else for (let i = 0; i < 6; i++) deco += `<path d="M0 ${60 + i * 26} Q 50 ${40 + i * 26} 100 ${60 + i * 26} T 200 ${60 + i * 26}" fill="none" stroke="${W}0.08)" stroke-width="2"/>`;
  const sevBar = SEV_HEX[sev] || "#8a8a90";
  return raw(`<svg viewBox="0 0 200 200" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="${esc(c.id)}">
    <defs><linearGradient id="${gid}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="hsl(${hue} 62% 50%)"/><stop offset=".6" stop-color="hsl(${hue2} 58% 27%)"/><stop offset="1" stop-color="hsl(${(hue2 + 20) % 360} 64% 12%)"/></linearGradient>
      <radialGradient id="${gid}r" cx=".85" cy=".1" r=".9"><stop offset="0" stop-color="#fff" stop-opacity=".22"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient></defs>
    <rect width="200" height="200" fill="url(#${gid})"/><rect width="200" height="200" fill="url(#${gid}r)"/>${deco}
    <g transform="translate(150 150) rotate(-14)" opacity=".2" color="#fff"><svg x="-62" y="-62" width="124" height="124" viewBox="0 0 24 24"><use href="#${ico}"/></svg></g>
    <text x="14" y="26" font-family="JetBrains Mono, monospace" font-size="11.5" font-weight="700" fill="#fff" fill-opacity=".92">${esc(c.id)}</text>
    ${c.kev ? `<rect x="156" y="12" width="32" height="17" rx="4" fill="#e5484d"/><text x="172" y="24.5" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="800" fill="#fff">KEV</text>` : ""}
    <text x="14" y="${vendor ? 163 : 178}" font-family="Inter, sans-serif" font-size="40" font-weight="850" letter-spacing="-2" fill="#fff">${score}</text>
    <rect x="14" y="${vendor ? 169 : 184}" width="${sev ? 34 : 0}" height="3.5" rx="2" fill="${sevBar}"/>
    ${vendor ? `<text x="14" y="188" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#fff" fill-opacity=".8">${esc(vendor)}</text>` : ""}
  </svg>`);
}

/** Square category art (icon on gradient). */
export function catArt(k, size = "") {
  if (!k) return raw("");
  return html`<div class="cat-ico ${size}" style="background:${gradient(k.hue)};display:grid;place-items:center;width:100%;height:100%;color:#fff">${icon(k.icon, "l")}</div>`;
}

export function sevBadge(sev, score) {
  const s = sev || "NONE";
  return html`<span class="sev ${s}">${score != null ? Number(score).toFixed(1) : ""} ${s === "NONE" ? "N/A" : s}</span>`;
}

export function card(c) {
  const who = c.product || c.vendor;
  return html`<div class="card" data-id="${c.id}" tabindex="0">
    <div class="cv">${cover(c)}<button class="go" title="Open">${icon("lucide:arrow-right", "l")}</button></div>
    <div class="tt" title="${c.title}">${c.title || c.id}</div>
    <div class="st"><span class="mono">${c.id}</span>${who ? html`<span class="dotsep"></span><span class="ell">${who}</span>` : ""}</div>
  </div>`;
}

export function shelf(s, { seeAll } = {}) {
  const k = s.key?.startsWith("cat:") ? cat(s.key.slice(4)) : null;
  return html`<section class="shelf" data-key="${s.key}">
    <div class="shelf-head">
      <div class="ttl">
        <h2 data-all>${k ? html`<span class="ci" style="background:${gradient(k.hue)}">${icon(k.icon)}</span>` : ""}${s.title}</h2>
        ${s.subtitle ? html`<p>${s.subtitle}</p>` : ""}
      </div>
      <div class="ctl"><a class="link-all" data-all href="javascript:void 0">Show all</a></div>
    </div>
    <div class="row-wrap">
      <button class="edge l"><span class="round">${icon("lucide:chevron-left")}</span></button>
      <div class="row">${s.items.map(card)}</div>
      <button class="edge r show"><span class="round">${icon("lucide:chevron-right")}</span></button>
    </div>
  </section>`;
}

/** Wire horizontal rows: arrow buttons + edge visibility + optional auto-advance. */
export function wireRows(root, { auto = false } = {}) {
  for (const wrap of $$(".row-wrap", root)) {
    const row = $(".row", wrap);
    const l = $(".edge.l", wrap), r = $(".edge.r", wrap);
    const upd = () => {
      l.classList.toggle("show", row.scrollLeft > 8);
      r.classList.toggle("show", row.scrollLeft + row.clientWidth < row.scrollWidth - 8);
    };
    const page = (d) => row.scrollBy({ left: d * (row.clientWidth - 120), behavior: "smooth" });
    l.onclick = () => page(-1);
    r.onclick = () => page(1);
    row.addEventListener("scroll", upd, { passive: true });
    requestAnimationFrame(upd);
    if (auto) {
      let hover = false;
      wrap.addEventListener("mouseenter", () => (hover = true));
      wrap.addEventListener("mouseleave", () => (hover = false));
      const t = setInterval(() => {
        if (!document.body.contains(row)) return clearInterval(t);
        if (hover || document.hidden) return;
        if (row.scrollLeft + row.clientWidth >= row.scrollWidth - 8) row.scrollTo({ left: 0, behavior: "smooth" });
        else row.scrollBy({ left: 206, behavior: "smooth" });
      }, 3800);
    }
  }
}

/** Delegate clicks on any [data-id] card/row to the vuln page. */
export function wireCards(root) {
  root.addEventListener("click", (e) => {
    const el = e.target.closest("[data-id]");
    if (el && root.contains(el)) go("/v/" + encodeURIComponent(el.dataset.id));
  });
  root.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { const el = e.target.closest("[data-id]"); if (el) go("/v/" + encodeURIComponent(el.dataset.id)); }
  });
}

export function exIcons(c) {
  return html`<span class="ex">
    <span class="${c.kev ? "on red" : ""}" title="${c.kev ? "Actively exploited (CISA KEV)" : "Not in CISA KEV"}">${icon("lucide:flame")}</span>
    <span class="${c.n_msf ? "on" : ""}" title="${c.n_msf ? c.n_msf + " Metasploit module(s)" : "No Metasploit module"}">${icon("lucide:crosshair")}</span>
    <span class="${c.n_edb ? "on" : ""}" title="${c.n_edb ? c.n_edb + " Exploit-DB exploit(s)" : "No Exploit-DB entry"}">${icon("lucide:bug")}</span>
    <span class="${c.n_nuclei ? "on" : ""}" title="${c.n_nuclei ? "nuclei template" : "No nuclei template"}">${icon("lucide:radar")}</span>
    <span class="${c.n_poc ? "on" : ""}" title="${c.n_poc ? c.n_poc + " GitHub PoC(s)" : "No GitHub PoC"}">${icon("si:github")}</span>
  </span>`;
}

export function trackRows(rows, start = 0) {
  return rows.map((c, i) => html`<tr data-id="${c.id}">
    <td class="num">${start + i + 1}</td>
    <td><div class="ttl"><div class="th">${cover(c)}</div><div class="tx"><b title="${c.title}">${c.title || c.id}</b><span><span class="mono">${c.id}</span>${c.vendor || c.product ? raw(`<span class="dotsep"></span>${esc([c.vendor, c.product].filter(Boolean).join(" · "))}`) : ""}</span></div></div></td>
    <td>${sevBadge(c.severity, c.cvss)}</td>
    <td class="epss" title="EPSS percentile ${pct(c.epss_pct)}">${c.epss != null ? html`${pct(c.epss, c.epss < 0.1 ? 2 : 1)}<span class="bar-mini"><i style="width:${Math.round((c.epss_pct || 0) * 100)}%"></i></span>` : raw('<span class="faint">—</span>')}</td>
    <td>${exIcons(c)}</td>
    <td class="date" title="${c.published}">${fmtDate(c.published)}</td>
  </tr>`);
}

export function trackTable(rows, start = 0) {
  return html`<table class="tracks">
    <thead><tr><th class="num">#</th><th>Vulnerability</th><th>Severity</th><th>EPSS</th><th>Exploitation</th><th>Published</th></tr></thead>
    <tbody>${trackRows(rows, start)}</tbody></table>`;
}

/** Paged track list with infinite scroll. `load(offset, limit)` -> {rows,total}. */
export async function infiniteTracks(container, load, { pageSize = 80, onTotal } = {}) {
  let offset = 0, total = Infinity, busy = false;
  container.innerHTML = html`${trackTable([])}<div class="more" style="height:40px;display:grid;place-items:center"></div>`;
  const tbody = $("tbody", container);
  const more = $(".more", container);
  async function next() {
    if (busy || offset >= total) return;
    busy = true;
    more.innerHTML = '<span class="loader"></span>';
    const r = await load(offset, pageSize);
    total = r.total ?? (r.rows.length < pageSize ? offset + r.rows.length : Infinity);
    onTotal?.(total);
    tbody.insertAdjacentHTML("beforeend", String(trackRows(r.rows, offset)));
    offset += r.rows.length;
    more.innerHTML = offset >= total || !r.rows.length ? (offset ? "" : String(html`<div class="empty">${icon("lucide:search-x")}<b>Nothing here yet</b>No vulnerability matches these filters.</div>`)) : "";
    if (!r.rows.length) total = offset;
    busy = false;
  }
  const io = new IntersectionObserver((es) => es.some((e) => e.isIntersecting) && next(), { root: $("#scroller"), rootMargin: "800px" });
  io.observe(more);
  await next();
  return { reload: () => { io.disconnect(); return infiniteTracks(container, load, { pageSize, onTotal }); } };
}

export const SORTS = [
  ["heat", "Hottest"], ["new", "Newest"], ["epss", "Exploit probability"], ["cvss", "Severity score"],
  ["kev", "Recently exploited"], ["updated", "Recently updated"], ["old", "Oldest"],
];

export const TIME_WINDOWS = [
  ["1", "Last 24 hours"], ["7", "Last 7 days"], ["30", "Last 30 days"],
  ["90", "Last 90 days"], ["365", "Last year"],
];

export function filterBar(f) {
  const sev = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const years = [];
  for (let y = new Date().getFullYear(); y >= 1999; y--) years.push(y);
  return html`<div class="filters">
    <select class="chipf" data-f="sort">${SORTS.map(([v, l]) => html`<option value="${v}" ${f.sort === v ? "selected" : ""}>${l}</option>`)}</select>
    <span class="sep"></span>
    ${sev.map((s) => html`<button class="chipf ${f.severity?.includes(s) ? "on" : ""}" data-sev="${s}"><span class="sev ${s}" style="background:none;padding:0;height:auto"></span>${s[0] + s.slice(1).toLowerCase()}</button>`)}
    <span class="sep"></span>
    <button class="chipf ${f.kev ? "on" : ""}" data-f="kev">${icon("lucide:flame")}Exploited in the wild</button>
    <button class="chipf ${f.exploit ? "on" : ""}" data-f="exploit">${icon("lucide:bug")}Public exploit</button>
    <button class="chipf ${f.msf ? "on" : ""}" data-f="msf">${icon("lucide:crosshair")}Metasploit</button>
    <button class="chipf ${f.nuclei ? "on" : ""}" data-f="nuclei">${icon("lucide:radar")}Nuclei</button>
    <button class="chipf ${f.poc ? "on" : ""}" data-f="poc">${icon("si:github")}GitHub PoC</button>
    <button class="chipf ${f.rce ? "on" : ""}" data-f="rce">${icon("lucide:terminal")}RCE</button>
    <select class="chipf" data-f="year"><option value="">Any year</option>${years.map((y) => html`<option value="${y}" ${f.year == y ? "selected" : ""}>${y}</option>`)}</select>
    <select class="chipf" data-f="since_days"><option value="">Any time</option>${TIME_WINDOWS.map(([v, l]) => html`<option value="${v}" ${String(f.since_days ?? "") === v ? "selected" : ""}>${l}</option>`)}</select>
  </div>`;
}

export function wireFilters(root, f, onChange) {
  root.addEventListener("click", (e) => {
    const b = e.target.closest("button.chipf");
    if (!b) return;
    if (b.dataset.sev) {
      const s = b.dataset.sev;
      f.severity = f.severity || [];
      f.severity = f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s];
    } else f[b.dataset.f] = !f[b.dataset.f];
    b.classList.toggle("on");
    onChange();
  });
  root.addEventListener("change", (e) => {
    const s = e.target.closest("select.chipf");
    if (!s) return;
    if (s.dataset.f === "year") f.year = s.value ? Number(s.value) : null;
    else if (s.dataset.f === "since_days") f.since_days = s.value ? Number(s.value) : null;
    else f[s.dataset.f] = s.value;
    onChange();
  });
}

export function statBlock(n, label) {
  return html`<div class="stat"><b>${fmtNum(n)}</b><span>${label}</span></div>`;
}

export { ago, fmtDate };
