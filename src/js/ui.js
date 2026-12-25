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

/** One quiet hue per category. `a` and `b` set the lightness of the two ends. */
export function gradient(hue, a = 52, b = 18) {
  return `linear-gradient(160deg, hsl(${hue} 38% ${Math.round(a * 0.72)}%), hsl(${hue} 42% ${Math.round(b * 0.95)}%))`;
}

/**
 * Cover of a vulnerability: the brand's card, seen from its open side. The slot
 * is the flaw. It is empty while no patch code is known, and holds the mint
 * piece once it is, so a shelf shows at a glance what can be studied and fixed.
 */
export function cover(c, { big = false } = {}) {
  const k = primaryCat(c);
  const hue = hueOf(c);
  const gid = "c" + hash((c.id || "x") + (big ? "b" : "")).toString(36);
  const sev = c.severity || "";
  const score = c.cvss != null ? Number(c.cvss).toFixed(1) : "—";
  const who = c.vendor || c.product || "";
  const name = who.length > 22 ? who.slice(0, 21) + "…" : who;
  return raw(`<svg viewBox="0 0 200 200" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="${esc(`${c.id}, score ${score}${c.kev ? ", exploited in the wild" : ""}${c.n_fix ? ", patch code available" : ""}`)}">
    <defs><linearGradient id="${gid}" x1="0" y1="0" x2=".35" y2="1"><stop offset="0" stop-color="hsl(${hue} 36% 34%)"/><stop offset="1" stop-color="hsl(${hue} 42% 17%)"/></linearGradient></defs>
    <rect width="200" height="200" fill="url(#${gid})"/>
    <path d="M200 62h-58a26 26 0 0 0-26 26v14a26 26 0 0 0 26 26h58z" fill="hsl(${hue} 45% 8%)"/>
    ${c.n_fix ? `<rect x="134" y="79" width="66" height="32" rx="11" fill="#3DDC97"/><rect x="180" y="79" width="20" height="32" fill="#3DDC97"/>` : ""}
    <svg x="14" y="52" width="66" height="66" viewBox="0 0 24 24" color="hsl(${hue} 55% 86%)"><use href="#${iconId(k?.icon || "lucide:shield-alert")}"/></svg>
    <text x="14" y="27" font-family="JetBrains Mono, monospace" font-size="12" font-weight="600" fill="#fff">${esc(c.id)}</text>
    ${c.kev ? `<rect x="155" y="13" width="33" height="19" rx="5" fill="#e5484d"/><text x="171.5" y="26.5" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="700" fill="#fff">KEV</text>` : ""}
    <text x="13" y="${name ? 168 : 184}" font-family="Inter, sans-serif" font-size="34" font-weight="700" letter-spacing="-1.4" fill="#fff">${score}</text>
    ${sev ? `<rect x="${score.length > 3 ? 84 : 68}" y="${name ? 157 : 173}" width="11" height="11" rx="3" fill="${SEV_HEX[sev] || "#8a8a90"}"/>` : ""}
    ${name ? `<text x="14" y="187" font-family="Inter, sans-serif" font-size="11.5" font-weight="500" fill="#fff" fill-opacity=".82">${esc(name)}</text>` : ""}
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
    <span class="${c.n_fix ? "on" : ""}" title="${c.n_fix ? "Patch code available" : "No patch code linked"}">${icon(c.n_fix ? "deck:patched" : "deck:flaw")}</span>
    <span class="${c.n_poc ? "on" : ""}" title="${c.n_poc ? c.n_poc + " GitHub PoC(s)" : "No GitHub PoC"}">${icon("si:github")}</span>
  </span>`;
}

export function trackRows(rows, start = 0) {
  return html`${rows.map((c, i) => html`<tr data-id="${c.id}">
    <td class="num">${start + i + 1}</td>
    <td><div class="ttl"><div class="th">${cover(c)}</div><div class="tx"><b title="${c.title}">${c.title || c.id}</b><span><span class="mono">${c.id}</span>${c.vendor || c.product ? raw(`<span class="dotsep"></span>${esc([c.vendor, c.product].filter(Boolean).join(" · "))}`) : ""}</span></div></div></td>
    <td>${sevBadge(c.severity, c.cvss)}</td>
    <td class="epss" title="EPSS percentile ${pct(c.epss_pct)}">${c.epss != null ? html`${pct(c.epss, c.epss < 0.1 ? 2 : 1)}<span class="bar-mini"><i style="width:${Math.round((c.epss_pct || 0) * 100)}%"></i></span>` : raw('<span class="faint">—</span>')}</td>
    <td>${exIcons(c)}</td>
    <td class="date" title="${c.published}">${fmtDate(c.published)}</td>
  </tr>`)}`;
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
    <button class="chipf ${f.fix ? "on" : ""}" data-f="fix">${icon("deck:patched")}Patch code</button>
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
