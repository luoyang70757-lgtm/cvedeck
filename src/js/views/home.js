import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtCompact, cat, store, ago } from "../core.js";
import { shelf, wireRows, wireCards, cover, gradient, hueOf, sevBadge, primaryCat, SEV_COLOR } from "../ui.js";
import { welcome } from "./welcome.js";

const greeting = () => {
  const h = new Date().getHours();
  return h < 5 ? "Late night hunting" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
};

export function listHref(filters, title) {
  return `/list?f=${encodeURIComponent(JSON.stringify(filters))}&t=${encodeURIComponent(title)}`;
}

export async function home({ view, isCurrent }) {
  view.className = "view";
  view.innerHTML = String(skeleton());
  const data = await invoke("home");
  if (!isCurrent()) return;
  const st = data.stats;
  if (!st.total) return welcome(view);

  const kevShelf = data.shelves.find((s) => s.key === "kev");
  const trendShelf = data.shelves.find((s) => s.key === "trending");
  const featured = [];
  const seen = new Set();
  for (const c of [...(kevShelf?.items || []).slice(0, 4), ...(trendShelf?.items || []).slice(0, 4)]) {
    if (!seen.has(c.id)) { seen.add(c.id); featured.push(c); }
  }

  const quick = [
    ["lucide:flame", "Exploited in the wild", { kev: true, sort: "kev" }, st.kev, 2],
    ["lucide:crosshair", "Metasploit-ready", { msf: true, sort: "new" }, st.msf, 210],
    ["si:github", "GitHub proof-of-concepts", { poc: true, sort: "new" }, st.poc, 260],
    ["deck:patched", "Patch source code", { fix: true, sort: "heat" }, st.fix, 155],
    ["lucide:terminal", "Remote code execution", { rce: true, sort: "heat" }, null, 0],
    ["lucide:bug", "Exploit-DB exploits", { exploit: true, sort: "new" }, st.with_exploit, 30],
    ["lucide:radar", "Nuclei-detectable", { nuclei: true, sort: "new" }, st.nuclei, 170],
    ["lucide:siren", "Critical severity", { severity: ["CRITICAL"], sort: "heat" }, st.critical, 345],
    ["lucide:trending-up", "Highest exploit probability", { sort: "epss", min_epss: 0.1 }, null, 45],
    ["lucide:layout-grid", "Browse all categories", null, store.cats.length, 280],
    ["lucide:boxes", "Products & versions", "/products", null, 200],
    ["lucide:graduation-cap", "Learn & practise", "/learn", null, 120],
  ];

  view.innerHTML = String(html`
    <div class="greet fade-in">
      <div><div class="eyebrow">CVEDeck</div><h1 class="h-l">${greeting()}</h1></div>
      <div class="meta">
        <div class="stat"><b>${fmtNum(st.total)}</b><span>vulnerabilities</span></div>
        <div class="stat"><b style="color:var(--red)">${fmtNum(st.kev)}</b><span>exploited in the wild</span></div>
        <div class="stat"><b>${fmtNum(st.with_exploit)}</b><span>with public exploit</span></div>
        <div class="stat"><b>${store.cats.length}</b><span>categories</span></div>
      </div>
    </div>

    <div class="ticker" title="Newest vulnerabilities — hover to pause">
      <div class="track">${[...data.ticker, ...data.ticker].map((c) => html`
        <div class="tick" data-id="${c.id}"><span class="dot" style="background:${SEV_COLOR[c.severity] || "var(--text-3)"}"></span><b>${c.id}</b><span>${c.title}</span><span class="faint mono" style="font-size:11px">${ago(c.published)}</span></div>`)}
      </div>
    </div>

    ${featured.length ? html`<div class="feature" id="feature">
      ${featured.map((c, i) => html`
        <div class="slide ${i === 0 ? "on" : ""}" data-id="${c.id}">
          <div class="bg" style="background:${gradient(hueOf(c), 42, 10)}"></div>
          <div class="txt">
            <span class="${c.kev ? "live" : "eyebrow"}">${c.kev ? `Exploited in the wild · added ${ago(c.kev_added)}` : "Trending · high exploitation probability"}</span>
            <div class="title">${c.title}</div>
            <div class="desc">${c.summary}</div>
            <div class="tags" style="margin-top:4px">
              <span class="tag mono">${c.id}</span>${sevBadge(c.severity, c.cvss)}
              ${c.epss != null ? html`<span class="tag">EPSS ${(c.epss * 100).toFixed(1)}%</span>` : ""}
              ${c.n_msf ? html`<span class="tag">${icon("lucide:crosshair")}Metasploit</span>` : ""}
              ${c.n_poc ? html`<span class="tag">${icon("si:github")}${c.n_poc} PoC</span>` : ""}
            </div>
          </div>
          <div class="art">${cover(c, { big: true })}</div>
        </div>`)}
      <button class="round nav-btn prev">${icon("lucide:chevron-left")}</button>
      <button class="round nav-btn next">${icon("lucide:chevron-right")}</button>
      <div class="dots">${featured.map((_, i) => html`<i data-i="${i}" class="${i === 0 ? "on" : ""}"></i>`)}</div>
    </div>` : ""}

    <div class="quick">${quick.map(([ic, label, f, n, hue]) => html`
      <a href="#${typeof f === "string" ? f : f ? listHref(f, label) : "/browse"}"><span class="sq" style="background:${gradient(hue)}">${icon(ic, "l")}</span>${label}${n != null ? html`<span class="n">${fmtCompact(n)}</span>` : ""}</a>`)}
    </div>

    ${data.history.length ? shelf({ key: "history", title: "Jump back in", subtitle: "Recently opened", items: data.history }) : ""}
    ${data.shelves.map((s) => shelf(s))}
  `);

  wireCards(view);
  wireRows(view);
  // "Show all" on shelves
  for (const s of data.shelves) {
    const el = $(`.shelf[data-key="${CSS.escape(s.key)}"]`, view);
    if (!el) continue;
    for (const a of $$("[data-all]", el)) {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        if (s.key.startsWith("cat:")) go("/c/" + s.key.slice(4));
        else go(listHref(s.filters, s.title));
      });
    }
  }
  const hist = $('.shelf[data-key="history"]', view);
  if (hist) for (const a of $$("[data-all]", hist)) a.onclick = (e) => { e.preventDefault(); go("/library?tab=history"); };
  carousel($("#feature", view));
}

function carousel(root) {
  if (!root) return;
  const slides = $$(".slide", root);
  const dots = $$(".dots i", root);
  let i = 0, timer, hover = false;
  const show = (n) => {
    i = (n + slides.length) % slides.length;
    slides.forEach((s, k) => s.classList.toggle("on", k === i));
    dots.forEach((d, k) => {
      d.classList.remove("on");
      if (k === i) { void d.offsetWidth; d.classList.add("on"); }
    });
  };
  const tick = () => { if (!document.body.contains(root)) return clearInterval(timer); if (!hover && !document.hidden) show(i + 1); };
  timer = setInterval(tick, 7000);
  root.addEventListener("mouseenter", () => (hover = true));
  root.addEventListener("mouseleave", () => (hover = false));
  $(".prev", root).onclick = (e) => { e.stopPropagation(); show(i - 1); };
  $(".next", root).onclick = (e) => { e.stopPropagation(); show(i + 1); };
  dots.forEach((d) => (d.onclick = (e) => { e.stopPropagation(); show(Number(d.dataset.i)); }));
}

function skeleton() {
  return html`<div style="padding-top:8px">
    <div class="skeleton" style="height:44px;width:320px;margin-bottom:22px"></div>
    <div class="skeleton" style="height:340px;margin-bottom:28px;border-radius:20px"></div>
    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px;margin-bottom:30px">${Array.from({ length: 8 }, () => raw('<div class="skeleton" style="height:64px"></div>'))}</div>
    ${Array.from({ length: 2 }, () => html`<div class="skeleton" style="height:26px;width:260px;margin-bottom:14px"></div>
      <div style="display:flex;gap:14px;margin-bottom:30px">${Array.from({ length: 6 }, () => raw('<div class="skeleton" style="width:192px;height:260px;flex:none"></div>'))}</div>`)}
  </div>`;
}
