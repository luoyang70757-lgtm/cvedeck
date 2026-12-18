// App shell: theme bridge, sidebar, top bar, sync "now playing" bar, routes, shortcuts.

import { html, raw, icon, invoke, listen, route, render, go, $, $$, store, loadSprite, loadCategories, fmtNum, fmtCompact, ago, esc, parseHash } from "./core.js";
import { cover, gradient } from "./ui.js";
import { home } from "./views/home.js";
import { latest } from "./views/latest.js";
import { list, browse, category, search, library } from "./views/lists.js";
import { productsHub, productPage } from "./views/products.js";
import { initAsk, toggleAsk } from "./chat.js";
import { learnHome, learnPlatform, learnTool } from "./views/learn.js";
import { vuln } from "./views/vuln.js";
import { settings } from "./views/settings.js";
import { setLang, isZh, localize, startI18n } from "./i18n.js";

// ---------------------------------------------------------------- theme (follows the desktop)
let themeSig = "";
async function applyTheme() {
  const t = await invoke("desktop_theme").catch(() => null);
  if (!t) return false;
  const sig = JSON.stringify(t);
  if (sig === themeSig) return true;
  themeSig = sig;
  const l = t.latto || {};
  const set = (k, v) => v && document.documentElement.style.setProperty(k, v);
  set("--void", l.island || t.crust);
  set("--bg", l.bar || t.mantle);
  set("--panel", l.popover || t.base);
  set("--panel-2", l.surface || t.surface0);
  set("--raised", l.button || t.surface0);
  set("--raised-2", l.surfaceRaised || t.surface1);
  set("--chip", l.chip);
  set("--popover", l.popover);
  set("--text", l.text || t.text);
  set("--text-2", l.textSecondary || t.subtext0);
  set("--text-3", l.textTertiary || t.overlay0);
  set("--accent", l.accent || t.accent);
  set("--accent-2", t.accent2);
  set("--on-accent", t.onAccent);
  set("--red", l.red || t.red);
  set("--green", l.green || t.green);
  set("--yellow", l.yellow || t.yellow);
  return true;
}

// ---------------------------------------------------------------- shell
function shell() {
  document.body.insertAdjacentHTML("beforeend", String(html`
  <div class="app">
    <aside class="side">
      <div class="panel">
        <div class="brand"><div class="logo">${icon("lucide:shield-half", "l")}</div><div><b>CVEDeck</b><small>vulnerability library</small></div></div>
        <nav class="nav" id="nav">
          <a href="#/home" data-r="/home">${icon("lucide:house")}<span>Home</span></a>
          <a href="#/latest" data-r="/latest">${icon("lucide:newspaper")}<span>Latest</span></a>
          <a href="#/search" data-r="/search">${icon("lucide:search")}<span>Search</span></a>
          <a href="#/browse" data-r="/browse">${icon("lucide:layout-grid")}<span>Browse</span><span class="count" id="n-cats"></span></a>
          <a href="#/products" data-r="/products">${icon("lucide:boxes")}<span>Products & versions</span></a>
          <a href="#/learn" data-r="/learn">${icon("lucide:graduation-cap")}<span>Learn</span></a>
          <a href="#/library" data-r="/library">${icon("lucide:library-big")}<span>Library</span></a>
          <a href="#/settings" data-r="/settings">${icon("lucide:settings-2")}<span>Settings</span></a>
        </nav>
      </div>
      <div class="panel lib">
        <div class="lib-head"><span>Quick access</span>${icon("lucide:pin")}</div>
        <div class="lib-tabs" id="lib-tabs">
          <button class="pill on" data-g="pinned">Domains</button><button class="pill" data-g="class">Bug classes</button><button class="pill" data-g="lang">Languages</button><button class="pill" data-g="saved">Saved</button>
        </div>
        <div class="lib-list" id="lib-list"></div>
      </div>
    </aside>
    <main class="main"><div class="scroller" id="scroller">
      <div class="topbar" id="topbar">
        <button class="round" id="back" title="Back (Alt+←)">${icon("lucide:chevron-left")}</button>
        <button class="round" id="fwd" title="Forward (Alt+→)">${icon("lucide:chevron-right")}</button>
        <label class="search-box">${icon("lucide:search")}<input id="search" placeholder="CVE id, product, vendor, bug class, language…" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>
        <span class="grow"></span>
        <button class="top-chip" id="top-sync" title="Sync now">${icon("lucide:refresh-cw", "s")}<span>Sync</span></button>
        <button class="top-chip ask-btn" id="top-ask" title="Ask CVEDeck (Ctrl+J)">${icon("lucide:sparkles", "s")}<span>Ask</span></button>
      </div>
      <div id="view" class="view"></div>
    </div></main>
    <footer class="bar" id="bar">
      <div class="now"><div class="art" id="b-art">${icon("lucide:database")}</div><div style="min-width:0"><b id="b-t">CVEDeck</b><span id="b-s">Local library</span></div></div>
      <div class="mid">
        <div class="ctrl"><button class="sm" id="b-full" title="Full rebuild">${icon("lucide:database-zap")}</button>
          <button class="main-b" id="b-go" title="Sync now">${icon("lucide:refresh-cw")}</button>
          <button class="sm" id="b-stop" title="Cancel sync">${icon("lucide:square")}</button></div>
        <div class="prog"><span id="b-l"></span><div class="tr" id="b-tr"><i style="width:0%"></i></div><span id="b-r"></span></div>
      </div>
      <div class="right" id="b-stats"></div>
    </footer>
  </div>`));
}

// ---------------------------------------------------------------- sidebar library
const PINNED = ["pwn", "web", "crypto", "reverse", "forensics", "osint", "active-directory", "linux-privesc", "windows-privesc", "kernel", "cloud", "containers", "mobile-android", "ai-ml", "hardware-iot", "blockchain", "stego", "misc"];
let libGroup = "pinned";
async function renderLib() {
  const el = $("#lib-list");
  if (libGroup === "saved") {
    const lib = await invoke("library");
    el.innerHTML = lib.saved.length ? lib.saved.map((c) => String(html`<div class="lib-item" data-id="${c.id}"><div class="thumb">${cover(c)}</div><div class="t"><b>${c.title}</b><span class="mono">${c.id}</span></div></div>`)).join("")
      : String(html`<div class="faint" style="padding:12px;font-size:13px">Saved vulnerabilities appear here.</div>`);
    return;
  }
  let cats = libGroup === "pinned" ? PINNED.map((s) => store.catMap.get(s)).filter(Boolean) : store.cats.filter((c) => c.group === libGroup).sort((a, b) => b.count - a.count);
  if (libGroup === "pinned") {
    const extra = store.cats.filter((c) => c.group === "domain" && !PINNED.includes(c.slug)).sort((a, b) => b.count - a.count);
    cats = [...cats, ...extra];
  }
  const cur = parseHash().path;
  el.innerHTML = cats.map((k) => String(html`<div class="lib-item ${cur === "/c/" + k.slug ? "on" : ""}" data-cat="${k.slug}">
    <div class="thumb" style="background:${gradient(k.hue)};display:grid;place-items:center;color:#fff">${icon(k.icon)}</div>
    <div class="t"><b>${k.name}</b><span>${fmtNum(k.count)} vulnerabilities${k.kev ? ` · ${fmtNum(k.kev)} exploited` : ""}</span></div></div>`)).join("");
}

// ---------------------------------------------------------------- sync bar
let lastStats = null;
let lastSync = null;
function renderStatsBar() {
  if (!lastStats || syncRunning) return;
  // A finished sync with warnings keeps its warning text: the exclamation
  // icon alone next to "Library up to date" is contradictory and hides the cause.
  const errs = lastSync?.errors || [];
  if (errs.length) {
    $("#b-t").textContent = "Sync finished with warnings";
    $("#b-s").textContent = errs.join(" · ");
    $("#b-s").title = [...(lastSync.log || []), ...errs].join("\n");
    return;
  }
  $("#b-t").textContent = lastStats.total ? "Library up to date" : "Library empty";
  $("#b-s").textContent = lastStats.last_sync ? `Last sync ${ago(lastStats.last_sync)} · newest ${lastStats.newest?.slice(0, 10) || "—"}` : "Run the first sync to build your library";
  $("#b-s").title = "";
}
async function refreshStats() {
  lastStats = await invoke("stats").catch(() => null);
  if (!lastStats) return;
  store.stats = lastStats;
  $("#b-stats").innerHTML = String(html`
    <div class="stat"><b>${fmtCompact(lastStats.total)}</b><span>vulns</span></div>
    <div class="stat"><b style="color:var(--red)">${fmtCompact(lastStats.kev)}</b><span>exploited</span></div>
    <div class="stat"><b>${fmtCompact(lastStats.with_exploit)}</b><span>w/ exploit</span></div>`);
  renderStatsBar();
}
let syncRunning = false;
function onSync(s) {
  syncRunning = s.running;
  lastSync = s;
  document.dispatchEvent(new CustomEvent("sync-status", { detail: s }));
  const art = $("#b-art");
  art.classList.toggle("spin", s.running);
  art.innerHTML = String(icon(s.running ? "lucide:loader-circle" : s.errors?.length ? "lucide:triangle-alert" : "lucide:database"));
  art.title = !s.running && s.errors?.length ? s.errors.join("\n") : "";
  const tr = $("#b-tr");
  if (s.running) {
    $("#b-t").textContent = `Syncing · ${s.stage}`;
    $("#b-s").textContent = s.detail || "…";
    $("#b-l").textContent = `${s.step}/${s.steps}`;
    $("#b-r").textContent = s.frac >= 0 ? Math.round(s.frac * 100) + "%" : "";
    tr.classList.toggle("ind", !(s.frac >= 0));
    $("i", tr).style.width = (s.frac >= 0 ? s.frac * 100 : 30) + "%";
  } else {
    tr.classList.remove("ind");
    $("i", tr).style.width = s.finished ? "100%" : "0%";
    $("#b-l").textContent = "";
    $("#b-r").textContent = "";
    if (s.finished) {
      $("#b-t").textContent = s.errors?.length ? "Sync finished with warnings" : "Sync complete";
      $("#b-s").textContent = s.errors?.length ? s.errors.join(" · ") : (s.log || []).slice(-1)[0] || "";
      $("#b-s").title = [...(s.log || []), ...(s.errors || [])].join("\n");
    }
  }
  $("#b-go").disabled = s.running;
  $("#top-sync").innerHTML = String(s.running ? html`<span class="loader" style="width:13px;height:13px"></span><span>${s.stage}</span>` : html`${icon("lucide:refresh-cw", "s")}<span>Sync</span>`);
}

// ---------------------------------------------------------------- boot
async function boot() {
  await loadSprite();
  if (await applyTheme()) setInterval(applyTheme, 4000);
  shell();
  await loadCategories().catch(() => {});
  store.settings = await invoke("get_settings").catch(() => null);
  setLang(store.settings?.ui_lang);
  if (isZh()) document.documentElement.lang = "zh-CN";
  localize();
  startI18n();
  $("#n-cats").textContent = store.cats.length || "";

  route(/^\/home$/, home);
  route(/^\/latest$/, latest);
  route(/^\/browse$/, browse);
  route(/^\/products$/, productsHub);
  route(/^\/learn$/, learnHome);
  route(/^\/learn\/p\/(.+)$/, learnPlatform);
  route(/^\/learn\/t\/(.+)$/, learnTool);
  route(/^\/p\/([^/]+)\/([^/]+)$/, productPage);
  route(/^\/c\/(.+)$/, category);
  route(/^\/v\/(.+)$/, vuln);
  route(/^\/search$/, search);
  route(/^\/list$/, list);
  route(/^\/library$/, library);
  route(/^\/settings$/, settings);

  // nav highlight + topbar
  document.addEventListener("routed", (e) => {
    const p = e.detail.path;
    $$("#nav a").forEach((a) => a.classList.toggle("on", p === a.dataset.r || (a.dataset.r === "/browse" && p.startsWith("/c/")) || (a.dataset.r === "/products" && p.startsWith("/p/")) || (a.dataset.r === "/learn" && p.startsWith("/learn"))));
    $$("#lib-list .lib-item[data-cat]").forEach((x) => x.classList.toggle("on", p === "/c/" + x.dataset.cat));
  });
  const sc = $("#scroller");
  sc.addEventListener("scroll", () => $("#topbar").classList.toggle("solid", sc.scrollTop > 40), { passive: true });
  $("#back").onclick = () => history.back();
  $("#fwd").onclick = () => history.forward();

  // search
  const input = $("#search");
  let st;
  input.addEventListener("input", () => {
    clearTimeout(st);
    st = setTimeout(() => {
      const q = input.value.trim();
      const target = "/search" + (q ? "?q=" + encodeURIComponent(q) : "");
      if (parseHash().path === "/search") history.replaceState(null, "", "#" + target), render();
      else go(target);
    }, 220);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const q = input.value.trim().toUpperCase();
      if (/^(CVE|GHSA)-/.test(q)) go("/v/" + q);
    }
    if (e.key === "Escape") input.blur();
  });
  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
    if (e.key === "/" && !typing) { e.preventDefault(); input.focus(); input.select(); }
    if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); }
    if (e.altKey && e.key === "ArrowLeft") history.back();
    if (e.altKey && e.key === "ArrowRight") history.forward();
  });

  initAsk();
  $("#top-ask").onclick = () => toggleAsk();

  // sidebar
  $("#lib-tabs").onclick = (e) => {
    const b = e.target.closest("[data-g]");
    if (!b) return;
    libGroup = b.dataset.g;
    $$("#lib-tabs .pill").forEach((p) => p.classList.toggle("on", p === b));
    renderLib();
  };
  $("#lib-list").onclick = (e) => {
    const c = e.target.closest("[data-cat]"); if (c) return go("/c/" + c.dataset.cat);
    const v = e.target.closest("[data-id]"); if (v) return go("/v/" + v.dataset.id);
  };
  document.addEventListener("library-changed", () => libGroup === "saved" && renderLib());
  renderLib();

  // sync
  $("#b-go").onclick = () => invoke("sync_start", { full: false });
  $("#top-sync").onclick = () => invoke("sync_start", { full: false });
  $("#b-full").onclick = () => confirm("Re-download everything (full NVD history and all sources)? This takes a while.") && invoke("sync_start", { full: true });
  $("#b-stop").onclick = () => invoke("sync_cancel");
  await listen("sync", (e) => onSync(e.payload));
  await listen("sync-done", async () => {
    await loadCategories().catch(() => {});
    $("#n-cats").textContent = store.cats.length || "";
    await refreshStats();
    renderLib();
    const p = parseHash().path;
    if (p === "/home" || p === "/browse") { sessionStorage.setItem("keep-scroll", "1"); render(); }
  });
  onSync(await invoke("sync_status"));
  await refreshStats();
  setInterval(renderStatsBar, 60000);

  window.addEventListener("hashchange", render);
  const start = await invoke("startup_route").catch(() => null);
  if (start) {
    const [r, flag] = start.split("|");
    history.replaceState(null, "", "#" + r);
    if (flag === "ask") toggleAsk(true);
  }
  await render();
}

boot();
