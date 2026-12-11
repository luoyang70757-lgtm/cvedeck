// Core helpers: backend calls, safe HTML templating, icons, router, toasts, modals.

import { isZh } from "./i18n.js";

const T = window.__TAURI__;
export const invoke = (cmd, args) => T.core.invoke(cmd, args);
export const listen = (ev, cb) => T.event.listen(ev, cb);

// ---------------------------------------------------------------- templating
// html`...${x}...` escapes every interpolation unless wrapped in raw().
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(s ?? "");
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
function part(v) {
  if (v == null || v === false) return "";
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(part).join("");
  return esc(v);
}
export function html(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += part(vals[i]) + strings[i + 1];
  return new Raw(out);
}
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

// ---------------------------------------------------------------- icons
// "lucide:flame" -> <use href="#lucide-flame">, "si:python" -> #si-python
export function iconId(name) {
  if (!name) return "lucide-circle";
  const [set, n] = name.includes(":") ? name.split(":") : ["lucide", name];
  return `${set}-${n}`;
}
export const icon = (name, cls = "") =>
  raw(`<svg class="i ${cls}" aria-hidden="true"><use href="#${iconId(name)}"/></svg>`);

export async function loadSprite() {
  const txt = await fetch("vendor/icons.svg").then((r) => r.text());
  const d = document.createElement("div");
  d.id = "sprite";
  d.innerHTML = txt;
  document.body.prepend(d);
}

// ---------------------------------------------------------------- formatting
export const fmtNum = (n) => (n ?? 0).toLocaleString("en-US");
export const fmtCompact = (n) =>
  n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n ?? 0);
export const fmtDate = (s) => {
  if (!s) return "";
  const d = new Date(s.length <= 10 ? s + "T00:00:00Z" : s.endsWith("Z") ? s : s + "Z");
  if (isNaN(d)) return s.slice(0, 10);
  return d.toLocaleDateString(isZh() ? "zh-CN" : "en-GB", { day: "numeric", month: "short", year: "numeric" });
};
export const ago = (s) => {
  if (!s) return "";
  const d = new Date(s.length <= 10 ? s + "T00:00:00Z" : s.endsWith("Z") ? s : s + "Z");
  const sec = (Date.now() - d) / 1000;
  if (isNaN(sec)) return "";
  const zh = isZh();
  if (sec < 60) return zh ? "刚刚" : "just now";
  if (sec < 3600) return zh ? `${Math.floor(sec / 60)} 分钟前` : `${Math.floor(sec / 60)} min ago`;
  if (sec < 86400) return zh ? `${Math.floor(sec / 3600)} 小时前` : `${Math.floor(sec / 3600)} h ago`;
  if (sec < 86400 * 30) return zh ? `${Math.floor(sec / 86400)} 天前` : `${Math.floor(sec / 86400)} d ago`;
  if (sec < 86400 * 365) return zh ? `${Math.floor(sec / 86400 / 30)} 个月前` : `${Math.floor(sec / 86400 / 30)} mo ago`;
  return zh ? `${Math.floor(sec / 86400 / 365)} 年前` : `${Math.floor(sec / 86400 / 365)} y ago`;
};
export const pct = (x, d = 1) => (x == null ? "—" : (x * 100).toFixed(d) + "%");
export const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return u; } };
export function hash(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

// ---------------------------------------------------------------- shared state
export const store = {
  cats: [],            // category list with counts
  catMap: new Map(),   // slug -> category
  stats: null,
  settings: null,
};
export async function loadCategories() {
  store.cats = await invoke("categories");
  store.catMap = new Map(store.cats.map((c) => [c.slug, c]));
}
export const cat = (slug) => store.catMap.get(slug);

// ---------------------------------------------------------------- toast / modal / clipboard
let toastT;
export function toast(msg) {
  let t = $(".toast");
  if (!t) { t = document.createElement("div"); t.className = "toast"; document.body.append(t); }
  t.textContent = msg;
  t.classList.add("on");
  clearTimeout(toastT);
  toastT = setTimeout(() => t.classList.remove("on"), 1900);
}
export async function copy(text, what = "Copied to clipboard") {
  try { await navigator.clipboard.writeText(text); toast(what); }
  catch { toast("Clipboard not available"); }
}
export function modal(title, body, { wide = true } = {}) {
  const bg = document.createElement("div");
  bg.className = "modal-bg";
  bg.innerHTML = html`<div class="modal" style="${wide ? "" : "width:min(720px,100%)"}">
      <div class="mh"><b>${title}</b><button class="ibtn" data-close>${icon("lucide:x")}</button></div>
      <div class="mb">${raw(String(body))}</div></div>`;
  const close = () => { bg.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => e.key === "Escape" && close();
  bg.addEventListener("click", (e) => { if (e.target === bg || e.target.closest("[data-close]")) close(); });
  document.addEventListener("keydown", onKey);
  document.body.append(bg);
  return { el: bg, close, body: $(".mb", bg) };
}
export const openUrl = (url) => invoke("open_url", { url }).catch((e) => toast(String(e)));

// ---------------------------------------------------------------- router
// Routes: #/home  #/browse  #/c/<slug>  #/v/<id>  #/search?q=  #/list?f=<json>  #/library  #/settings
const routes = [];
export function route(pattern, handler) { routes.push({ pattern, handler }); }
export function go(path) { if (location.hash !== "#" + path) location.hash = path; else render(); }
export function parseHash() {
  const h = location.hash.replace(/^#/, "") || "/home";
  const [path, qs] = h.split("?");
  return { path, query: new URLSearchParams(qs || "") };
}
let renderSeq = 0;
export async function render() {
  const { path, query } = parseHash();
  const seq = ++renderSeq;
  for (const r of routes) {
    const m = path.match(r.pattern);
    if (m) {
      // Fresh element per navigation so listeners never pile up across views.
      const old = $("#view");
      const view = old.cloneNode(false);
      view.removeAttribute("style");
      old.replaceWith(view);
      const scroller = $("#scroller");
      try {
        await r.handler({ params: m.slice(1).map(decodeURIComponent), query, view, isCurrent: () => seq === renderSeq });
      } catch (e) {
        console.error(e);
        if (seq === renderSeq) view.innerHTML = html`<div class="empty">${icon("lucide:triangle-alert")}<b>Something went wrong</b>${String(e)}</div>`;
      }
      if (seq === renderSeq && !sessionStorage.getItem("keep-scroll")) scroller.scrollTop = 0;
      sessionStorage.removeItem("keep-scroll");
      document.dispatchEvent(new CustomEvent("routed", { detail: { path } }));
      return;
    }
  }
  go("/home");
}
