// "Ask CVEDeck": AI-powered assistant that answers from the local library.

import { html, icon, invoke, listen, $, $$, go, openUrl, parseHash } from "./core.js";

const KEY = "cvedeck-chat";
let msgs = JSON.parse(sessionStorage.getItem(KEY) || "[]");
let busy = false;

const save = () => sessionStorage.setItem(KEY, JSON.stringify(msgs.slice(-40)));
const STEP = {
  search_vulnerabilities: (i) => `Searching the library${i.query ? ` for “${i.query}”` : ""}`,
  get_vulnerability: (i) => `Reading ${i.id}`,
  product_versions: (i) => `Checking ${i.product}${i.version ? " " + i.version : ""} versions`,
  find_product: (i) => `Looking up product “${i.name}”`,
  library_stats: () => "Reading library statistics",
};

function suggestions() {
  const p = parseHash().path;
  const id = p.startsWith("/v/") ? decodeURIComponent(p.slice(3)) : null;
  if (id) return [`Explain ${id} like a CTF write-up`, `How do I exploit ${id} in a lab, step by step?`, `How do I detect and patch ${id}?`];
  if (p.startsWith("/p/")) { const [, , v, pr] = p.split("/"); return [`Which ${decodeURIComponent(pr)} versions are safest right now?`, `What are the most dangerous ${decodeURIComponent(pr)} bugs with public exploits?`]; }
  if (p.startsWith("/c/")) { const s = p.slice(3); return [`What are the must-know ${s} vulnerabilities for CTFs?`, `Give me a learning path for ${s}`]; }
  return ["Which PHP 8.1 versions are vulnerable to RCE?", "Latest actively exploited RCEs with a Metasploit module", "What should I learn first for pwn CTFs?", "Vulnerabilities in PostgreSQL 13 with public exploits"];
}

function linkify(root) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) if (/(CVE-\d{4}-\d{4,}|GHSA-[\w-]{14})/.test(walker.currentNode.data) && !walker.currentNode.parentElement.closest("a,pre,code")) nodes.push(walker.currentNode);
  for (const n of nodes) {
    const span = document.createElement("span");
    span.innerHTML = n.data.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]).replace(/(CVE-\d{4}-\d{4,}|GHSA-[\w-]{14})/g, '<a class="vlink" data-v="$1">$1</a>');
    n.replaceWith(span);
  }
}

function render() {
  const box = $("#ask-log");
  if (!box) return;
  if (!msgs.length) {
    box.innerHTML = String(html`<div class="ask-empty">
      <div class="ask-logo">${icon("lucide:sparkles", "l")}</div>
      <b>Ask anything about vulnerabilities</b>
      <p>Answers come from your local library — NVD, KEV, exploits, ATT&CK, labs — looked up live by your AI provider.</p>
      <div class="ask-sugg">${suggestions().map((s) => html`<button data-s="${s}">${s}</button>`)}</div></div>`);
    return;
  }
  box.innerHTML = String(html`${msgs.map((m, i) => m.role === "user"
    ? html`<div class="ask-u">${m.content}</div>`
    : html`<div class="ask-a ${m.error ? "err" : ""}"><div class="md" data-i="${i}"></div></div>`)}
    ${busy ? html`<div class="ask-a"><div class="ask-steps" id="ask-steps"><span class="loader" style="width:14px;height:14px"></span><span>Thinking…</span></div></div>` : ""}`);
  for (const el of $$(".ask-a .md", box)) {
    const m = msgs[+el.dataset.i];
    el.innerHTML = window.DOMPurify.sanitize(window.marked.parse(m.content || ""));
    for (const pre of $$("pre code", el)) window.hljs?.highlightElement(pre);
    linkify(el);
  }
  box.scrollTop = box.scrollHeight;
}

async function send(text) {
  text = text.trim();
  if (!text || busy) return;
  msgs.push({ role: "user", content: text });
  busy = true; render(); save();
  try {
    const answer = await invoke("chat_turn", { history: msgs.filter((m) => !m.error).map(({ role, content }) => ({ role, content })) });
    msgs.push({ role: "assistant", content: answer });
  } catch (e) {
    msgs.push({ role: "assistant", content: String(e), error: true });
  }
  busy = false; save(); render();
}

export function toggleAsk(force) {
  const app = $(".app");
  const open = force ?? !app.classList.contains("ask-open");
  app.classList.toggle("ask-open", open);
  if (open) { render(); setTimeout(() => $("#ask-in")?.focus(), 60); }
}

export function initAsk() {
  const panel = document.createElement("aside");
  panel.className = "ask";
  panel.innerHTML = String(html`
    <div class="ask-h">${icon("lucide:sparkles")}<b>Ask CVEDeck</b><span class="faint">AI</span><span class="grow"></span>
      <button class="ibtn" id="ask-new" title="New conversation">${icon("lucide:square-pen")}</button>
      <button class="ibtn" id="ask-x" title="Close (Ctrl+J)">${icon("lucide:x")}</button></div>
    <div class="ask-log" id="ask-log"></div>
    <form class="ask-f" id="ask-f"><textarea id="ask-in" rows="1" placeholder="Ask about a CVE, a product version, an exploit…"></textarea>
      <button class="play sm" title="Send (Enter)">${icon("lucide:arrow-up")}</button></form>`);
  $(".app").appendChild(panel);
  const input = $("#ask-in");
  $("#ask-f").onsubmit = (e) => { e.preventDefault(); const t = input.value; input.value = ""; input.style.height = ""; send(t); };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#ask-f").requestSubmit(); } });
  input.addEventListener("input", () => { input.style.height = ""; input.style.height = Math.min(input.scrollHeight, 160) + "px"; });
  $("#ask-x").onclick = () => toggleAsk(false);
  $("#ask-new").onclick = () => { msgs = []; save(); render(); };
  $("#ask-log").onclick = (e) => {
    const s = e.target.closest("[data-s]"); if (s) return send(s.dataset.s);
    const v = e.target.closest("[data-v]"); if (v) return go("/v/" + v.dataset.v);
    const a = e.target.closest("a[href]"); if (a) { e.preventDefault(); openUrl(a.getAttribute("href")); }
  };
  listen("chat-step", (e) => {
    const el = $("#ask-steps"); if (!el) return;
    const f = STEP[e.payload.tool]; const line = document.createElement("div");
    line.className = "faint"; line.textContent = (f ? f(e.payload.input || {}) : e.payload.tool) + "…";
    el.appendChild(line);
  });
  window.addEventListener("hashchange", () => { if (!msgs.length) render(); });
  document.addEventListener("keydown", (e) => { if (e.ctrlKey && e.key.toLowerCase() === "j") { e.preventDefault(); toggleAsk(); } });
}

/** Open the panel and ask a question right away. */
export function askAbout(q) { toggleAsk(true); send(q); }
