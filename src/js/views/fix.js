// The patch itself: lists the commits that fixed a vulnerability and shows the
// vulnerable lines next to the corrected ones.

import { html, raw, icon, invoke, $, $$, copy } from "../core.js";

const EXT = { c: "c", h: "c", cc: "cpp", cpp: "cpp", cxx: "cpp", hpp: "cpp", py: "python", js: "javascript", mjs: "javascript", jsx: "javascript",
  ts: "typescript", tsx: "typescript", java: "java", go: "go", rs: "rust", php: "php", rb: "ruby", cs: "csharp", pl: "perl", pm: "perl",
  sh: "bash", lua: "lua", sql: "sql", yml: "yaml", yaml: "yaml", json: "json", xml: "xml", html: "xml", vue: "xml", css: "css", kt: "kotlin",
  swift: "swift", m: "objectivec", md: "markdown" };
const langOf = (path) => EXT[(path.split(".").pop() || "").toLowerCase()] || "";

/** One highlighted source line. highlight.js escapes its input. */
export function hl(text, lang) {
  if (window.hljs && lang && hljs.getLanguage(lang)) {
    try { return raw(hljs.highlight(text, { language: lang, ignoreIllegals: true }).value); } catch {}
  }
  return text;
}

/** Static pair of snippets: the vulnerable pattern and its correction. */
export function beforeAfter(p) {
  const block = (cls, label, ic, code) => html`<figure class="ba ${cls}"><figcaption>${icon(ic, "s")}${label}</figcaption>
    <pre><code>${code.split("\n").map((l) => html`<span class="l">${hl(l, p.lang)}\n</span>`)}</code></pre></figure>`;
  return html`<div class="ba-pair">${block("bad", "Vulnerable", "deck:flaw", p.bad)}${block("good", "Corrected", "deck:patched", p.good)}</div>`;
}

const shortRev = (f) => (f.kind === "pull" ? "pull request " + f.rev : f.rev.slice(0, 10));

/** Container filled by `wireFixes`. */
export function fixPanel(fixes) {
  if (!fixes?.length) return "";
  return html`<section class="box fix" data-fixes>
    <h3>${icon("deck:patched")}The fix, in code<span class="right">${fixes.length} ${fixes.length > 1 ? "patches" : "patch"} published</span></h3>
    ${fixes.length > 1 ? html`<div class="fix-tabs" role="tablist" aria-label="Published patches">${fixes.slice(0, 12).map((f, i) => html`<button role="tab" data-fix="${i}" aria-selected="${i === 0}"
      title="${f.repo}">${icon(f.kind === "pull" ? "lucide:git-pull-request" : "lucide:git-commit-horizontal", "s")}${f.repo.split("/").pop()} <span class="mono">${f.kind === "pull" ? f.rev : f.rev.slice(0, 7)}</span></button>`)}
      ${fixes.length > 12 ? html`<span class="faint">+${fixes.length - 12} more in References</span>` : ""}</div>` : ""}
    <div data-fix-body><span class="loader"></span></div></section>`;
}

export function wireFixes(root, id, fixes) {
  const box = $("[data-fixes]", root);
  if (!box) return;
  const body = $("[data-fix-body]", box);
  let seq = 0;
  const load = async (i) => {
    const f = fixes[i], my = ++seq;
    $$("[data-fix]", box).forEach((b) => b.setAttribute("aria-selected", String(b.dataset.fix === String(i))));
    body.innerHTML = String(html`<p class="muted"><span class="loader"></span> Downloading the patch from ${f.repo}…</p>`);
    try {
      const p = await invoke("fix_diff", { id, raw: f.raw });
      if (my === seq && body.isConnected) render(body, f, p);
    } catch (e) {
      if (my !== seq || !body.isConnected) return;
      body.innerHTML = String(html`<p class="desc s">This patch could not be loaded (${String(e)}). It may have moved, or you may be offline.</p>
        <button class="btn sm" data-u="${f.url}">${icon("lucide:external-link")}Open it on the project's site</button>`);
    }
  };
  box.addEventListener("click", (e) => { const b = e.target.closest("[data-fix]"); if (b) load(Number(b.dataset.fix)); });
  load(0);
}

function render(body, f, p) {
  const side = { code: "Source code", test: "Tests", docs: "Documentation and metadata" };
  body.innerHTML = String(html`
    <div class="fix-head"><div><b class="sel">${p.subject || `${f.repo} ${shortRev(f)}`}</b>
      <div class="faint">${[f.repo, shortRev(f), p.author, p.date].filter(Boolean).join(" · ")}</div></div>
      <button class="btn sm" data-u="${f.url}">${icon("lucide:external-link")}Open</button></div>
    ${p.message ? html`<pre class="fix-msg sel">${p.message.slice(0, 2400)}${p.message.length > 2400 ? "…" : ""}</pre>` : ""}
    ${!f.tagged ? html`<p class="note">${icon("lucide:info", "s")}The source links this change without labelling it as the patch. Check that it is the correction before relying on it.</p>` : ""}
    <p class="fix-legend"><span class="del">− ${p.removed} removed</span> is the code as it was when vulnerable. <span class="add">+ ${p.added} added</span> is the correction.</p>
    ${p.files.map((x, i) => {
      const lang = langOf(x.path);
      const first = i === 0 || p.files[i - 1].role !== x.role;
      const open = x.role === "code" && p.files.slice(0, i).filter((y) => y.role === "code").length < 4;
      return html`${first && p.files.some((y) => y.role !== p.files[0].role) ? html`<div class="eyebrow fix-role">${side[x.role]}</div>` : ""}
      <details class="diff" ${raw(open ? "open" : "")}><summary>${icon("lucide:chevron-right", "s")}<span class="mono">${x.path}</span>
        ${x.status !== "modified" ? html`<span class="faint">${x.status}</span>` : ""}<span class="n"><span class="add">+${x.added}</span> <span class="del">−${x.removed}</span></span></summary>
        ${x.binary ? html`<p class="faint pad">Binary file</p>` : html`<div class="diff-scroll"><table>${x.hunks.map((h) => html`<tbody>
          <tr class="h"><td colspan="3"></td><td>${h.context || "…"}</td></tr>
          ${h.lines.map((l) => html`<tr class="${l.t === "+" ? "a" : l.t === "-" ? "d" : ""}"><td class="ln">${l.o || ""}</td><td class="ln">${l.n || ""}</td><td class="sg">${l.t === "-" ? "−" : l.t}</td><td class="src">${hl(l.s, lang)}</td></tr>`)}</tbody>`)}</table></div>`}
        ${x.cut ? html`<p class="faint pad">Long file: the rest is on the project's site.</p>` : ""}</details>`;
    })}
    ${p.more_files ? html`<p class="faint">${p.more_files} more files are on the project's site.</p>` : ""}`);
}
