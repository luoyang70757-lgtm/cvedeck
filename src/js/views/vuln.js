import { askAbout } from "../chat.js";

/** "top 0.01%" style percentile label without rounding to zero. */
const topPct = (p) => {
  const t = (1 - (p || 0)) * 100;
  return "top " + (t >= 1 ? t.toFixed(0) : t >= 0.1 ? t.toFixed(1) : t > 0 ? t.toFixed(2) : "0.01") + "%";
};
import { practiceBox } from "./learn.js";
import { guide, wireGuide, loadPatterns, plainWords } from "./guide.js";
import { fixPanel, wireFixes } from "./fix.js";
// The vulnerability page: everything known about one CVE / advisory.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtDate, ago, pct, host, copy, modal, toast, openUrl, cat, store } from "../core.js";
import { cover, gradient, hueOf, sevBadge, primaryCat, shelf, wireRows, wireCards, SEV_COLOR } from "../ui.js";

const MSF_RANK = { 600: "Excellent", 500: "Great", 400: "Good", 300: "Normal", 200: "Average", 100: "Low", 0: "Manual" };
const SRC = {
  metasploit: ["Metasploit", "lucide:crosshair"],
  exploitdb: ["Exploit-DB", "lucide:bug"],
  nuclei: ["Nuclei", "lucide:radar"],
  github: ["GitHub", "si:github"],
  vulhub: ["Vulhub lab", "lucide:container"],
};

const TACTIC = (t) => t.replace(/-/g, " ").replace(/\b\w/g, (m) => m.toUpperCase());

export async function viewMarkdown(url, title, original) {
  const m = modal(title, html`<div class="md" style="padding:20px 24px"><span class="loader"></span></div>`);
  try {
    const text = await invoke("source_code", { url });
    const box = $(".md", m.el);
    box.innerHTML = window.DOMPurify.sanitize(window.marked.parse(text));
    const base = url.replace(/[^/]*$/, "");
    for (const img of $$("img", box)) { const src = img.getAttribute("src"); if (src && !/^https?:/.test(src)) img.src = base + src; img.style.maxWidth = "100%"; img.style.borderRadius = "8px"; }
    for (const pre of $$("pre code", box)) window.hljs?.highlightElement(pre);
    for (const a of $$("a", box)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(/^https?:/.test(u) ? u : (original || url)); }; }
  } catch (e) {
    $(".md", m.el).textContent = "Could not fetch: " + e;
  }
}

// ---------------------------------------------------------------- CVSS
const CVSS3 = {
  AV: ["Attack vector", { N: ["Network", 2], A: ["Adjacent", 1], L: ["Local", 0], P: ["Physical", 0] }],
  AC: ["Attack complexity", { L: ["Low", 2], H: ["High", 0] }],
  AT: ["Attack requirements", { N: ["None", 2], P: ["Present", 0] }],
  PR: ["Privileges required", { N: ["None", 2], L: ["Low", 1], H: ["High", 0] }],
  Au: ["Authentication", { N: ["None", 2], S: ["Single", 1], M: ["Multiple", 0] }],
  UI: ["User interaction", { N: ["None", 2], R: ["Required", 0], P: ["Passive", 1], A: ["Active", 0] }],
  S: ["Scope", { U: ["Unchanged", 0], C: ["Changed", 2] }],
  C: ["Confidentiality", { H: ["High", 2], L: ["Low", 1], N: ["None", 0], C: ["Complete", 2], P: ["Partial", 1] }],
  I: ["Integrity", { H: ["High", 2], L: ["Low", 1], N: ["None", 0], C: ["Complete", 2], P: ["Partial", 1] }],
  A: ["Availability", { H: ["High", 2], L: ["Low", 1], N: ["None", 0], C: ["Complete", 2], P: ["Partial", 1] }],
  VC: ["Confidentiality (system)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
  VI: ["Integrity (system)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
  VA: ["Availability (system)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
  SC: ["Confidentiality (subsequent)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
  SI: ["Integrity (subsequent)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
  SA: ["Availability (subsequent)", { H: ["High", 2], L: ["Low", 1], N: ["None", 0] }],
};
function vectorParts(v) {
  if (!v) return [];
  return v.split("/").map((p) => p.split(":")).filter(([k]) => CVSS3[k]).map(([k, val]) => {
    const [label, map] = CVSS3[k];
    const [text, lvl] = map[val] || [val, 1];
    return { label, text, cls: lvl === 2 ? "bad" : lvl === 1 ? "mid" : "ok" };
  });
}
function gauge(score, color) {
  const r = 32, c = 2 * Math.PI * r, f = Math.max(0, Math.min(1, (score ?? 0) / 10));
  return html`<div class="gauge"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c * f} ${c}"/></svg>
    <b>${score != null ? Number(score).toFixed(1) : "—"}</b></div>`;
}
function spark(series) {
  if (!series?.length) return "";
  const W = 320, H = 70, max = Math.max(0.0001, ...series.map((p) => p.epss || 0));
  const pts = series.map((p, i) => [(i / Math.max(1, series.length - 1)) * W, H - 4 - ((p.epss || 0) / max) * (H - 10)]);
  const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return raw(`<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".35"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>
    <path d="${d} L ${W} ${H} L 0 ${H} Z" fill="url(#sg)"/><path d="${d}" fill="none" stroke="var(--accent)" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`);
}

const cmd = (c) => html`<div class="cmd">${c}<button class="cp" data-copy="${c}" title="Copy">${icon("lucide:copy")}</button></div>`;

function langOf(url) {
  const ext = (url.split("?")[0].split(".").pop() || "").toLowerCase();
  return { rb: "ruby", py: "python", c: "c", h: "c", cpp: "cpp", cc: "cpp", txt: "plaintext", sh: "bash", pl: "perl", php: "php",
    js: "javascript", ts: "typescript", yaml: "yaml", yml: "yaml", go: "go", java: "java", html: "xml", xml: "xml", ps1: "powershell",
    rs: "rust", cs: "csharp", md: "markdown", json: "json", asm: "x86asm", s: "x86asm", lua: "lua", jsp: "java", asp: "vbscript", sql: "sql" }[ext] || "";
}

export async function viewCode(url, title, original) {
  const m = modal(title, html`<pre class="code"><code><span class="loader"></span> Fetching source…</code></pre>`);
  const head = $(".mh", m.el);
  head.insertAdjacentHTML("beforeend", String(html`<button class="btn sm" data-cp>${icon("lucide:copy")}Copy</button><button class="btn sm" data-open>${icon("lucide:external-link")}Open</button>`));
  try {
    const text = await invoke("source_code", { url });
    const code = $("code", m.el);
    code.textContent = text;
    const lang = langOf(url);
    if (window.hljs) {
      try {
        const r = lang && hljs.getLanguage(lang) ? hljs.highlight(text, { language: lang }) : hljs.highlightAuto(text.slice(0, 200000));
        code.innerHTML = r.value;
      } catch {}
    }
    $("[data-cp]", m.el).onclick = () => copy(text, "Source copied");
  } catch (e) {
    $("code", m.el).textContent = "Could not fetch the source: " + e;
  }
  $("[data-open]", m.el).onclick = () => openUrl(original || url);
}

// ---------------------------------------------------------------- page
export async function vuln({ view, params, query, isCurrent }) {
  const id = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  let d;
  try { [d] = await Promise.all([invoke("vuln", { id }), loadPatterns().catch(() => null)]); }
  catch (e) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:search-x")}<b>${id} is not in your library yet</b>
      It may be too new for the last sync, or rejected by NVD.<div style="margin-top:16px;display:flex;gap:8px;justify-content:center">
      <button class="btn" data-u="https://nvd.nist.gov/vuln/detail/${id}">Open on NVD</button><button class="btn" data-u="https://www.cve.org/CVERecord?id=${id}">Open on cve.org</button></div></div>`);
    $$("[data-u]", view).forEach((b) => (b.onclick = () => openUrl(b.dataset.u)));
    return;
  }
  if (!isCurrent()) return;
  const v = d.vuln, c = v.card;
  const k = primaryCat(c);
  const hue = hueOf(c);
  const ex = d.exploits;
  const counts = {
    metasploit: ex.filter((e) => e.source === "metasploit").length,
    exploitdb: ex.filter((e) => e.source === "exploitdb").length,
    nuclei: ex.filter((e) => e.source === "nuclei").length,
    github: ex.filter((e) => e.source === "github").length,
    vulhub: ex.filter((e) => e.source === "vulhub").length,
  };
  const state = { tab: "overview", enrich: null, d };
  const refs = Array.isArray(v.refs) ? v.refs : [];
  const tabs = [
    ["overview", "Overview", "lucide:layout-dashboard"],
    ["guide", "Guide", "lucide:book-open"],
    ["exploits", "Exploits", "lucide:swords", ex.length],
    ["patch", "Patch & fix", "deck:patched", d.fixes.length],
    ["tools", "Tools", "lucide:wrench", d.tools.length],
    ["explain", "Explanation", "lucide:graduation-cap", d.attack.length || null],
    ["affected", "Affected", "lucide:package", d.packages.length || null],
    ["refs", "References", "lucide:link", refs.length],
    ["timeline", "Timeline", "lucide:calendar-clock"],
    ["notes", "Notes", "lucide:notebook-pen"],
    ["ai", "AI deep dive", "lucide:sparkles"],
  ];

  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 40, 9)}"></div>
      <div class="art">${cover(c, { big: true })}</div>
      <div class="meta">
        <div>${c.kev ? html`<span class="live">Exploited in the wild${c.ransomware ? " · ransomware" : ""}</span>` : html`<span class="eyebrow" style="color:rgba(255,255,255,.8)">${k ? k.name : "Vulnerability"}${v.source === "osv" ? " · advisory" : ""}</span>`}</div>
        <div class="title sel">${c.title || c.id}</div>
        <div class="line">
          <b class="mono sel">${c.id}</b>
          ${c.vendor || c.product ? html`<span class="dotsep"></span><span>${[...new Set([c.vendor, c.product].filter(Boolean))].join(" · ")}</span>` : ""}
          ${c.published ? html`<span class="dotsep"></span><span>Published ${fmtDate(c.published)}</span>` : ""}
          ${v.aliases.length ? html`<span class="dotsep"></span><span class="mono" style="font-size:12px">${v.aliases.slice(0, 3).join(" · ")}</span>` : ""}
        </div>
        <div class="line" style="margin-top:2px">${sevBadge(c.severity, c.cvss)}
          ${c.epss != null ? html`<span class="tag" style="background:rgba(0,0,0,.35)">EPSS ${pct(c.epss, 2)} · ${topPct(c.epss_pct)}</span>` : ""}
          ${d.categories.slice(0, 5).map((x) => html`<span class="tag" data-cat="${x.slug}" style="background:rgba(0,0,0,.35)">${icon(x.icon)}${x.name}</span>`)}
        </div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <button class="play" id="v-play" title="Open the best available exploit">${icon("lucide:play")}</button>
        <button class="ibtn ${d.saved ? "on" : ""}" id="v-save" title="Save to library">${icon(d.saved ? "lucide:bookmark-check" : "lucide:bookmark")}</button>
        <button class="ibtn" id="v-copy" title="Copy ID">${icon("lucide:copy")}</button>
        <button class="btn accent" id="v-ask" title="Ask the assistant about this vulnerability">${icon("lucide:sparkles")}Ask about it</button>
        <button class="btn" data-u="${c.id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${c.id}` : `https://osv.dev/vulnerability/${c.id}`}">${icon("lucide:external-link")}${c.id.startsWith("CVE-") ? "NVD" : "OSV"}</button>
        ${c.id.startsWith("CVE-") ? html`<button class="btn" data-u="https://www.cve.org/CVERecord?id=${c.id}">${icon("lucide:external-link")}cve.org</button>` : ""}
        <span class="grow" style="flex:1"></span>
        <span class="faint mono" style="font-size:12px" id="v-enrich-state"><span class="loader" style="width:12px;height:12px"></span> live sources</span>
      </div>
      <div class="tabs" id="v-tabs">${tabs.map(([key, l, i, n]) => html`<button data-tab="${key}" class="${key === "overview" ? "on" : ""}">${icon(i)}${l}${n ? html`<span class="n">${n}</span>` : ""}</button>`)}</div>
      <div class="tabpane" id="v-pane"></div>
    </div>`);

  const pane = $("#v-pane", view);
  wireCards(pane);
  const show = (t) => {
    state.tab = t;
    $$("#v-tabs button", view).forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
    pane.innerHTML = String(TABS[t](state));
    if (t === "tools") practiceBox(state.d.categories?.map?.((c) => c.slug || c) || state.d.vuln.card.cats || []).then((h) => { const el = $("#v-practice", pane); if (el) el.innerHTML = h; });
    pane.classList.remove("fade-in"); void pane.offsetWidth; pane.classList.add("fade-in");
    after(pane, state);
  };
  state.show = show;
  $("#v-tabs", view).onclick = (e) => {
    const b = e.target.closest("[data-tab]");
    if (b) { show(b.dataset.tab); const top = $("#v-tabs", view).offsetTop - 60; const sc = $("#scroller"); if (sc.scrollTop > top) sc.scrollTop = top; }
  };
  view.addEventListener("click", (e) => {
    const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); return openUrl(u.dataset.u); }
    const cp = e.target.closest("[data-copy]"); if (cp) return copy(cp.dataset.copy);
    const ct = e.target.closest("[data-cat]"); if (ct) return go("/c/" + ct.dataset.cat);
    const code = e.target.closest("[data-code]"); if (code) return viewCode(code.dataset.code, code.dataset.title || "Source", code.dataset.orig);
    const mdl = e.target.closest("[data-md]"); if (mdl) return viewMarkdown(mdl.dataset.md, mdl.dataset.title || "Write-up", mdl.dataset.orig);
    const shot = e.target.closest("[data-shot]"); if (shot) return modal("Screenshot", html`<img src="${shot.dataset.shot}" alt="">`);
    const goto = e.target.closest("[data-goto]");
    if (goto) {
      show(goto.dataset.goto);
      if (goto.dataset.jump) {
        const el = pane.querySelector(`[data-anchor="${goto.dataset.jump}"]`);
        if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      return;
    }
    const vid = e.target.closest("[data-vid]"); if (vid) return go("/v/" + vid.dataset.vid);
  });
  $("#v-ask", view).onclick = () => askAbout(`Explain ${c.id} like a CTF write-up: root cause, how to exploit it in a lab with the tools recorded here, and how it is patched.`);
  $("#v-save", view).onclick = async (e) => {
    const on = await invoke("toggle_saved", { id: c.id });
    const b = e.currentTarget; b.classList.toggle("on", on);
    b.innerHTML = String(icon(on ? "lucide:bookmark-check" : "lucide:bookmark"));
    toast(on ? "Saved to your library" : "Removed from your library");
    document.dispatchEvent(new CustomEvent("library-changed"));
  };
  $("#v-copy", view).onclick = () => copy(c.id, `${c.id} copied`);
  $("#v-play", view).onclick = () => {
    const best = ex.find((e) => e.source === "metasploit") || ex.find((e) => e.source === "exploitdb") || ex.find((e) => e.source === "nuclei");
    if (best) return viewCode(best.raw_url, `${SRC[best.source][0]} — ${best.title}`, best.url);
    const gh = ex.find((e) => e.source === "github");
    if (gh) return openUrl(gh.url);
    show("exploits");
  };
  show(tabs.some(([k2]) => k2 === query.get("tab")) ? query.get("tab") : "overview");

  // live enrichment
  invoke("enrich", { id: c.id, force: false }).then((en) => {
    if (!document.body.contains(pane)) return;
    state.enrich = en;
    const st = $("#v-enrich-state", view);
    if (st) st.innerHTML = en.errors?.length ? String(html`<span title="${en.errors.join("\n")}">${icon("lucide:cloud-off", "s")} partial live data</span>`) : String(html`${icon("lucide:cloud-check", "s")} live sources`);
    if (["overview", "guide", "exploits", "patch", "affected", "timeline", "refs"].includes(state.tab)) {
      const y = $("#scroller").scrollTop; show(state.tab); $("#scroller").scrollTop = y;
    }
  }).catch(() => {});
}

// ---------------------------------------------------------------- tab bodies
function avail(label, ic, n, jump) {
  if (n && jump) {
    return html`<button type="button" class="yes" data-goto="${jump.tab}" data-jump="${jump.anchor}">${icon(ic)}${label}<b>${n}</b></button>`;
  }
  return html`<div class="${n ? "yes" : "no"}">${icon(n ? ic : "lucide:minus")}${label}<b>${n || "—"}</b></div>`;
}

const TABS = {
  guide,
  overview(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const parts = vectorParts(v.cvss_vector);
    const ex = d.exploits;
    const n = (src) => ex.filter((e) => e.source === src).length;
    const gh = en?.github?.total ?? null;
    const ssvc = en?.cve?.ssvc;
    const cnaTitle = en?.cve?.title;
    return html`<div class="cols">
      <div>
        <div class="box plain">
          <h3>${icon("lucide:book-open")}In plain words<a class="right" href="javascript:void 0" data-goto="guide">read the full guide →</a></h3>
          ${plainWords(d).map((t) => html`<p class="desc">${t}</p>`)}
        </div>
        <div class="box">
          <h3>${icon("lucide:file-text")}Description<span class="right">${v.source === "osv" ? "GitHub / OSV advisory" : "NVD"}</span></h3>
          ${cnaTitle && cnaTitle !== c.title ? html`<div class="h-s sel" style="margin-bottom:8px">${cnaTitle}</div>` : ""}
          <div class="desc">${v.description || "No description published yet."}</div>
        </div>
        <div class="box">
          <h3>${icon("lucide:swords")}Exploitation at a glance<a class="right" href="javascript:void 0" data-goto="exploits" style="color:var(--text-2)">see exploits →</a></h3>
          <div class="avail">
            ${avail("Exploited in the wild (CISA KEV)", "lucide:flame", c.kev ? "Yes" : 0)}
            ${avail("Metasploit modules", "lucide:crosshair", n("metasploit"), { tab: "exploits", anchor: "g-msf" })}
            ${avail("Exploit-DB exploits", "lucide:bug", n("exploitdb"), { tab: "exploits", anchor: "g-edb" })}
            ${avail("Nuclei templates", "lucide:radar", n("nuclei"), { tab: "exploits", anchor: "g-nuclei" })}
            ${avail("PoC repos (indexed)", "si:github", n("github"), { tab: "exploits", anchor: "g-github" })}
            ${avail("GitHub repos (live search)", "lucide:search-code", gh, { tab: "exploits", anchor: "g-github" })}
            ${avail("Practice lab (Vulhub)", "lucide:container", n("vulhub"), { tab: "exploits", anchor: "g-vulhub" })}
            ${avail("ATT&CK techniques", "lucide:target", d.attack.length, { tab: "explain", anchor: "g-attack" })}
            ${avail("Patch source code", "deck:patched", d.fixes.length, { tab: "patch", anchor: "" })}
          </div>
          ${ssvc ? html`<div class="vector" style="margin-top:12px">
            ${Object.entries(ssvc).filter(([k2]) => k2 !== "timestamp").map(([k2, val]) => html`<div class="${/active|yes|total/i.test(val) ? "bad" : /poc|partial/i.test(val) ? "mid" : "ok"}"><span>CISA SSVC · ${k2}</span><b>${String(val)}</b></div>`)}
          </div>` : ""}
        </div>
        ${en?.epss?.series?.length > 1 ? html`<div class="box">
          <h3>${icon("lucide:activity")}Exploitation probability — last 30 days<span class="right">FIRST EPSS</span></h3>
          ${spark(en.epss.series)}
          <div class="muted" style="font-size:12px;display:flex;justify-content:space-between;margin-top:6px"><span>${fmtDate(en.epss.series[0].date)}</span><span>now ${pct(en.epss.epss, 2)} · percentile ${pct(en.epss.pct, 1)}</span></div>
        </div>` : ""}
        ${en?.virustotal ? html`<div class="box"><h3>${icon("lucide:biohazard")}VirusTotal — files tagged ${c.id}<span class="right">${en.virustotal.total ?? ""}</span></h3>
          ${en.virustotal.error ? html`<p class="desc s">${en.virustotal.error}</p>` : html`<table class="data-table"><thead><tr><th>File</th><th>Type</th><th>Detections</th><th>Threat label</th></tr></thead><tbody>
          ${(en.virustotal.items || []).map((f) => html`<tr><td><a href="#" data-u="https://www.virustotal.com/gui/file/${f.sha256}" class="mono" style="font-size:12px;text-decoration:underline">${f.name || String(f.sha256).slice(0, 16) + "…"}</a></td><td>${f.type}</td><td style="color:var(--red)">${f.malicious ?? 0}</td><td>${f.label || "—"}</td></tr>`)}</tbody></table>`}</div>` : ""}
        ${en?.cvedetails && typeof en.cvedetails === "object" ? html`<div class="box"><h3>${icon("lucide:database")}CVE Details<span class="right">cvedetails.com</span></h3>
          <dl class="kv">${Object.entries(en.cvedetails).filter(([, val]) => val !== null && typeof val !== "object" && String(val).length < 200).slice(0, 24).map(([k2, val]) => html`<dt>${k2}</dt><dd>${String(val)}</dd>`)}</dl></div>` : ""}
        ${d.cpe_products?.length ? html`<div class="box"><h3>${icon("lucide:boxes")}Affected products<span class="right">by version</span></h3>
          <div class="tags">${d.cpe_products.map((p) => html`<a class="tag" href="#/p/${encodeURIComponent(p.vendor)}/${encodeURIComponent(p.product)}">${p.product.replace(/_/g, " ")}<span class="faint">${p.vendor}</span></a>`)}</div>
          <p class="faint" style="font-size:12px;margin-top:8px">Open a product to see which of its versions are hit, and by what else.</p></div>` : ""}
        <div class="box">
          <h3>${icon("lucide:tags")}Categories</h3>
          <div class="tags">${d.categories.map((x) => html`<span class="tag" data-cat="${x.slug}">${icon(x.icon)}${x.name}</span>`)}</div>
          ${v.cwes.length ? html`<div class="tags" style="margin-top:10px">${v.cwes.map((w) => {
            const row = d.cwes.find((r) => "CWE-" + r.id === w);
            return html`<span class="tag" data-goto="explain">${icon("lucide:microscope")}<span class="mono">${w}</span>${row ? html`<span class="muted">${row.name.length > 60 ? row.name.slice(0, 58) + "…" : row.name}</span>` : ""}</span>`;
          })}</div>` : ""}
        </div>
      </div>
      <div>
        ${c.kev ? html`<div class="box kev-box">
          <h3>${icon("lucide:flame")}Known exploited (CISA KEV)</h3>
          <dl class="kv"><dt>Added</dt><dd>${fmtDate(c.kev_added)} · ${ago(c.kev_added)}</dd>
          <dt>Federal due date</dt><dd>${fmtDate(v.kev_due)}</dd>
          <dt>Ransomware use</dt><dd>${c.ransomware ? html`<b style="color:var(--red)">Known</b>` : "Unknown"}</dd>
          <dt>Required action</dt><dd>${v.kev_action}</dd></dl>
        </div>` : ""}
        <div class="box">
          <h3>${icon("lucide:gauge")}Severity<span class="right">CVSS ${v.cvss_version || ""}</span></h3>
          <div class="metric">${gauge(c.cvss, SEV_COLOR[c.severity] || "var(--text-3)")}
            <div><div class="lbl">Base score</div><div class="val">${c.severity || "Not scored yet"}</div><div class="sub mono" style="font-size:11px;word-break:break-all">${v.cvss_vector}</div></div></div>
          ${parts.length ? html`<div class="vector">${parts.map((p) => html`<div class="${p.cls}"><span>${p.label}</span><b>${p.text}</b></div>`)}</div>` : ""}
        </div>
        <div class="box">
          <h3>${icon("lucide:trending-up")}Exploit prediction<span class="right">EPSS</span></h3>
          <div class="metric">${gauge(c.epss != null ? c.epss * 10 : null, "var(--accent)")}
            <div><div class="lbl">Probability of exploitation in 30 days</div><div class="val">${pct(c.epss, 2)}</div>
            <div class="sub">${c.epss_pct != null ? `More likely than ${pct(c.epss_pct, 1)} of all CVEs` : "No EPSS score yet"}</div></div></div>
        </div>
        <div class="box">
          <h3>${icon("lucide:fingerprint")}Identifiers</h3>
          <dl class="kv"><dt>ID</dt><dd class="mono">${c.id}</dd>
            ${v.aliases.length ? html`<dt>Aliases</dt><dd class="mono" style="font-size:12px">${v.aliases.join(", ")}</dd>` : ""}
            <dt>Status</dt><dd>${v.status || "—"}</dd>
            ${en?.cve?.assigner ? html`<dt>Assigned by</dt><dd>${en.cve.assigner}</dd>` : ""}
            <dt>Last modified</dt><dd>${fmtDate(v.modified)}</dd>
            ${en?.cve?.credits?.length ? html`<dt>Credits</dt><dd>${en.cve.credits.slice(0, 6).join(", ")}</dd>` : ""}
          </dl>
        </div>
      </div>
    </div>
    <div style="margin-top:26px">
      ${d.related.length >= 3 ? shelf({ key: "rel", title: `More from ${c.product || c.vendor}`, subtitle: "Same product, hottest first", items: d.related }) : ""}
      ${d.similar.length >= 3 ? shelf({ key: "sim", title: "Same weakness, already weaponised", subtitle: `Exploited or exploitable vulnerabilities with ${v.cwes[0]}`, items: d.similar }) : ""}
    </div>`;
  },

  exploits(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ex = d.exploits;
    const msf = ex.filter((e) => e.source === "metasploit");
    const edb = ex.filter((e) => e.source === "exploitdb");
    const nuc = ex.filter((e) => e.source === "nuclei");
    const ghIdx = ex.filter((e) => e.source === "github");
    const labs = ex.filter((e) => e.source === "vulhub");
    const ghLive = en?.github?.items || [];
    const ghNames = new Set(ghLive.map((r) => String(r.name).toLowerCase()));
    const ghExtra = ghIdx.filter((g) => !ghNames.has(g.reference.toLowerCase()));
    const none = !ex.length && !ghLive.length;
    return html`
      <div class="box" style="margin-bottom:18px;border-color:color-mix(in srgb,var(--yellow) 30%,transparent)">
        <div class="muted" style="font-size:12.5px;display:flex;gap:10px;align-items:center">${icon("lucide:scale", "s")}For authorised testing, CTFs and research only. Third-party exploit code is shown as published — read it before running it, never against systems you do not own or have permission to test.</div>
      </div>
      ${none ? html`<div class="empty">${icon("lucide:shield-question")}<b>No public exploit is known yet</b>
        No Metasploit module, Exploit-DB entry, nuclei template or PoC repository references ${c.id}.
        ${c.kev ? " It is nevertheless exploited in the wild (CISA KEV) — exploits exist privately." : ""}
        <div style="margin-top:14px"><button class="btn" data-goto="tools">${icon("lucide:wrench")}Tools to test it yourself</button></div></div>` : ""}

      ${labs.length ? html`<div class="group-h" data-anchor="g-vulhub">${icon("lucide:container")}Practice lab — spin it up locally<span class="n">${labs.length}</span></div>
        <div class="xl">${labs.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:container")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span>${icon("lucide:box")}Vulhub · docker compose</span><span class="mono">${e.reference}</span></div>
            <p style="-webkit-line-clamp:3">A ready-made vulnerable environment reproducing this CVE, with a step-by-step exploitation write-up. Run it on your own machine, exploit it, then tear it down.</p>
            ${cmd("git clone --depth 1 https://github.com/vulhub/vulhub.git")}${cmd(`cd vulhub/${e.reference} && docker compose up -d`)}${cmd("docker compose down -v   # when you are done")}
            <div class="tags" style="margin-top:10px">${e.raw_url ? html`<button class="btn sm accent" data-md="${e.raw_url}" data-title="${e.title}" data-orig="${e.url}">${icon("lucide:book-open")}Read the lab write-up</button>` : ""}
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}Lab on GitHub</button></div></div></div>`)}</div>` : ""}

      ${msf.length ? html`<div class="group-h" data-anchor="g-msf">${icon("lucide:crosshair")}Metasploit modules<span class="n">${msf.length}</span></div>
        <div class="xl">${msf.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:crosshair")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">${e.reference}</span><span>${icon("lucide:award")}${MSF_RANK[e.rank] ?? e.rank} rank</span>
              ${e.extra?.check ? html`<span>${icon("lucide:check-check")}supports check</span>` : ""}
              ${e.extra?.rport ? html`<span>${icon("lucide:plug")}port ${e.extra.rport}</span>` : ""}
              ${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.post_auth ? html`<span>${icon("lucide:key-round")}authenticated</span>` : ""}</div>
            ${e.detail ? html`<p style="-webkit-line-clamp:4">${e.detail}</p>` : ""}
            ${Array.isArray(e.extra?.targets) && e.extra.targets.length ? html`<div class="tags" style="margin-top:8px">${e.extra.targets.slice(0, 8).map((t) => html`<span class="tag" style="cursor:default">${t}</span>`)}</div>` : ""}
            ${cmd(`msfconsole -q -x "use ${e.reference}; set RHOSTS <target>;${e.extra?.check ? " check;" : ""} show options"`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}View module source</button>
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button>
              <button class="btn sm" data-u="https://www.rapid7.com/db/modules/${e.reference}/">${icon("lucide:book-open")}Rapid7 docs</button></div>
          </div></div>`)}</div>` : ""}

      ${edb.length ? html`<div class="group-h" data-anchor="g-edb">${icon("lucide:bug")}Exploit-DB<span class="n">${edb.length}</span></div>
        <div class="xl">${edb.map((e) => html`<div class="x">
          <div class="src">${icon("lucide:bug")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">EDB-${e.reference}</span>
              ${e.verified ? html`<span style="color:var(--green)">${icon("lucide:badge-check")}verified</span>` : html`<span>${icon("lucide:badge-help")}unverified</span>`}
              ${e.kind ? html`<span>${icon("lucide:target")}${e.kind}</span>` : ""}${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.extra?.lang ? html`<span>${icon("lucide:file-code")}.${e.extra.lang}</span>` : ""}
              ${e.author ? html`<span>${icon("lucide:user")}${e.author}</span>` : ""}${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.port ? html`<span>${icon("lucide:plug")}port ${e.extra.port}</span>` : ""}</div>
            ${cmd(`searchsploit -m ${e.reference}`)}
          </div>
          <div class="ac" style="flex-direction:column;align-items:flex-end">
            ${e.screenshot ? html`<img class="shot" src="${e.screenshot}" data-shot="${e.screenshot}" alt="screenshot" loading="lazy" onerror="this.remove()">` : ""}
            <div style="display:flex;gap:6px"><button class="btn sm" data-code="${e.raw_url}" data-title="EDB-${e.reference} — ${e.title}" data-orig="${e.url}">${icon("lucide:code")}Code</button>
            <button class="btn sm" data-u="${e.url}">${icon("lucide:external-link")}Open</button></div>
          </div></div>`)}</div>` : ""}

      ${nuc.length ? html`<div class="group-h" data-anchor="g-nuclei">${icon("lucide:radar")}Nuclei detection templates<span class="n">${nuc.length}</span></div>
        <div class="xl">${nuc.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:radar")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span class="mono">${e.reference}</span>${e.extra?.severity ? html`<span>${icon("lucide:gauge")}${e.extra.severity}</span>` : ""}</div>
            ${e.detail ? html`<p>${e.detail}</p>` : ""}
            ${cmd(`nuclei -id ${c.id} -u https://<target>`)}${cmd(`nuclei -t ${e.reference} -l targets.txt -o findings.txt`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}View template</button>
            <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button></div></div></div>`)}</div>` : ""}

      ${ghLive.length || ghExtra.length ? html`<div class="group-h" data-anchor="g-github">${icon("si:github")}Proof-of-concepts & tooling on GitHub<span class="n">${(en?.github?.total ?? 0) || ghIdx.length}</span></div>
        <div class="xl">${ghLive.map((r) => html`<div class="x">
            <div class="src">${r.owner_avatar ? html`<img src="${r.owner_avatar}" alt="" style="width:42px;height:42px;border-radius:10px" onerror="this.remove()">` : icon("si:github")}</div>
            <div class="bd"><b>${r.name}</b>
              <div class="m"><span>${icon("lucide:star")}${fmtNum(r.stars)}</span><span>${icon("lucide:git-fork")}${fmtNum(r.forks)}</span>
                ${r.lang ? html`<span>${icon("lucide:file-code")}${r.lang}</span>` : ""}<span>${icon("lucide:clock")}updated ${ago(r.updated)}</span>
                ${r.archived ? html`<span>${icon("lucide:archive")}archived</span>` : ""}</div>
              ${r.desc ? html`<p>${r.desc}</p>` : ""}</div>
            <div class="ac"><button class="btn sm" data-copy="git clone https://github.com/${r.name}.git">${icon("lucide:copy")}clone</button><button class="btn sm" data-u="${r.url}">${icon("lucide:external-link")}Open</button></div></div>`)}
          ${ghExtra.map((g) => html`<div class="x"><div class="src">${icon("si:github")}</div>
            <div class="bd"><b>${g.reference}</b><div class="m"><span>${icon("lucide:list")}PoC-in-GitHub index</span></div></div>
            <div class="ac"><button class="btn sm" data-copy="git clone ${g.url}.git">${icon("lucide:copy")}clone</button><button class="btn sm" data-u="${g.url}">${icon("lucide:external-link")}Open</button></div></div>`)}
        </div>` : ""}
      ${en?.cve?.exploits?.length ? html`<div class="group-h">${icon("lucide:message-square-warning")}Exploitation notes from the CNA</div>
        <div class="box">${en.cve.exploits.map((t) => html`<p class="desc s">${t}</p>`)}</div>` : ""}`;
  },

  patch(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const patchy = refs.filter((r) => (r.tags || []).some((t) => /patch|vendor advisory|mitigation|release notes|fix/i.test(t)));
    const pk = dedupePkgs(d.packages);
    const mitig = d.cwes.flatMap((w) => (w.mitigations || []).filter((m) => typeof m === "object").slice(0, 4).map((m) => ({ ...m, cwe: w.id })));
    return html`<div class="cols"><div>
      ${fixPanel(d.fixes)}
      ${c.kev ? html`<div class="box kev-box"><h3>${icon("lucide:siren")}CISA required action</h3><p class="desc">${v.kev_action}</p>
        <div class="muted" style="font-size:12.5px">US federal agencies must remediate by ${fmtDate(v.kev_due)}.</div></div>` : ""}
      ${en?.cve?.solutions?.length ? html`<div class="box"><h3>${icon("lucide:badge-check")}Vendor solution<span class="right">from the CNA record</span></h3>${en.cve.solutions.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${en?.cve?.workarounds?.length ? html`<div class="box"><h3>${icon("lucide:construction")}Workarounds</h3>${en.cve.workarounds.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${pk.length ? html`<div class="box"><h3>${icon("lucide:package-check")}Upgrade these packages<span class="right">OSV / GitHub Advisories</span></h3>
        <table class="data-table"><thead><tr><th>Ecosystem</th><th>Package</th><th>Affected from</th><th>Fixed in</th></tr></thead><tbody>
        ${pk.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td>${p.fixed ? html`<span class="fixed-v">${p.fixed}</span>` : html`<span class="faint">no fix yet</span>`}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.fix.length ? html`<div class="box"><h3>${icon("lucide:list-checks")}Remediation plan</h3><div class="steps">${d.fix.map((f) => html`<div class="step"><div><b>${f.title}</b><p>${f.detail}</p>${f.command ? cmd(f.command) : ""}</div></div>`)}</div></div>` : ""}
      ${!pk.length && !d.fix.length && !patchy.length && !c.kev && !d.fixes.length ? html`<div class="empty">${icon("lucide:shield-question")}<b>No patch information published</b>Check the references and the vendor's site.</div>` : ""}
    </div><div>
      ${patchy.length ? html`<div class="box"><h3>${icon("lucide:link")}Patches & advisories<span class="right">${patchy.length}</span></h3>
        <div class="ref-list">${patchy.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u">${host(r.url)}<span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 60)}</span></span><span class="tg">${(r.tags || []).slice(0, 2).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div></div>` : ""}
      ${mitig.length ? html`<div class="box"><h3>${icon("lucide:shield")}Mitigations for the weakness<span class="right">MITRE CWE</span></h3>
        ${mitig.slice(0, 6).map((m) => html`<div style="margin-bottom:12px"><div class="eyebrow" style="font-size:10px">${[].concat(m.phase || []).join(" · ")}${m.strategy ? " · " + m.strategy : ""}</div><p class="desc s" style="margin:4px 0 0">${m.description}</p></div>`)}</div>` : ""}
    </div></div>`;
  },

  tools(s) {
    const { d } = s;
    const order = ["recon", "detect", "exploit", "post", "analyze", "defend"];
    const groups = order.map((p) => [p, d.tools.filter((t) => t.phase === p)]).filter(([, l]) => l.length);
    return html`${groups.map(([p, list]) => html`<div class="group-h"><span class="phase ${p}">${p}</span><span class="n">${list.length} tool${list.length > 1 ? "s" : ""}</span></div>
      <div class="tools">${list.map((t) => html`<div class="tool">
        <div class="hd"><div class="ti">${icon(t.icon, "l")}</div><div><b>${t.name}</b><div class="faint" style="font-size:11.5px">${host(t.url)}</div></div><button class="ibtn" data-u="${t.url}" style="margin-left:auto" title="Project page">${icon("lucide:external-link")}</button></div>
        <p>${t.why}</p>${t.commands.map((c) => cmd(c))}
      </div>`)}</div>`)}
      ${!groups.length ? html`<div class="empty">${icon("lucide:wrench")}<b>No tool suggestions</b></div>` : ""}
      <div id="v-practice" style="margin-top:18px;max-width:720px"></div>
      <p class="faint" style="font-size:12.5px;margin-top:10px">Full guides for each tool — install, essential commands, how to chain them — are in <a href="#/learn?t=tools" style="text-decoration:underline">Learn → Tools</a>.</p>`;
  },

  explain(s) {
    const { d } = s;
    return html`
      ${d.primers.map((p) => {
        const k = cat(p.slug);
        return html`<div class="box tint" style="--h:hsl(${k?.hue ?? 260} 60% 45%);margin-bottom:14px">
          <h3>${k ? icon(k.icon) : icon("lucide:graduation-cap")}${k?.name || p.slug} — how this bug class works</h3>
          <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
            <div><div class="eyebrow">Root cause</div><p class="desc s">${p.root_cause}</p>
              <div class="eyebrow" style="margin-top:12px">Exploitation</div><p class="desc s">${p.exploitation}</p>
              <div class="eyebrow" style="margin-top:12px">Detection</div><p class="desc s">${p.detection}</p>
              <div class="eyebrow" style="margin-top:12px">In CTFs</div><p class="desc s">${p.ctf_tips}</p></div>
            <div><div class="eyebrow">Illustrative example</div><pre class="code"><code>${p.example}</code></pre></div>
          </div></div>`;
      })}
      ${d.attack.length ? html`<div class="group-h" data-anchor="g-attack">${icon("lucide:target")}MITRE ATT&CK — what the attacker does with it<span class="n">${d.attack.length}</span></div>
        <div class="tools" style="margin-bottom:18px">${d.attack.map((t) => html`<div class="tool">
          <div class="hd"><div class="ti">${icon("lucide:target", "l")}</div><div style="min-width:0"><b><span class="mono">${t.id}</span> ${t.name}</b>
            <div class="faint" style="font-size:11.5px">${t.domain} · ${(t.tactics || []).map(TACTIC).join(", ")}</div></div>
            <button class="ibtn" data-u="${t.url}" style="margin-left:auto">${icon("lucide:external-link")}</button></div>
          <p style="font-size:12px;color:var(--accent)">${t.why}</p>${t.comment ? html`<p>${t.comment}</p>` : ""}
          <p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.description}</p>
          ${t.detection ? html`<div class="eyebrow" style="margin-top:10px">Detection</div><p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.detection}</p>` : ""}
          ${t.mitigations?.length ? html`<div class="eyebrow" style="margin-top:10px">Mitigations</div><div class="tags" style="margin-top:6px">${t.mitigations.map((m) => html`<span class="tag" title="${m.how || m.description}" style="cursor:help"><span class="mono">${m.id}</span>${m.name}</span>`)}</div>` : ""}
        </div>`)}</div>` : ""}
      ${d.cwes.map((w) => html`<div class="box" style="margin-bottom:14px">
        <h3>${icon("lucide:microscope")}<span class="mono">CWE-${w.id}</span> ${w.name}<span class="right">${w.abstraction}${w.likelihood ? ` · likelihood ${w.likelihood}` : ""}</span></h3>
        <p class="desc s">${w.description}</p>${w.extended ? html`<p class="desc s">${w.extended}</p>` : ""}
        ${w.consequences?.length ? html`<div class="eyebrow" style="margin:14px 0 8px">Consequences</div>
          <div class="vector">${w.consequences.filter((x) => typeof x === "object").map((x) => html`<div class="bad"><span>${[].concat(x.scope || []).join(", ")}</span><b>${[].concat(x.impact || []).join(", ")}</b></div>`)}</div>` : ""}
        ${w.detection?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">Detection methods</div>
          ${w.detection.filter((x) => typeof x === "object").slice(0, 5).map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.method}</b>${x.effectiveness ? html` <span class="faint">(${x.effectiveness})</span>` : ""} — ${x.description}</p>`)}` : ""}
        ${w.examples?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">Observed in the wild</div>
          <div class="ref-list">${w.examples.filter((x) => typeof x === "object").slice(0, 8).map((x) => html`<a href="#" data-vid="${x.reference}"><span class="mono" style="color:var(--text)">${x.reference}</span><span class="u">${x.description}</span></a>`)}</div>` : ""}
        ${w.capec?.map((p) => html`<div class="box" style="margin-top:14px;background:var(--panel)">
          <h3>${icon("lucide:route")}<span class="mono">CAPEC-${p.id}</span> ${p.name}<span class="right">${p.likelihood ? `likelihood ${p.likelihood}` : ""}${p.severity ? ` · severity ${p.severity}` : ""}</span></h3>
          <p class="desc s">${p.description}</p>
          ${p.flow?.length ? html`<div class="eyebrow" style="margin:12px 0 10px">Attack flow</div><div class="steps">${p.flow.filter((x) => typeof x === "object").map((x) => html`<div class="step"><div>
            <b>${(x.description || "").replace(/^\[([^\]]+)\].*/s, "$1")}<span class="phase-lbl">${x.phase}</span></b>
            <p>${(x.description || "").replace(/^\[[^\]]+\]\s*/, "")}</p>
            ${x.technique?.length ? html`<ul>${x.technique.map((t) => html`<li>${t}</li>`)}</ul>` : ""}</div></div>`)}</div>` : ""}
          ${p.prerequisites?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">Prerequisites</div><ul class="desc s" style="padding-left:18px;margin:0">${p.prerequisites.map((t) => html`<li>${typeof t === "string" ? t : JSON.stringify(t)}</li>`)}</ul>` : ""}
          ${p.skills?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">Skills required</div>${p.skills.filter((x) => typeof x === "object").map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.level}</b> — ${x.skill}</p>`)}` : ""}
        </div>`)}
      </div>`)}
      ${!d.primers.length && !d.cwes.length && !d.attack.length ? html`<div class="empty">${icon("lucide:graduation-cap")}<b>No weakness classification yet</b>NVD has not mapped this vulnerability to a CWE. Try the AI deep dive.</div>` : ""}`;
  },

  affected(s) {
    const { d, enrich: en } = s;
    const v = d.vuln;
    const nvdAff = Array.isArray(v.affected) ? v.affected : [];
    const live = en?.cve?.affected || [];
    const list = live.length ? live : nvdAff;
    const ver = (x) => {
      if (typeof x !== "object" || !x) return String(x ?? "");
      if (x.cpe) return `${x.from ? (x.from_excl ? "> " : "≥ ") + x.from : ""}${x.from && x.to ? " … " : ""}${x.to ? (x.to_incl ? "≤ " : "< ") + x.to : ""}` || "all versions";
      let s2 = x.version || "";
      if (x.lessThan) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}< ${x.lessThan}`;
      if (x.lessThanOrEqual) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}≤ ${x.lessThanOrEqual}`;
      return `${s2}${x.status && x.status !== "affected" ? ` (${x.status})` : ""}`;
    };
    return html`
      ${list.length ? html`<div class="box"><h3>${icon("lucide:boxes")}Affected products<span class="right">${live.length ? "cve.org (CNA)" : "NVD"}</span></h3>
        <table class="data-table"><thead><tr><th>Vendor</th><th>Product</th><th>Versions</th></tr></thead><tbody>
        ${list.slice(0, 60).map((a) => a.cpe ? html`<tr><td>${a.cpe.split(":")[3]}</td><td class="mono" style="font-size:12px">${a.cpe.split(":").slice(4, 6).join(" ")}</td><td class="bad-v">${ver(a)}</td></tr>`
          : html`<tr><td>${a.vendor}</td><td>${a.product}${a.package ? html` <span class="mono faint">${a.package}</span>` : ""}</td>
            <td>${(a.versions || []).slice(0, 8).map((x) => html`<div class="${x.status === "unaffected" ? "fixed-v" : "bad-v"}" style="font-size:12px">${ver(x)}</div>`)}${!(a.versions || []).length ? raw('<span class="faint">see advisory</span>') : ""}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.packages.length ? html`<div class="box"><h3>${icon("lucide:package")}Package advisories<span class="right">OSV</span></h3>
        <table class="data-table"><thead><tr><th>Ecosystem</th><th>Package</th><th>Introduced</th><th>Fixed</th><th>Advisory</th></tr></thead><tbody>
        ${d.packages.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td class="fixed-v">${p.fixed || "—"}</td>
          <td><a href="#" data-u="https://osv.dev/vulnerability/${p.advisory}" class="mono" style="font-size:12px;text-decoration:underline">${p.advisory}</a></td></tr>`)}
        </tbody></table></div>` : ""}
      ${Array.isArray(v.cpes) && v.cpes.length ? html`<div class="box"><h3>${icon("lucide:cpu")}CPE match strings<span class="right">${v.cpes.length}</span></h3>
        <div class="mono sel" style="font-size:12px;color:var(--text-2);line-height:1.9">${v.cpes.map((x) => html`<div>${x}</div>`)}</div></div>` : ""}
      ${!list.length && !d.packages.length ? html`<div class="empty">${icon("lucide:package-search")}<b>No structured product data</b>See the description and references.</div>` : ""}`;
  },

  refs(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const buckets = [
      ["Exploit", /exploit/i, "lucide:bug"], ["Patch", /patch/i, "lucide:shield-check"],
      ["Vendor advisory", /vendor advisory|^advisory$/i, "lucide:building-2"], ["Mitigation", /mitigation|release notes/i, "lucide:construction"],
      ["Third-party analysis", /third party|technical description|us government|report/i, "lucide:newspaper"],
      ["Issue tracking", /issue|mailing|discussion/i, "lucide:message-square"],
    ];
    const used = new Set();
    const groups = buckets.map(([name, re, ic]) => {
      const l = refs.filter((r) => !used.has(r.url) && (r.tags || []).some((t) => re.test(t)));
      l.forEach((r) => used.add(r.url));
      return [name, ic, l];
    });
    groups.push(["Other", "lucide:link", refs.filter((r) => !used.has(r.url))]);
    const q = encodeURIComponent(c.id);
    const intel = c.id.startsWith("CVE-") ? [
      ["NVD", `https://nvd.nist.gov/vuln/detail/${c.id}`], ["cve.org", `https://www.cve.org/CVERecord?id=${c.id}`],
      ["CISA KEV", `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${q}`],
      ["Exploit-DB search", `https://www.exploit-db.com/search?cve=${c.id.slice(4)}`], ["AttackerKB", `https://attackerkb.com/search?q=${q}`],
      ["GitHub code search", `https://github.com/search?q=${q}&type=repositories`], ["Vulners", `https://vulners.com/cve/${c.id}`],
      ["OpenCVE", `https://app.opencve.io/cve/${c.id}`], ["OSV", `https://osv.dev/vulnerability/${c.id}`],
      ["EPSS", `https://api.first.org/data/v1/epss?cve=${c.id}`], ["Shodan (exploits)", `https://exploits.shodan.io/?q=${q}`],
      ["MITRE CVE", `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${c.id}`], ["CVE Details", `https://www.cvedetails.com/cve/${c.id}/`],
      ["VirusTotal", `https://www.virustotal.com/gui/search/${q}`], ["Vulnerability Lab", `https://www.google.com/search?q=site%3Avulnerability-lab.com+${q}`],
      ["Packet Storm", `https://packetstorm.news/search?q=${q}`], ["Rapid7 DB", `https://www.rapid7.com/db/?q=${q}&type=nexpose`],
      ["Snyk", `https://security.snyk.io/vuln?search=${q}`], ["Vulhub", `https://github.com/search?q=repo%3Avulhub%2Fvulhub+${q}&type=code`],
      ["Google", `https://www.google.com/search?q=${q}+exploit`],
    ] : [["OSV", `https://osv.dev/vulnerability/${c.id}`], ["GitHub advisory", `https://github.com/advisories/${c.id}`]];
    return html`<div class="cols"><div>
      ${groups.filter(([, , l]) => l.length).map(([name, ic, l]) => html`<div class="group-h">${icon(ic)}${name}<span class="n">${l.length}</span></div>
        <div class="box ref-list" style="padding:8px">${l.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u"><span style="color:var(--text)">${host(r.url)}</span><span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 90)}</span></span><span class="tg">${(r.tags || []).slice(0, 3).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div>`)}
      ${!refs.length ? html`<div class="empty">${icon("lucide:link")}<b>No references</b></div>` : ""}
    </div><div>
      <div class="box"><h3>${icon("lucide:globe")}Look it up elsewhere</h3><div class="ref-list">${intel.map(([n, u]) => html`<a href="#" data-u="${u}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${n}</span><span class="tg"><span>${host(u)}</span></span></a>`)}</div></div>
    </div></div>`;
  },

  timeline(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ev = [];
    if (en?.cve?.reserved) ev.push([en.cve.reserved, "CVE id reserved", en.cve.assigner || ""]);
    if (c.published) ev.push([c.published, "Published", v.source === "osv" ? "advisory" : "NVD"]);
    if (en?.cve?.published && !c.published) ev.push([en.cve.published, "Published (CVE record)", ""]);
    for (const t of en?.cve?.timeline || []) ev.push([t.time, t.value, "CNA"]);
    for (const e of d.exploits) if (e.date && SRC[e.source] && e.source !== "github") ev.push([e.date, `${SRC[e.source][0]}: ${e.title}`, e.source === "metasploit" ? "disclosure date" : "exploit published", e.source === "metasploit"]);
    if (c.kev_added) ev.push([c.kev_added, "Added to CISA KEV — exploited in the wild", "CISA", true]);
    if (v.kev_due) ev.push([v.kev_due, "CISA remediation due date", "federal agencies"]);
    if (v.modified) ev.push([v.modified, "Last modified", "NVD"]);
    if (en?.cve?.updated) ev.push([en.cve.updated, "CVE record updated", "cve.org"]);
    ev.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    return html`<div class="box" style="max-width:820px"><div class="timeline">${ev.map(([t, l, sub, red]) => html`<div class="ev ${red ? "red" : ""}"><b>${l}</b><span>${fmtDate(t)}${sub ? " · " + sub : ""}</span></div>`)}</div></div>`;
  },

  notes(s) {
    return html`<div style="max-width:900px"><div class="field"><label>Your notes — stored locally, Markdown welcome</label>
      <textarea class="input" id="v-note" placeholder="Recon notes, payloads that worked, flags, links…">${s.d.note}</textarea></div>
      <div class="faint" id="v-note-st" style="font-size:12px">Saved automatically.</div></div>`;
  },

  ai(s) {
    const set = store.settings;
    return html`<div style="max-width:980px">
      <div class="box tint" style="--h:hsl(275 60% 50%)"><h3>${icon("lucide:sparkles")}AI deep dive</h3>
        <p class="desc s">A full walk-through of this vulnerability — root cause, exploitation path, detection, patch and its CTF angle — written from everything CVEDeck knows about it.
        Uses your own API key (${set?.ai_provider || "anthropic"}${set?.ai_model ? " · " + set.ai_model : ""}). AI output can be wrong; the sources in the other tabs are authoritative.</p>
        ${set?.ai_key_set ? "" : html`<p class="desc s" style="color:var(--yellow)">No API key configured yet — add one in Settings.</p>`}
        <div style="display:flex;gap:8px;margin-top:10px"><input class="input" id="v-q" placeholder="Optional: ask something specific (e.g. how would I exploit this in a CTF?)" style="flex:1">
        <button class="btn accent" id="v-ai">${icon("lucide:sparkles")}Generate</button></div></div>
      <div class="faint" id="v-ai-meta" style="font-size:12px;margin:12px 2px 6px"></div>
      <div class="box md" id="v-ai-out" style="display:none"></div></div>`;
  },
};

function dedupePkgs(pk) {
  const m = new Map();
  for (const p of pk) {
    const k = `${p.ecosystem}|${p.name}|${p.fixed}`;
    if (!m.has(k)) m.set(k, p);
  }
  return [...m.values()];
}

function after(pane, s) {
  if (s.tab === "guide") wireGuide(pane, s);
  if (s.tab === "patch") wireFixes(pane, s.d.vuln.card.id, s.d.fixes);
  for (const pre of $$("pre.code code", pane)) window.hljs?.highlightElement(pre);
  wireRows(pane);
  if (s.tab === "notes") {
    const ta = $("#v-note", pane);
    let t;
    ta.addEventListener("input", () => {
      $("#v-note-st", pane).textContent = "Saving…";
      clearTimeout(t);
      t = setTimeout(async () => {
        await invoke("save_note", { id: s.d.vuln.card.id, body: ta.value });
        s.d.note = ta.value;
        $("#v-note-st", pane).textContent = "Saved.";
        document.dispatchEvent(new CustomEvent("library-changed"));
      }, 500);
    });
  }
  if (s.tab === "ai") {
    const out = $("#v-ai-out", pane);
    const renderMd = (md) => {
      out.style.display = "block";
      out.innerHTML = window.DOMPurify.sanitize(window.marked.parse(md));
      for (const pre of $$("pre code", out)) window.hljs?.highlightElement(pre);
      for (const a of $$("a", out)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); }; }
    };
    invoke("ai_cached", { id: s.d.vuln.card.id }).then((c) => {
      if (!c?.text || !document.body.contains(out)) return;
      renderMd(c.text);
      $("#v-ai-meta", pane).textContent = `${c.auto ? "Written automatically after a sync" : "Generated"} ${ago(c.at)} · ${c.provider}${c.model ? " · " + c.model : ""}`;
      $("#v-ai", pane).innerHTML = String(html`${icon("lucide:refresh-cw")}Regenerate`);
    });
    $("#v-ai", pane).onclick = async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      b.innerHTML = '<span class="loader"></span> Thinking…';
      out.style.display = "block";
      out.innerHTML = '<span class="loader"></span>';
      try {
        const md = await invoke("ai_explain", { id: s.d.vuln.card.id, question: $("#v-q", pane).value });
        renderMd(md);
        $("#v-ai-meta", pane).textContent = "Generated just now";
      } catch (err) {
        out.innerHTML = String(html`<p style="color:var(--red)">${String(err)}</p>`);
      }
      b.disabled = false;
      b.innerHTML = String(html`${icon("lucide:sparkles")}Generate`);
    };
  }
}
