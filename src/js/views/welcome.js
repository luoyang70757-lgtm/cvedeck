import { html, icon, invoke, $ } from "../core.js";

const SOURCES = [
  ["Prebuilt library", "A ready copy published every day. The sources below then add what is newer"],
  ["MITRE CWE / CAPEC", "Weakness and attack-pattern catalogs — the explanations"],
  ["NVD", "Every CVE since 1999 from NIST (≈300k records)"],
  ["CISA KEV", "Vulnerabilities confirmed exploited in the wild"],
  ["EPSS", "Daily exploitation probability for every CVE"],
  ["Exploit-DB", "OffSec's public exploit archive"],
  ["Metasploit", "Rapid7 module metadata — ready-to-run exploits"],
  ["Nuclei", "ProjectDiscovery detection templates"],
  ["GitHub PoCs", "Proof-of-concept repositories per CVE"],
  ["OSV / GitHub Advisories", "Affected packages + fixed versions for 17 ecosystems"],
  ["Indexing", "Categories, ranking and full-text search"],
];

export function welcome(view) {
  view.innerHTML = String(html`<div class="welcome fade-in">
    <div class="logo-big">${icon("deck:mark")}</div>
    <h1 class="h-l">Building your vulnerability library</h1>
    <p class="lead" style="margin:10px auto 0">The first sync brings the complete public record to this computer: every CVE, every known exploit,
      module, template and patch. Everything after this is instant and works offline.
      It downloads a ready copy of about 200 MB. If that copy cannot be reached, CVEDeck reads every source itself (about 1 GB, 20–40 minutes).</p>
    <div style="margin-top:22px;display:flex;gap:10px;justify-content:center">
      <button class="btn primary" id="w-start">${icon("lucide:download")}Start the sync</button>
    </div>
    <div class="src-grid" id="w-src">${SOURCES.map(([n, d]) => html`<div data-src="${n}"><b>${n}</b><span>${d}</span></div>`)}</div>
  </div>`);
  $("#w-start", view).onclick = () => invoke("sync_start", { full: false });
  document.addEventListener("sync-status", function upd(e) {
    const grid = $("#w-src");
    if (!grid) return document.removeEventListener("sync-status", upd);
    const s = e.detail;
    let passed = true;
    for (const el of grid.children) {
      const cur = s.running && el.dataset.src === s.stage;
      if (cur) passed = false;
      el.classList.toggle("cur", cur);
      el.classList.toggle("done", s.running ? passed && !cur : !!s.finished);
    }
    const b = $("#w-start");
    if (b) { b.disabled = s.running; b.innerHTML = s.running ? `<span class="loader"></span> Syncing — ${s.stage}` : b.innerHTML; }
  });
}
