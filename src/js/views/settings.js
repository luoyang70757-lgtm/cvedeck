import { html, icon, invoke, $, $$, toast, fmtNum, fmtDate, ago, store, openUrl } from "../core.js";

const PROVIDERS = [["anthropic", "Anthropic (Claude)"], ["openai", "OpenAI"], ["deepseek", "DeepSeek"], ["custom", "Custom (OpenAI-compatible)"], ["gemini", "Google Gemini"]];

export async function settings({ view }) {
  const s = (store.settings = await invoke("get_settings"));
  const st = await invoke("stats");
  const sync = await invoke("sync_status");
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 18px"><div class="eyebrow">Preferences</div><h1 class="h-xl" style="font-size:44px">Settings</h1></div>
    <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
      <div>
        <div class="box"><h3>${icon("lucide:refresh-cw")}Sync</h3>
          <dl class="kv"><dt>Last sync</dt><dd>${st.last_sync ? `${fmtDate(st.last_sync)} · ${ago(st.last_sync)}` : "never"}</dd>
            <dt>Newest entry</dt><dd>${fmtDate(st.newest)}</dd>
            <dt>Database</dt><dd>${(st.db_bytes / 1048576).toFixed(0)} MB · <span class="mono" style="font-size:12px">${s.data_dir}</span><br><span class="faint">To keep it on another disk, start CVEDeck with CVEDECK_DATA_DIR set to a folder there.</span></dd></dl>
          <div class="field" style="margin-top:14px"><label>Language / 语言</label>
            <select class="input" id="s-lang"><option value="en" ${s.ui_lang !== "zh" ? "selected" : ""}>English</option><option value="zh" ${s.ui_lang === "zh" ? "selected" : ""}>简体中文</option></select></div>
          <div class="field" style="margin-top:14px"><label>Automatic sync when the data is older than</label>
            <select class="input" id="s-auto">${[[0, "Never (manual only)"], [3, "3 hours"], [6, "6 hours"], [12, "12 hours"], [24, "1 day"], [72, "3 days"], [168, "7 days"]].map(([v, l]) => html`<option value="${v}" ${s.auto_sync_hours == v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn primary" id="s-sync" ${sync.running ? "disabled" : ""}>${icon("lucide:refresh-cw")}Sync now</button>
            <button class="btn" id="s-full" ${sync.running ? "disabled" : ""}>${icon("lucide:database")}Full rebuild</button>
          </div>
          <p class="faint" style="font-size:12px;margin-top:10px">A normal sync only downloads feeds that changed. A full rebuild re-downloads the complete NVD history and every source.
            Headless: <span class="mono">cvedeck --sync</span> (add <span class="mono">--full</span> to rebuild).</p>
        </div>
        <div class="box"><h3>${icon("lucide:boxes")}Package ecosystems (OSV / GitHub Advisories)</h3>
          <p class="desc s">Affected packages and fixed versions are imported for these ecosystems. npm is large (≈220 MB, mostly malware reports that are skipped).</p>
          <div class="switches">${s.osv_all.map((e) => html`<button class="chipf ${s.osv_ecosystems.includes(e) ? "on" : ""}" data-eco="${e}">${e}</button>`)}</div>
        </div>
      </div>
      <div>
        <div class="box"><h3>${icon("lucide:sparkles")}AI deep dive</h3>
          <div class="field"><label>Provider</label><select class="input" id="s-prov">${PROVIDERS.map(([v, l]) => html`<option value="${v}" ${s.ai_provider === v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div class="field"><label>Custom endpoint (only for “Custom”)</label><input class="input" id="s-baseurl" value="${s.ai_base_url}" placeholder="https://api.example.com/v1/chat/completions"></div>
          <div class="field"><label>Model (empty = provider default)</label><input class="input" id="s-model" value="${s.ai_model}" placeholder="${s.ai_provider === "deepseek" ? "deepseek-chat" : s.ai_provider === "custom" ? "your model, e.g. qwen-plus" : "claude-opus-5-5"}"></div>
          <div class="field"><label>API key ${s.ai_key_set ? "— a key is saved" : ""}</label><input class="input" id="s-key" type="password" placeholder="${s.ai_key_set ? "••••••••  (leave empty to keep)" : "paste your key"}"></div>
          <div class="field"><label>Automatic write-ups after each sync</label>
            <div style="display:flex;gap:8px"><select class="input" id="s-aiauto" style="flex:1"><option value="1" ${s.ai_auto ? "selected" : ""}>On — new KEV entries and fresh critical / exploited CVEs</option><option value="0" ${!s.ai_auto ? "selected" : ""}>Off</option></select>
            <input class="input" id="s-aicount" type="number" min="1" max="200" value="${s.ai_auto_count}" style="width:90px" title="Max write-ups per sync"></div></div>
          <button class="btn primary" id="s-ai-save">${icon("lucide:save")}Save AI settings</button>
          <p class="faint" style="font-size:12px;margin-top:10px">The key is stored in your system keychain (not the local database) and is only sent to the provider you choose — for Custom, to the endpoint above.
            Ask CVEDeck needs tool calling: use <span class="mono">deepseek-chat</span> for DeepSeek, or a tool-capable model for Custom.</p>
        </div>
        <div class="box"><h3>${icon("lucide:key-round")}NVD API key (optional)</h3>
          <p class="desc s">Incremental syncs use the NVD API 2.0 to pick up newly published or updated CVEs. NVD allows 5 requests per 30 s without a key and 50 with one; a free key (nvd.nist.gov → API key) makes the sync much faster.</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-nvd" type="password" style="flex:1" placeholder="${s.nvd_api_key_set ? "a key is saved" : "NVD API key"}"><button class="btn" data-key="nvd_api_key" data-in="s-nvd">Save</button></div>
        </div>
        <div class="box"><h3>${icon("si:github")}GitHub token (optional)</h3>
          <p class="desc s">Live PoC search uses GitHub's API: 10 searches/minute without a token, 30 with one. A fine-grained token with no permissions is enough.</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-gh" type="password" style="flex:1" placeholder="${s.github_token_set ? "a token is saved" : "github_pat_…"}"><button class="btn" id="s-gh-save">Save</button></div>
        </div>
        <div class="box"><h3>${icon("si:virustotal")}VirusTotal (optional)</h3>
          <p class="desc s">Lists files (exploits, malware) tagged with the CVE. VirusTotal only allows this search with an <b>Intelligence / Premium</b> key; a free key returns nothing. Without a key the vulnerability page links to VirusTotal instead.</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-vt" type="password" style="flex:1" placeholder="${s.vt_key_set ? "a key is saved" : "VirusTotal API key"}"><button class="btn" data-key="vt_key" data-in="s-vt">Save</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:database")}CVE Details (optional)</h3>
          <p class="desc s">cvedetails.com's API needs a token (free account, Settings → API). Adds its product, exploit and scoring data to each vulnerability.</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-cd" type="password" style="flex:1" placeholder="${s.cvedetails_key_set ? "a token is saved" : "CVE Details API token"}"><button class="btn" data-key="cvedetails_key" data-in="s-cd">Save</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:info")}About</h3>
          <dl class="kv"><dt>Version</dt><dd>CVEDeck 0.3</dd><dt>Library</dt><dd>${fmtNum(st.total)} vulnerabilities · ${fmtNum(st.cwe)} CWE · ${fmtNum(st.capec)} CAPEC</dd>
          <dt>Exploits</dt><dd>${fmtNum(st.edb)} with Exploit-DB · ${fmtNum(st.msf)} Metasploit · ${fmtNum(st.nuclei)} nuclei · ${fmtNum(st.poc)} GitHub PoC</dd>
          <dt>Patches</dt><dd>${fmtNum(st.fix)} vulnerabilities with the source code of their patch</dd>
          <dt>Packages</dt><dd>${fmtNum(st.packages)} affected-package records</dd>
          <dt>Theme</dt><dd>Follows your desktop theme (~/.config/themes/current.json) live.</dd></dl>
          <p class="faint" style="font-size:12px;margin-top:10px">Data: NIST NVD, CISA KEV, FIRST EPSS, Exploit-DB (OffSec), Rapid7 Metasploit, ProjectDiscovery nuclei-templates, nomi-sec PoC-in-GitHub, OSV.dev / GitHub Advisory Database, MITRE CWE, CAPEC & ATT&CK, CTID mappings, Vulhub, cve.org.</p>
        </div>
      </div>
    </div>`);
  $("#s-auto", view).onchange = (e) => invoke("set_setting", { key: "auto_sync_hours", value: e.target.value }).then(() => toast("Saved"));
  $("#s-lang", view).onchange = async (e) => {
    await invoke("set_setting", { key: "ui_lang", value: e.target.value });
    window.location.reload();
  };
  $("#s-sync", view).onclick = () => { invoke("sync_start", { full: false }); toast("Sync started"); };
  $("#s-full", view).onclick = () => { invoke("sync_start", { full: true }); toast("Full rebuild started"); };
  $$("[data-eco]", view).forEach((b) => (b.onclick = async () => {
    b.classList.toggle("on");
    const on = $$("[data-eco].on", view).map((x) => x.dataset.eco);
    await invoke("set_setting", { key: "osv_ecosystems", value: on.length ? on.join(",") : "-" });
    toast("Saved — applies on the next sync");
  }));
  $("#s-ai-save", view).onclick = async () => {
    await invoke("set_setting", { key: "ai_provider", value: $("#s-prov", view).value });
    await invoke("set_setting", { key: "ai_base_url", value: $("#s-baseurl", view).value.trim() });
    await invoke("set_setting", { key: "ai_model", value: $("#s-model", view).value });
    const k = $("#s-key", view).value.trim();
    if (k) await invoke("set_setting", { key: "ai_key", value: k });
    store.settings = await invoke("get_settings");
    await invoke("set_setting", { key: "ai_auto", value: $("#s-aiauto", view).value });
    await invoke("set_setting", { key: "ai_auto_count", value: String($("#s-aicount", view).value || 12) });
    toast("AI settings saved");
  };
  $("#s-gh-save", view).onclick = async () => {
    await invoke("set_setting", { key: "github_token", value: $("#s-gh", view).value.trim() });
    toast("GitHub token saved");
  };
  for (const b of view.querySelectorAll("[data-key]")) b.onclick = async () => {
    await invoke("set_setting", { key: b.dataset.key, value: $("#" + b.dataset.in, view).value.trim() });
    toast("Saved");
  };
}
