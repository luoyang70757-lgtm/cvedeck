// The guide: one vulnerability explained from start to finish, in plain words.
// Everything is assembled from the library's own records plus the bug-class
// lessons in data/patterns.json. No AI is involved and nothing is guessed: a
// fact that is missing is said to be missing.

import { html, icon, fmtDate, pct, cat, copy, $, $$ } from "../core.js";
import { beforeAfter, fixPanel, wireFixes } from "./fix.js";

let patterns;
export const loadPatterns = async () => (patterns ??= await fetch("data/patterns.json").then((r) => r.json()));

// These describe a result rather than a mistake: prefer any other class.
const EFFECTS = ["dos", "info-disclosure"];
function lesson(d) {
  const s = d.categories.map((c) => c.slug).filter((x) => patterns?.[x]);
  const slug = s.find((x) => !EFFECTS.includes(x)) || s[0];
  return slug ? { slug, name: cat(slug)?.name || slug, ...patterns[slug] } : null;
}

const vec = (v) => Object.fromEntries((v || "").split("/").map((p) => p.split(":")).filter((p) => p.length === 2));

/** CVSS vector -> sentences. Handles v2, v3 and v4 names. */
export function attackNeeds(vector) {
  const m = vec(vector), out = [];
  if (!m.AV) return out;
  out.push(["Where from", { N: "From anywhere that can reach the service over the network.", A: "From the same local network, or within radio range.", L: "From the machine itself: a local account, or a file the victim opens.", P: "With physical access to the device." }[m.AV]]);
  const pr = m.PR ?? m.Au;
  out.push(["Account needed", { N: "None. The attacker does not need to log in.", L: "An ordinary user account.", H: "An administrator account.", S: "One login.", M: "Several logins." }[pr]]);
  if (m.UI) out.push(["Help from a victim", { N: "None.", R: "Someone has to act, for example open a link or a file.", P: "Someone has to be using the system normally.", A: "Someone has to take a specific action." }[m.UI]]);
  out.push(["Difficulty", m.AT === "P" ? "The target has to be in a particular state or configuration." : { L: "Low. It works reliably, with no special conditions.", M: "Moderate. Some conditions must be met.", H: "High. It depends on conditions the attacker does not control." }[m.AC]]);
  return out.filter((x) => x[1]);
}

export function impact(vector) {
  const m = vec(vector), lvl = (k) => ({ H: 2, C: 2, L: 1, P: 1 }[m["V" + k] ?? m[k]] || 0);
  const out = [];
  const w = (k, all, some) => { const l = lvl(k); if (l) out.push(l === 2 ? all : some); };
  w("C", "read any data the component can access", "read some data");
  w("I", "change data or behaviour at will", "change some data");
  w("A", "stop the service completely", "slow down or disturb the service");
  return out;
}
const join = (l) => (l.length < 2 ? l.join("") : l.slice(0, -1).join(", ") + " and " + l[l.length - 1]);

export function plainWords(d) {
  const v = d.vuln, c = v.card, m = vec(v.cvss_vector), p = lesson(d), out = [];
  const who = c.product || c.vendor || "the affected software";
  out.push(p ? `This is a ${p.name} flaw in ${who}. ${p.plain}` : `This is a vulnerability in ${who}. Its exact type has not been classified in a way CVEDeck can explain; the official description below is the reference.`);
  const im = impact(v.cvss_vector);
  if (m.AV) out.push(`${m.AV === "N" ? "It can be attacked over the network" : m.AV === "A" ? "It can be attacked from the local network" : m.AV === "P" ? "It requires physical access" : "It requires access to the machine"}${(m.PR ?? m.Au) === "N" ? ", without an account" : ""}.${im.length ? ` A successful attacker could ${join(im)}.` : ""}`);
  if (c.kev) out.push(`Attackers are already using it: CISA added it to its list of exploited vulnerabilities on ${fmtDate(c.kev_added)}${c.ransomware ? ", and ransomware groups are known to use it" : ""}. Treat it as urgent.`);
  else if (c.n_msf || c.n_edb || c.n_poc) out.push("Working attack code is public, so it can be used by people with little skill.");
  else if (c.epss != null) out.push(`No public attack code is recorded here. The chance of an attack within 30 days is estimated at ${pct(c.epss, 2)}.`);
  return out;
}

const CHECK = {
  PyPI: (n) => `pip show ${n}`, npm: (n) => `npm ls ${n}`, Maven: (n) => `mvn dependency:tree -Dincludes=${n}`, Go: (n) => `go list -m ${n}`,
  "crates.io": (n) => `cargo tree -i ${n}`, NuGet: () => "dotnet list package --include-transitive", Packagist: (n) => `composer show ${n}`,
  RubyGems: (n) => `bundle info ${n}`, Hex: (n) => `mix deps | grep ${n}`, Pub: () => "dart pub deps",
};

/** Version ranges as text. NVD's CPE ranges first, else the CNA's list. */
function ranges(d, en) {
  const aff = Array.isArray(d.vuln.affected) ? d.vuln.affected : [];
  const out = new Map();
  for (const a of aff) {
    if (!a.cpe) continue;
    const s = a.cpe.split(":");
    const r = [a.from && `${a.from_excl ? "after" : "from"} ${a.from}`, a.to && `${a.to_incl ? "up to and including" : "before"} ${a.to}`].filter(Boolean).join(" ");
    const name = `${s[3]} ${s[4]}`.replace(/_/g, " ");
    const t = r || (s[5] && !["*", "-"].includes(s[5]) ? s[5].replace(/\\/g, "") : "");
    if (t) out.set(name, [...new Set([...(out.get(name) || []), t])]);
  }
  if (!out.size) for (const a of en?.cve?.affected || []) {
    const vs = (a.versions || []).filter((x) => x.versionType !== "git");
    if (a.default === "affected") {
      // Everything is affected from a version on, except the listed releases.
      const since = vs.filter((x) => x.status !== "unaffected").map((x) => x.version);
      const ok = vs.filter((x) => x.status === "unaffected" && x.version && x.version !== "0").map((x) => x.version);
      const t = [since.length ? `from ${since.join(", ")}` : "", ok.length ? `corrected in ${ok.join(", ")}` : ""].filter(Boolean);
      if (t.length) out.set(a.product || a.package || "product", t);
      continue;
    }
    const t = vs.filter((x) => x.status !== "unaffected").map((x) => x.lessThan ? `${x.version && x.version !== "0" ? `from ${x.version} ` : ""}before ${x.lessThan}` : x.lessThanOrEqual ? `${x.version && x.version !== "0" ? `from ${x.version} ` : ""}up to and including ${x.lessThanOrEqual}` : x.version).filter(Boolean);
    if (t.length) out.set(a.product || a.package || "product", t);
  }
  return [...out].slice(0, 12);
}

function packages(d) {
  const seen = new Set();
  return d.packages.filter((p) => { const k = p.ecosystem + p.name + p.introduced + p.fixed; return !seen.has(k) && seen.add(k); }).slice(0, 12);
}

const cmd = (c) => html`<div class="cmd">${c}<button class="cp" data-copy="${c}" title="Copy">${icon("lucide:copy")}</button></div>`;

export function guide(s) {
  const { d, enrich: en } = s, v = d.vuln, c = v.card, p = lesson(d);
  const needs = attackNeeds(v.cvss_vector), im = impact(v.cvss_vector), rg = ranges(d, en), pk = packages(d);
  const upgrades = d.fix.filter((f) => /^Upgrade /.test(f.title)), hard = d.fix.filter((f) => !/^Upgrade |^Apply the vendor/.test(f.title));
  const nuc = d.exploits.find((e) => e.source === "nuclei"), msf = d.exploits.find((e) => e.source === "metasploit" && e.extra?.check);
  const lab = d.exploits.find((e) => e.source === "vulhub");
  const adv = (Array.isArray(v.refs) ? v.refs : []).filter((r) => (r.tags || []).some((t) => /vendor advisory|^advisory$|release notes/i.test(t))).slice(0, 4);
  const sol = en?.cve?.solutions || [], wa = en?.cve?.workarounds || [];
  const secs = [
    ["what", "What it is", html`
      ${plainWords(d).map((t) => html`<p>${t}</p>`)}
      <blockquote><span class="eyebrow">Official description</span>${v.description || "None published yet."}</blockquote>`],
    ["how", "How the bug works", p ? html`
      <p>${d.primers.find((x) => x.slug === p.slug)?.root_cause || p.plain}</p>
      ${beforeAfter(p)}
      <p class="cap">A textbook example of ${p.name}, not the code of ${c.product || "this product"}.${d.fixes.length ? " The real patch is in step 5." : ""}</p>
      <p><b>Why the correction works.</b> ${p.why}</p>` : html`<p>The sources do not say precisely what kind of mistake this is${v.cwes.length ? html` beyond <span class="mono">${v.cwes.join(", ")}</span>` : ""}. See the Explanation tab for what is recorded.</p>`],
    ["attack", "What an attacker needs", needs.length ? html`
      <dl class="facts">${needs.map(([k, t]) => html`<dt>${k}</dt><dd>${t}</dd>`)}${im.length ? html`<dt>Result</dt><dd>The attacker can ${join(im)}.</dd>` : ""}</dl>
      <p class="cap">Read from the CVSS vector <span class="mono">${v.cvss_vector}</span>.</p>` : html`<p>No CVSS vector has been published, so the conditions of the attack are not known yet.</p>`],
    ["affected", "Check whether you are affected", html`
      ${rg.length ? html`<p>These versions are vulnerable:</p><table class="data-table"><tbody>${rg.map(([n, l]) => html`<tr><td>${n}</td><td class="bad-v">${l.slice(0, 8).join("; ")}${l.length > 8 ? `; and ${l.length - 8} more` : ""}</td></tr>`)}</tbody></table>` : ""}
      ${pk.length ? html`<p>Look for these packages in your project:</p><table class="data-table"><thead><tr><th>Package</th><th>Vulnerable from</th><th>Fixed in</th></tr></thead><tbody>
        ${pk.map((x) => html`<tr><td class="mono">${x.name} <span class="faint">${x.ecosystem}</span></td><td class="bad-v">${x.introduced && x.introduced !== "0" ? x.introduced : "first version"}</td><td class="fixed-v">${x.fixed && !x.fixed.startsWith(">") ? x.fixed : "see advisory"}</td></tr>`)}</tbody></table>
        ${[...new Set(pk.map((x) => CHECK[x.ecosystem]?.(x.name)).filter(Boolean))].slice(0, 4).map(cmd)}` : ""}
      ${!rg.length && !pk.length ? html`<p>No structured version list has been published. Compare your version with the official description and the vendor's advisory.</p>` : ""}
      ${nuc ? html`<p>A nuclei template can test a server you are allowed to scan:</p>${cmd(`nuclei -id ${c.id} -u https://<target>`)}` : ""}`],
    ["fix", "Fix it", html`
      ${c.kev && v.kev_action ? html`<p><b>CISA's instruction.</b> ${v.kev_action}</p>` : ""}
      ${sol.map((t) => html`<p><b>From the vendor.</b> ${t}</p>`)}
      ${upgrades.slice(0, 6).map((f) => html`<p><b>${f.title}.</b> ${f.detail}</p>${f.command && !f.command.startsWith("<!--") ? cmd(f.command) : ""}`)}
      ${!upgrades.length && !sol.length ? html`<p>Install the vendor's corrected version.${rg.some(([, l]) => l.some((x) => /before /.test(x))) ? " In the table above, the version that follows “before” is the first corrected one." : ""}</p>` : ""}
      ${adv.length ? html`<div class="ref-list">${adv.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u">${r.url.replace(/^https?:\/\//, "")}</span></a>`)}</div>` : ""}
      ${wa.length ? html`<p><b>If you cannot update yet.</b></p>${wa.map((t) => html`<p>${t}</p>`)}` : ""}
      ${fixPanel(d.fixes)}
      ${hard.length ? html`<details class="more"><summary>${icon("lucide:chevron-right", "s")}If you maintain the code: prevent this kind of bug</summary>${hard.slice(0, 6).map((f) => html`<p><b>${f.title}.</b> ${f.detail}</p>${f.command ? cmd(f.command) : ""}`)}</details>` : ""}`],
    ["verify", "Verify the fix", html`<ol>
      <li>Restart the service, then check the version that is actually running, not only the one installed.</li>
      ${pk.length ? html`<li>Run the package check from step 4 again. The old version must not appear, even as an indirect dependency.</li>` : ""}
      ${nuc ? html`<li>Run the nuclei template again. It must not match any more.</li>` : ""}
      ${msf ? html`<li>Metasploit can test without attacking: load <span class="mono">${msf.reference}</span> and type <span class="mono">check</span>.</li>` : ""}
      ${p ? html`<li>For your own code: ${p.verify}</li>` : ""}</ol>
      ${c.kev ? html`<p class="note">${icon("lucide:siren", "s")}This flaw is exploited in real attacks. Updating does not remove an intruder who is already in. Review logs, accounts and scheduled tasks from before the update.</p>` : ""}`],
    ...(lab ? [["practise", "Practise on a lab", html`<p>Vulhub has a ready-made vulnerable environment for this CVE. Run it on your own machine only.</p>
      ${cmd(`git clone --depth 1 https://github.com/vulhub/vulhub.git && cd vulhub/${lab.reference} && docker compose up -d`)}
      ${lab.raw_url ? html`<button class="btn sm" data-md="${lab.raw_url}" data-title="${lab.title}" data-orig="${lab.url}">${icon("lucide:book-open")}Read the lab write-up</button>` : ""}`]] : []),
    ["words", "Words used here", html`<dl class="facts">
      <dt>CVE</dt><dd>The public number that identifies one vulnerability.</dd>
      <dt>CVSS</dt><dd>A severity score from 0 to 10. It measures how bad an attack would be, not how likely it is.</dd>
      <dt>EPSS</dt><dd>The estimated probability that the vulnerability is attacked in the next 30 days.</dd>
      <dt>KEV</dt><dd>CISA's list of vulnerabilities seen in real attacks.</dd>
      <dt>CWE</dt><dd>The catalogue number of a type of mistake, such as CWE-79 for cross-site scripting.</dd></dl>`],
  ];
  return html`<div class="guide"><nav class="toc" aria-label="Guide contents"><ol>${secs.map(([k, t]) => html`<li><button data-sec="${k}">${t}</button></li>`)}</ol>
      <button class="btn sm" id="g-md">${icon("lucide:file-down")}Copy as Markdown</button></nav>
    <article>${secs.map(([k, t, b]) => html`<section id="g-${k}"><h2>${t}</h2>${b}</section>`)}</article></div>`;
}

export function wireGuide(pane, s) {
  wireFixes(pane, s.d.vuln.card.id, s.d.fixes);
  for (const b of $$("[data-sec]", pane)) b.onclick = () => $("#g-" + b.dataset.sec, pane).scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  $("#g-md", pane).onclick = () => copy(toMarkdown($("article", pane), s.d.vuln.card), "Guide copied as Markdown");
}

/** The rendered guide as Markdown, for notes and reports. */
function toMarkdown(root, c) {
  const skip = new Set(["BUTTON", "svg", "IMG"]);
  const text = (n) => [...n.childNodes].map((k) => {
    if (k.nodeType === 3) return k.textContent.replace(/\s+/g, " ");
    if (k.nodeType !== 1 || skip.has(k.nodeName)) return "";
    if (k.nodeName === "B") return `**${text(k).trim()}**`;
    if (k.classList.contains("mono")) return "`" + k.textContent.trim() + "`";
    return text(k);
  }).join("");
  const out = [`# ${c.id}: ${c.title}`];
  const fence = (body, lang = "") => out.push("```" + lang + "\n" + body.replace(/\n+$/, "") + "\n```");
  const walk = (n) => {
    for (const k of n.children) {
      const t = k.nodeName;
      if (skip.has(t)) continue;
      if (t === "H2") out.push("## " + text(k).trim());
      else if (t === "H3") out.push("### " + text(k).trim());
      else if (t === "P" || t === "SUMMARY") { const x = text(k).trim(); if (x) out.push(x); }
      else if (t === "BLOCKQUOTE") out.push("> " + text(k).trim());
      else if (k.classList.contains("cmd")) fence(text(k).trim(), "sh");
      else if (t === "FIGURE") { out.push("**" + text($("figcaption", k)).trim() + "**"); fence($("code", k).textContent); }
      else if (t === "PRE") fence(k.textContent);
      else if (t === "DL") out.push([...k.querySelectorAll("dt")].map((x) => `- **${x.textContent.trim()}**: ${text(x.nextElementSibling).trim()}`).join("\n"));
      else if (t === "OL") out.push([...k.children].map((x, i) => `${i + 1}. ${text(x).trim()}`).join("\n"));
      else if (t === "TABLE") {
        const rows = [...k.rows].map((r) => [...r.cells].map((x) => text(x).trim().replace(/\|/g, "\\|")));
        if (!k.tHead) rows.unshift(rows[0].map(() => " "));
        out.push([rows[0], rows[0].map(() => "---"), ...rows.slice(1)].map((r) => `| ${r.join(" | ")} |`).join("\n"));
      }
      else if (k.classList.contains("ref-list")) out.push([...k.children].map((a) => "- " + a.dataset.u).join("\n"));
      else if (k.classList.contains("diff")) {
        const ls = [...k.querySelectorAll("tr")].map((r) => r.classList.contains("h") ? "@@ " + r.cells[1].textContent : (r.classList.contains("a") ? "+" : r.classList.contains("d") ? "-" : " ") + r.cells[3].textContent);
        out.push("`" + $("summary .mono", k).textContent + "`"); fence(ls.join("\n"), "diff");
      }
      else if (!k.classList.contains("fix-tabs")) walk(k);
    }
  };
  walk(root);
  return out.join("\n\n") + "\n";
}
