<div align="center">

<img src="assets/icon-256.png" width="120" alt="CVEDeck" />

# CVEDeck

**Every public vulnerability, every exploit, every patch, in one offline desktop library built for CTF players and pentesters.**

![platform](https://img.shields.io/badge/platform-Linux-0b0d10?style=flat-square)
![tauri](https://img.shields.io/badge/built%20with-Tauri%202%20%2B%20Rust-1db954?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-1ed6c0?style=flat-square)

</div>

---

<p align="center"><img src="assets/screenshots/home.png" alt="CVEDeck home" width="100%"></p>

CVEDeck downloads the world's public vulnerability intelligence into a local SQLite database (~1.5 GB, 420 000+ vulnerabilities since 1999), cross-links it, and presents it like a music app. Shelves of new and trending bugs scroll on the home page. Each category has its own page. Each vulnerability has a full page covering what it is, how it is exploited, how it is patched, the tools to test it and a lab to practise on. A built-in Claude assistant answers questions by querying that library.

> **For education, CTFs and authorized testing only.**

<table>
<tr><td><img src="assets/screenshots/vuln.png" alt="Vulnerability page"></td><td><img src="assets/screenshots/product.png" alt="Product versions"></td></tr>
<tr><td align="center"><sub>Every vulnerability: exploits, patch, tools, ATT&CK, timeline</sub></td><td align="center"><sub>Pick a product and a version: everything that hits it</sub></td></tr>
<tr><td><img src="assets/screenshots/browse.png" alt="Categories"></td><td><img src="assets/screenshots/ask.png" alt="Ask CVEDeck"></td></tr>
<tr><td align="center"><sub>129 categories: CTF domains, bug classes, languages</sub></td><td align="center"><sub>Ask CVEDeck: Claude answers from your local library</sub></td></tr>
<tr><td><img src="assets/screenshots/learn.png" alt="Learn"></td><td><img src="assets/screenshots/tool.png" alt="Tool guide"></td></tr>
<tr><td align="center"><sub>Learn: 29 platforms, how to use them</sub></td><td align="center"><sub>58 tool guides: install, commands, automation</sub></td></tr>
</table>

## What is inside

| | |
|---|---|
| **Vulnerabilities** | Full NIST NVD history (CVSS, CWE, CPE version ranges, references), OSV / GitHub Advisory Database (17 ecosystems: PyPI, npm, Go, crates.io, Maven, Packagist, RubyGems, NuGet…) |
| **Latest** | A dedicated **Latest** page (sidebar → Latest): newest CVEs by publish date, with last 24 h / 7 / 30 / 90 days / year windows, severity, KEV and exploit filters and infinite scroll. Terminal: `cvedeck --latest 20` |
| **Exploited in the wild** | CISA KEV (dates, required action, ransomware use), FIRST EPSS exploit probability + 30-day history |
| **Exploits** | Exploit-DB (source viewer with syntax highlighting, screenshots), Metasploit modules (exact `msfconsole` commands), nuclei templates (scan commands), GitHub PoCs (nomi-sec index + live search) |
| **Practice** | Vulhub docker-compose labs per CVE (`docker compose up -d` + write-up reader), labs per category from TryHackMe, Hack The Box, PortSwigger, Root-Me, pwn.college… |
| **Explanation** | MITRE CWE (root cause, consequences, detection, mitigations, code examples), CAPEC attack patterns, MITRE ATT&CK techniques (Enterprise/Mobile/ICS, CTID KEV mappings, detection and mitigations), 50+ bug-class primers |
| **Patch** | Fixed versions per package, vendor advisories and patch commits, CNA solutions and workarounds (cve.org), upgrade commands |
| **Products & versions** | Pick a product (PHP, Python, MySQL, PostgreSQL, OpenSSL, Apache, nginx, Linux kernel, Windows…) and a version: every vulnerability affecting it, computed from NVD CPE ranges |
| **AI write-ups** | Optional (Anthropic, OpenAI or Gemini key): a full write-up per vulnerability, generated automatically after each sync for new KEV and fresh critical/exploited CVEs. It only uses the data CVEDeck has collected and is labelled as AI-generated |
| **Optional keys** | VirusTotal Intelligence (files tagged with a CVE), CVE Details API, GitHub token (higher live-search limits) |

**129 categories.** They cover CTF domains (pwn, web, crypto, reverse, forensics, stego, OSINT, misc, blockchain, malware, firmware, hardware/IoT, radio/SDR, side channels, automotive, game hacking, space, mobile, telecom, cloud, containers, Active Directory, Linux/Windows/macOS privesc, ICS/SCADA, AI/ML, DevSecOps…). They also cover 45 bug classes (RCE, SQLi, NoSQLi, XSS, SSRF, SSTI, deserialization, JWT/OAuth, request smuggling, cache poisoning, UAF, type confusion, format string…) and 43 languages.

**Learn.** Guides for each training platform: how to connect, how a box is approached, and tips. Guides for each tool: install, essential commands, and how to chain or automate it.

## Install

**Prebuilt installers** for each version (Windows `.exe`/`.msi`, Debian/Ubuntu/Kali `.deb`, Fedora `.rpm`, any distro `.AppImage`) are on the [Releases](https://github.com/HACKER2025998/cvedeck/releases) page.

**From source**

| System | Command |
|---|---|
| Arch, Manjaro, EndeavourOS | `./install.sh` |
| Ubuntu, Debian, Kali, Mint, Pop!_OS | `./install.sh` |
| Fedora | `./install.sh` |
| Windows 10 / 11 | `powershell -ExecutionPolicy Bypass -File install.ps1` |

```bash
git clone https://github.com/HACKER2025998/cvedeck && cd cvedeck
./install.sh            # installs missing packages + Rust if needed, builds, adds the menu entry
./install.sh --yes      # same, without questions
./install.sh --uninstall
```

On Windows, `install.ps1` installs Rust and the Visual Studio C++ Build Tools with winget if they are missing. It then builds the app and adds a Start menu entry. Use `install.ps1 -Release` to install the latest prebuilt release instead.

On first launch CVEDeck downloads everything: roughly 1 GB of feeds and 20–40 minutes, depending on your connection. Later syncs are incremental (HTTP caching, seconds to minutes); the app checks at launch and syncs automatically when the data is older than 12 hours by default.

```bash
cvedeck --sync          # headless sync (cron/systemd friendly)
cvedeck --sync --full   # re-import the full NVD history
cvedeck --sync --no-osv # skip the large OSV package archives (fast sync)
cvedeck --reindex       # rebuild categories, titles and search index
cvedeck --latest 20     # the newest CVEs by publish date
cvedeck --versions php php 8.1.2   # vulnerabilities affecting one version, in the terminal
```

## Update strategy

### When a sync runs

- **Automatic (launch check):** a few seconds after the app starts, it compares the newer of `last_sync` / `last_sync_start` with `auto_sync_hours` (default **12 hours**; Settings → Sync offers 0 = manual only, 3, 6, 12, 24, 72 or 168 hours). If the data is stale, a normal background sync is started. There is no periodic timer while the app is running.
- **Interrupted runs count:** `last_sync_start` is recorded before any work begins, so a cancelled or crashed sync does not trigger another full attempt on every launch.
- **Manual:** the Sync button (bottom bar / top bar / Settings) runs a normal sync; **Full rebuild** (or `cvedeck --sync --full`) forces everything to be re-downloaded.
- **Headless:** `cvedeck --sync` is meant for cron/systemd; `--full` forces a full rebuild and `--reindex` rebuilds derived indexes only.

### Incremental by default

- **NVD incremental sync uses the NVD API 2.0:** regular syncs query `https://services.nvd.nist.gov/rest/json/cves/2.0` by `lastModStartDate` / `lastModEndDate` (windows of up to 120 days, paginated 2000 at a time) so newly published or updated CVEs are picked up without waiting for the static feed files. The last successful watermark is stored in the `nvd_api_last` setting (on first run after upgrading it starts from the newest NVD `modified` timestamp already in the database). Rate limits: 5 requests / 30 s without a key, 50 / 30 s with a free NVD API key (Settings → NVD API key, optional).
- **Full corpus load still uses bulk feeds:** first run, `nvd_full_done` reset, or `--full` / **Full rebuild** stream the official yearly `nvdcve-2.0-YYYY.json.gz` + `modified` feeds (tracked by `nvd_full_done`), which is much cheaper for ~400k CVEs. A normal sync automatically switches to full if the NVD corpus is missing or has fewer than 1000 rows.
- **HTTP caching per feed:** each feed source is cached by URL in the app data directory. Requests send `If-None-Match` / `If-Modified-Since`; an HTTP 304 (or unchanged ETag) skips the download and parse entirely. Failed downloads retry up to 4 times with backoff, downloads go to a `.part` file and are renamed atomically, and stale `.part` files (older than 7 days) are cleaned on the next start.
- **Resumable downloads:** an interrupted download keeps its `.part` file and the response validator in `.part.meta`; the next retry or sync sends `Range` + `If-Range`, so a large OSV archive (npm is ~220 MB) resumes where it stopped instead of restarting from zero. If the file changed meanwhile, the server returns the full body and the partial file is overwritten.
- **Sources are independent:** NVD (API 2.0 incremental + yearly feeds for full loads), OSV (one archive per ecosystem, only changed package rows are upserted and removed rows deleted), EPSS (daily), CISA KEV, Exploit-DB, Metasploit, Nuclei, PoC-in-GitHub, MITRE CWE/CAPEC, ATT&CK and Vulhub each update on their own schedule/cache state.
- **Indexing is incremental:** database triggers mark upserted rows in `vuln_dirty` / `vuln_signal` / `vuln_counts`; the finalize step re-classifies, re-counts and updates full-text search only for those rows. If nothing is dirty and the CPE signature is unchanged, the indexing step is skipped as "up to date". A full index rebuild happens only with `cvedeck --reindex` (or when forced / the CPE signature changes).
- **AI write-ups** (optional, requires an API key): after a sync, new KEV entries and fresh critical/exploited CVEs are queued for automatic write-ups.

### Partial failures

- A failing source does not roll back or block the others: the error is recorded in the sync warnings, `last_sync` still advances, and the library shows the latest data from the sources that succeeded.
- A sync that finished with warnings is reported as "Sync finished with warnings" with the error details; the warning icon's tooltip also lists them. Only a sync with no errors shows "Library up to date".
- The warning state is kept in memory only, so it resets when the app is restarted.

### Application updates

- CVEDeck has no built-in auto-updater; update the application binary manually (download a release or rebuild from source as described under Install). Data sync is independent of app updates.

## Ask CVEDeck (Claude)

Press `Ctrl+J`, or click **Ask** / **Ask about it** on a vulnerability. Paste an Anthropic API key in Settings → AI (the default model is `claude-opus-5-5`). The assistant answers by searching the library and reading full entries and per-version product data. It cites the CVE ids it used, and those ids are clickable. With a key set, CVEDeck also writes a reference write-up automatically after each sync for new KEV entries and fresh critical or exploited CVEs.

## Keyboard

`/` or `Ctrl+K` search · `Ctrl+J` assistant · `Alt+←/→` back/forward · `Enter` on a CVE id opens it.

## Privacy

Everything is stored locally in `~/.local/share/io.github.hacker2025998.cvedeck/`. Only public feeds are downloaded. API keys are kept in the OS credential store (macOS Keychain, Windows Credential Manager, or `secret-tool` on Linux when available) and sent only to their own service; where no credential store is available they fall back to the local database. The app follows the desktop theme in `~/.config/themes/current.json`.

## Data sources and licences

NIST NVD (public domain) · CISA KEV (public domain) · FIRST EPSS · Exploit-DB (GPLv2) · Rapid7 Metasploit (BSD) · ProjectDiscovery nuclei-templates (MIT) · nomi-sec PoC-in-GitHub · OSV.dev / GitHub Advisory Database (CC-BY 4.0) · MITRE CWE, CAPEC, ATT&CK (© MITRE, used under their terms of use) · CTID Mappings Explorer (Apache-2.0) · Vulhub (MIT) · cve.org CVE Services. Icons: Lucide (ISC), Simple Icons (CC0). Fonts: Inter, JetBrains Mono (OFL).

MIT licensed.
