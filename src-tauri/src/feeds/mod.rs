//! Public intelligence feeds. Each importer downloads (with HTTP caching, so an
//! unchanged feed is not downloaded or parsed again) and writes into SQLite.
//!
//! Sources
//!   nvd        NIST NVD 2.0: yearly bulk feeds for full loads + API 2.0 lastMod incremental sync
//!   kev        CISA Known Exploited Vulnerabilities
//!   epss       FIRST EPSS exploit-prediction scores (daily)
//!   exploitdb  Exploit-DB (OffSec) exploit archive
//!   metasploit Rapid7 Metasploit module metadata
//!   nuclei     ProjectDiscovery nuclei CVE templates
//!   pocgithub  nomi-sec PoC-in-GitHub index
//!   osv        OSV.dev bulk exports (GitHub Security Advisories, PyPI, npm, Go, crates.io, ...)
//!   mitre      MITRE CWE + CAPEC catalogs
//!   attack     MITRE ATT&CK (enterprise/mobile/ics) + CTID KEV mappings
//!   vulhub     Vulhub docker labs per CVE

pub mod attack;
pub mod epss;
pub mod exploitdb;
pub mod kev;
pub mod metasploit;
pub mod mitre;
pub mod nuclei;
pub mod nvd;
pub mod osv;
pub mod pocgithub;
pub mod vulhub;

use anyhow::{anyhow, Result};
use rusqlite::Connection;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const UA: &str = "CVEDeck/0.3 (open-source vulnerability library)";

/// Stable cache file name for a feed URL.
fn cache_name(url: &str) -> String {
    url.trim_start_matches("https://")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}

fn cache_path(cache: &Path, url: &str) -> PathBuf {
    cache.join(cache_name(url))
}

/// Progress sink: (stage, detail, fraction 0..1 or negative for indeterminate).
pub type Progress<'a> = &'a (dyn Fn(&str, &str, f64) + Send + Sync);

pub struct Ctx<'a> {
    pub rt: &'a tokio::runtime::Runtime,
    pub http: reqwest::Client,
    pub conn: &'a Connection,
    pub cache: PathBuf,
    pub force: bool,
    pub progress: Progress<'a>,
    pub cancel: &'a std::sync::atomic::AtomicBool,
}

impl<'a> Ctx<'a> {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn report(&self, stage: &str, detail: &str, frac: f64) {
        (self.progress)(stage, detail, frac)
    }

    /// Download `url` into the cache. Returns `Some(path)` when there is new
    /// content to import, `None` when the server says it has not changed and
    /// we already imported it (HTTP 304 / same ETag).
    ///
    /// The archive is only kept while it is being imported: `commit_meta`
    /// deletes it once the import succeeded, and the stored validators
    /// (`feeds_meta`) drive the next conditional request. A 224 MB OSV archive
    /// no longer stays on disk forever.
    ///
    /// Interrupted downloads are resumable: the bytes go to `<name>.part` and
    /// the validator of the in-progress response is stored next to it in
    /// `<name>.part.meta`. The next attempt (or the next sync run) sends
    /// `Range` + `If-Range`, so a download restarts where it stopped instead of
    /// from zero. If the file changed meanwhile, `If-Range` fails and the
    /// server returns the full body, which overwrites the partial file.
    pub fn fetch(&self, url: &str, stage: &str, label: &str) -> Result<Option<PathBuf>> {
        let path = cache_path(&self.cache, url);
        let part = path.with_extension("part");
        let part_meta = path.with_extension("part.meta");
        let (etag, lm) = crate::db::feed_meta(self.conn, url);
        // We already imported a version of this URL iff a validator is stored.
        // The archive itself was deleted after import (see commit_meta).
        let known = !etag.is_empty() || !lm.is_empty();
        let url_s = url.to_string();
        let mut last_err = String::new();
        if self.force {
            // Full rebuilds never resume old bytes.
            let _ = std::fs::remove_file(&part);
            let _ = std::fs::remove_file(&part_meta);
        }
        for attempt in 1..=4u64 {
            if self.cancelled() {
                return Err(anyhow!("cancelled"));
            }
            let plen = if self.force {
                0
            } else {
                std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0)
            };
            let (petag, _plm) = if plen > 0 {
                std::fs::read_to_string(&part_meta)
                    .ok()
                    .map(|s| {
                        let mut it = s.lines();
                        (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string())
                    })
                    .unwrap_or_default()
            } else {
                (String::new(), String::new())
            };
            let resuming = plen > 0 && !petag.is_empty();
            let etag_c = etag.clone();
            let lm_c = lm.clone();
            let part_c = part.clone();
            let part_meta_c = part_meta.clone();
            let path_c = path.clone();
            let url_c = url_s.clone();
            let label_c = label.to_string();
            let res: Result<Option<(String, String)>> = self.rt.block_on(async {
                let mut req = self.http.get(&url_c);
                if known && !self.force && !resuming {
                    if !etag_c.is_empty() {
                        req = req.header("If-None-Match", &etag_c);
                    }
                    if !lm_c.is_empty() {
                        req = req.header("If-Modified-Since", &lm_c);
                    }
                }
                if resuming {
                    req = req.header("Range", format!("bytes={plen}-"));
                    req = req.header("If-Range", &petag);
                }
                let mut resp = req.send().await?;
                let status = resp.status();
                if status == reqwest::StatusCode::NOT_MODIFIED {
                    return Ok(None);
                }
                if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
                    let _ = std::fs::remove_file(&part_c);
                    let _ = std::fs::remove_file(&part_meta_c);
                    return Err(anyhow!("HTTP 416 (partial download out of date)"));
                }
                if !status.is_success() {
                    return Err(anyhow!("HTTP {status}"));
                }
                let appending = resuming && status == reqwest::StatusCode::PARTIAL_CONTENT;
                let new_etag = header(&resp, "etag");
                let new_lm = header(&resp, "last-modified");
                let start_off = if appending { plen } else { 0 };
                // Record the validator before streaming, so a crash mid-download
                // leaves enough state to resume with If-Range later.
                let _ = std::fs::write(&part_meta_c, format!("{new_etag}\n{new_lm}\n"));
                let clen = resp.content_length().unwrap_or(0);
                let total = if clen > 0 { (start_off + clen) as f64 } else { 0.0 };
                let mut f = std::io::BufWriter::new(if appending {
                    std::fs::OpenOptions::new().append(true).open(&part_c)?
                } else {
                    std::fs::File::create(&part_c)?
                });
                let mut got = start_off as f64;
                let mut last_tick = std::time::Instant::now();
                while let Some(chunk) = resp.chunk().await? {
                    f.write_all(&chunk)?;
                    got += chunk.len() as f64;
                    if last_tick.elapsed().as_millis() > 250 {
                        last_tick = std::time::Instant::now();
                        let mb = got / 1_048_576.0;
                        let detail = if total > 0.0 {
                            format!("{label_c} — downloading {mb:.1} / {:.1} MB", total / 1_048_576.0)
                        } else {
                            format!("{label_c} — downloading {mb:.1} MB")
                        };
                        (self.progress)(stage, &detail, if total > 0.0 { got / total } else { -1.0 });
                    }
                    if self.cancelled() {
                        return Err(anyhow!("cancelled"));
                    }
                }
                f.flush()?;
                drop(f);
                std::fs::rename(&part_c, &path_c)?;
                let _ = std::fs::remove_file(&part_meta_c);
                Ok(Some((new_etag, new_lm)))
            });
            match res {
                Ok(None) => return Ok(None),
                Ok(Some((e, l))) => {
                    // An unchanged ETag means the same bytes as the version we
                    // already imported: nothing to import and nothing to keep.
                    if !self.force && !e.is_empty() && e == etag {
                        let _ = std::fs::remove_file(&path);
                        return Ok(None);
                    }
                    self.pending_meta(url, &e, &l, &path);
                    return Ok(Some(path));
                }
                Err(e) => {
                    // Keep the partial file (and its validator) for the next
                    // attempt or run; only 416 removed it above.
                    last_err = e.to_string();
                    if last_err == "cancelled" {
                        return Err(e);
                    }
                    if attempt < 4 {
                        (self.progress)(stage, &format!("{label} — retry {attempt} ({last_err})"), -1.0);
                        std::thread::sleep(std::time::Duration::from_secs(4 * attempt));
                    }
                }
            }
        }
        Err(anyhow!("{label}: {last_err}"))
    }

    /// The ETag is only recorded once the import succeeded (see `commit_meta`),
    /// so a crash mid-import makes the next sync import again.
    fn pending_meta(&self, url: &str, etag: &str, lm: &str, path: &Path) {
        PENDING.with(|p| p.borrow_mut().push((url.to_string(), etag.to_string(), lm.to_string(), path.to_path_buf())));
    }

    pub fn commit_meta(&self) {
        PENDING.with(|p| {
            for (u, e, l, path) in p.borrow_mut().drain(..) {
                if crate::db::set_feed_meta(self.conn, &u, &e, &l).is_ok() {
                    // The archive was imported successfully; only the
                    // validators are needed for the next conditional request.
                    let _ = std::fs::remove_file(path);
                }
            }
        });
    }

    pub fn discard_meta(&self) {
        PENDING.with(|p| {
            for (u, _, _, path) in p.borrow_mut().drain(..) {
                // An import that failed or was cancelled leaves bytes that can
                // not be validated next time; drop them so they do not pile up.
                let _ = std::fs::remove_file(path);
                let _ = u;
            }
        });
    }
}

thread_local! {
    static PENDING: std::cell::RefCell<Vec<(String, String, String, PathBuf)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn header(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

pub fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(UA)
        .connect_timeout(std::time::Duration::from_secs(20))
        .timeout(std::time::Duration::from_secs(900))
        .build()?)
}

pub fn gz_reader(path: &Path) -> Result<impl std::io::Read> {
    Ok(flate2::read::GzDecoder::new(std::io::BufReader::with_capacity(
        1 << 20,
        std::fs::File::open(path)?,
    )))
}

/// Run `f` inside one transaction, committing every `every` calls of `tick`.
pub struct Batch<'c> {
    conn: &'c Connection,
    n: usize,
    every: usize,
}

impl<'c> Batch<'c> {
    pub fn begin(conn: &'c Connection, every: usize) -> Result<Self> {
        conn.execute_batch("BEGIN")?;
        Ok(Self { conn, n: 0, every })
    }
    pub fn tick(&mut self) -> Result<()> {
        self.n += 1;
        if self.n % self.every == 0 {
            self.conn.execute_batch("COMMIT; BEGIN")?;
        }
        Ok(())
    }
    pub fn commit(self) -> Result<()> {
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }
}

/// Normalise "2021-12-10T10:15:09.143" / "2021-12-10" to "YYYY-MM-DDTHH:MM:SS".
pub fn norm_date(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 19 {
        s[..19].to_string()
    } else if s.len() >= 10 {
        format!("{}T00:00:00", &s[..10])
    } else {
        s.to_string()
    }
}

/// Extract CVE ids from free text ("CVE-2021-44228;OSVDB-1").
pub fn cve_ids(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let up = s.to_uppercase();
    let b = up.as_bytes();
    let mut i = 0;
    while let Some(p) = up[i..].find("CVE-") {
        let start = i + p;
        let mut j = start + 4;
        let mut digits = 0;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
            digits += 1;
        }
        if digits == 4 && j < b.len() && b[j] == b'-' {
            let mut k = j + 1;
            let mut d2 = 0;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
                d2 += 1;
            }
            if d2 >= 4 {
                let id = up[start..k].to_string();
                if !out.contains(&id) {
                    out.push(id);
                }
            }
            i = k;
        } else {
            i = start + 4;
        }
    }
    out
}

/// "exchange_server" -> "Exchange Server", "node.js" -> "Node.js"
pub fn pretty(s: &str) -> String {
    let s = s.replace(['_', '\\'], " ");
    s.split_whitespace()
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) if w.len() > 3 || !w.chars().all(|c| c.is_ascii_alphabetic()) => {
                    f.to_uppercase().collect::<String>() + c.as_str()
                }
                Some(_) => {
                    // short words like "ios", "php", "vpn" read better uppercased,
                    // except common lowercase words
                    if ["of", "for", "and", "the", "to", "on", "in"].contains(&w) {
                        w.to_string()
                    } else {
                        w.to_uppercase()
                    }
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids() {
        assert_eq!(cve_ids("CVE-2009-3699;OSVDB-58726"), vec!["CVE-2009-3699"]);
        assert_eq!(cve_ids("cve-2021-44228 and CVE-2021-45046."), vec!["CVE-2021-44228", "CVE-2021-45046"]);
        assert!(cve_ids("CVE-21-1").is_empty());
    }
    #[test]
    fn pretty_names() {
        assert_eq!(pretty("exchange_server"), "Exchange Server");
        assert_eq!(pretty("ios"), "IOS");
        assert_eq!(pretty("node.js"), "Node.js");
    }

    #[test]
    fn commit_and_discard_clean_up_archives() {
        let cache = std::env::temp_dir().join(format!("cvedeck-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        std::fs::create_dir_all(&cache).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        crate::db::init(&conn).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let http = http_client().unwrap();
        let progress = |_s: &str, _d: &str, _f: f64| {};
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let ctx = Ctx {
            rt: &rt,
            http,
            conn: &conn,
            cache: cache.clone(),
            force: false,
            progress: &progress,
            cancel: &cancel,
        };

        let url = "https://example.com/feed.json";
        let p = cache_path(&cache, url);
        std::fs::write(&p, b"data").unwrap();
        ctx.pending_meta(url, "etag-1", "lm-1", &p);
        ctx.commit_meta();
        assert!(!p.exists(), "an imported archive must not stay on disk");
        assert_eq!(crate::db::feed_meta(&conn, url), ("etag-1".into(), "lm-1".into()));

        let url2 = "https://example.com/other.json";
        let p2 = cache_path(&cache, url2);
        std::fs::write(&p2, b"data").unwrap();
        ctx.pending_meta(url2, "etag-2", "lm-2", &p2);
        ctx.discard_meta();
        assert!(!p2.exists(), "a failed import archive must not stay on disk");
        assert_eq!(crate::db::feed_meta(&conn, url2), (String::new(), String::new()));

        let _ = std::fs::remove_dir_all(&cache);
    }

    #[test]
    fn cached_validator_is_used_after_archive_is_deleted() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/feed.json");
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for n in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let k = s.read(&mut buf).unwrap();
                    if k == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..k]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&req).to_string();
                let resp = if n == 1 && text.to_lowercase().contains("if-none-match: \"v1\"") {
                    "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nbody"
                };
                let _ = s.write_all(resp.as_bytes());
                seen.push(text);
            }
            seen
        });

        let cache = std::env::temp_dir().join(format!("cvedeck-fetch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        std::fs::create_dir_all(&cache).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        crate::db::init(&conn).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let http = http_client().unwrap();
        let progress = |_s: &str, _d: &str, _f: f64| {};
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let ctx = Ctx {
            rt: &rt,
            http,
            conn: &conn,
            cache: cache.clone(),
            force: false,
            progress: &progress,
            cancel: &cancel,
        };

        let first = ctx.fetch(&url, "Test", "feed").unwrap().expect("new content");
        assert_eq!(std::fs::read(&first).unwrap(), b"body");
        ctx.commit_meta();
        assert!(!first.exists(), "archive must be deleted after commit");
        assert_eq!(crate::db::feed_meta(&conn, &url).0, "\"v1\"");

        let second = ctx.fetch(&url, "Test", "feed").unwrap();
        assert!(second.is_none(), "an unchanged feed must be skipped via 304");
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen[1].to_lowercase().contains("if-none-match: \"v1\""),
            "the second request must send the stored ETag even though the archive is gone: {}",
            seen[1]
        );

        let _ = std::fs::remove_dir_all(&cache);
    }
}
