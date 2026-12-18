//! NIST NVD 2.0 data.
//!
//! Full corpus / first run / `--full`: stream-parse the official yearly +
//! modified JSON feeds (nvdcve-2.0-YYYY.json.gz), visiting the
//! `vulnerabilities` array one element at a time so even the largest year
//! never sits in memory as a whole.
//!
//! Regular incremental syncs: query the NVD API 2.0
//! (`services.nvd.nist.gov/rest/json/cves/2.0`) by `lastModStartDate` /
//! `lastModEndDate` windows (max 120 days per window) so freshly published or
//! updated CVEs are picked up without waiting for the static feed files.

use super::{norm_date, Batch, Ctx};
use crate::db::{self, VulnIn};
use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, TimeZone, Utc};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::fmt;

const BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0";
const API_BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const API_PAGE: i64 = 2000;
const API_WINDOW_DAYS: i64 = 119;

#[derive(Deserialize)]
struct Item {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiResponse {
    #[serde(default)]
    total_results: i64,
    #[serde(default)]
    vulnerabilities: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    last_modified: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<LangVal>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    weaknesses: Vec<Weakness>,
    #[serde(default)]
    configurations: Vec<Config>,
    #[serde(default)]
    references: Vec<Reference>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    cisa_vulnerability_name: Option<String>,
}

#[derive(Deserialize)]
struct LangVal {
    lang: String,
    value: String,
}

#[derive(Deserialize, Default)]
struct Metrics {
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(default, rename = "type")]
    kind: String,
    cvss_data: CvssData,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    #[serde(default)]
    version: String,
    #[serde(default)]
    vector_string: String,
    #[serde(default)]
    base_score: Option<f64>,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
struct Weakness {
    #[serde(default)]
    description: Vec<LangVal>,
}

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    #[serde(default)]
    vulnerable: bool,
    criteria: String,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

#[derive(Deserialize)]
struct Reference {
    url: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    #[serde(default)]
    affected_data: Vec<AffectedData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedData {
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    package_name: String,
    #[serde(default)]
    versions: Vec<Value>,
}

fn pick_cvss(m: &Metrics) -> (Option<f64>, String, String, String) {
    // Prefer the NVD "Primary" score, CVSS 3.1 first (what most tooling shows).
    for list in [&m.v31, &m.v40, &m.v30, &m.v2] {
        let best = list
            .iter()
            .find(|x| x.kind == "Primary")
            .or_else(|| list.first());
        if let Some(x) = best {
            let sev = x
                .cvss_data
                .base_severity
                .clone()
                .or_else(|| x.base_severity.clone())
                .unwrap_or_default()
                .to_uppercase();
            let ver = if x.cvss_data.version.is_empty() { "2.0".into() } else { x.cvss_data.version.clone() };
            return (x.cvss_data.base_score, x.cvss_data.vector_string.clone(), ver, sev);
        }
    }
    (None, String::new(), String::new(), String::new())
}

fn convert(c: Cve) -> Option<VulnIn> {
    if c.vuln_status.eq_ignore_ascii_case("Rejected") {
        return None;
    }
    let description = c
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .or_else(|| c.descriptions.first())
        .map(|d| d.value.trim().to_string())
        .unwrap_or_default();
    if description.starts_with("** REJECT **") {
        return None;
    }
    let (cvss, vector, version, mut severity) = pick_cvss(&c.metrics);
    if severity.is_empty() {
        if let Some(s) = cvss {
            severity = sev_from_score(s).into();
        }
    }
    let mut cwes: Vec<String> = Vec::new();
    for w in &c.weaknesses {
        for d in &w.description {
            if !cwes.contains(&d.value) {
                cwes.push(d.value.clone());
            }
        }
    }
    let mut cpes: Vec<String> = Vec::new();
    let mut cpe_ranges: Vec<Value> = Vec::new();
    for cfg in &c.configurations {
        for n in &cfg.nodes {
            for m in &n.cpe_match {
                if m.vulnerable && !cpes.contains(&m.criteria) && cpes.len() < 60 {
                    cpes.push(m.criteria.clone());
                    if cpe_ranges.len() < 40 {
                        cpe_ranges.push(json!({
                            "cpe": m.criteria,
                            "from": m.version_start_including.clone().or(m.version_start_excluding.clone()).unwrap_or_default(),
                            "from_excl": m.version_start_excluding.is_some(),
                            "to": m.version_end_excluding.clone().or(m.version_end_including.clone()).unwrap_or_default(),
                            "to_incl": m.version_end_including.is_some(),
                        }));
                    }
                }
            }
        }
    }
    let refs: Vec<Value> = c
        .references
        .iter()
        .take(120)
        .map(|r| json!({ "url": r.url, "tags": r.tags, "source": r.source }))
        .collect();

    // Vendor / product: the CNA's own naming is the nicest; fall back to CPE.
    let mut vendor = String::new();
    let mut product = String::new();
    let mut affected: Vec<Value> = Vec::new();
    for a in &c.affected {
        for d in &a.affected_data {
            if vendor.is_empty() && !d.vendor.is_empty() && !d.vendor.eq_ignore_ascii_case("n/a") {
                vendor = d.vendor.clone();
            }
            if product.is_empty() && !d.product.is_empty() && !d.product.eq_ignore_ascii_case("n/a") {
                product = d.product.clone();
            }
            if affected.len() < 25 {
                affected.push(json!({
                    "vendor": d.vendor, "product": d.product, "package": d.package_name,
                    "versions": d.versions.iter().take(12).collect::<Vec<_>>(),
                }));
            }
        }
    }
    if let Some(first) = cpes.first() {
        let parts: Vec<&str> = first.split(':').collect();
        if parts.len() > 4 {
            if vendor.is_empty() {
                vendor = super::pretty(parts[3]);
            }
            if product.is_empty() {
                product = super::pretty(parts[4]);
            }
        }
    }
    if affected.is_empty() {
        affected = cpe_ranges;
    }
    Some(VulnIn {
        id: c.id,
        description,
        published: norm_date(&c.published),
        modified: norm_date(&c.last_modified),
        status: c.vuln_status,
        cvss,
        cvss_vector: vector,
        cvss_version: version,
        severity,
        vendor,
        product,
        cwes,
        cpes,
        refs,
        affected,
        aliases: vec![],
        kev_name: c.cisa_vulnerability_name.unwrap_or_default(),
        alt_title: String::new(),
        source: "nvd".into(),
    })
}

pub fn sev_from_score(s: f64) -> &'static str {
    if s >= 9.0 {
        "CRITICAL"
    } else if s >= 7.0 {
        "HIGH"
    } else if s >= 4.0 {
        "MEDIUM"
    } else if s > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
}

/// Vulnerable CPE matches with their version bounds, for per-version lookups.
fn cpe_rows(c: &Cve) -> Vec<(String, String, String, String, String, bool, String, bool)> {
    let mut out = Vec::new();
    for cfg in &c.configurations {
        for n in &cfg.nodes {
            for m in &n.cpe_match {
                if !m.vulnerable || out.len() >= 300 {
                    continue;
                }
                let p: Vec<&str> = m.criteria.split(':').collect();
                if p.len() < 6 {
                    continue;
                }
                let (start, start_incl) = match (&m.version_start_including, &m.version_start_excluding) {
                    (Some(v), _) => (v.clone(), true),
                    (None, Some(v)) => (v.clone(), false),
                    _ => (String::new(), true),
                };
                let (end, end_incl) = match (&m.version_end_including, &m.version_end_excluding) {
                    (Some(v), _) => (v.clone(), true),
                    (None, Some(v)) => (v.clone(), false),
                    _ => (String::new(), false),
                };
                out.push((p[2].to_string(), p[3].to_string(), p[4].to_string(), p[5].to_string(), start, start_incl, end, end_incl));
            }
        }
    }
    out
}

/// Visits `{ ..., "vulnerabilities": [ item, item, ... ], ... }` and hands each
/// item to `f` as soon as it is parsed.
struct Feed<'f, F: FnMut(Item)>(&'f mut F);

impl<'de, 'f, F: FnMut(Item)> DeserializeSeed<'de> for Feed<'f, F> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, 'f, F: FnMut(Item)> Visitor<'de> for Feed<'f, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an NVD 2.0 feed object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "vulnerabilities" {
                map.next_value_seed(Items(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Items<'f, F: FnMut(Item)>(&'f mut F);

impl<'de, 'f, F: FnMut(Item)> DeserializeSeed<'de> for Items<'f, F> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, 'f, F: FnMut(Item)> Visitor<'de> for Items<'f, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of CVE items")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(item) = seq.next_element::<Item>()? {
            (self.0)(item);
        }
        Ok(())
    }
}

/// Upsert one parsed CVE (or remove it when NVD now marks it Rejected).
/// Returns `Ok(true)` when imported, `Ok(false)` when removed.
fn store_item(conn: &rusqlite::Connection, it: Item) -> Result<bool> {
    let id = it.cve.id.clone();
    let rows = cpe_rows(&it.cve);
    match convert(it.cve) {
        Some(v) => {
            db::upsert_vuln(conn, &v)?;
            db::replace_cpe_rows(conn, &v.id, &rows)?;
            if !v.kev_name.is_empty() {
                let _ = conn.execute(
                    "UPDATE vulns SET kev_name = ?2 WHERE id = ?1 AND kev_name = ''",
                    rusqlite::params![v.id, v.kev_name],
                );
            }
            Ok(true)
        }
        None => {
            let _ = conn.execute("DELETE FROM vulns WHERE id = ?1", [&id]);
            Ok(false)
        }
    }
}

/// Import one feed file. Returns (imported, rejected-removed).
fn import_file(ctx: &Ctx, path: &std::path::Path, label: &str) -> Result<(usize, usize)> {
    let reader = std::io::BufReader::with_capacity(1 << 20, super::gz_reader(path)?);
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut batch = Batch::begin(ctx.conn, 2000)?;
    let mut n = 0usize;
    let mut removed = 0usize;
    let mut err: Option<anyhow::Error> = None;
    let mut on_item = |it: Item| {
        if err.is_some() {
            return;
        }
        match store_item(ctx.conn, it) {
            Ok(true) => n += 1,
            Ok(false) => removed += 1,
            Err(e) => {
                err = Some(e);
                return;
            }
        }
        let _ = batch.tick();
        if n % 5000 == 0 && n > 0 {
            ctx.report("NVD", &format!("{label} — {n} CVEs parsed"), -1.0);
        }
    };
    Feed(&mut on_item).deserialize(&mut de)?;
    if let Some(e) = err {
        return Err(e);
    }
    batch.commit()?;
    Ok((n, removed))
}

/// Import the full corpus (first run / rebuild) from the official yearly feeds.
fn sync_feeds(ctx: &Ctx) -> Result<usize> {
    let this_year = Utc::now().format("%Y").to_string().parse::<i32>().unwrap_or(2026);
    let mut feeds: Vec<String> = (2002..=this_year).map(|y| y.to_string()).collect();
    feeds.push("modified".into());
    let total = feeds.len() as f64;
    let mut count = 0;
    for (i, f) in feeds.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        let url = format!("{BASE}/nvdcve-2.0-{f}.json.gz");
        let label = format!("NVD {f}");
        ctx.report("NVD", &format!("{label} ({}/{})", i + 1, feeds.len()), i as f64 / total);
        match ctx.fetch(&url, "NVD", &label)? {
            Some(path) => {
                let (n, _) = import_file(ctx, &path, &label)?;
                count += n;
                ctx.commit_meta();
            }
            None => ctx.report("NVD", &format!("{label} — up to date"), (i + 1) as f64 / total),
        }
    }
    Ok(count)
}

fn parse_utc(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    let head: String = s.chars().take(19).collect();
    if let Ok(n) = NaiveDateTime::parse_from_str(&head, "%Y-%m-%dT%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&n));
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(&s.chars().take(10).collect::<String>(), "%Y-%m-%d") {
        return Some(Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0)?));
    }
    None
}

fn api_date(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S.000+00:00").to_string()
}

fn sleep_cancel(ctx: &Ctx, dur: std::time::Duration) -> Result<()> {
    let mut left = dur;
    while !left.is_zero() {
        if ctx.cancelled() {
            return Err(anyhow::anyhow!("cancelled"));
        }
        let chunk = left.min(std::time::Duration::from_millis(200));
        std::thread::sleep(chunk);
        left -= chunk;
    }
    Ok(())
}

/// One NVD API 2.0 page request with client-side rate limiting and retries.
/// Without an API key NVD allows 5 requests per rolling 30 seconds (6.2 s
/// spacing here); with a key 50 per 30 seconds (0.65 s spacing).
fn api_request(
    ctx: &Ctx,
    start_s: &str,
    end_s: &str,
    start_index: i64,
    key: &str,
    last_req: &mut Option<std::time::Instant>,
    min_interval: std::time::Duration,
) -> Result<ApiResponse> {
    let mut last_err = String::new();
    for attempt in 1..=5u64 {
        if ctx.cancelled() {
            return Err(anyhow::anyhow!("cancelled"));
        }
        if let Some(t) = *last_req {
            let elapsed = t.elapsed();
            if elapsed < min_interval {
                sleep_cancel(ctx, min_interval - elapsed)?;
            }
        }
        *last_req = Some(std::time::Instant::now());
        let start_idx = start_index.to_string();
        let page = API_PAGE.to_string();
        let params = [
            ("lastModStartDate", start_s),
            ("lastModEndDate", end_s),
            ("startIndex", start_idx.as_str()),
            ("resultsPerPage", page.as_str()),
        ];
        let res: Result<ApiResponse> = ctx.rt.block_on(async {
            let mut req = ctx.http.get(API_BASE).query(&params);
            if !key.is_empty() {
                req = req.header("apiKey", key);
            }
            let resp = req.send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                let snippet: String = body.chars().take(200).collect();
                return Err(anyhow::anyhow!("HTTP {status}: {snippet}"));
            }
            resp.json::<ApiResponse>().await.map_err(|e| anyhow::anyhow!(e))
        });
        match res {
            Ok(r) => return Ok(r),
            Err(e) => {
                last_err = e.to_string();
                if attempt < 5 {
                    let short: String = last_err.chars().take(80).collect();
                    ctx.report("NVD", &format!("API retry {attempt}: {short}"), -1.0);
                    sleep_cancel(ctx, std::time::Duration::from_secs(6 * attempt))?;
                }
            }
        }
    }
    Err(anyhow::anyhow!("NVD API: {last_err}"))
}

/// Split `start..now` into non-overlapping windows of at most
/// `API_WINDOW_DAYS` (the API rejects longer `lastMod` ranges).
fn api_windows(start: DateTime<Utc>, now: DateTime<Utc>) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let mut out = Vec::new();
    let mut cur = start;
    while cur < now {
        let end = std::cmp::min(cur + ChronoDuration::days(API_WINDOW_DAYS), now);
        out.push((cur, end));
        cur = end;
    }
    out
}

/// Incremental sync through the NVD API 2.0: fetch CVEs modified since the
/// last successful API run (or since the newest NVD row we already have),
/// in windows of at most 119 days, following `startIndex` pagination.
fn sync_api(ctx: &Ctx) -> Result<usize> {
    let key = crate::secrets::get(ctx.conn, "nvd_api_key");
    let min_interval = if key.is_empty() {
        std::time::Duration::from_millis(6200)
    } else {
        std::time::Duration::from_millis(650)
    };
    let now = Utc::now();
    let mut start = parse_utc(&db::get_setting(ctx.conn, "nvd_api_last"));
    if start.is_none() {
        let max_mod: Option<String> = ctx
            .conn
            .query_row("SELECT MAX(modified) FROM vulns WHERE source = 'nvd'", [], |r| r.get(0))
            .ok();
        start = max_mod.as_deref().and_then(parse_utc);
    }
    let mut cur = match start {
        Some(t) => t - ChronoDuration::minutes(10),
        None => now - ChronoDuration::days(8),
    };
    if cur >= now {
        cur = now - ChronoDuration::minutes(10);
    }
    let mut last_req: Option<std::time::Instant> = None;
    let mut total = 0usize;
    for (cur, end) in api_windows(cur, now) {
        if ctx.cancelled() {
            return Err(anyhow::anyhow!("cancelled"));
        }
        let start_s = api_date(cur);
        let end_s = api_date(end);
        let mut start_index: i64 = 0;
        loop {
            let resp = api_request(ctx, &start_s, &end_s, start_index, &key, &mut last_req, min_interval)?;
            let total_results = resp.total_results;
            let got = resp.vulnerabilities.len();
            if got == 0 {
                break;
            }
            ctx.report(
                "NVD",
                &format!(
                    "API — {}..{} · {}/{}",
                    &start_s[..10],
                    &end_s[..10],
                    (start_index + got as i64).min(total_results),
                    total_results
                ),
                -1.0,
            );
            let mut batch = Batch::begin(ctx.conn, 2000)?;
            let mut failed: Option<anyhow::Error> = None;
            for it in resp.vulnerabilities {
                match store_item(ctx.conn, it) {
                    Ok(true) => total += 1,
                    Ok(false) => {}
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
                if let Err(e) = batch.tick() {
                    failed = Some(e);
                    break;
                }
            }
            if let Some(e) = failed {
                drop(batch);
                let _ = ctx.conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
            batch.commit()?;
            start_index += got as i64;
            if start_index >= total_results {
                break;
            }
        }
    }
    let _ = db::set_setting(ctx.conn, "nvd_api_last", &now.to_rfc3339());
    let detail = if total == 0 {
        "API — up to date".to_string()
    } else {
        format!("API — {total} CVE records updated")
    };
    ctx.report("NVD", &detail, 1.0);
    Ok(total)
}

/// Incremental syncs use the NVD API 2.0; first run / full rebuild use the
/// official yearly bulk feeds (much cheaper for ~400k CVEs).
pub fn sync(ctx: &Ctx, full: bool) -> Result<usize> {
    if full {
        sync_feeds(ctx)
    } else {
        sync_api(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_utc_accepts_api_and_db_formats() {
        let t = parse_utc("2026-12-10T14:18:25.143+00:00").unwrap();
        assert_eq!(t.format("%Y-%m-%dT%H:%M:%S").to_string(), "2026-12-10T14:18:25");
        let t2 = parse_utc("2026-12-10T14:18:25").unwrap();
        assert_eq!(
            t.format("%Y-%m-%dT%H:%M:%S").to_string(),
            t2.format("%Y-%m-%dT%H:%M:%S").to_string()
        );
        let t3 = parse_utc("2026-12-10").unwrap();
        assert_eq!(t3.format("%Y-%m-%d").to_string(), "2026-12-10");
        assert!(parse_utc("").is_none());
        assert!(parse_utc("not a date").is_none());
    }

    #[test]
    fn api_windows_cover_the_requested_range_without_overflow() {
        let now = Utc::now();
        let start = now - ChronoDuration::days(300);
        let windows = api_windows(start, now);
        assert_eq!(windows.len(), 3);
        assert_eq!(windows.first().unwrap().0, start);
        assert_eq!(windows.last().unwrap().1, now);
        for (a, b) in &windows {
            assert!(*b - *a <= ChronoDuration::days(API_WINDOW_DAYS));
            assert!(b > a);
        }
        let covered: i64 = windows.iter().map(|(a, b)| (*b - *a).num_days()).sum();
        assert_eq!(covered, 300);
    }

    #[test]
    fn api_dates_are_utc_with_offset() {
        let t = parse_utc("2026-12-10T14:18:25Z").unwrap();
        let s = api_date(t);
        assert_eq!(s, "2026-12-10T14:18:25.000+00:00");
    }
}
