//! Sync orchestration: runs every importer, then derives counters, titles,
//! "heat" ranking, categories and the full-text index.
//!
//! A sync runs on its own thread with its own SQLite connection (WAL), so the
//! UI keeps reading while 300k CVEs are being written.

use crate::db;
use crate::feeds::{self, Ctx};
use crate::taxonomy;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

#[derive(Serialize, Clone, Default, Debug)]
pub struct Status {
    pub running: bool,
    pub stage: String,
    pub detail: String,
    pub frac: f64,
    pub step: usize,
    pub steps: usize,
    pub started: String,
    pub finished: String,
    pub log: Vec<String>,
    pub errors: Vec<String>,
    pub full: bool,
}

pub type Shared = Arc<Mutex<Status>>;

pub struct Options {
    pub full: bool,           // download the whole NVD history
    pub force: bool,          // ignore HTTP caches
    pub osv: Vec<String>,     // OSV ecosystems to import
}

pub fn options_from_settings(conn: &Connection, force_full: bool) -> Options {
    let empty: i64 = conn
        .query_row("SELECT COUNT(*) FROM vulns WHERE source = 'nvd'", [], |r| r.get(0))
        .unwrap_or(0);
    let full_done = db::get_setting(conn, "nvd_full_done") == "1";
    let osv_setting = db::get_setting(conn, "osv_ecosystems");
    let osv: Vec<String> = if osv_setting.is_empty() {
        feeds::osv::ECOSYSTEMS.iter().map(|s| s.to_string()).collect()
    } else if osv_setting == "-" {
        vec![]
    } else {
        osv_setting.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };
    Options {
        full: force_full || empty < 1000 || !full_done,
        force: force_full,
        osv,
    }
}

/// Run a complete sync. `emit` is called on every progress change.
pub fn run(
    db_path: &std::path::Path,
    cache: &std::path::Path,
    opts: Options,
    status: &Shared,
    cancel: &AtomicBool,
    emit: &(dyn Fn(&Status) + Send + Sync),
) -> Result<()> {
    std::fs::create_dir_all(cache)?;
    let conn = db::open(db_path)?;
    if opts.force {
        db::clear_feed_meta(&conn)?;
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let steps = 13;
    {
        let mut s = status.lock().unwrap();
        *s = Status {
            running: true,
            steps,
            started: db::now(),
            full: opts.full,
            ..Default::default()
        };
    }
    let step = std::sync::atomic::AtomicUsize::new(0);
    let progress = |stage: &str, detail: &str, frac: f64| {
        let snap = {
            let mut s = status.lock().unwrap();
            if s.stage != stage {
                s.step = step.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                s.step = s.step.min(steps);
            }
            s.stage = stage.to_string();
            s.detail = detail.to_string();
            s.frac = frac;
            s.clone()
        };
        emit(&snap);
    };
    let ctx = Ctx {
        rt: &rt,
        http: feeds::http_client()?,
        conn: &conn,
        cache: cache.to_path_buf(),
        force: opts.force,
        progress: &progress,
        cancel,
    };
    let log = |line: String| {
        let snap = {
            let mut s = status.lock().unwrap();
            s.log.push(line);
            s.clone()
        };
        emit(&snap);
    };
    let fail = |what: &str, e: anyhow::Error| {
        let snap = {
            let mut s = status.lock().unwrap();
            s.errors.push(format!("{what}: {e}"));
            s.clone()
        };
        emit(&snap);
    };

    // 1. Explanation catalogs first: titles and categories use them.
    match feeds::mitre::sync(&ctx) {
        Ok((a, b)) if a + b > 0 => log(format!("MITRE: {a} CWE weaknesses, {b} CAPEC attack patterns")),
        Ok(_) => log("MITRE catalogs: up to date".into()),
        Err(e) => fail("MITRE CWE/CAPEC", e),
    }
    // 2. The CVE corpus.
    match feeds::nvd::sync(&ctx, opts.full) {
        Ok(n) => {
            log(format!("NVD: {n} CVE records imported{}", if opts.full { " (full history)" } else { "" }));
            if opts.full && !ctx.cancelled() {
                let _ = db::set_setting(&conn, "nvd_full_done", "1");
            }
        }
        Err(e) => fail("NVD", e),
    }
    // 3..8 Exploitation intelligence.
    type Step<'a> = (&'a str, Box<dyn Fn(&Ctx) -> Result<usize> + 'a>);
    let steps_list: Vec<Step> = vec![
        ("CISA KEV", Box::new(feeds::kev::sync)),
        ("EPSS", Box::new(feeds::epss::sync)),
        ("Exploit-DB", Box::new(feeds::exploitdb::sync)),
        ("Metasploit", Box::new(feeds::metasploit::sync)),
        ("Nuclei", Box::new(feeds::nuclei::sync)),
        ("GitHub PoCs", Box::new(feeds::pocgithub::sync)),
        ("Vulhub labs", Box::new(feeds::vulhub::sync)),
        ("MITRE ATT&CK", Box::new(feeds::attack::sync)),
    ];
    for (name, f) in steps_list {
        if ctx.cancelled() {
            break;
        }
        match f(&ctx) {
            Ok(0) => log(format!("{name}: up to date")),
            Ok(n) => log(format!("{name}: {n} records")),
            Err(e) => fail(name, e),
        }
    }
    // 9. Packages / advisories.
    if !ctx.cancelled() && !opts.osv.is_empty() {
        match feeds::osv::sync(&ctx, &opts.osv) {
            Ok(n) => log(format!("OSV / GitHub Advisories: {n} affected-package records")),
            Err(e) => fail("OSV", e),
        }
    }
    // 10. Derive everything the UI ranks and groups by.
    if !ctx.cancelled() {
        if let Err(e) = finalize(&conn, &progress) {
            fail("Indexing", e);
        }
    }
    // 11. AI write-ups for what just landed (only with a configured key).
    if !ctx.cancelled() {
        match ai_digest(&ctx) {
            Ok(0) => {}
            Ok(n) => log(format!("AI: {n} new write-ups generated")),
            Err(e) => fail("AI write-ups", e),
        }
    }
    let _ = db::set_setting(&conn, "last_sync", &db::now());
    let snap = {
        let mut s = status.lock().unwrap();
        s.running = false;
        s.finished = db::now();
        s.frac = 1.0;
        if ctx.cancelled() {
            s.errors.push("Sync cancelled".into());
        }
        s.stage = if s.errors.is_empty() { "Done".into() } else { "Finished with warnings".into() };
        s.detail = String::new();
        s.clone()
    };
    emit(&snap);
    Ok(())
}

/// Generate AI reference write-ups for the newest important vulnerabilities:
/// fresh KEV additions, then new CVEs with a public exploit / high EPSS.
fn ai_digest(ctx: &Ctx) -> Result<usize> {
    let (provider, key, model) = crate::ai::settings(ctx.conn);
    if key.is_empty() || db::get_setting(ctx.conn, "ai_auto") == "0" {
        return Ok(0);
    }
    let limit: i64 = db::get_setting(ctx.conn, "ai_auto_count").parse().unwrap_or(12);
    let ids: Vec<String> = {
        let mut st = ctx.conn.prepare(
            "SELECT v.id FROM vulns v
             WHERE NOT EXISTS (SELECT 1 FROM enrich e WHERE e.vuln_id = v.id AND e.source = 'ai')
               AND ((v.kev = 1 AND v.kev_added >= date('now','-21 day'))
                 OR (v.published >= date('now','-10 day') AND (v.n_msf + v.n_edb + v.n_nuclei + v.n_poc > 0 OR v.epss >= 0.1 OR v.severity = 'CRITICAL')))
             ORDER BY v.kev DESC, v.heat DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit], |r| r.get(0))?;
        rows.filter_map(|r| r.ok()).collect()
    };
    let mut n = 0;
    for (i, id) in ids.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        ctx.report("AI write-ups", &format!("{id} ({}/{})", i + 1, ids.len()), i as f64 / ids.len().max(1) as f64);
        let Some(context) = crate::ai::context(ctx.conn, id) else { continue };
        match ctx.rt.block_on(crate::ai::explain(&provider, &key, &model, &context, "")) {
            Ok(text) => {
                db::enrich_put(ctx.conn, id, "ai", &serde_json::json!({ "text": text, "model": model, "provider": provider, "at": db::now(), "auto": true }))?;
                n += 1;
            }
            Err(e) => return if n > 0 { Ok(n) } else { Err(e) },
        }
    }
    Ok(n)
}

/// Counters, titles, heat, categories, FTS.
pub fn finalize(conn: &Connection, progress: &(dyn Fn(&str, &str, f64) + Send + Sync)) -> Result<()> {
    let stage = "Indexing";
    progress(stage, "counting exploits per vulnerability", 0.02);
    conn.execute_batch(
        "BEGIN;
         UPDATE vulns SET n_edb = 0, n_msf = 0, n_nuclei = 0, n_poc = 0, n_pkg = 0;
         UPDATE vulns SET n_edb = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='exploitdb' GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
         UPDATE vulns SET n_msf = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='metasploit' GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
         UPDATE vulns SET n_nuclei = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='nuclei' GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
         UPDATE vulns SET n_poc = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='github' GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
         UPDATE vulns SET n_pkg = x.c FROM (SELECT vuln_id, COUNT(*) c FROM packages GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
         COMMIT;",
    )?;

    progress(stage, "ranking (KEV, EPSS, exploits, severity, recency)", 0.08);
    // heat: what a pentester / CTF player should look at first.
    conn.execute_batch(
        "UPDATE vulns SET heat =
             kev * 40
           + COALESCE(epss, 0) * 35
           + COALESCE(epss_pct, 0) * 10
           + (CASE WHEN n_msf > 0 THEN 18 ELSE 0 END)
           + (CASE WHEN n_nuclei > 0 THEN 8 ELSE 0 END)
           + (CASE WHEN n_edb > 0 THEN 8 ELSE 0 END)
           + MIN(n_poc, 10) * 1.5
           + COALESCE(cvss, 0) * 1.2
           + (CASE WHEN kev_ransomware = 'Known' THEN 10 ELSE 0 END)
           + MAX(0, 12 - (julianday('now') - julianday(substr(published,1,10))) / 30.0);",
    )?;

    // CWE names for titles.
    let cwe_names: HashMap<i64, String> = {
        let mut st = conn.prepare("SELECT id, name FROM cwe")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        rows.filter_map(|r| r.ok()).collect()
    };
    // Per-vuln exploit signals for the classifier and titles.
    progress(stage, "loading exploit signals", 0.12);
    let mut edb_platforms: HashMap<String, Vec<String>> = HashMap::new();
    let mut msf_paths: HashMap<String, Vec<String>> = HashMap::new();
    let mut best_title: HashMap<String, (i32, String)> = HashMap::new();
    {
        let mut st = conn.prepare("SELECT vuln_id, source, ref, title, platform FROM exploits")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let src: String = r.get(1)?;
            let rf: String = r.get(2)?;
            let title: String = r.get(3)?;
            let platform: String = r.get(4)?;
            let prio = match src.as_str() {
                "nuclei" => 3,
                "metasploit" => 2,
                "exploitdb" => 1,
                _ => 0,
            };
            match src.as_str() {
                "exploitdb" => {
                    let e = edb_platforms.entry(id.clone()).or_default();
                    if !e.contains(&platform) {
                        e.push(platform);
                    }
                }
                "metasploit" => msf_paths.entry(id.clone()).or_default().push(rf),
                _ => {}
            }
            if prio > 0 && !title.is_empty() {
                let t = clean_title(&title);
                let e = best_title.entry(id).or_insert((0, String::new()));
                if prio > e.0 {
                    *e = (prio, t);
                }
            }
        }
    }
    let mut ecosystems: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut st = conn.prepare(
            "SELECT DISTINCT vuln_id, ecosystem FROM packages WHERE name NOT LIKE '%\\_jll' ESCAPE '\\'",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            ecosystems.entry(r.get(0)?).or_default().push(r.get(1)?);
        }
    }

    let total: i64 = conn.query_row("SELECT COUNT(*) FROM vulns", [], |r| r.get(0))?;
    conn.execute_batch("BEGIN; DELETE FROM vuln_cats;")?;
    let mut last_rowid: i64 = 0;
    let mut done: i64 = 0;
    loop {
        // Read a chunk, then write — never write while a SELECT is open.
        struct Row {
            id: String,
            description: String,
            cwes: Vec<String>,
            cpes: Vec<String>,
            vendor: String,
            product: String,
            kev: bool,
            kev_name: String,
            alt_title: String,
        }
        let chunk: Vec<(i64, Row)> = {
            let mut st = conn.prepare_cached(
                "SELECT rowid, id, description, cwes, cpes, vendor, product, kev, kev_name, alt_title
                 FROM vulns WHERE rowid > ?1 ORDER BY rowid LIMIT 4000",
            )?;
            let rows = st.query_map(params![last_rowid], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    Row {
                        id: r.get(1)?,
                        description: r.get(2)?,
                        cwes: r.get::<_, String>(3)?.split_whitespace().map(str::to_string).collect(),
                        cpes: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                        vendor: r.get(5)?,
                        product: r.get(6)?,
                        kev: r.get::<_, i64>(7)? != 0,
                        kev_name: r.get(8)?,
                        alt_title: r.get(9)?,
                    },
                ))
            })?;
            rows.filter_map(|r| r.ok()).collect()
        };
        if chunk.is_empty() {
            break;
        }
        last_rowid = chunk.last().map(|c| c.0).unwrap_or(last_rowid);
        let empty: Vec<String> = Vec::new();
        for (_, v) in &chunk {
            let cpes = primary_cpes(&v.cpes);
            let ecos: &Vec<String> = match ecosystems.get(&v.id) {
                // A C library with bindings in 6 ecosystems is not a Rust/Go/... bug.
                Some(e) if e.len() <= 2 || v.cpes.is_empty() => e,
                _ => &empty,
            };
            let vendor_l = v.vendor.to_lowercase().replace(' ', "_");
            let product_l = v.product.to_lowercase().replace(' ', "_");
            let input = taxonomy::ClassifyInput {
                title: &v.kev_name,
                description: &v.description,
                cwes: &v.cwes,
                cpes: &cpes,
                vendor: &vendor_l,
                product: &product_l,
                ecosystems: ecos,
                edb_platforms: edb_platforms.get(&v.id).unwrap_or(&empty),
                msf_paths: msf_paths.get(&v.id).unwrap_or(&empty),
                kev: v.kev,
            };
            let cats = taxonomy::classify(&input);
            for (rank, slug) in cats.iter().enumerate() {
                conn.prepare_cached("INSERT OR IGNORE INTO vuln_cats (slug, vuln_id, rank) VALUES (?1, ?2, ?3)")?
                    .execute(params![slug, v.id, rank as i64])?;
            }
            let title = make_title(v.kev_name.as_str(), best_title.get(&v.id).map(|t| t.1.as_str()), &v.alt_title, &v.vendor, &v.product, &v.cwes, &cwe_names, &v.description);
            conn.prepare_cached("UPDATE vulns SET cats = ?2, title = ?3 WHERE id = ?1")?
                .execute(params![v.id, cats.join(" "), title])?;
        }
        done += chunk.len() as i64;
        conn.execute_batch("COMMIT; BEGIN;")?;
        progress(
            stage,
            &format!("classifying {done} / {total}"),
            0.15 + 0.7 * (done as f64 / total.max(1) as f64),
        );
    }
    conn.execute_batch("COMMIT;")?;

    progress(stage, "indexing products and versions", 0.86);
    crate::versions::rebuild_products(conn)?;
    conn.execute("DELETE FROM settings WHERE key LIKE 'cache:%'", [])?;
    progress(stage, "building the full-text search index", 0.88);
    conn.execute_batch("INSERT INTO vulns_fts(vulns_fts) VALUES('rebuild');")?;
    progress(stage, "optimizing", 0.97);
    conn.execute_batch("PRAGMA optimize; ANALYZE;")?;
    progress(stage, "done", 1.0);
    Ok(())
}

/// NVD often lists every downstream product that bundles a library (distros,
/// appliances embedding OpenSSL, ...). For classification keep the first two
/// distinct vendor:product pairs, ignoring redistributors when possible.
fn primary_cpes(cpes: &[String]) -> Vec<String> {
    const REDIST: &[&str] = &["debian", "fedoraproject", "canonical", "redhat", "opensuse", "suse", "netapp", "oracle", "siemens", "broadcom", "hp", "hpe", "dell", "ibm", "apple", "mcafee", "tenable"];
    let pair = |c: &str| {
        let p: Vec<&str> = c.split(':').collect();
        (p.get(3).copied().unwrap_or("").to_string(), p.get(4).copied().unwrap_or("").to_string())
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    for c in cpes {
        let pr = pair(c);
        if !pairs.contains(&pr) {
            pairs.push(pr);
        }
    }
    let primary: Vec<(String, String)> = if pairs.len() > 2 {
        let own: Vec<_> = pairs.iter().filter(|(v, _)| !REDIST.contains(&v.as_str())).cloned().collect();
        if own.is_empty() { pairs.into_iter().take(2).collect() } else { own.into_iter().take(2).collect() }
    } else {
        pairs
    };
    cpes.iter().filter(|c| primary.contains(&pair(c))).take(20).cloned().collect()
}

fn clean_title(t: &str) -> String {
    let t = t
        .trim()
        .trim_end_matches(" (Metasploit)")
        .trim_end_matches(" (Authenticated)")
        .trim();
    t.to_string()
}

#[allow(clippy::too_many_arguments)]
fn make_title(
    kev_name: &str,
    exploit_title: Option<&str>,
    alt_title: &str,
    vendor: &str,
    product: &str,
    cwes: &[String],
    cwe_names: &HashMap<i64, String>,
    description: &str,
) -> String {
    if !kev_name.is_empty() {
        return kev_name.trim().to_string();
    }
    if let Some(t) = exploit_title {
        if t.len() >= 12 {
            return t.to_string();
        }
    }
    if !alt_title.is_empty() && alt_title.len() <= 140 {
        return alt_title.to_string();
    }
    let who = if !product.is_empty() {
        if !vendor.is_empty() && !product.to_lowercase().contains(&vendor.to_lowercase()) && vendor.len() < 25 {
            format!("{vendor} {product}")
        } else {
            product.to_string()
        }
    } else {
        vendor.to_string()
    };
    let weakness = cwes
        .iter()
        .filter_map(|c| c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()))
        .filter_map(|n| cwe_names.get(&n))
        .map(|n| short_cwe(n))
        .next();
    match (who.is_empty(), weakness) {
        (false, Some(w)) => format!("{who} — {w}"),
        (true, Some(w)) => w,
        (false, None) => {
            let s = first_sentence(description, 90);
            if s.is_empty() { format!("{who} vulnerability") } else { s }
        }
        (true, None) => first_sentence(description, 90),
    }
}

/// "Improper Neutralization of ... ('SQL Injection')" -> "SQL Injection"
fn short_cwe(name: &str) -> String {
    if let (Some(a), Some(b)) = (name.rfind("('"), name.rfind("')")) {
        if b > a + 2 {
            return name[a + 2..b].to_string();
        }
    }
    name.trim().to_string()
}

fn first_sentence(s: &str, max: usize) -> String {
    let s = s.trim();
    let end = s.find(". ").map(|i| i + 1).unwrap_or(s.len());
    let mut t: String = s[..end].chars().take(max).collect();
    if s[..end].chars().count() > max {
        t.push('…');
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cwe_short() {
        assert_eq!(short_cwe("Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"), "SQL Injection");
        assert_eq!(short_cwe("Use After Free"), "Use After Free");
        assert_eq!(short_cwe("Improper Input Validation"), "Improper Input Validation");
    }
}
