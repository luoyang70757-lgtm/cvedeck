//! Sync orchestration: runs every importer, then derives counters, titles,
//! "heat" ranking, categories and the full-text index.
//!
//! A sync runs on its own thread with its own SQLite connection (WAL), so the
//! UI keeps reading while 300k CVEs are being written.

use crate::db;
use crate::feeds::{self, Ctx};
use crate::{snapshot, taxonomy};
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
    pub prebuilt: bool,       // start from the published library (nothing here yet)
    pub headless: bool,       // always read the feeds, even after a recent copy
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
        prebuilt: !force_full && empty < 1000,
        headless: false,
    }
}

/// Clean the download cache at the start of a sync. Fully imported archives
/// are deleted as soon as `commit_meta` records their validators; anything
/// else still lying around is a leftover from an interrupted run (or an old
/// build that kept every archive) and is re-downloaded on demand. Fresh
/// `.part` files are kept so a retry or the next sync can resume an interrupted
/// download (Ctx::fetch).
fn clean_cache(cache: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(cache) else { return };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let p = entry.path();
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "part" && ext != "meta" {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_secs() > 7 * 24 * 3600)
            .unwrap_or(true);
        if stale {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Wait before retrying after a failed, cancelled or interrupted sync.
pub const RETRY_MINUTES: i64 = 60;

/// Startup decision for the background auto-sync.
///
/// `last_sync` is written only by a fully successful run (every feed and the
/// indexer succeeded, not cancelled). `last_sync_start` marks a running or
/// killed run and `last_sync_failed` the end of a run with warnings. When
/// either is newer than `last_sync`, retry every `RETRY_MINUTES` instead of
/// waiting `auto_sync_hours`: an interrupted sync does not restart on every
/// launch, and a failed feed is not hidden for days.
pub fn auto_sync_due(conn: &Connection, hours: i64, now: chrono::DateTime<chrono::Utc>) -> bool {
    if hours <= 0 {
        return false;
    }
    let ts = |key: &str| {
        chrono::DateTime::parse_from_rfc3339(&db::get_setting(conn, key))
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc))
    };
    let ok = ts("last_sync");
    let attempt = [ts("last_sync_start"), ts("last_sync_failed")].into_iter().flatten().max();
    let elapsed = |t: chrono::DateTime<chrono::Utc>| (now - t).num_minutes();
    let retry = RETRY_MINUTES.min(hours * 60);
    match ok {
        Some(o) => match attempt {
            // The last attempt did not succeed: retry after the short backoff.
            Some(a) if a > o => elapsed(a) >= retry,
            // The last attempt succeeded: wait the configured interval.
            _ => elapsed(o) >= hours * 60,
        },
        None => match attempt {
            Some(a) => elapsed(a) >= retry,
            None => true,
        },
    }
}

/// Run a complete sync. `emit` is called on every progress change.
pub fn run(
    db_path: &std::path::Path,
    cache: &std::path::Path,
    mut opts: Options,
    status: &Shared,
    cancel: &AtomicBool,
    emit: &(dyn Fn(&Status) + Send + Sync),
    swap: &dyn Fn(&std::path::Path) -> Result<()>,
) -> Result<()> {
    std::fs::create_dir_all(cache)?;
    clean_cache(cache);
    let mut conn = db::open(db_path)?;
    if opts.force {
        db::clear_feed_meta(&conn)?;
    }
    // Recorded before any work: a sync that dies half-way still counts as an
    // attempt, so the app does not restart a 30-minute reindex at every launch.
    let _ = db::set_setting(&conn, "last_sync_start", &db::now());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let steps = if opts.prebuilt { 14 } else { 13 };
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
    let http = feeds::http_client()?;
    let mut first_log = None;
    if opts.prebuilt {
        let fetched = snapshot::fetch(
            &Ctx { rt: &rt, http: http.clone(), conn: &conn, cache: cache.to_path_buf(), force: false, progress: &progress, cancel },
            db_path,
        );
        let installed = fetched.and_then(|f| {
            let Some((staged, m)) = f else { return Ok(None) };
            progress(snapshot::STAGE, "installing", -1.0);
            // The swap needs every connection closed, ours included.
            conn = Connection::open_in_memory()?;
            let r = swap(&staged);
            conn = db::open(db_path)?;
            r.map(|_| Some(m))
        });
        match installed {
            Ok(Some(m)) => {
                opts.full = false;
                first_log = Some(format!("Prebuilt library: {} vulnerabilities, synced {}", m.vulns, m.synced));
                let recent = chrono::DateTime::parse_from_rfc3339(&m.synced)
                    .is_ok_and(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_hours() < 24);
                if recent && !opts.headless {
                    // Good enough to start with: the next automatic sync adds the rest.
                    let mut s = status.lock().unwrap();
                    s.running = false;
                    s.finished = db::now();
                    s.frac = 1.0;
                    s.stage = "Done".into();
                    s.detail = String::new();
                    s.log.extend(first_log);
                    let snap = s.clone();
                    drop(s);
                    emit(&snap);
                    return Ok(());
                }
            }
            Ok(None) => {}
            // Not an error for the user: the feeds give the same result, slower.
            Err(e) => first_log = Some(format!("Prebuilt library not used ({e}): reading every feed")),
        }
    }
    let ctx = Ctx {
        rt: &rt,
        http,
        conn: &conn,
        cache: cache.to_path_buf(),
        force: opts.force,
        progress: &progress,
        cancel,
    };
    ctx.discard_meta();
    let log = |line: String| {
        let snap = {
            let mut s = status.lock().unwrap();
            s.log.push(line);
            s.clone()
        };
        emit(&snap);
    };
    let fail = |what: &str, e: anyhow::Error| {
        // A feed that failed mid-import must not leave its downloaded archive
        // or its pending ETag behind (another feed's commit_meta could flush it).
        ctx.discard_meta();
        let snap = {
            let mut s = status.lock().unwrap();
            s.errors.push(format!("{what}: {e}"));
            s.clone()
        };
        emit(&snap);
    };

    if let Some(l) = first_log {
        log(l);
    }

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
            Ok((n, errs)) => {
                if n > 0 || errs.is_empty() {
                    log(format!("OSV / GitHub Advisories: {n} affected-package records"));
                }
                for e in errs {
                    fail("OSV", anyhow::anyhow!(e));
                }
            }
            Err(e) => fail("OSV", e),
        }
    }
    // 10. Derive everything the UI ranks and groups by.
    if !ctx.cancelled() {
        if let Err(e) = finalize(&conn, &progress) {
            fail("Indexing", e);
        }
    }
    // Only a run in which every feed and the indexer succeeded counts as
    // synced. Warnings/cancellation leave `last_sync` untouched and stamp
    // `last_sync_failed`, so the next launch retries after a short backoff
    // (sync::auto_sync_due) instead of hiding the failure for auto_sync_hours.
    // AI write-ups (step 11) are optional and do not affect this decision.
    let clean = {
        let s = status.lock().unwrap();
        !ctx.cancelled() && s.errors.is_empty()
    };
    if clean {
        let _ = db::set_setting(&conn, "last_sync", &db::now());
        let _ = conn.execute("DELETE FROM settings WHERE key = 'last_sync_failed'", []);
        let _ = conn.execute("DELETE FROM settings WHERE key = 'needs_sync'", []);
    } else {
        let _ = db::set_setting(&conn, "last_sync_failed", &db::now());
    }
    // The Home aggregates are keyed by `last_sync`; every successful sync
    // changes that stamp, so the next launch would recompute them on the UI
    // thread. Do it here, with the freshly written pages still warm, before AI
    // write-ups (which can take minutes and do not affect Home/stats aggregates).
    if !ctx.cancelled() {
        progress("Indexing", "warming caches", 0.99);
        crate::precompute_caches(&conn);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    // 11. AI write-ups for what just landed (only with a configured key).
    if !ctx.cancelled() {
        match ai_digest(&ctx) {
            Ok(0) => {}
            Ok(n) => {
                log(format!("AI: {n} new write-ups generated"));
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            Err(e) => fail("AI write-ups", e),
        }
    }
    // A sync rewrites most of the database: fold the journal back, or it stays
    // on disk at its peak size (about 1 GB).
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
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
    let (provider, key, model, base_url) = crate::ai::settings(ctx.conn);
    let lang = db::get_setting(ctx.conn, "ui_lang");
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
        match ctx.rt.block_on(crate::ai::explain(&provider, &key, &model, &base_url, &context, "", &lang)) {
            Ok(text) => {
                db::enrich_put(ctx.conn, id, "ai", &serde_json::json!({ "text": text, "model": model, "provider": provider, "at": db::now(), "auto": true }))?;
                n += 1;
            }
            Err(e) => return if n > 0 { Ok(n) } else { Err(e) },
        }
    }
    Ok(n)
}

/// Incremental re-derivation of counters, heat, categories and titles.
///
/// Three side tables track what changed:
///   * `vuln_dirty`  — classification inputs (description, CPEs, CWE, vendor…)
///   * `vuln_signal` — cheap ranking inputs (EPSS, CVSS, KEV flags, dates)
///   * `vuln_counts` — exploit/package sets changed, counters must be recounted
///
/// EPSS is refreshed daily for ~420k CVEs, so keeping those out of the
/// classification set is what turns a 25-minute reindex into a few seconds.
/// FTS5 is maintained row by row by triggers installed in `db::init`.
pub fn finalize(conn: &Connection, progress: &(dyn Fn(&str, &str, f64) + Send + Sync)) -> Result<()> {
    finalize_impl(conn, progress, false)
}

/// Full re-derivation of everything, including a FTS5 rebuild
/// (`cvedeck --reindex`, and the repair path if the index ever drifts).
pub fn reindex(conn: &Connection, progress: &(dyn Fn(&str, &str, f64) + Send + Sync)) -> Result<()> {
    finalize_impl(conn, progress, true)
}

fn analyze_due(conn: &Connection) -> bool {
    match chrono::DateTime::parse_from_rfc3339(&db::get_setting(conn, "index:last_analyze")) {
        Ok(t) => (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_hours() >= 24 * 7,
        Err(_) => true,
    }
}

fn table_count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap_or(0)
}

/// Cheap fingerprint of the CPE corpus: the products table only needs to be
/// rebuilt when ranges were added or replaced.
fn cpe_signature(conn: &Connection) -> String {
    conn.query_row(
        "SELECT COUNT(*) || ':' || COALESCE(MAX(rowid), 0) FROM cpe_match",
        [],
        |r| r.get::<_, String>(0),
    )
    .unwrap_or_default()
}

fn finalize_impl(
    conn: &Connection,
    progress: &(dyn Fn(&str, &str, f64) + Send + Sync),
    force: bool,
) -> Result<()> {
    let stage = "Indexing";
    // A feed that failed half-way can leave a transaction open on this connection.
    let _ = conn.execute_batch("ROLLBACK;");

    // Rows can be flagged before they exist (exploit/PoC feeds run first) or
    // linger after a feed removes them; drop those instead of spinning on them.
    let mut dirty = table_count(conn, "vuln_dirty");
    if dirty > 0 {
        conn.execute_batch("DELETE FROM vuln_dirty WHERE id NOT IN (SELECT id FROM vulns);")?;
        dirty = table_count(conn, "vuln_dirty");
    }
    let mut counts = table_count(conn, "vuln_counts");
    if counts > 0 {
        conn.execute_batch("DELETE FROM vuln_counts WHERE id NOT IN (SELECT id FROM vulns);")?;
        counts = table_count(conn, "vuln_counts");
    }
    let signal = table_count(conn, "vuln_signal");

    let cpe_sig = cpe_signature(conn);
    let want_analyze = force || analyze_due(conn);

    if !force && dirty == 0 && signal == 0 && counts == 0 && cpe_sig == db::get_setting(conn, "index:cpe_sig") {
        conn.execute_batch("PRAGMA optimize;")?;
        if want_analyze {
            conn.execute_batch("ANALYZE;")?;
            let _ = db::set_setting(conn, "index:last_analyze", &db::now());
        }
        progress(stage, "up to date", 1.0);
        return Ok(());
    }

    if force || counts > 0 {
        progress(stage, "counting exploits per vulnerability", 0.02);
        let scope = if force { String::new() } else { " WHERE id IN (SELECT id FROM vuln_counts)".to_string() };
        let pkg_scope = if force { String::new() } else { " WHERE vuln_id IN (SELECT id FROM vuln_counts)".to_string() };
        let src_scope = if force { String::new() } else { " AND vuln_id IN (SELECT id FROM vuln_counts)".to_string() };
        conn.execute_batch(&format!(
            "BEGIN;
             UPDATE vulns SET n_edb = 0, n_msf = 0, n_nuclei = 0, n_poc = 0, n_pkg = 0{scope};
             UPDATE vulns SET n_edb = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='exploitdb'{src_scope} GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             UPDATE vulns SET n_msf = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='metasploit'{src_scope} GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             UPDATE vulns SET n_nuclei = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='nuclei'{src_scope} GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             UPDATE vulns SET n_poc = x.c FROM (SELECT vuln_id, COUNT(*) c FROM exploits WHERE source='github'{src_scope} GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             UPDATE vulns SET n_pkg = x.c FROM (SELECT vuln_id, COUNT(*) c FROM packages{pkg_scope} GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             COMMIT;"
        ))?;
    }

    if force || dirty + signal + counts > 0 {
        progress(stage, "ranking (KEV, EPSS, exploits, severity, recency)", 0.08);
        let scope = if force {
            String::new()
        } else {
            " WHERE id IN (SELECT id FROM vuln_dirty UNION SELECT id FROM vuln_signal UNION SELECT id FROM vuln_counts)"
                .to_string()
        };
        // heat: what a pentester / CTF player should look at first.
        conn.execute_batch(&format!(
            "BEGIN;
             UPDATE vulns SET heat =
                 kev * 40
               + COALESCE(epss, 0) * 35
               + COALESCE(epss_pct, 0) * 10
               + (CASE WHEN n_msf > 0 THEN 18 ELSE 0 END)
               + (CASE WHEN n_nuclei > 0 THEN 8 ELSE 0 END)
               + (CASE WHEN n_edb > 0 THEN 8 ELSE 0 END)
               + MIN(n_poc, 10) * 1.5
               + COALESCE(cvss, 0) * 1.2
               + (CASE WHEN kev_ransomware = 'Known' THEN 10 ELSE 0 END)
               + MAX(0, 12 - (julianday('now') - julianday(substr(published,1,10))) / 30.0){scope};
             DELETE FROM vuln_signal;
             DELETE FROM vuln_counts;
             COMMIT;"
        ))?;
    }

    // Link the fix commits referenced by NVD/OSV to each vulnerability. Only
    // needed when rows changed (or once on the first run after the upgrade).
    if force || dirty > 0 || counts > 0 || db::get_setting(conn, "index:fix_links") != "1" {
        progress(stage, "linking fix commits", 0.14);
        let mut found: Vec<(String, crate::patch::Fix)> = Vec::new();
        {
            // Read first, then write — never write while a SELECT is open.
            let mut st = conn.prepare(
                "SELECT id, refs FROM vulns WHERE refs LIKE '%/commit%' OR refs LIKE '%/pull/%' OR refs LIKE '%git.kernel.org%'",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let refs: serde_json::Value = serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default();
                let fixes = crate::patch::from_refs(&refs);
                if !fixes.is_empty() {
                    let id: String = r.get(0)?;
                    found.extend(fixes.into_iter().map(|f| (id.clone(), f)));
                }
            }
        }
        conn.execute_batch("BEGIN;")?;
        for (id, f) in &found {
            db::add_fix(conn, id, f)?;
        }
        conn.execute_batch(
            "UPDATE vulns SET n_fix = 0 WHERE n_fix <> 0;
             UPDATE vulns SET n_fix = x.c FROM (SELECT vuln_id, COUNT(*) c FROM fixes GROUP BY vuln_id) x WHERE x.vuln_id = vulns.id;
             COMMIT;",
        )?;
        let _ = db::set_setting(conn, "index:fix_links", "1");
    }

    if force || dirty > 0 {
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

        conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS _proc(id TEXT);")?;
        conn.execute_batch(if force {
            "BEGIN; DELETE FROM vuln_cats;"
        } else {
            "BEGIN; DELETE FROM vuln_cats WHERE vuln_id IN (SELECT id FROM vuln_dirty);"
        })?;
        let chunk_sql = if force {
            "SELECT rowid, id, description, cwes, cpes, vendor, product, kev, kev_name, alt_title
             FROM vulns WHERE rowid > ?1 ORDER BY rowid LIMIT 4000"
        } else {
            "SELECT rowid, id, description, cwes, cpes, vendor, product, kev, kev_name, alt_title
             FROM vulns WHERE rowid > ?1 AND id IN (SELECT id FROM vuln_dirty) ORDER BY rowid LIMIT 4000"
        };
        let total = if force { table_count(conn, "vulns") } else { dirty };
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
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
                let mut st = conn.prepare_cached(chunk_sql)?;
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
            // Classification is pure CPU work: spread the chunk over the cores,
            // then write the results from this thread only.
            let derive = |v: &Row| {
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
                let title = make_title(
                    v.kev_name.as_str(),
                    best_title.get(&v.id).map(|t| t.1.as_str()),
                    &v.alt_title,
                    &v.vendor,
                    &v.product,
                    &v.cwes,
                    &cwe_names,
                    &v.description,
                );
                (cats, title)
            };
            let part = chunk.len().div_ceil(workers);
            let derived: Vec<_> = std::thread::scope(|s| {
                let jobs: Vec<_> = chunk
                    .chunks(part)
                    .map(|c| s.spawn(|| c.iter().map(|(_, v)| derive(v)).collect::<Vec<_>>()))
                    .collect();
                jobs.into_iter().flat_map(|j| j.join().expect("classifier thread")).collect()
            });
            for ((_, v), (cats, title)) in chunk.iter().zip(&derived) {
                for (rank, slug) in cats.iter().enumerate() {
                    conn.prepare_cached("INSERT OR IGNORE INTO vuln_cats (slug, vuln_id, rank) VALUES (?1, ?2, ?3)")?
                        .execute(params![slug, v.id, rank as i64])?;
                }
                conn.prepare_cached("UPDATE vulns SET cats = ?2, title = ?3 WHERE id = ?1")?
                    .execute(params![v.id, cats.join(" "), title])?;
                conn.prepare_cached("INSERT OR IGNORE INTO _proc(id) VALUES (?1)")?
                    .execute(params![v.id])?;
            }
            done += chunk.len() as i64;
            // Drop the rows we just re-derived; the UPDATE above does not re-flag
            // them (the dirty trigger only watches the input columns).
            conn.execute_batch("DELETE FROM vuln_dirty WHERE id IN (SELECT id FROM _proc); DELETE FROM _proc; COMMIT; BEGIN;")?;
            progress(
                stage,
                &format!("classifying {done} / {total}"),
                0.15 + 0.7 * (done as f64 / total.max(1) as f64),
            );
        }
        conn.execute_batch("COMMIT;")?;
    }

    progress(stage, "indexing products and versions", 0.86);
    if force || cpe_sig != db::get_setting(conn, "index:cpe_sig") {
        crate::versions::rebuild_products(conn)?;
        let _ = db::set_setting(conn, "index:cpe_sig", &cpe_sig);
    }
    conn.execute("DELETE FROM settings WHERE key LIKE 'cache:%'", [])?;
    if force {
        // Incremental runs rely on the FTS triggers; only a full pass rebuilds.
        progress(stage, "rebuilding the full-text search index", 0.90);
        conn.execute_batch("INSERT INTO vulns_fts(vulns_fts) VALUES('rebuild');")?;
    }
    progress(stage, "optimizing", 0.97);
    conn.execute_batch("PRAGMA optimize;")?;
    if want_analyze {
        conn.execute_batch("ANALYZE;")?;
        let _ = db::set_setting(conn, "index:last_analyze", &db::now());
    }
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
    // Boilerplate that opens every Linux kernel CVE: the subject comes after it.
    const KERNEL: &str = "In the Linux kernel, the following vulnerability has been resolved:";
    let t = s.trim();
    let s = match t.strip_prefix(KERNEL) {
        Some(rest) => rest.trim_start().split("\n\n").next().unwrap_or(rest).trim(),
        None => t,
    };
    // A kernel subject is one line, full stops included ("e.g.").
    let end = if s.len() < t.len() { s.len() } else { s.find(". ").map_or(s.len(), |i| i + 1) };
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
    fn kernel_titles_skip_the_boilerplate() {
        let d = "In the Linux kernel, the following vulnerability has been resolved:\n\nnet: fix leak in foo()\n\nThe foo path leaks. More.";
        assert_eq!(first_sentence(d, 90), "net: fix leak in foo()");
        assert_eq!(first_sentence("A flaw. Second.", 90), "A flaw.");
    }
    #[test]
    fn cwe_short() {
        assert_eq!(short_cwe("Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"), "SQL Injection");
        assert_eq!(short_cwe("Use After Free"), "Use After Free");
        assert_eq!(short_cwe("Improper Input Validation"), "Improper Input Validation");
    }

    fn utc(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&chrono::Utc)
    }

    #[test]
    fn auto_sync_schedule_handles_success_failure_and_interrupt() {
        let now = utc("2026-12-18T12:00:00Z");
        let conn = Connection::open_in_memory().unwrap();
        db::init(&conn).unwrap();
        assert!(auto_sync_due(&conn, 168, now), "never synced -> due");
        assert!(!auto_sync_due(&conn, 0, now), "manual only -> never due");

        // Successful sync: wait the configured interval.
        db::set_setting(&conn, "last_sync", "2026-12-08T12:00:00Z").unwrap();
        assert!(auto_sync_due(&conn, 168, now), "10 days > 7 days");
        db::set_setting(&conn, "last_sync", "2026-12-18T10:00:00Z").unwrap();
        assert!(!auto_sync_due(&conn, 168, now), "2 hours < 7 days");

        // Failed/cancelled run: retried after the short backoff, not hours.
        db::set_setting(&conn, "last_sync_failed", "2026-12-18T11:30:00Z").unwrap();
        assert!(!auto_sync_due(&conn, 168, now), "30 minutes < 1 hour backoff");
        db::set_setting(&conn, "last_sync_failed", "2026-12-18T10:59:00Z").unwrap();
        assert!(auto_sync_due(&conn, 168, now), "61 minutes > 1 hour backoff");

        // Killed mid-run (only last_sync_start) is retried after the same backoff.
        let killed = Connection::open_in_memory().unwrap();
        db::init(&killed).unwrap();
        db::set_setting(&killed, "last_sync_start", "2026-12-18T11:50:00Z").unwrap();
        assert!(!auto_sync_due(&killed, 12, now));
        db::set_setting(&killed, "last_sync_start", "2026-12-18T10:50:00Z").unwrap();
        assert!(auto_sync_due(&killed, 12, now));

        // A successful run after a failure clears the failure state.
        let ok = Connection::open_in_memory().unwrap();
        db::init(&ok).unwrap();
        db::set_setting(&ok, "last_sync", "2026-12-18T11:55:00Z").unwrap();
        db::set_setting(&ok, "last_sync_start", "2026-12-18T11:40:00Z").unwrap();
        assert!(!auto_sync_due(&ok, 12, now));
    }

    #[test]
    fn clean_cache_drops_archives_but_keeps_fresh_partials() {
        let dir = std::env::temp_dir().join(format!("cvedeck-clean-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("example.com_feed.json");
        let part = dir.join("example.com_other.part");
        let meta = dir.join("example.com_other.part.meta");
        for p in [&archive, &part, &meta] {
            std::fs::write(p, b"x").unwrap();
        }
        clean_cache(&dir);
        assert!(!archive.exists(), "a leftover imported archive must be removed");
        assert!(part.exists(), "a fresh partial download must be kept");
        assert!(meta.exists(), "a fresh partial validator must be kept");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
