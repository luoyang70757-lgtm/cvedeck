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

    if force || dirty > 0 {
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
