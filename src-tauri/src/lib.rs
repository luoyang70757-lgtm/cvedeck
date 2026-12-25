//! CVEDeck — Tauri wiring: state, commands, background sync, theme bridge.

mod ai;
mod db;
mod enrich;
mod feeds;
mod patch;
mod playbook;
mod secrets;
mod snapshot;
mod sync;
mod taxonomy;
mod versions;
mod chat;

use db::{Card, Filters};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, State};

struct AppState {
    db: Mutex<Connection>,
    db_path: PathBuf,
    cache_dir: PathBuf,
    sync: sync::Shared,
    cancel: Arc<AtomicBool>,
    home_cache: Mutex<Option<Value>>,
}

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CategoryView {
    #[serde(flatten)]
    cat: taxonomy::Category,
    count: i64,
    kev: i64,
}

/// Expensive aggregates are kept in the settings table, tagged with the last
/// sync time, so a cold start shows them instantly instead of recomputing.
fn persisted<T: Serialize + serde::de::DeserializeOwned>(conn: &Connection, key: &str, compute: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let stamp = db::get_setting(conn, "last_sync");
    let raw = db::get_setting(conn, &format!("cache:{key}"));
    if let Ok((s, v)) = serde_json::from_str::<(String, T)>(&raw) {
        if s == stamp && !stamp.is_empty() {
            return Ok(v);
        }
    }
    let v = compute()?;
    let _ = db::set_setting(conn, &format!("cache:{key}"), &serde_json::to_string(&(&stamp, &v))?);
    Ok(v)
}

#[tauri::command(async)]
fn categories(state: State<'_, AppState>) -> Res<Vec<CategoryView>> {
    let conn = state.db.lock().map_err(err)?;
    let counts: std::collections::HashMap<String, (i64, i64)> = persisted(&conn, "category_counts", || db::category_counts(&conn))
        .map_err(err)?
        .into_iter()
        .map(|(s, c, k)| (s, (c, k)))
        .collect();
    Ok(taxonomy::categories()
        .iter()
        .map(|c| {
            let (count, kev) = counts.get(c.slug).copied().unwrap_or((0, 0));
            CategoryView { cat: *c, count, kev }
        })
        .collect())
}

#[derive(Serialize)]
struct Shelf {
    key: String,
    title: String,
    subtitle: String,
    style: String, // "cards" | "wide" | "category"
    filters: Value,
    items: Vec<Card>,
}

fn shelf(
    conn: &Connection,
    key: &str,
    title: &str,
    subtitle: &str,
    style: &str,
    filters: Value,
    tail: &str,
    p: &[&dyn rusqlite::ToSql],
) -> Option<Shelf> {
    let items = db::cards(conn, tail, p).ok()?;
    if items.len() < 3 {
        return None;
    }
    Some(Shelf {
        key: key.into(),
        title: title.into(),
        subtitle: subtitle.into(),
        style: style.into(),
        filters,
        items,
    })
}

/// Featured categories on the home page, in order.
const HOME_CATEGORIES: &[&str] = &[
    "pwn", "web", "active-directory", "linux-privesc", "windows-privesc", "kernel", "browser",
    "vpn-edge", "cloud", "containers", "ai-ml", "crypto", "mobile-android", "mobile-ios",
    "hardware-iot", "ics-scada", "supply-chain", "cms", "deserialization", "lang-python",
    "lang-javascript", "lang-java", "lang-go", "lang-rust", "lang-php", "lang-c",
];

#[tauri::command(async)]
fn home(state: State<'_, AppState>) -> Res<Value> {
    let cached = state.home_cache.lock().map_err(err)?.clone();
    let conn = state.db.lock().map_err(err)?;
    let history = db::cards(&conn, "JOIN history h ON h.vuln_id = v.id ORDER BY h.seen DESC LIMIT 8", &[]).unwrap_or_default();
    let mut v = match cached {
        Some(v) => v,
        None => {
            let v = persisted(&conn, "home", || home_compute(&conn)).map_err(err)?;
            if v["stats"]["total"].as_i64().unwrap_or(0) > 0 {
                *state.home_cache.lock().map_err(err)? = Some(v.clone());
            }
            v
        }
    };
    v["history"] = json!(history);
    Ok(v)
}

fn home_compute(conn: &Connection) -> anyhow::Result<Value> {
    let conn = conn;
    let mut shelves: Vec<Shelf> = Vec::new();
    let lim = 24i64;
    let ticker = db::cards(
        &conn,
        "WHERE v.description <> '' ORDER BY v.published DESC LIMIT 48",
        &[],
    )?;
    let mut push = |s: Option<Shelf>| {
        if let Some(s) = s {
            shelves.push(s)
        }
    };
    push(shelf(&conn, "kev", "Exploited in the wild", "Latest additions to CISA's Known Exploited Vulnerabilities catalog", "cards",
        json!({"kev": true, "sort": "kev"}), "WHERE v.kev = 1 ORDER BY v.kev_added DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "trending", "Trending now", "Highest exploitation probability (EPSS) among vulnerabilities published in the last 120 days", "cards",
        json!({"sort": "epss", "min_epss": 0.01}),
        "WHERE v.published >= date('now','-120 day') AND v.epss IS NOT NULL ORDER BY v.epss DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "fix", "Read the fix", "Recent vulnerabilities whose patch is public: compare the vulnerable code with the corrected one", "cards",
        json!({"fix": true, "sort": "heat"}),
        "WHERE v.n_fix > 0 AND v.published >= date('now','-365 day') ORDER BY v.heat DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "critical", "Critical this month", "CVSS 9.0+ published in the last 30 days, hottest first", "cards",
        json!({"severity": ["CRITICAL"], "sort": "heat"}),
        "WHERE v.severity = 'CRITICAL' AND v.published >= date('now','-30 day') ORDER BY v.heat DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "poc", "Fresh proof-of-concepts", "Recent vulnerabilities with public PoC code on GitHub", "cards",
        json!({"poc": true, "sort": "new"}), "WHERE v.n_poc > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "msf", "Metasploit-ready", "One `use` away — vulnerabilities with a Metasploit module", "cards",
        json!({"msf": true, "sort": "new"}), "WHERE v.n_msf > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "ransomware", "Ransomware favourites", "Known to be used in ransomware campaigns (CISA)", "cards",
        json!({"kev": true, "sort": "kev"}), "WHERE v.kev_ransomware = 'Known' ORDER BY v.kev_added DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "nuclei", "Scan it with nuclei", "Vulnerabilities with a ProjectDiscovery detection template", "cards",
        json!({"nuclei": true, "sort": "new"}), "WHERE v.n_nuclei > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "classics", "Hall of fame", "The all-time heavy hitters every CTF player and pentester should know", "cards",
        json!({"sort": "heat"}), "WHERE v.published < date('now','-2 year') ORDER BY v.heat DESC LIMIT ?1", &[&lim]));
    let cats = taxonomy::categories();
    for slug in HOME_CATEGORIES {
        let Some(c) = cats.iter().find(|c| c.slug == *slug) else { continue };
        push(shelf(
            &conn,
            &format!("cat:{slug}"),
            c.name,
            c.tagline,
            "category",
            json!({"category": slug, "sort": "heat"}),
            "WHERE EXISTS (SELECT 1 FROM vuln_cats vc WHERE vc.slug = ?1 AND vc.vuln_id = v.id)
             AND v.published >= date('now','-3 year')
             ORDER BY v.heat DESC LIMIT ?2",
            &[slug, &lim],
        ));
    }
    let stats = persisted(conn, "stats", || db::stats(conn))?;
    Ok(json!({ "ticker": ticker, "shelves": shelves, "stats": stats }))
}

/// Recompute the expensive, sync-stable aggregates in the background and store
/// them under the new `last_sync` stamp, so the first window after a sync
/// renders from cache instead of paying for it on the UI thread.
pub(crate) fn precompute_caches(conn: &Connection) {
    let _ = persisted(conn, "stats", || db::stats(conn));
    let _ = persisted(conn, "category_counts", || db::category_counts(conn));
    let _ = persisted(conn, "home", || home_compute(conn));
}

#[tauri::command(async)]
fn list(state: State<'_, AppState>, filters: Filters, offset: i64, limit: i64) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    let (rows, total) = db::list(&conn, &filters, offset, limit.clamp(1, 500)).map_err(err)?;
    Ok(json!({ "rows": rows, "total": total }))
}

#[tauri::command(async)]
fn category(state: State<'_, AppState>, slug: String) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    let Some(c) = taxonomy::categories().iter().find(|c| c.slug == slug) else {
        return Err(format!("Unknown category {slug}"));
    };
    // One pass over the category's rows for all six counters; six separate
    // COUNT queries each scanned the whole category (178k rows for "web").
    let stats = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(v.kev = 1), 0),
                    COALESCE(SUM(v.n_edb + v.n_msf + v.n_nuclei + v.n_poc > 0), 0),
                    COALESCE(SUM(v.severity = 'CRITICAL'), 0),
                    COALESCE(SUM(v.n_msf > 0), 0),
                    COALESCE(SUM(v.published >= strftime('%Y-01-01','now')), 0)
             FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id WHERE vc.slug = ?1",
            [&slug],
            |r| {
                Ok(json!({
                    "total": r.get::<_, i64>(0)?,
                    "kev": r.get::<_, i64>(1)?,
                    "exploits": r.get::<_, i64>(2)?,
                    "critical": r.get::<_, i64>(3)?,
                    "msf": r.get::<_, i64>(4)?,
                    "this_year": r.get::<_, i64>(5)?,
                }))
            },
        )
        .unwrap_or_else(|_| json!({ "total": 0, "kev": 0, "exploits": 0, "critical": 0, "msf": 0, "this_year": 0 }));
    let mut st = conn
        .prepare(&format!(
            "SELECT v.vendor, v.product, COUNT(*) n
             FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id
             WHERE vc.slug = ?1 AND v.product <> ''
             GROUP BY v.vendor, v.product ORDER BY n DESC LIMIT 12"
        ))
        .map_err(err)?;
    let products: Vec<Value> = st
        .query_map([&slug], |r| {
            Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "count": r.get::<_, i64>(2)? }))
        })
        .map_err(err)?
        .filter_map(|r| r.ok())
        .collect();
    let featured = db::cards(
        &conn,
        "WHERE EXISTS (SELECT 1 FROM vuln_cats vc WHERE vc.slug = ?1 AND vc.vuln_id = v.id)
         ORDER BY v.heat DESC LIMIT 12",
        &[&slug],
    )
    .map_err(err)?;
    let primer = playbook::class_primer(&slug);
    Ok(json!({ "category": c, "stats": stats, "products": products, "featured": featured, "primer": primer }))
}

#[tauri::command(async)]
fn search(state: State<'_, AppState>, query: String, filters: Filters, limit: i64) -> Res<Vec<Card>> {
    let conn = state.db.lock().map_err(err)?;
    db::search(&conn, &query, &filters, limit.clamp(1, 500)).map_err(err)
}

// ---------------------------------------------------------------------------
// Products & versions
// ---------------------------------------------------------------------------

#[tauri::command(async)]
fn products(state: State<'_, AppState>, query: String, limit: i64) -> Res<Vec<Value>> {
    let conn = state.db.lock().map_err(err)?;
    let q = query.trim().to_lowercase().replace(' ', "_");
    let mut st = conn
        .prepare_cached(
            "SELECT vendor, product, part, n, kev, crit, latest FROM products
             WHERE ?1 = '' OR product LIKE '%' || ?1 || '%' OR vendor LIKE '%' || ?1 || '%'
             ORDER BY (product = ?1) DESC, n DESC LIMIT ?2",
        )
        .map_err(err)?;
    let rows = st
        .query_map(params![q, limit.clamp(1, 500)], |r| {
            Ok(json!({
                "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "part": r.get::<_, String>(2)?,
                "count": r.get::<_, i64>(3)?, "kev": r.get::<_, i64>(4)?, "critical": r.get::<_, i64>(5)?, "latest": r.get::<_, String>(6)?,
            }))
        })
        .map_err(err)?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

#[tauri::command(async)]
fn product(state: State<'_, AppState>, vendor: String, product: String) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    let idx = versions::load(&conn, &vendor, &product).map_err(err)?;
    let table = idx.table(&conn, 600).map_err(err)?;
    let branches: Vec<Value> = versions::branches(&table)
        .into_iter()
        .map(|(b, rows)| json!({ "branch": b, "versions": rows }))
        .collect();
    let hot = db::cards(
        &conn,
        "WHERE v.id IN (SELECT vuln_id FROM cpe_match WHERE vendor = ?1 AND product = ?2) ORDER BY v.heat DESC LIMIT 24",
        &[&vendor, &product],
    )
    .map_err(err)?;
    let summary = conn
        .query_row(
            "SELECT n, kev, crit, latest, part FROM products WHERE vendor = ?1 AND product = ?2",
            params![vendor, product],
            |r| Ok(json!({ "count": r.get::<_, i64>(0)?, "kev": r.get::<_, i64>(1)?, "critical": r.get::<_, i64>(2)?, "latest": r.get::<_, String>(3)?, "part": r.get::<_, String>(4)? })),
        )
        .unwrap_or(Value::Null);
    Ok(json!({ "vendor": vendor, "product": product, "summary": summary, "branches": branches, "hot": hot, "versions": table.len() }))
}

#[tauri::command(async)]
fn product_version(state: State<'_, AppState>, vendor: String, product: String, version: String, filters: Filters) -> Res<Vec<Card>> {
    let conn = state.db.lock().map_err(err)?;
    let idx = versions::load(&conn, &vendor, &product).map_err(err)?;
    let ids = idx.affecting(&version);
    if ids.is_empty() {
        return Ok(vec![]);
    }
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS pick (id TEXT PRIMARY KEY); DELETE FROM pick;").map_err(err)?;
    {
        let mut st = conn.prepare_cached("INSERT OR IGNORE INTO pick (id) VALUES (?1)").map_err(err)?;
        for id in &ids {
            st.execute([id]).map_err(err)?;
        }
    }
    let mut f = filters;
    if f.sort.is_empty() {
        f.sort = "heat".into();
    }
    let (rows, _) = db::list_where(&conn, &f, "v.id IN (SELECT id FROM pick)", 0, 5000).map_err(err)?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Vulnerability page
// ---------------------------------------------------------------------------

#[tauri::command(async)]
fn vuln(state: State<'_, AppState>, id: String) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    let Some(full) = db::vuln_full(&conn, &id).map_err(err)? else {
        return Err(format!("{id} is not in the local database yet"));
    };
    let _ = db::touch_history(&conn, &id);
    let exploits = db::exploits_for(&conn, &id).map_err(err)?;
    let packages = db::packages_for(&conn, &id).map_err(err)?;
    let fixes = db::fixes_for(&conn, &id).map_err(err)?;
    let mut cwes = Vec::new();
    for c in &full.cwes {
        if let Some(n) = c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()) {
            if let Some(row) = db::cwe(&conn, n, 4).map_err(err)? {
                cwes.push(row);
            }
        }
    }
    let all = taxonomy::categories();
    let cats: Vec<&taxonomy::Category> = full
        .card
        .cats
        .iter()
        .filter_map(|s| all.iter().find(|c| c.slug == s))
        .collect();
    let slugs: Vec<&str> = full.card.cats.iter().map(|s| s.as_str()).collect();
    let msf = exploits.iter().find(|e| e.source == "metasploit").map(|e| e.reference.clone());
    let nuc = exploits.iter().find(|e| e.source == "nuclei").map(|e| e.reference.clone());
    let edb_ids: Vec<i64> = exploits
        .iter()
        .filter(|e| e.source == "exploitdb")
        .filter_map(|e| e.reference.parse().ok())
        .collect();
    let pk: Vec<(String, String, String)> = packages
        .iter()
        .map(|p| (p.ecosystem.clone(), p.name.clone(), p.fixed.clone()))
        .collect();
    let pin = playbook::PlaybookInput {
        cve: &id,
        slugs: &slugs,
        cwes: &full.cwes,
        has_msf: msf.as_deref(),
        has_nuclei: nuc.as_deref(),
        edb_ids: &edb_ids,
        packages: &pk,
    };
    let tools = playbook::tools_for(&pin);
    let fix = playbook::fix_steps(&pin);
    let primers: Vec<playbook::ClassPrimer> = slugs.iter().filter_map(|s| playbook::class_primer(s)).take(4).collect();
    let related = if !full.card.product.is_empty() {
        db::cards(
            &conn,
            "WHERE v.product = ?1 AND v.vendor = ?2 AND v.id <> ?3 ORDER BY v.heat DESC LIMIT 16",
            &[&full.card.product, &full.card.vendor, &id],
        )
        .unwrap_or_default()
    } else {
        vec![]
    };
    let similar = match full.cwes.first() {
        Some(cwe) if cwe.starts_with("CWE-") => db::cards(
            &conn,
            "WHERE (' ' || v.cwes || ' ') LIKE ?1 AND v.id <> ?2 AND (v.kev = 1 OR v.n_msf > 0 OR v.n_edb > 0)
             ORDER BY v.heat DESC LIMIT 16",
            &[&format!("% {cwe} %"), &id],
        )
        .unwrap_or_default(),
        _ => vec![],
    };
    let attack = db::attack_for(&conn, &id, &full.cwes).unwrap_or_default();
    let cpe_products: Vec<Value> = conn
        .prepare_cached("SELECT DISTINCT vendor, product FROM cpe_match WHERE vuln_id = ?1 LIMIT 12")
        .and_then(|mut st| {
            st.query_map(params![id], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)? })))
                .map(|it| it.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();
    Ok(json!({
        "vuln": full,
        "attack": attack,
        "cpe_products": cpe_products,
        "exploits": exploits,
        "packages": packages,
        "fixes": fixes,
        "cwes": cwes,
        "categories": cats,
        "tools": tools,
        "fix": fix,
        "primers": primers,
        "note": db::note(&conn, &id),
        "saved": db::is_saved(&conn, &id),
        "related": related,
        "similar": similar,
    }))
}

#[tauri::command]
async fn enrich(state: State<'_, AppState>, id: String, force: bool) -> Res<Value> {
    let sources = ["cve", "epss", "github", "osv", "cvedetails", "virustotal"];
    let (mut have, need, keys): (serde_json::Map<String, Value>, Vec<&str>, enrich::Keys) = {
        let conn = state.db.lock().map_err(err)?;
        let mut have = serde_json::Map::new();
        let mut need = Vec::new();
        for s in sources {
            match (!force).then(|| db::enrich_get(&conn, &id, s, enrich::max_age(s))).flatten() {
                Some(v) => {
                    have.insert(s.into(), v);
                }
                None => need.push(s),
            }
        }
        let keys = enrich::Keys {
            github: secrets::get(&conn, "github_token"),
            cvedetails: secrets::get(&conn, "cvedetails_key"),
            virustotal: secrets::get(&conn, "vt_key"),
        };
        (have, need, keys)
    };
    let mut errors = Vec::new();
    if !need.is_empty() {
        let (got, errs) = enrich::fetch(&id, &need, &keys).await;
        errors = errs;
        let conn = state.db.lock().map_err(err)?;
        for (k, v) in [("cve", got.cve), ("epss", got.epss), ("github", got.github), ("osv", got.osv), ("cvedetails", got.cvedetails), ("virustotal", got.virustotal)] {
            if let Some(v) = v {
                let _ = db::enrich_put(&conn, &id, k, &v);
                have.insert(k.into(), v);
            }
        }
    }
    have.insert("errors".into(), json!(errors));
    Ok(Value::Object(have))
}

/// Fetch exploit / module / template source to display it in the app.
/// Restricted to the code hosts our feeds point to; cached for a week.
#[tauri::command]
async fn source_code(state: State<'_, AppState>, url: String) -> Res<String> {
    const ALLOWED: &[&str] = &[
        "https://raw.githubusercontent.com/",
        "https://gitlab.com/exploit-database/exploitdb/-/raw/",
    ];
    if !ALLOWED.iter().any(|p| url.starts_with(p)) {
        return Err("This source host is not allowed".into());
    }
    let key = format!("src:{url}");
    {
        let conn = state.db.lock().map_err(err)?;
        if let Some(Value::String(s)) = db::enrich_get(&conn, &key, "src", 7 * 86_400) {
            return Ok(s);
        }
    }
    let c = reqwest::Client::builder()
        .user_agent(feeds::UA)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(err)?;
    let resp = c.get(&url).send().await.map_err(err)?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(err)?;
    let mut text = String::from_utf8_lossy(&bytes[..bytes.len().min(600_000)]).to_string();
    if bytes.len() > 600_000 {
        text.push_str("\n\n[... truncated — open the original for the full file ...]");
    }
    let conn = state.db.lock().map_err(err)?;
    let _ = db::enrich_put(&conn, &key, "src", &Value::String(text.clone()));
    Ok(text)
}

/// The patch itself, parsed. `raw` must be one of the fixes recorded for this
/// vulnerability. A published commit never changes, so it is cached for good.
#[tauri::command]
async fn fix_diff(state: State<'_, AppState>, id: String, raw: String) -> Res<Value> {
    let key = format!("fix:{raw}");
    {
        let conn = state.db.lock().map_err(err)?;
        if !db::fixes_for(&conn, &id).map_err(err)?.iter().any(|f| f.raw == raw) {
            return Err("This patch is not linked to the vulnerability".into());
        }
        if let Some(v) = db::enrich_get(&conn, &key, "fix", i64::MAX / 2) {
            return Ok(v);
        }
    }
    let c = reqwest::Client::builder()
        .user_agent(feeds::UA)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(err)?;
    let mut resp = c.get(&raw).send().await.map_err(err)?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(b) = resp.chunk().await.map_err(err)? {
        buf.extend_from_slice(&b);
        if buf.len() > 4_000_000 {
            break;
        }
    }
    let parsed = patch::parse(&String::from_utf8_lossy(&buf));
    if parsed.files.is_empty() {
        return Err("The project did not return a readable patch".into());
    }
    let v = serde_json::to_value(&parsed).map_err(err)?;
    let conn = state.db.lock().map_err(err)?;
    let _ = db::enrich_put(&conn, &key, "fix", &v);
    Ok(v)
}

#[tauri::command(async)]
fn save_note(state: State<'_, AppState>, id: String, body: String) -> Res<()> {
    let conn = state.db.lock().map_err(err)?;
    db::save_note(&conn, &id, &body).map_err(err)
}

#[tauri::command(async)]
fn toggle_saved(state: State<'_, AppState>, id: String) -> Res<bool> {
    let conn = state.db.lock().map_err(err)?;
    db::toggle_saved(&conn, &id).map_err(err)
}

#[tauri::command(async)]
fn library(state: State<'_, AppState>) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    let saved = db::cards(&conn, "JOIN saved s ON s.vuln_id = v.id ORDER BY s.added DESC LIMIT 1000", &[]).map_err(err)?;
    let history = db::cards(&conn, "JOIN history h ON h.vuln_id = v.id ORDER BY h.seen DESC LIMIT 200", &[]).map_err(err)?;
    let notes = db::cards(&conn, "JOIN notes n ON n.vuln_id = v.id ORDER BY n.updated DESC LIMIT 500", &[]).map_err(err)?;
    Ok(json!({ "saved": saved, "history": history, "notes": notes }))
}

#[tauri::command(async)]
fn stats(state: State<'_, AppState>) -> Res<db::Stats> {
    let conn = state.db.lock().map_err(err)?;
    persisted(&conn, "stats", || db::stats(&conn)).map_err(err)
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

fn start_sync(app: &tauri::AppHandle, full: bool) -> Res<()> {
    let state = app.state::<AppState>();
    if state.sync.lock().map_err(err)?.running {
        return Ok(());
    }
    let opts = {
        let conn = state.db.lock().map_err(err)?;
        sync::options_from_settings(&conn, full)
    };
    state.cancel.store(false, Ordering::Relaxed);
    state.sync.lock().map_err(err)?.running = true;
    let db_path = state.db_path.clone();
    let cache = state.cache_dir.clone();
    let shared = state.sync.clone();
    let cancel = state.cancel.clone();
    let app2 = app.clone();
    std::thread::Builder::new()
        .name("cvedeck-sync".into())
        .spawn(move || {
            let last_emit = Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
            let emit = |s: &sync::Status| {
                // Throttle UI events; always deliver the final one.
                let mut t = last_emit.lock().unwrap();
                if s.running && t.elapsed().as_millis() < 120 {
                    return;
                }
                *t = std::time::Instant::now();
                let _ = app2.emit("sync", s);
            };
            // The window holds its own connection: close it, swap the file, reopen.
            let swap = |staged: &std::path::Path| -> anyhow::Result<()> {
                let st = app2.state::<AppState>();
                {
                    let mut live = st.db.lock().map_err(|_| anyhow::anyhow!("database lock"))?;
                    *live = Connection::open_in_memory()?;
                    let r = snapshot::install(staged, &db_path);
                    *live = db::open(&db_path)?;
                    r?;
                }
                if let Ok(mut h) = st.home_cache.lock() {
                    *h = None;
                }
                let _ = app2.emit("sync-done", ()); // the library can be browsed from here
                Ok(())
            };
            if let Err(e) = sync::run(&db_path, &cache, opts, &shared, &cancel, &emit, &swap) {
                // A run that died early (no network, killed feed) must not look like a
                // success, so the next launch retries after the short backoff.
                if let Ok(c) = crate::db::open(&db_path) {
                    let _ = crate::db::set_setting(&c, "last_sync_failed", &crate::db::now());
                }
                let mut s = shared.lock().unwrap();
                s.running = false;
                s.errors.push(e.to_string());
                s.stage = "Failed".into();
                let _ = app2.emit("sync", &*s);
            }
            if let Some(st) = app2.try_state::<AppState>() {
                if let Ok(mut h) = st.home_cache.lock() {
                    *h = None;
                }
                if let Ok(c) = st.db.lock() {
                    let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                }
            }
            let _ = app2.emit("sync-done", ());
        })
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn sync_start(app: tauri::AppHandle, full: bool) -> Res<()> {
    start_sync(&app, full)
}

#[tauri::command]
fn sync_cancel(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn sync_status(state: State<'_, AppState>) -> Res<sync::Status> {
    Ok(state.sync.lock().map_err(err)?.clone())
}

// ---------------------------------------------------------------------------
// Settings, AI, theme, misc
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SettingsView {
    ai_provider: String,
    ai_model: String,
    ai_base_url: String,
    ai_key_set: bool,
    ui_lang: String,
    github_token_set: bool,
    vt_key_set: bool,
    cvedetails_key_set: bool,
    nvd_api_key_set: bool,
    ai_auto: bool,
    ai_auto_count: i64,
    osv_ecosystems: Vec<String>,
    osv_all: Vec<String>,
    auto_sync_hours: i64,
    data_dir: String,
}

#[tauri::command(async)]
fn get_settings(state: State<'_, AppState>) -> Res<SettingsView> {
    let conn = state.db.lock().map_err(err)?;
    let opts = sync::options_from_settings(&conn, false);
    Ok(SettingsView {
        ai_provider: {
            let p = db::get_setting(&conn, "ai_provider");
            if p.is_empty() { "anthropic".into() } else { p }
        },
        ai_model: db::get_setting(&conn, "ai_model"),
        ai_base_url: db::get_setting(&conn, "ai_base_url"),
        ai_key_set: secrets::is_set(&conn, "ai_key"),
        ui_lang: db::get_setting(&conn, "ui_lang"),
        github_token_set: secrets::is_set(&conn, "github_token"),
        vt_key_set: secrets::is_set(&conn, "vt_key"),
        cvedetails_key_set: secrets::is_set(&conn, "cvedetails_key"),
        nvd_api_key_set: secrets::is_set(&conn, "nvd_api_key"),
        ai_auto: db::get_setting(&conn, "ai_auto") != "0",
        ai_auto_count: db::get_setting(&conn, "ai_auto_count").parse().unwrap_or(12),
        osv_ecosystems: opts.osv,
        osv_all: feeds::osv::ECOSYSTEMS.iter().map(|s| s.to_string()).collect(),
        auto_sync_hours: db::get_setting(&conn, "auto_sync_hours").parse().unwrap_or(12),
        data_dir: state.db_path.parent().map(|p| p.display().to_string()).unwrap_or_default(),
    })
}

#[tauri::command]
fn set_setting(state: State<'_, AppState>, key: String, value: String) -> Res<()> {
    const KEYS: &[&str] = &["ai_provider", "ai_model", "ai_base_url", "ui_lang", "osv_ecosystems", "auto_sync_hours", "ai_auto", "ai_auto_count"];
    let conn = state.db.lock().map_err(err)?;
    if secrets::KEYS.contains(&key.as_str()) {
        return secrets::set(&conn, &key, &value);
    }
    if !KEYS.contains(&key.as_str()) {
        return Err(format!("Unknown setting {key}"));
    }
    db::set_setting(&conn, &key, value.trim()).map_err(err)
}

#[tauri::command]
async fn ai_explain(state: State<'_, AppState>, id: String, question: String) -> Res<String> {
    let ((provider, key, model, base_url), lang, context) = {
        let conn = state.db.lock().map_err(err)?;
        let Some(ctx) = ai::context(&conn, &id) else {
            return Err("Unknown vulnerability".into());
        };
        (ai::settings(&conn), db::get_setting(&conn, "ui_lang"), ctx)
    };
    let text = ai::explain(&provider, &key, &model, &base_url, &context, &question, &lang).await.map_err(err)?;
    if question.trim().is_empty() {
        let conn = state.db.lock().map_err(err)?;
        let _ = db::enrich_put(&conn, &id, "ai", &json!({ "text": text, "model": model, "provider": provider, "at": db::now() }));
    }
    Ok(text)
}

/// "Ask CVEDeck" assistant: one turn, tool calls reported as "chat-step" events.
#[tauri::command]
async fn chat_turn(app: tauri::AppHandle, state: State<'_, AppState>, history: Vec<Value>) -> Res<String> {
    chat::turn(&state.db, history, |name, input| {
        let _ = app.emit("chat-step", json!({ "tool": name, "input": input }));
    })
    .await
    .map_err(err)
}

/// Optional start page (CVEDECK_ROUTE=/v/CVE-2021-44228), used for docs screenshots.
#[tauri::command]
fn startup_route() -> Option<String> {
    std::env::var("CVEDECK_ROUTE").ok().filter(|r| r.starts_with('/'))
}

/// Cached AI write-up (auto-generated after syncs or on demand).
#[tauri::command(async)]
fn ai_cached(state: State<'_, AppState>, id: String) -> Res<Value> {
    let conn = state.db.lock().map_err(err)?;
    Ok(db::enrich_get(&conn, &id, "ai", i64::MAX / 2).unwrap_or(Value::Null))
}

/// The desktop's current theme (~/.config/themes/current.json), so the app
/// follows the user's setup. Returns null when absent.
#[tauri::command]
fn desktop_theme() -> Value {
    let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else {
        return Value::Null;
    };
    std::fs::read_to_string(home.join(".config/themes/current.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null)
}

#[tauri::command]
fn open_url(url: String) -> Res<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Only http(s) URLs are allowed".into());
    }
    #[cfg(target_os = "windows")]
    let cmd = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", &url]).spawn();
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(&url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(&url).spawn();
    cmd.map_err(err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// `CVEDECK_DATA_DIR` moves the library elsewhere (another disk, a USB stick).
fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("CVEDECK_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    directories::BaseDirs::new()
        .map(|b| b.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("io.github.hacker2025998.cvedeck")
}

/// `cvedeck --sync [--full] [--no-osv]`: headless sync with progress on stderr.
fn run_sync_cli(full: bool, no_osv: bool) -> i32 {
    let dir = data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cvedeck: cannot create {}: {e}", dir.display());
        return 1;
    }
    let db_path = dir.join("cvedeck.db");
    let mut opts = match db::open(&db_path) {
        Ok(c) => sync::Options { headless: true, ..sync::options_from_settings(&c, full) },
        Err(e) => {
            eprintln!("cvedeck: cannot open database: {e}");
            return 1;
        }
    };
    if no_osv {
        opts.osv.clear();
    }
    let shared: sync::Shared = Arc::new(Mutex::new(sync::Status::default()));
    let cancel = AtomicBool::new(false);
    let last = Mutex::new((String::new(), std::time::Instant::now()));
    let emit = |s: &sync::Status| {
        let mut l = last.lock().unwrap();
        let line = format!("[{}/{}] {} — {}", s.step, s.steps, s.stage, s.detail);
        if line != l.0 && (l.1.elapsed().as_millis() > 1000 || s.stage != l.0.split(" — ").next().unwrap_or("")) {
            eprintln!("{line}");
            *l = (line, std::time::Instant::now());
        }
    };
    let swap = |staged: &std::path::Path| snapshot::install(staged, &db_path);
    if let Err(e) = sync::run(&db_path, &dir.join("cache"), opts, &shared, &cancel, &emit, &swap) {
        eprintln!("cvedeck: sync failed: {e}");
        return 1;
    }
    let s = shared.lock().unwrap();
    for l in &s.log {
        println!("  {l}");
    }
    for e in &s.errors {
        eprintln!("  ! {e}");
    }
    if let Ok(c) = db::open(&db_path) {
        if let Ok(st) = db::stats(&c) {
            println!(
                "CVEDeck: {} vulnerabilities · {} actively exploited · {} with public exploits · {} Metasploit · {} nuclei · {} GitHub PoC",
                st.total, st.kev, st.with_exploit, st.msf, st.nuclei, st.poc
            );
        }
    }
    if s.errors.is_empty() { 0 } else { 2 }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--sync") {
        let full = args.iter().any(|a| a == "--full");
        let no_osv = args.iter().any(|a| a == "--no-osv");
        std::process::exit(run_sync_cli(full, no_osv));
    }
    if let Some(i) = args.iter().position(|a| a == "--snapshot") {
        // cvedeck --snapshot <dir>: the compressed library and its manifest
        let Some(out) = args.get(i + 1) else {
            eprintln!("usage: cvedeck --snapshot <dir>");
            std::process::exit(1);
        };
        match snapshot::publish(&data_dir().join("cvedeck.db"), std::path::Path::new(out)) {
            Ok(m) => println!("{}", serde_json::to_string_pretty(&m).unwrap_or_default()),
            Err(e) => {
                eprintln!("cvedeck: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--versions") {
        // cvedeck --versions <vendor> <product> [version]: print the version table
        let c = db::open(&data_dir().join("cvedeck.db")).expect("open db");
        let (v, p) = (args.get(i + 1).cloned().unwrap_or_default(), args.get(i + 2).cloned().unwrap_or_default());
        let t = std::time::Instant::now();
        let idx = versions::load(&c, &v, &p).expect("load");
        let table = idx.table(&c, 600).expect("table");
        println!("{v} {p}: {} vulns, {} versions ({:?})", idx.vuln_ids.len(), table.len(), t.elapsed());
        for r in table.iter().take(15) {
            println!("  {:<16} total {:>4}  critical {:>3}  kev {:>3}  exploit {:>3}", r.version, r.total, r.critical, r.kev, r.exploit);
        }
        if let Some(ver) = args.get(i + 3) {
            let ids = idx.affecting(ver);
            println!("{ver}: {} vulns, e.g. {:?}", ids.len(), &ids[..ids.len().min(8)]);
        }
        return;
    }
    if args.iter().any(|a| a == "--reindex") {
        let c = db::open(&data_dir().join("cvedeck.db")).expect("open db");
        let p = |s: &str, d: &str, f: f64| eprintln!("{s} {d} {:.0}%", f * 100.0);
        sync::reindex(&c, &p).expect("reindex");
        let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--latest") {
        // cvedeck --latest [N]: the newest vulnerabilities by publish date.
        let c = db::open(&data_dir().join("cvedeck.db")).expect("open db");
        let limit: i64 = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(20).clamp(1, 200);
        let rows = db::cards(
            &c,
            "WHERE v.published <> '' ORDER BY v.published DESC LIMIT ?1",
            &[&limit],
        )
        .expect("latest");
        for r in rows {
            println!(
                "{:<16} {:<10} {:<8} {}",
                r.id,
                &r.published[..r.published.len().min(10)],
                r.severity,
                r.title
            );
        }
        return;
    }

    tauri::Builder::default()
        .setup(|app| {
            let dir = data_dir();
            std::fs::create_dir_all(&dir)?;
            let db_path = dir.join("cvedeck.db");
            let conn = db::open(&db_path)?;
            // Move any API keys/tokens still stored as plaintext in `settings`
            // into the OS credential store (no-op where none is available).
            secrets::migrate(&conn);
            let hours: i64 = db::get_setting(&conn, "auto_sync_hours").parse().unwrap_or(12);
            let needs_sync = db::get_setting(&conn, "needs_sync") == "1"; // set by a migration
            // `last_sync` is only written by a fully successful run; a failed,
            // cancelled or interrupted run is retried after a short backoff
            // (see sync::auto_sync_due).
            let stale = sync::auto_sync_due(&conn, hours, chrono::Utc::now()) || needs_sync;
            let last = db::get_setting(&conn, "last_sync");
            let failed = db::get_setting(&conn, "last_sync_failed");
            app.manage(AppState {
                db: Mutex::new(conn),
                db_path,
                cache_dir: dir.join("cache"),
                sync: Arc::new(Mutex::new(sync::Status::default())),
                cancel: Arc::new(AtomicBool::new(false)),
                home_cache: Mutex::new(None),
            });
            // Background auto-sync: first run, or when the data is stale.
            eprintln!(
                "cvedeck: auto_sync_hours={hours} last={last:?} failed={failed:?} needs_sync={needs_sync} stale={stale}"
            );
            if stale {
                let h = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    let _ = start_sync(&h, false);
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            categories, home, list, category, search, vuln, products, product, product_version, enrich, source_code, fix_diff, save_note,
            toggle_saved, library, stats, sync_start, sync_cancel, sync_status, get_settings,
            set_setting, ai_explain, ai_cached, chat_turn, startup_route, desktop_theme, open_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running CVEDeck");
}
