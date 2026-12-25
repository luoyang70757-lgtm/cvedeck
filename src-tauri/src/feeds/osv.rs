//! OSV.dev bulk exports — GitHub Security Advisories and the language
//! ecosystems' own databases (PyPA, RustSec, Go vulndb, ...). They add the
//! affected *packages* with their *fixed versions* (what to upgrade to), and
//! advisories that never got a CVE id.

use super::{Batch, Ctx};
use crate::db::{self, VulnIn};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;

type PkgKey = (String, String, String, String);

pub const ECOSYSTEMS: &[&str] = &[
    "PyPI", "npm", "Maven", "Go", "crates.io", "NuGet", "Packagist", "RubyGems", "Pub", "Hex",
    "Hackage", "CRAN", "SwiftURL", "GitHub Actions", "Julia", "opam", "VSCode",
];

pub fn sync(ctx: &Ctx, ecosystems: &[String]) -> Result<(usize, Vec<String>)> {
    let mut total = 0;
    let mut errs: Vec<String> = Vec::new();
    let n = ecosystems.len().max(1) as f64;
    for (i, eco) in ecosystems.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        let url = format!(
            "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip",
            eco.replace(' ', "%20")
        );
        ctx.report("OSV / GitHub Advisories", eco, i as f64 / n);
        match ctx.fetch(&url, "OSV / GitHub Advisories", eco) {
            Ok(Some(path)) => match import_zip(ctx, &path, eco) {
                Ok(n_eco) => {
                    total += n_eco;
                    ctx.commit_meta();
                }
                Err(e) => {
                    ctx.discard_meta();
                    let _ = ctx.conn.execute_batch("ROLLBACK;");
                    if ctx.cancelled() {
                        break;
                    }
                    errs.push(format!("{eco}: {e}"));
                }
            },
            Ok(None) => continue,
            Err(e) => {
                ctx.discard_meta();
                if ctx.cancelled() {
                    break;
                }
                errs.push(format!("{eco}: {e}"));
            }
        }
    }
    ctx.report("OSV / GitHub Advisories", &format!("{total} package advisories"), 1.0);
    Ok((total, errs))
}

fn import_zip(ctx: &Ctx, path: &std::path::Path, eco: &str) -> Result<usize> {
    let f = std::fs::File::open(path)?;
    let mut z = zip::ZipArchive::new(std::io::BufReader::new(f))?;
    let mut existing: HashMap<PkgKey, (String, String)> = HashMap::new();
    {
        let mut st = ctx.conn.prepare(
            "SELECT vuln_id, ecosystem, name, advisory, introduced, fixed
             FROM packages
             WHERE ecosystem = ?1 OR ecosystem LIKE ?2",
        )?;
        let like = format!("{eco}:%");
        let mut rows = st.query(rusqlite::params![eco, like])?;
        while let Some(r) = rows.next()? {
            existing.insert(
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?),
                (r.get(4)?, r.get(5)?),
            );
        }
    }
    let mut seen: HashSet<PkgKey> = HashSet::with_capacity(existing.len());
    let mut b = Batch::begin(ctx.conn, 3000)?;
    let mut n = 0;
    let len = z.len();
    let mut buf = String::new();
    for i in 0..len {
        if ctx.cancelled() {
            drop(b);
            let _ = ctx.conn.execute_batch("ROLLBACK;");
            return Err(anyhow::anyhow!("cancelled"));
        }
        let mut e = match z.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = e.name().to_string();
        // Malicious-package reports are not vulnerabilities in code you run.
        if name.starts_with("MAL-") || !name.ends_with(".json") {
            continue;
        }
        buf.clear();
        if e.read_to_string(&mut buf).is_err() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&buf) else { continue };
        if v["withdrawn"].is_string() {
            continue;
        }
        n += import_entry(ctx, &v, eco, &existing, &mut seen)?;
        b.tick()?;
        if i % 2000 == 0 {
            ctx.report("OSV / GitHub Advisories", &format!("{eco} — {i}/{len}"), -1.0);
        }
    }
    {
        let mut del = ctx.conn.prepare_cached(
            "DELETE FROM packages WHERE vuln_id = ?1 AND ecosystem = ?2 AND name = ?3 AND advisory = ?4",
        )?;
        let mut mark_dirty = ctx.conn.prepare_cached(
            "INSERT INTO vuln_dirty(id) SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM vuln_dirty WHERE id = ?1)",
        )?;
        let mut mark_counts = ctx.conn.prepare_cached(
            "INSERT INTO vuln_counts(id) SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM vuln_counts WHERE id = ?1)",
        )?;
        for k in existing.keys() {
            if !seen.contains(k) {
                del.execute(rusqlite::params![k.0, k.1, k.2, k.3])?;
                mark_dirty.execute(rusqlite::params![k.0])?;
                mark_counts.execute(rusqlite::params![k.0])?;
                b.tick()?;
            }
        }
    }
    b.commit()?;
    Ok(n)
}

fn import_entry(
    ctx: &Ctx,
    v: &Value,
    eco: &str,
    existing: &HashMap<PkgKey, (String, String)>,
    seen: &mut HashSet<PkgKey>,
) -> Result<usize> {
    let osv_id = v["id"].as_str().unwrap_or("").to_string();
    let aliases: Vec<String> = v["aliases"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let mut cves: Vec<String> = aliases.iter().filter(|a| a.starts_with("CVE-")).cloned().collect();
    if osv_id.starts_with("CVE-") {
        cves.push(osv_id.clone());
    }
    // Advisory without CVE: give it a stable canonical id (GHSA preferred).
    let canonical = if cves.is_empty() {
        let ghsa = if osv_id.starts_with("GHSA-") {
            Some(osv_id.clone())
        } else {
            aliases.iter().find(|a| a.starts_with("GHSA-")).cloned()
        };
        vec![ghsa.unwrap_or_else(|| osv_id.clone())]
    } else {
        cves
    };

    let summary = v["summary"].as_str().unwrap_or("").trim().to_string();
    let details = v["details"].as_str().unwrap_or("").trim().to_string();
    let description = match (summary.is_empty(), details.is_empty()) {
        (false, false) if !details.starts_with(&summary) => format!("{summary}. {details}"),
        (_, false) => details.clone(),
        _ => summary.clone(),
    };

    // Severity: CVSS vector -> computed base score; else GHSA's label.
    let mut cvss: Option<f64> = None;
    let mut vector = String::new();
    let mut version = String::new();
    if let Some(sev) = v["severity"].as_array() {
        for s in sev {
            let score = s["score"].as_str().unwrap_or("");
            if score.starts_with("CVSS:3") {
                cvss = cvss3_base(score);
                vector = score.to_string();
                version = score[5..8].to_string();
                break;
            } else if score.starts_with("CVSS:4") && vector.is_empty() {
                vector = score.to_string();
                version = "4.0".into();
            }
        }
    }
    let mut severity = cvss.map(|s| super::nvd::sev_from_score(s).to_string()).unwrap_or_default();
    if severity.is_empty() {
        severity = match v["database_specific"]["severity"].as_str().unwrap_or("").to_uppercase().as_str() {
            "MODERATE" => "MEDIUM".into(),
            s @ ("CRITICAL" | "HIGH" | "MEDIUM" | "LOW") => s.into(),
            _ => String::new(),
        };
    }
    let cwes: Vec<String> = v["database_specific"]["cwe_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let refs: Vec<Value> = v["references"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(60)
                .map(|r| json!({ "url": r["url"], "tags": [r["type"].as_str().unwrap_or("WEB")], "source": "osv" }))
                .collect()
        })
        .unwrap_or_default();

    let mut pkgs: Vec<(String, String, String, String)> = Vec::new(); // eco, name, introduced, fixed
    let mut first_pkg = String::new();
    if let Some(aff) = v["affected"].as_array() {
        for a in aff {
            let pe = a["package"]["ecosystem"].as_str().unwrap_or(eco).to_string();
            let pn = a["package"]["name"].as_str().unwrap_or("").to_string();
            if pn.is_empty() {
                continue;
            }
            if first_pkg.is_empty() {
                first_pkg = pn.clone();
            }
            let mut any = false;
            if let Some(ranges) = a["ranges"].as_array() {
                for r in ranges {
                    let mut intro = String::new();
                    let mut fixed = String::new();
                    if let Some(evs) = r["events"].as_array() {
                        for e in evs {
                            if let Some(x) = e["introduced"].as_str() {
                                intro = x.to_string();
                            }
                            if let Some(x) = e["fixed"].as_str() {
                                fixed = x.to_string();
                            }
                            if let Some(x) = e["last_affected"].as_str() {
                                if fixed.is_empty() {
                                    fixed = format!("> {x}");
                                }
                            }
                        }
                    }
                    if r["type"].as_str() == Some("GIT") {
                        continue; // commit hashes, not versions
                    }
                    pkgs.push((pe.clone(), pn.clone(), intro, fixed));
                    any = true;
                }
            }
            if !any {
                pkgs.push((pe, pn, String::new(), String::new()));
            }
        }
    }

    // Commit links: advisories tag them FIX, or just WEB. GIT ranges name the
    // fixing commit explicitly.
    let mut fixes = crate::patch::from_refs(&Value::Array(refs.clone()));
    for r in v["affected"].as_array().into_iter().flatten().flat_map(|a| a["ranges"].as_array().into_iter().flatten()) {
        let repo = r["repo"].as_str().unwrap_or("").trim_end_matches('/').trim_end_matches(".git");
        for h in r["events"].as_array().into_iter().flatten().filter_map(|e| e["fixed"].as_str()) {
            if r["type"] == "GIT" {
                if let Some(f) = crate::patch::from_url(&format!("{repo}/commit/{h}"), true) {
                    fixes.push(f);
                }
            }
        }
    }

    let mut written = 0;
    for id in &canonical {
        let vin = VulnIn {
            id: id.clone(),
            description: description.clone(),
            published: super::norm_date(v["published"].as_str().unwrap_or("")),
            modified: super::norm_date(v["modified"].as_str().unwrap_or("")),
            status: "OSV".into(),
            cvss,
            cvss_vector: vector.clone(),
            cvss_version: version.clone(),
            severity: severity.clone(),
            vendor: eco.to_string(),
            product: first_pkg.clone(),
            cwes: cwes.clone(),
            cpes: vec![],
            refs: refs.clone(),
            affected: vec![],
            aliases: {
                let mut a = aliases.clone();
                a.push(osv_id.clone());
                a.retain(|x| x != id);
                a.sort();
                a.dedup();
                a
            },
            kev_name: String::new(),
            alt_title: summary.clone(),
            source: "osv".into(),
        };
        if id.starts_with("CVE-") {
            // NVD stays authoritative for CVEs; only create the row if NVD lacks it,
            // and remember the advisory's short summary + aliases.
            if !db::insert_vuln_if_missing(ctx.conn, &vin)? {
                ctx.conn.execute(
                    "UPDATE vulns SET
                        aliases = TRIM(aliases || ' ' || ?2),
                        cwes = CASE WHEN cwes = '' OR cwes LIKE 'NVD-%' THEN ?3 ELSE cwes END,
                        cvss = COALESCE(cvss, ?4),
                        severity = CASE WHEN severity = '' THEN ?5 ELSE severity END
                     WHERE id = ?1 AND instr(aliases, ?6) = 0",
                    rusqlite::params![id, vin.aliases.join(" "), cwes.join(" "), cvss, severity, osv_id],
                )?;
            }
            if !summary.is_empty() {
                ctx.conn.execute(
                    "UPDATE vulns SET alt_title = ?2 WHERE id = ?1 AND alt_title = ''",
                    rusqlite::params![id, summary],
                )?;
            }
        } else {
            db::upsert_vuln(ctx.conn, &vin)?;
        }
        for f in &fixes {
            db::add_fix(ctx.conn, id, f)?;
        }
        for (pe, pn, intro, fixed) in &pkgs {
            let key: PkgKey = (id.clone(), pe.clone(), pn.clone(), osv_id.clone());
            let first_seen = seen.insert(key.clone());
            let unchanged = first_seen
                && existing
                    .get(&key)
                    .is_some_and(|(oi, of)| oi == intro && of == fixed);
            if !unchanged {
                db::upsert_package(ctx.conn, id, pe, pn, intro, fixed, &osv_id)?;
            }
            written += 1;
        }
    }
    Ok(written)
}

/// CVSS v3.x base score from a vector string (FIRST specification).
pub fn cvss3_base(vector: &str) -> Option<f64> {
    let mut m = std::collections::HashMap::new();
    for part in vector.split('/').skip(1) {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    let av = match *m.get("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let ac = match *m.get("AC")? { "L" => 0.77, "H" => 0.44, _ => return None };
    let ui = match *m.get("UI")? { "N" => 0.85, "R" => 0.62, _ => return None };
    let changed = *m.get("S")? == "C";
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => return None })
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    Some(roundup(raw))
}

fn roundup(x: f64) -> f64 {
    let i = (x * 100000.0).round() as i64;
    if i % 10000 == 0 {
        i as f64 / 100000.0
    } else {
        ((i / 10000) as f64 + 1.0) / 10.0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cvss() {
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:L"), Some(8.5));
        assert_eq!(super::cvss3_base("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(8.1));
    }
}
