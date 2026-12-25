//! Prebuilt library: one compressed copy of the database, published every day
//! on the project's GitHub releases (.github/workflows/library.yml).
//!
//! `publish` writes it from a synced database, without anything personal.
//! `fetch` + `install` use it on a first launch instead of reading every feed.
//! Any failure leaves the local database as it was, and the normal sync runs.

use crate::db;
use crate::feeds::Ctx;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

pub const STAGE: &str = "Prebuilt library";
const BASE: &str = "https://github.com/HACKER2025998/cvedeck/releases/download/library";
const MANIFEST: &str = "library.json";
/// Tables that belong to the user. Never published, always carried over.
const USER_TABLES: [&str; 4] = ["notes", "saved", "history", "enrich"];
/// The only settings that describe the library and not the user.
const LIBRARY_SETTINGS: &str = "'nvd_full_done','last_sync'";
const MAX_DB: u64 = 16 << 30;

#[derive(Serialize, Deserialize, Debug)]
pub struct Manifest {
    pub schema: i64,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub db_size: u64,
    /// Time of the sync the copy was made from.
    pub synced: String,
    pub newest: String,
    pub vulns: i64,
    pub kev: i64,
    pub with_exploit: i64,
    pub with_patch: i64,
    pub packages: i64,
}

impl Manifest {
    fn check(&self) -> Result<()> {
        ensure!(self.schema <= db::SCHEMA_VERSION, "it needs a newer CVEDeck");
        let name_ok = self.file.ends_with(".db.zst")
            && !self.file.contains("..")
            && self.file.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
        ensure!(name_ok, "unexpected file name");
        ensure!(self.db_size <= MAX_DB && self.size <= MAX_DB, "unexpected size");
        Ok(())
    }
}

/// `CVEDECK_LIBRARY_URL` points to a mirror; "off" always builds from the feeds.
fn base() -> Option<String> {
    match std::env::var("CVEDECK_LIBRARY_URL") {
        Ok(v) if v == "off" => None,
        Ok(v) if !v.is_empty() => Some(v.trim_end_matches('/').to_string()),
        _ => Some(BASE.to_string()),
    }
}

/// Download, verify and unpack the published library next to `db_path`.
/// `Ok(None)`: turned off.
pub fn fetch(ctx: &Ctx, db_path: &Path) -> Result<Option<(PathBuf, Manifest)>> {
    let Some(base) = base() else { return Ok(None) };
    ctx.report(STAGE, "looking for the latest copy", -1.0);
    let m: Manifest = ctx.rt.block_on(async {
        let r = ctx.http.get(format!("{base}/{MANIFEST}")).timeout(std::time::Duration::from_secs(30)).send().await?;
        anyhow::Ok(r.error_for_status()?.json().await?)
    })?;
    m.check()?;
    let packed = ctx.cache.join("library.db.zst");
    let staged = db_path.with_extension("db.new");
    let r = download(ctx, &format!("{base}/{}", m.file), &m, &packed).and_then(|_| unpack(ctx, &packed, &m, &staged));
    let _ = std::fs::remove_file(&packed);
    if let Err(e) = r {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    Ok(Some((staged, m)))
}

fn download(ctx: &Ctx, url: &str, m: &Manifest, to: &Path) -> Result<()> {
    let mut last = anyhow!("no attempt");
    for attempt in 1..=3u64 {
        if attempt > 1 {
            ctx.report(STAGE, &format!("retry {attempt} ({last})"), -1.0);
            std::thread::sleep(std::time::Duration::from_secs(3 * attempt));
        }
        let res: Result<()> = ctx.rt.block_on(async {
            // Two hours: about 30 KB/s is enough.
            let req = ctx.http.get(url).timeout(std::time::Duration::from_secs(7200));
            let mut resp = req.send().await?.error_for_status()?;
            let mut f = BufWriter::new(File::create(to)?);
            let mut hash = Sha256::new();
            let mut got = 0u64;
            let mut tick = std::time::Instant::now();
            while let Some(chunk) = resp.chunk().await? {
                ensure!(!ctx.cancelled(), "cancelled");
                got += chunk.len() as u64;
                ensure!(got <= m.size, "larger than announced");
                hash.update(&chunk);
                f.write_all(&chunk)?;
                if tick.elapsed().as_millis() > 250 {
                    tick = std::time::Instant::now();
                    let mb = |b: u64| b as f64 / 1_048_576.0;
                    ctx.report(STAGE, &format!("downloading {:.0} / {:.0} MB", mb(got), mb(m.size)), got as f64 / m.size as f64);
                }
            }
            f.flush()?;
            ensure!(hex(&hash.finalize()) == m.sha256.to_lowercase(), "checksum does not match");
            Ok(())
        });
        match res {
            Ok(()) => return Ok(()),
            Err(e) if ctx.cancelled() => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn unpack(ctx: &Ctx, packed: &Path, m: &Manifest, to: &Path) -> Result<()> {
    let mut z = zstd::stream::read::Decoder::new(File::open(packed)?)?;
    let mut out = BufWriter::with_capacity(1 << 20, File::create(to)?);
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    loop {
        ensure!(!ctx.cancelled(), "cancelled");
        let n = z.read(&mut buf)?;
        if n == 0 {
            break;
        }
        done += n as u64;
        ensure!(done <= m.db_size, "larger than announced");
        out.write_all(&buf[..n])?;
        ctx.report(STAGE, "unpacking", done as f64 / m.db_size.max(1) as f64);
    }
    out.flush()?;
    out.get_ref().sync_all()?;
    ensure!(done == m.db_size, "incomplete copy");
    Ok(())
}

/// Replace the database at `db_path` with `staged`, keeping the user's data.
/// Every connection to `db_path` must be closed: this fails if one is not.
pub fn install(staged: &Path, db_path: &Path) -> Result<()> {
    let r = carry_over(staged, db_path).and_then(|_| Ok(std::fs::rename(staged, db_path)?));
    if r.is_err() {
        for ext in ["db.new", "db.new-wal", "db.new-shm"] {
            let _ = std::fs::remove_file(db_path.with_extension(ext));
        }
    }
    r
}

fn carry_over(staged: &Path, db_path: &Path) -> Result<()> {
    {
        // Leaving WAL mode needs the database to ourselves. It also folds the
        // journal in, so no -wal file outlives the old database.
        let old = Connection::open(db_path)?;
        old.busy_timeout(std::time::Duration::from_secs(5))?;
        let mode: String = old
            .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
            .context("the library is open in another program")?;
        ensure!(mode == "delete", "the library is open in another program");
    }
    let new = db::open(staged)?; // also brings an older copy to this schema
    let n: i64 = new.query_row("SELECT COUNT(*) FROM vulns", [], |r| r.get(0))?;
    ensure!(n > 1000, "the copy is empty");
    new.execute("ATTACH DATABASE ?1 AS old", params![db_path.to_string_lossy()])?;
    new.execute_batch("BEGIN")?;
    for t in USER_TABLES {
        new.execute_batch(&format!("INSERT OR REPLACE INTO main.{t} SELECT * FROM old.{t};"))?;
    }
    new.execute_batch(&format!(
        "INSERT OR REPLACE INTO main.settings SELECT * FROM old.settings
         WHERE key NOT IN ({LIBRARY_SETTINGS},'needs_sync') AND key NOT LIKE 'cache:%';
         COMMIT; DETACH old; PRAGMA journal_mode=DELETE;"
    ))?;
    new.close().map_err(|(_, e)| e)?;
    Ok(())
}

/// `cvedeck --snapshot <dir>`: write the compressed library and its manifest.
pub fn publish(db_path: &Path, dir: &Path) -> Result<Manifest> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("library.tmp.db");
    let _ = std::fs::remove_file(&tmp);
    let r = publish_from(db_path, &tmp, dir);
    let _ = std::fs::remove_file(&tmp);
    r
}

fn publish_from(db_path: &Path, tmp: &Path, dir: &Path) -> Result<Manifest> {
    {
        let src = Connection::open(db_path)?;
        src.busy_timeout(std::time::Duration::from_secs(30))?;
        src.execute("VACUUM INTO ?1", params![tmp.to_string_lossy()])?;
    }
    let c = Connection::open(tmp)?;
    for t in USER_TABLES {
        c.execute_batch(&format!("DELETE FROM {t};"))?;
    }
    c.execute_batch(&format!("DELETE FROM settings WHERE key NOT IN ({LIBRARY_SETTINGS});"))?;
    // VACUUM renumbers the rows the search index points to, so the index is
    // emptied before and rebuilt after. It also wipes what was just deleted.
    c.execute_batch(
        "INSERT INTO vulns_fts(vulns_fts) VALUES('delete-all');
         VACUUM;
         INSERT INTO vulns_fts(vulns_fts) VALUES('rebuild');",
    )?;
    let schema: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(schema == db::SCHEMA_VERSION, "database schema {schema} is not current");
    let ok: String = c.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    ensure!(ok == "ok", "database check: {ok}");
    let s = db::stats(&c)?;
    // A feed that silently failed must not replace yesterday's good copy.
    for (what, n, min) in [
        ("vulnerabilities", s.total, 400_000),
        ("exploited in the wild", s.kev, 1_500),
        ("with a public exploit", s.with_exploit, 35_000),
        ("Metasploit", s.msf, 2_500),
        ("nuclei", s.nuclei, 4_000),
        ("GitHub PoC", s.poc, 10_000),
        ("packages", s.packages, 80_000),
        ("with patch code", s.fix, 60_000),
        ("CWE", s.cwe, 800),
    ] {
        if n < min {
            bail!("only {n} {what} (at least {min} expected): not publishing");
        }
    }
    c.close().map_err(|(_, e)| e)?;

    let day: String = s.last_sync.chars().filter(|c| c.is_ascii_digit()).take(8).collect();
    ensure!(day.len() == 8, "the library was never synced");
    let file = format!("cvedeck-library-{day}.db.zst");
    let out = dir.join(&file);
    let mut z = zstd::stream::write::Encoder::new(File::create(&out)?, 19)?;
    z.include_checksum(true)?;
    z.long_distance_matching(true)?;
    z.window_log(27)?; // the largest a decoder accepts by default
    z.multithread(std::thread::available_parallelism().map_or(1, |n| n.get() as u32))?;
    let db_size = std::io::copy(&mut BufReader::with_capacity(1 << 20, File::open(tmp)?), &mut z)?;
    z.finish()?.sync_all()?;

    let mut hash = Sha256::new();
    let size = std::io::copy(&mut File::open(&out)?, &mut hash)?;
    let m = Manifest {
        schema,
        file,
        size,
        sha256: hex(&hash.finalize()),
        db_size,
        synced: s.last_sync,
        newest: s.newest,
        vulns: s.total,
        kev: s.kev,
        with_exploit: s.with_exploit,
        with_patch: s.fix,
        packages: s.packages,
    };
    std::fs::write(dir.join(MANIFEST), serde_json::to_string_pretty(&m)? + "\n")?;
    Ok(m)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(file: &str, schema: i64) -> Manifest {
        Manifest {
            schema, file: file.into(), size: 1, sha256: String::new(), db_size: 1, synced: String::new(),
            newest: String::new(), vulns: 0, kev: 0, with_exploit: 0, with_patch: 0, packages: 0,
        }
    }

    #[test]
    fn manifest_is_checked() {
        assert!(manifest("cvedeck-library-20261219.db.zst", db::SCHEMA_VERSION).check().is_ok());
        assert!(manifest("cvedeck-library-20261219.db.zst", db::SCHEMA_VERSION + 1).check().is_err());
        assert!(manifest("../x.db.zst", db::SCHEMA_VERSION).check().is_err());
        assert!(manifest("a/b.db.zst", db::SCHEMA_VERSION).check().is_err());
        assert!(manifest("x.exe", db::SCHEMA_VERSION).check().is_err());
    }

    #[test]
    fn install_keeps_user_data_and_refuses_an_open_library() {
        let dir = std::env::temp_dir().join(format!("cvedeck-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (live, staged) = (dir.join("cvedeck.db"), dir.join("cvedeck.db.new"));
        let make_staged = || {
            let c = db::open(&staged).unwrap();
            c.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 1500)
                 INSERT INTO vulns (id) SELECT 'CVE-2026-' || i FROM n;
                 INSERT INTO settings VALUES ('last_sync','new'), ('nvd_full_done','1');",
            )
            .unwrap();
        };
        make_staged();
        let user = db::open(&live).unwrap();
        user.execute_batch(
            "INSERT INTO notes VALUES ('CVE-2026-1','mine','now');
             INSERT INTO settings VALUES ('ai_key','secret'), ('last_sync','old'), ('cache:home','x');",
        )
        .unwrap();

        assert!(install(&staged, &live).is_err(), "still open");
        assert_eq!(db::get_setting(&user, "last_sync"), "old");
        drop(user);

        make_staged();
        install(&staged, &live).unwrap();
        let c = db::open(&live).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM vulns", [], |r| r.get(0)).unwrap();
        let note: String = c.query_row("SELECT body FROM notes", [], |r| r.get(0)).unwrap();
        assert_eq!((n, note.as_str()), (1500, "mine"));
        assert_eq!(db::get_setting(&c, "ai_key"), "secret");
        assert_eq!(db::get_setting(&c, "last_sync"), "new");
        assert_eq!(db::get_setting(&c, "cache:home"), "");
        assert!(!staged.exists());
        drop(c);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
