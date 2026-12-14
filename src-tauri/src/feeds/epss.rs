//! FIRST EPSS — probability that a CVE is exploited in the next 30 days.

use super::{Batch, Ctx};
use anyhow::Result;
use rusqlite::params;
use std::io::BufRead;

const URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("EPSS", "exploit prediction scores", -1.0);
    let Some(path) = ctx.fetch(URL, "EPSS", "EPSS scores")? else {
        ctx.report("EPSS", "up to date", 1.0);
        return Ok(0);
    };
    let r = std::io::BufReader::new(super::gz_reader(&path)?);
    let mut b = Batch::begin(ctx.conn, 20000)?;
    let mut st = ctx
        .conn
        .prepare_cached("UPDATE vulns SET epss = ?2, epss_pct = ?3 WHERE id = ?1 AND (epss IS NOT ?2 OR epss_pct IS NOT ?3)")?;
    let mut n = 0;
    for line in r.lines() {
        let line = line?;
        if line.starts_with('#') || line.starts_with("cve,") {
            continue;
        }
        let mut it = line.split(',');
        let (Some(id), Some(e), Some(p)) = (it.next(), it.next(), it.next()) else { continue };
        let (Ok(e), Ok(p)) = (e.parse::<f64>(), p.parse::<f64>()) else { continue };
        st.execute(params![id, e, p])?;
        n += 1;
        b.tick()?;
        if n % 50000 == 0 {
            ctx.report("EPSS", &format!("{n} scores"), -1.0);
        }
    }
    drop(st);
    b.commit()?;
    ctx.commit_meta();
    ctx.report("EPSS", &format!("{n} scores"), 1.0);
    Ok(n)
}
