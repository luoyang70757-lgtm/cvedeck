//! Patch code: find the commits / pull requests that fixed a vulnerability in
//! its references, and turn the published patch into something the UI can show
//! (message, files, hunks, removed = vulnerable lines, added = fixed lines).
//!
//! Only well-known forges are recognised, and the download URL is always built
//! here from a validated owner / repo / hash, never taken from the feed as is.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fix {
    pub url: String,  // page to open in a browser
    pub raw: String,  // .patch / .diff to download
    pub repo: String, // "apache/httpd"
    pub rev: String,  // commit hash or "#123"
    pub kind: String, // commit | pull
    pub tagged: bool, // the source explicitly labels it as a patch
}

const GITLABS: &[&str] = &["gitlab.com", "gitlab.freedesktop.org", "gitlab.gnome.org", "salsa.debian.org"];

fn is_hash(s: &str) -> bool {
    (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Leading hex digits ("9d22…#diff-1", "9d22….patch").
fn lead_hash(s: &str) -> &str {
    let n = s.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    &s[..n]
}

pub fn from_url(url: &str, tagged: bool) -> Option<Fix> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let (host, path) = rest.split_once('/')?;
    let host = host.trim_start_matches("www.").to_lowercase();
    let seg: Vec<&str> = path.split(['?', '#']).next()?.split('/').filter(|s| !s.is_empty()).collect();

    if host == "github.com" && seg.len() >= 4 && is_name(seg[0]) && is_name(seg[1]) {
        let repo = format!("{}/{}", seg[0], seg[1]);
        let commit = match (seg[2], seg.get(4)) {
            ("commit" | "commits", _) => Some(lead_hash(seg[3])),
            ("pull", Some(&"commits")) => seg.get(5).map(|s| lead_hash(s)),
            _ => None,
        };
        if let Some(h) = commit.filter(|h| is_hash(h)) {
            let page = format!("https://github.com/{repo}/commit/{h}");
            return Some(Fix { raw: format!("{page}.patch"), url: page, repo, rev: h.into(), kind: "commit".into(), tagged });
        }
        if seg[2] == "pull" {
            let n: u64 = seg[3].parse().ok()?;
            let page = format!("https://github.com/{repo}/pull/{n}");
            return Some(Fix { raw: format!("{page}.diff"), url: page, repo, rev: format!("#{n}"), kind: "pull".into(), tagged });
        }
        return None;
    }
    if host == "git.kernel.org" {
        // /stable/c/<hash>  or  …/linux.git/commit/?id=<hash>
        let h = if seg.first() == Some(&"stable") && seg.get(1) == Some(&"c") {
            lead_hash(seg.get(2)?)
        } else if path.contains("/linux") {
            lead_hash(path.split("id=").nth(1).or_else(|| path.split("h=").nth(1))?)
        } else {
            return None;
        };
        if !is_hash(h) {
            return None;
        }
        // kernel.org blocks automated clients; the stable maintainers' GitHub
        // mirror carries the same commits, backports included.
        return Some(Fix {
            url: format!("https://git.kernel.org/stable/c/{h}"),
            raw: format!("https://github.com/gregkh/linux/commit/{h}.patch"),
            repo: "linux".into(),
            rev: h.into(),
            kind: "commit".into(),
            tagged: true,
        });
    }
    if GITLABS.contains(&host.as_str()) {
        let i = seg.iter().position(|s| *s == "commit")?;
        let h = lead_hash(seg.get(i + 1)?);
        let end = if i > 0 && seg[i - 1] == "-" { i - 1 } else { i };
        if !is_hash(h) || end < 2 || !seg[..end].iter().all(|s| is_name(s)) {
            return None;
        }
        let repo = seg[..end].join("/");
        let page = format!("https://{host}/{repo}/-/commit/{h}");
        return Some(Fix { raw: format!("{page}.patch"), url: page, repo, rev: h.into(), kind: "commit".into(), tagged });
    }
    None
}

/// Every fix found in a `refs` JSON list. A link tagged only as an exploit is
/// PoC code, not a patch.
pub fn from_refs(refs: &Value) -> Vec<Fix> {
    let mut out: Vec<Fix> = Vec::new();
    for r in refs.as_array().into_iter().flatten() {
        let tag = |t: &str| r["tags"].as_array().is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(t))));
        let tagged = tag("patch") || tag("fix");
        if tag("exploit") && !tagged {
            continue;
        }
        if let Some(f) = r["url"].as_str().and_then(|u| from_url(u, tagged)) {
            match out.iter_mut().find(|x| x.raw == f.raw) {
                Some(x) => x.tagged |= f.tagged,
                None => out.push(f),
            }
        }
    }
    out
}

// ------------------------------------------------------------------ parsing

#[derive(Debug, Serialize, Default)]
pub struct Line {
    pub t: char, // ' ' | '-' | '+'
    pub s: String,
    pub o: u32, // line number before (0 = none)
    pub n: u32, // line number after
}
#[derive(Debug, Serialize, Default)]
pub struct Hunk {
    pub context: String,
    pub lines: Vec<Line>,
}
#[derive(Debug, Serialize, Default)]
pub struct FileDiff {
    pub path: String,
    pub status: String, // modified | added | deleted | renamed
    pub role: String,   // code | test | docs
    pub added: usize,
    pub removed: usize,
    pub binary: bool,
    pub cut: bool, // too long: the rest is on the project page
    pub hunks: Vec<Hunk>,
}
#[derive(Debug, Serialize, Default)]
pub struct Patch {
    pub subject: String,
    pub author: String,
    pub date: String,
    pub message: String,
    pub commits: usize,
    pub added: usize,
    pub removed: usize,
    pub files: Vec<FileDiff>,
    pub more_files: usize,
}

const MAX_FILES: usize = 40;
const MAX_LINES: usize = 500;

fn role(path: &str) -> &'static str {
    let p = path.to_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let dir = |d: &str| p.starts_with(&format!("{d}/")) || p.contains(&format!("/{d}/"));
    if ["test", "tests", "__tests__", "spec", "specs", "testing", "testdata", "fixtures"].iter().any(|d| dir(d))
        || name.starts_with("test_") || name.contains("_test.") || name.contains(".test.") || name.contains(".spec.") || name.contains("test.java")
    {
        "test"
    } else if name.ends_with(".md") || name.ends_with(".rst") || name.ends_with(".txt") || name.starts_with("change") || name.starts_with("news")
        || name.ends_with(".lock") || name == "package-lock.json" || dir("docs") || dir("doc") || dir(".changeset") || dir("changes-entries")
    {
        "docs"
    } else {
        "code"
    }
}

/// "@@ -10,7 +10,9 @@ fn name()" -> (10, 7, 10, 9, "fn name()")
fn hunk_head(l: &str) -> Option<(u32, u32, u32, u32, String)> {
    let (range, ctx) = l.strip_prefix("@@ -")?.split_once(" @@")?;
    let (a, b) = range.split_once(" +")?;
    let p = |s: &str| -> Option<(u32, u32)> {
        match s.split_once(',') {
            Some((x, y)) => Some((x.parse().ok()?, y.parse().ok()?)),
            None => Some((s.parse().ok()?, 1)),
        }
    };
    let ((os, oc), (ns, nc)) = (p(a)?, p(b)?);
    Some((os, oc, ns, nc, ctx.trim().to_string()))
}

/// Parse `git format-patch` output (one or more commits) or a plain diff.
pub fn parse(text: &str) -> Patch {
    let mut p = Patch::default();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    // Mail headers of the first commit.
    if lines.first().is_some_and(|l| l.starts_with("From ")) {
        i = 1;
        let mut last = "";
        while i < lines.len() && !lines[i].is_empty() {
            let l = lines[i];
            if let Some(v) = l.strip_prefix("Subject: ") {
                p.subject = v.split_once("] ").filter(|_| v.starts_with("[PATCH")).map(|x| x.1).unwrap_or(v).to_string();
                last = "s";
            } else if let Some(v) = l.strip_prefix("From: ") {
                p.author = v.split(" <").next().unwrap_or(v).trim_matches('"').to_string();
                last = "";
            } else if let Some(v) = l.strip_prefix("Date: ") {
                p.date = chrono::DateTime::parse_from_rfc2822(v).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
                last = "";
            } else if l.starts_with(' ') && last == "s" {
                p.subject.push_str(l);
            }
            i += 1;
        }
        let start = i;
        while i < lines.len() && lines[i] != "---" && !lines[i].starts_with("diff --git ") {
            i += 1;
        }
        p.message = lines[start..i].join("\n").trim().to_string();
        p.commits = 1;
    }
    let mut files: Vec<FileDiff> = Vec::new();
    while i < lines.len() {
        let l = lines[i];
        i += 1;
        if let Some(r) = l.strip_prefix("diff --git ") {
            let path = r.rsplit_once(" b/").map(|x| x.1).unwrap_or(r).trim_matches('"').to_string();
            files.push(FileDiff { role: role(&path).into(), path, status: "modified".into(), ..Default::default() });
            continue;
        }
        if l.starts_with("From ") && lines.get(i).is_some_and(|n| n.starts_with("From: ")) {
            p.commits += 1;
            continue;
        }
        let Some(f) = files.last_mut() else { continue };
        if l.starts_with("new file mode") {
            f.status = "added".into();
        } else if l.starts_with("deleted file mode") {
            f.status = "deleted".into();
        } else if l.starts_with("rename to ") {
            f.status = "renamed".into();
        } else if l.starts_with("Binary files ") || l == "GIT binary patch" {
            f.binary = true;
        } else if let Some((mut o, mut oc, mut n, mut nc, context)) = hunk_head(l) {
            // Consume exactly the announced number of lines, so a removed line
            // such as "-- " or the mail signature is never misread.
            let mut h = Hunk { context, lines: vec![] };
            while (oc > 0 || nc > 0) && i < lines.len() {
                let b = lines[i];
                i += 1;
                let (t, s) = match b.chars().next() {
                    Some('\\') => continue,
                    Some(c @ ('-' | '+' | ' ')) => (c, &b[1..]),
                    None => (' ', ""),
                    Some(_) => break,
                };
                let (lo, ln) = match t {
                    '-' => (o, 0),
                    '+' => (0, n),
                    _ => (o, n),
                };
                if t != '+' {
                    o += 1;
                    oc = oc.saturating_sub(1);
                }
                if t != '-' {
                    n += 1;
                    nc = nc.saturating_sub(1);
                }
                match t {
                    '-' => f.removed += 1,
                    '+' => f.added += 1,
                    _ => {}
                }
                let kept: usize = f.hunks.iter().map(|h| h.lines.len()).sum::<usize>() + h.lines.len();
                if kept < MAX_LINES {
                    h.lines.push(Line { t, s: s.chars().take(400).collect(), o: lo, n: ln });
                } else {
                    f.cut = true;
                }
            }
            if !h.lines.is_empty() {
                f.hunks.push(h);
            }
        }
    }
    p.added = files.iter().map(|f| f.added).sum();
    p.removed = files.iter().map(|f| f.removed).sum();
    // The vulnerable code first, then tests, then changelogs.
    files.sort_by_key(|f| match f.role.as_str() { "code" => 0, "test" => 1, _ => 2 });
    p.more_files = files.len().saturating_sub(MAX_FILES);
    files.truncate(MAX_FILES);
    p.files = files;
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn urls() {
        let f = from_url("https://github.com/apache/httpd/commit/e150697086e70c552b2588f369f2d17815cb1782#diff-1", true).unwrap();
        assert_eq!(f.raw, "https://github.com/apache/httpd/commit/e150697086e70c552b2588f369f2d17815cb1782.patch");
        assert_eq!(from_url("https://github.com/a/b/pull/12/files", false).unwrap().raw, "https://github.com/a/b/pull/12.diff");
        assert_eq!(from_url("https://github.com/a/b/pull/12/commits/abcdef1234", false).unwrap().kind, "commit");
        let k = from_url("https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=9d2231c5d74e13b2a0546fee6737ee4446017903", false).unwrap();
        assert_eq!(k.raw, "https://github.com/gregkh/linux/commit/9d2231c5d74e13b2a0546fee6737ee4446017903.patch");
        assert_eq!(from_url("https://gitlab.com/g/s/p/-/commit/abcdef1234", true).unwrap().repo, "g/s/p");
        for bad in ["https://github.com/a/b/issues/3", "https://github.com/a/b/commit/zzz", "https://evil.example/a/b/commit/abcdef1234",
                    "https://github.com/../b/commit/abcdef1234", "https://git.kernel.org/stable/c/", "ftp://github.com/a/b/commit/abcdef1", "https://github.com"] {
            assert!(from_url(bad, true).is_none(), "{bad}");
        }
    }

    #[test]
    fn refs_skip_exploits_and_merge_duplicates() {
        let u = "https://github.com/a/b/commit/abcdef1234";
        let v = json!([{ "url": u, "tags": [] }, { "url": u, "tags": ["Patch"] }, { "url": "https://github.com/x/poc/commit/abcdef1234", "tags": ["Exploit"] }]);
        let f = from_refs(&v);
        assert_eq!(f.len(), 1);
        assert!(f[0].tagged);
    }

    #[test]
    fn parses_format_patch() {
        let t = "From abc Mon Sep 17 00:00:00 2001\nFrom: \"Jane D\" <j@x.org>\nDate: Wed, 29 Sep 2021 12:35:25 +0000\nSubject: [PATCH] core: check\n length\n\nWhy it matters.\n---\n a.c | 2 +-\n\ndiff --git a/t/test_a.py b/t/test_a.py\nnew file mode 100644\n--- /dev/null\n+++ b/t/test_a.py\n@@ -0,0 +1 @@\n+ok\ndiff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1,3 +1,3 @@ int f(void)\n {\n--- old;\n+new;\n }\n-- \n2.40\n";
        let p = parse(t);
        assert_eq!((p.subject.as_str(), p.author.as_str(), p.date.as_str(), p.message.as_str()), ("core: check length", "Jane D", "2021-09-29", "Why it matters."));
        assert_eq!((p.files.len(), p.added, p.removed, p.commits), (2, 2, 1, 1));
        assert_eq!(p.files[0].path, "a.c"); // code before tests
        assert_eq!(p.files[0].hunks[0].lines[1].s, "-- old;");
        assert_eq!(p.files[0].hunks[0].lines.len(), 4); // signature not included
        assert_eq!(p.files[1].status, "added");
    }
}
