//! API keys and tokens.
//!
//! Secrets are kept in the operating system's credential store — macOS
//! Keychain and Windows Credential Manager through the `keyring` crate, and
//! the D-Bus Secret Service (`secret-tool`) on Linux/BSD — instead of the
//! plaintext `settings` table. When no OS store is available (for example a
//! headless Linux box without `secret-tool`) values fall back to SQLite so
//! the features that depend on them keep working.
//!
//! Older builds stored these values in `settings`. `migrate` moves any such
//! plaintext rows into the credential store and deletes them from the DB.

use rusqlite::{params, Connection};

/// Setting keys whose values are secrets. The frontend still sends them
/// through `set_setting`, and `get_settings` only reports whether they are set.
pub const KEYS: &[&str] = &["ai_key", "github_token", "vt_key", "cvedetails_key", "nvd_api_key"];

const SERVICE: &str = "io.github.hacker2025998.cvedeck";

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod backend {
    use keyring::{Entry, Error};

    pub const AVAILABLE: bool = true;

    pub fn get(key: &str) -> Result<Option<String>, String> {
        match Entry::new(super::SERVICE, key).map_err(|e| e.to_string())?.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn set(key: &str, value: &str) -> Result<(), String> {
        Entry::new(super::SERVICE, key)
            .map_err(|e| e.to_string())?
            .set_password(value)
            .map_err(|e| e.to_string())
    }

    pub fn delete(key: &str) -> Result<(), String> {
        match Entry::new(super::SERVICE, key).map_err(|e| e.to_string())?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod backend {
    // Linux/BSD: `secret-tool` (libsecret) stores items in gnome-keyring /
    // KWallet via the Secret Service API. Without it we report unavailable and
    // the caller uses the SQLite fallback.
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn tool() -> Option<Command> {
        let ok = Command::new("secret-tool")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            Some(Command::new("secret-tool"))
        } else {
            None
        }
    }

    pub fn available() -> bool {
        tool().is_some()
    }

    pub fn get(key: &str) -> Result<Option<String>, String> {
        let Some(mut cmd) = tool() else { return Err("secret-tool unavailable".into()) };
        let out = cmd
            .args(["lookup", "service", super::SERVICE, "key", key])
            .stderr(Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            // Exit 1 means no matching item; treat as not set.
            return Ok(None);
        }
        let v = String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string();
        Ok(if v.is_empty() { None } else { Some(v) })
    }

    pub fn set(key: &str, value: &str) -> Result<(), String> {
        let Some(mut cmd) = tool() else { return Err("secret-tool unavailable".into()) };
        let mut child = cmd
            .args(["store", "--label", &format!("CVEDeck {key}"), "service", super::SERVICE, "key", key])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        child
            .stdin
            .as_mut()
            .ok_or_else(|| "secret-tool stdin unavailable".to_string())?
            .write_all(value.as_bytes())
            .map_err(|e| e.to_string())?;
        if child.wait().map_err(|e| e.to_string())?.success() {
            Ok(())
        } else {
            Err("secret-tool store failed".into())
        }
    }

    pub fn delete(key: &str) -> Result<(), String> {
        let Some(mut cmd) = tool() else { return Err("secret-tool unavailable".into()) };
        let ok = cmd
            .args(["clear", "service", super::SERVICE, "key", key])
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            Ok(())
        } else {
            Err("secret-tool clear failed".into())
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn backend_available() -> bool {
    backend::AVAILABLE
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn backend_available() -> bool {
    backend::available()
}

/// On macOS/Windows a credential-store failure is reported to the caller.
/// On Linux/BSD `secret-tool` may be installed without a reachable Secret
/// Service; there we fall back to SQLite so saving a key still works.
#[cfg(any(target_os = "macos", target_os = "windows"))]
const STRICT_BACKEND: bool = true;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const STRICT_BACKEND: bool = false;

fn plain(conn: &Connection, key: &str) -> String {
    conn.query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
        .unwrap_or_default()
}

fn clear_plain(conn: &Connection, key: &str) {
    let _ = conn.execute("DELETE FROM settings WHERE key = ?1", params![key]);
}

/// Read a secret: the OS credential store, or a plaintext row left there by
/// the fallback / an older build that has not been migrated yet.
pub fn get(conn: &Connection, key: &str) -> String {
    let legacy = plain(conn, key);
    if !legacy.is_empty() {
        return legacy;
    }
    if backend_available() {
        if let Ok(Some(v)) = backend::get(key) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    String::new()
}

pub fn is_set(conn: &Connection, key: &str) -> bool {
    !get(conn, key).is_empty()
}

/// Store (or, for an empty value, delete) a secret. Returns an error rather
/// than silently writing plaintext when an OS store exists but rejects the
/// operation (for example a locked Keychain / Credential Manager).
pub fn set(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        if backend_available() {
            match backend::delete(key) {
                Ok(()) => {}
                Err(e) if STRICT_BACKEND => return Err(e),
                Err(_) => {}
            }
        }
        clear_plain(conn, key);
        return Ok(());
    }
    if backend_available() {
        match backend::set(key, value) {
            Ok(()) => {
                clear_plain(conn, key);
                return Ok(());
            }
            Err(e) if STRICT_BACKEND => return Err(e),
            Err(_) => {}
        }
    }
    crate::db::set_setting(conn, key, value).map_err(|e| e.to_string())
}

/// Move secrets left in the plaintext `settings` table by older builds into
/// the OS credential store. If the store already holds a value, that one wins.
/// Without an OS store the plaintext rows are left untouched (fallback mode).
pub fn migrate(conn: &Connection) {
    if !backend_available() {
        return;
    }
    for key in KEYS {
        migrate_one(conn, key);
    }
}

fn migrate_one(conn: &Connection, key: &str) {
    let v = plain(conn, key);
    if v.trim().is_empty() {
        return;
    }
    match backend::get(key) {
        Ok(Some(existing)) if !existing.is_empty() => clear_plain(conn, key),
        _ => {
            if backend::set(key, v.trim()).is_ok() {
                clear_plain(conn, key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::db::init(&conn).unwrap();
        conn
    }

    #[test]
    fn set_get_clear_roundtrip() {
        // A non-production account name so the test never touches a user's
        // real keys in the OS credential store.
        let key = "cvedeck-unit-test-secret";
        let conn = db();
        set(&conn, key, "  s3cret  ").unwrap();
        assert_eq!(get(&conn, key), "s3cret");
        assert!(is_set(&conn, key));
        // A value stored in the OS store must not also remain in SQLite.
        if STRICT_BACKEND {
            assert_eq!(plain(&conn, key), "");
        }
        set(&conn, key, "").unwrap();
        assert_eq!(get(&conn, key), "");
        assert!(!is_set(&conn, key));
        let _ = backend::delete(key);
    }

    #[test]
    fn legacy_plaintext_is_still_read() {
        let conn = db();
        let key = "cvedeck-legacy-test-secret";
        crate::db::set_setting(&conn, key, "legacy").unwrap();
        // The key has no entry in the OS store, so get() must fall back to the row.
        assert_eq!(get(&conn, key), "legacy");
    }

    #[test]
    fn migrate_moves_plaintext_into_the_os_store() {
        let conn = db();
        let key = "cvedeck-migrate-test-secret";
        crate::db::set_setting(&conn, key, "  migrated-value ").unwrap();
        migrate_one(&conn, key);
        if plain(&conn, key).is_empty() {
            // Moved into the OS credential store.
            assert_eq!(get(&conn, key), "migrated-value");
            let _ = backend::delete(key);
        } else {
            // No usable OS store: the plaintext fallback stays intact.
            assert_eq!(plain(&conn, key), "  migrated-value ");
            assert_eq!(get(&conn, key), "  migrated-value ");
        }
    }
}
