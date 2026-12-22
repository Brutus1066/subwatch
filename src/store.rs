//! What subwatch remembers, in one SQLite file: the domains, every name ever
//! seen for them, where to send news, and what has not been sent yet.
//! Names are never forgotten, so a source that misses some for a day cannot
//! make them "new" again the next.

use crate::name::{self, Domain, Found};
use crate::source::Source;
use rusqlite::{Connection, OptionalExtension, params};
use std::fs::File;
use std::path::{Path, PathBuf};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS domains (
    name TEXT PRIMARY KEY,
    added TEXT NOT NULL,
    baseline TEXT,
    last_check TEXT,
    last_problem TEXT,
    cursor TEXT
);
CREATE TABLE IF NOT EXISTS names (
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    wildcard INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    source TEXT NOT NULL,
    dangling TEXT,
    PRIMARY KEY (domain, name)
);
CREATE TABLE IF NOT EXISTS channels (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    extra TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pending (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (channel, domain, name),
    FOREIGN KEY (domain, name) REFERENCES names(domain, name) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS takeover_pending (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    name TEXT NOT NULL,
    note TEXT NOT NULL,
    PRIMARY KEY (channel, domain, name),
    FOREIGN KEY (domain, name) REFERENCES names(domain, name) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS muted (pattern TEXT PRIMARY KEY);
";
/// Still 2: files gained the `muted` table in 1.0, which 0.2 and 0.3 ignore.
const VERSION: i64 = 2;

/// A takeover warning waiting to be sent: domain, name and the warning.
pub type Warning = (String, String, String);

pub struct Store {
    db: Connection,
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainRow {
    pub domain: Domain,
    pub added: String,
    /// When the first full look was taken. Until then nothing is news.
    pub baseline: Option<String>,
    pub last_check: Option<String>,
    pub last_problem: Option<String>,
    /// Where Cert Spotter carries on.
    pub cursor: Option<String>,
    pub names: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRow {
    pub domain: String,
    pub name: String,
    pub wildcard: bool,
    pub first_seen: String,
    pub source: String,
}

/// What [`Store::record`] found to be new.
#[derive(Debug, Default)]
pub struct Recorded {
    pub new: Vec<NameRow>,
    /// New as well, but nobody wants to hear of them.
    pub muted: usize,
}

/// Where alerts go: a webhook address or token (secret, never printed in
/// full), and such as a Telegram chat id or an ntfy server.
pub use kindware_core::alert::Channel;

/// Held for as long as a run lasts, so that two cannot overlap.
pub struct RunLock(#[allow(dead_code)] File);

impl Store {
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(path) = std::env::var_os("SUBWATCH_DB").filter(|p| !p.is_empty()) {
            return Ok(PathBuf::from(path));
        }
        let dirs = directories::ProjectDirs::from("dev", "kindware", "subwatch")
            .ok_or("could not find your home folder; set SUBWATCH_DB to a file path")?;
        Ok(dirs.data_dir().join("subwatch.db"))
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            private_dir(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
        }
        // Made private before SQLite opens it, so there is no moment when
        // others could read it.
        private_file(path).map_err(|e| format!("could not create {}: {e}", path.display()))?;
        let db = Connection::open(path)
            .map_err(|e| format!("could not open {}: {e}", path.display()))?;
        let not_ours =
            |e: rusqlite::Error| format!("{} is not a subwatch file: {e}", path.display());
        db.busy_timeout(std::time::Duration::from_secs(10))
            .and_then(|()| db.execute_batch("PRAGMA foreign_keys = ON;"))
            .map_err(not_ours)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(not_ours)?;
        if version > VERSION {
            return Err(format!(
                "{} was written by a newer subwatch; update this one",
                path.display()
            ));
        }
        db.execute_batch(SCHEMA).map_err(not_ours)?;
        // 0.1 files: names gain the dangling column. Asked of the table, not
        // the version, since 0.1 sets the version back to 1 when it opens a file.
        let has_column: bool = db
            .query_row(
                "SELECT COUNT(*) > 0 FROM pragma_table_info('names') WHERE name = 'dangling'",
                [],
                |row| row.get(0),
            )
            .map_err(not_ours)?;
        if !has_column {
            db.execute_batch("ALTER TABLE names ADD COLUMN dangling TEXT;")
                .map_err(not_ours)?;
        }
        db.execute_batch(&format!("PRAGMA user_version = {VERSION};"))
            .map_err(not_ours)?;
        Ok(Self {
            db,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fails at once if another run holds it.
    pub fn lock(&self) -> Result<RunLock, String> {
        let path = self.path.with_extension("lock");
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("could not create {}: {e}", path.display()))?;
        file.try_lock().map_err(|_| {
            "another subwatch run is still going; wait for it to finish".to_string()
        })?;
        Ok(RunLock(file))
    }

    /// Whether it was new.
    pub fn add_domain(&self, domain: &Domain, now: &str) -> Result<bool, String> {
        let changed = self
            .db
            .execute(
                "INSERT OR IGNORE INTO domains (name, added) VALUES (?1, ?2)",
                params![domain.as_str(), now],
            )
            .map_err(sql)?;
        Ok(changed == 1)
    }

    /// Whether it was watched. Its names go too.
    pub fn remove_domain(&self, domain: &Domain) -> Result<bool, String> {
        let changed = self
            .db
            .execute("DELETE FROM domains WHERE name = ?1", [domain.as_str()])
            .map_err(sql)?;
        Ok(changed == 1)
    }

    pub fn domains(&self) -> Result<Vec<DomainRow>, String> {
        let mut statement = self
            .db
            .prepare(
                "SELECT d.name, d.added, d.baseline, d.last_check, d.last_problem, d.cursor,
                        (SELECT count(*) FROM names n WHERE n.domain = d.name)
                 FROM domains d ORDER BY d.name",
            )
            .map_err(sql)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .map_err(sql)?;
        let mut list = Vec::new();
        for row in rows {
            let (name, added, baseline, last_check, last_problem, cursor, names) =
                row.map_err(sql)?;
            // Only what Domain::parse accepted was ever stored; anything else
            // means the file was edited, so it is skipped rather than trusted.
            if let Ok(domain) = Domain::parse(&name) {
                list.push(DomainRow {
                    domain,
                    added,
                    baseline,
                    last_check,
                    last_problem,
                    cursor,
                    names,
                });
            }
        }
        Ok(list)
    }

    /// Stores what was found. Returns the names never seen before, unless
    /// this is the first look, when everything is simply recorded. New names
    /// wait in `pending` for every channel until they are sent.
    pub fn record(
        &mut self,
        domain: &Domain,
        found: &[(Found, Source)],
        now: &str,
        first_look: bool,
    ) -> Result<Recorded, String> {
        let patterns = self.muted()?;
        let tx = self.db.transaction().map_err(sql)?;
        let mut recorded = Recorded::default();
        {
            let mut insert = tx
                .prepare(
                    "INSERT OR IGNORE INTO names (domain, name, wildcard, first_seen, source)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(sql)?;
            let mut queue = tx
                .prepare(
                    "INSERT OR IGNORE INTO pending (channel, domain, name)
                     SELECT id, ?1, ?2 FROM channels",
                )
                .map_err(sql)?;
            for (name, source) in found {
                let params = params![domain.as_str(), name.name, name.wildcard, now, source.id()];
                if insert.execute(params).map_err(sql)? == 1 && !first_look {
                    if patterns.iter().any(|p| name::fits(p, &name.name)) {
                        recorded.muted += 1;
                        continue;
                    }
                    queue
                        .execute(params![domain.as_str(), name.name])
                        .map_err(sql)?;
                    recorded.new.push(NameRow {
                        domain: domain.to_string(),
                        name: name.name.clone(),
                        wildcard: name.wildcard,
                        first_seen: now.into(),
                        source: source.id().into(),
                    });
                }
            }
        }
        tx.commit().map_err(sql)?;
        Ok(recorded)
    }

    /// The patterns of names not to be told about.
    pub fn muted(&self) -> Result<Vec<String>, String> {
        let mut statement = self
            .db
            .prepare("SELECT pattern FROM muted ORDER BY pattern")
            .map_err(sql)?;
        let rows = statement.query_map([], |row| row.get(0)).map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    /// Also takes names that fit out of the queue. Gives how many
    /// were waiting there, or `None` if the pattern was muted already.
    pub fn mute(&mut self, pattern: &str) -> Result<Option<usize>, String> {
        let tx = self.db.transaction().map_err(sql)?;
        if tx
            .execute(
                "INSERT OR IGNORE INTO muted (pattern) VALUES (?1)",
                [pattern],
            )
            .map_err(sql)?
            == 0
        {
            return Ok(None);
        }
        let waiting: Vec<String> = {
            let mut statement = tx
                .prepare("SELECT DISTINCT name FROM pending")
                .map_err(sql)?;
            let rows = statement.query_map([], |row| row.get(0)).map_err(sql)?;
            rows.collect::<Result<_, _>>().map_err(sql)?
        };
        let mut dropped = 0;
        for waiting in waiting.iter().filter(|w| name::fits(pattern, w)) {
            tx.execute("DELETE FROM pending WHERE name = ?1", [waiting])
                .map_err(sql)?;
            dropped += 1;
        }
        tx.commit().map_err(sql)?;
        Ok(Some(dropped))
    }

    pub fn unmute(&self, pattern: &str) -> Result<bool, String> {
        let changed = self
            .db
            .execute("DELETE FROM muted WHERE pattern = ?1", [pattern])
            .map_err(sql)?;
        Ok(changed == 1)
    }

    /// After every check, whatever happened. `checked` sets the first look
    /// as done.
    pub fn checked(
        &self,
        domain: &Domain,
        now: &str,
        checked: bool,
        problem: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE domains SET last_check = ?2, last_problem = ?3,
                    cursor = coalesce(?4, cursor),
                    baseline = CASE WHEN ?5 THEN coalesce(baseline, ?2) ELSE baseline END
                 WHERE name = ?1",
                params![domain.as_str(), now, problem, cursor, checked],
            )
            .map_err(sql)?;
        Ok(())
    }

    /// Names first seen on or after `since` (an RFC 3339 time), newest first.
    pub fn seen(&self, domain: Option<&Domain>, since: &str) -> Result<Vec<NameRow>, String> {
        let mut statement = self
            .db
            .prepare(
                "SELECT domain, name, wildcard, first_seen, source FROM names
                 WHERE (?1 IS NULL OR domain = ?1) AND first_seen >= ?2
                 ORDER BY first_seen DESC, domain, name",
            )
            .map_err(sql)?;
        let rows = statement
            .query_map(params![domain.map(Domain::as_str), since], name_row)
            .map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    pub fn add_channel(&self, kind: &str, target: &str, extra: &str) -> Result<i64, String> {
        self.db
            .execute(
                "INSERT INTO channels (kind, target, extra) VALUES (?1, ?2, ?3)",
                params![kind, target, extra],
            )
            .map_err(sql)?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn remove_channel(&self, id: i64) -> Result<bool, String> {
        let changed = self
            .db
            .execute("DELETE FROM channels WHERE id = ?1", [id])
            .map_err(sql)?;
        Ok(changed == 1)
    }

    pub fn channels(&self) -> Result<Vec<Channel>, String> {
        let mut statement = self
            .db
            .prepare("SELECT id, kind, target, extra FROM channels ORDER BY id")
            .map_err(sql)?;
        let rows = statement
            .query_map([], |row| {
                Ok(Channel {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    target: row.get(2)?,
                    extra: row.get(3)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    /// What this channel has not been told yet, oldest first.
    pub fn pending(&self, channel: i64) -> Result<Vec<NameRow>, String> {
        let mut statement = self
            .db
            .prepare(
                "SELECT n.domain, n.name, n.wildcard, n.first_seen, n.source
                 FROM pending p JOIN names n ON n.domain = p.domain AND n.name = p.name
                 WHERE p.channel = ?1 ORDER BY n.first_seen, n.domain, n.name",
            )
            .map_err(sql)?;
        let rows = statement.query_map([channel], name_row).map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    pub fn mark_sent(&mut self, channel: i64, names: &[NameRow]) -> Result<(), String> {
        let tx = self.db.transaction().map_err(sql)?;
        {
            let mut delete = tx
                .prepare("DELETE FROM pending WHERE channel = ?1 AND domain = ?2 AND name = ?3")
                .map_err(sql)?;
            for row in names {
                delete
                    .execute(params![channel, row.domain, row.name])
                    .map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)
    }

    /// Every name of a domain, wildcards too.
    pub fn names_of(&self, domain: &Domain) -> Result<Vec<String>, String> {
        let mut statement = self
            .db
            .prepare("SELECT name FROM names WHERE domain = ?1 ORDER BY name")
            .map_err(sql)?;
        let rows = statement
            .query_map([domain.as_str()], |row| row.get(0))
            .map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    /// Records whether a name is dangling now. When it becomes dangling, or
    /// dangles towards a different target than before, `note` is queued for
    /// every channel and true is returned.
    pub fn set_dangling(
        &mut self,
        domain: &Domain,
        name: &str,
        target: Option<&str>,
        note: &str,
    ) -> Result<bool, String> {
        let tx = self.db.transaction().map_err(sql)?;
        let before: Option<Option<String>> = tx
            .query_row(
                "SELECT dangling FROM names WHERE domain = ?1 AND name = ?2",
                params![domain.as_str(), name],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        let Some(before) = before else {
            return Ok(false);
        };
        if before.as_deref() == target {
            return Ok(false);
        }
        let news = target.is_some() && before.as_deref() != target;
        tx.execute(
            "UPDATE names SET dangling = ?3 WHERE domain = ?1 AND name = ?2",
            params![domain.as_str(), name, target],
        )
        .map_err(sql)?;
        if news {
            tx.execute(
                "INSERT OR REPLACE INTO takeover_pending (channel, domain, name, note)
                 SELECT id, ?1, ?2, ?3 FROM channels",
                params![domain.as_str(), name, note],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        Ok(news)
    }

    /// Takeover warnings this channel has not had: (domain, name, note).
    pub fn pending_takeovers(&self, channel: i64) -> Result<Vec<Warning>, String> {
        let mut statement = self
            .db
            .prepare(
                "SELECT domain, name, note FROM takeover_pending
                 WHERE channel = ?1 ORDER BY domain, name",
            )
            .map_err(sql)?;
        let rows = statement
            .query_map([channel], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    pub fn mark_takeovers_sent(&mut self, channel: i64, rows: &[Warning]) -> Result<(), String> {
        let tx = self.db.transaction().map_err(sql)?;
        for (domain, name, _) in rows {
            tx.execute(
                "DELETE FROM takeover_pending WHERE channel = ?1 AND domain = ?2 AND name = ?3",
                params![channel, domain, name],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    pub fn first_seen_of(&self, domain: &Domain, name: &str) -> Result<Option<String>, String> {
        self.db
            .query_row(
                "SELECT first_seen FROM names WHERE domain = ?1 AND name = ?2",
                params![domain.as_str(), name],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)
    }
}

fn name_row(row: &rusqlite::Row) -> rusqlite::Result<NameRow> {
    Ok(NameRow {
        domain: row.get(0)?,
        name: row.get(1)?,
        wildcard: row.get(2)?,
        first_seen: row.get(3)?,
        source: row.get(4)?,
    })
}

fn sql(error: rusqlite::Error) -> String {
    format!("the subwatch file could not be read or written: {error}")
}

/// Webhook addresses are secrets, so only the owner may read the folder
/// subwatch creates and the file. An existing folder is left as it is.
#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// On Windows the default file is in the user's own AppData, which others
/// cannot read; the README warns about `--db` in a shared folder.
#[cfg(not(unix))]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(not(unix))]
fn private_file(_: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(name: &str) -> (Found, Source) {
        let wildcard = name.starts_with("*.");
        let found = Found {
            name: name.into(),
            wildcard,
        };
        (found, Source::CrtSh)
    }

    fn names(rows: &[NameRow]) -> Vec<&str> {
        rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn names_are_news_once_and_never_on_the_first_look() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let d = Domain::parse("example.com").unwrap();
        assert!(store.add_domain(&d, "2026-01-01T00:00:00Z").unwrap());
        assert!(!store.add_domain(&d, "2026-01-02T00:00:00Z").unwrap());
        let discord = store.add_channel("discord", "https://x", "").unwrap();

        let first = [found("a.example.com"), found("b.example.com")];
        assert!(
            store
                .record(&d, &first, "2026-01-01T01:00:00Z", true)
                .unwrap()
                .new
                .is_empty()
        );
        store
            .checked(&d, "2026-01-01T01:00:00Z", true, None, None)
            .unwrap();
        assert!(store.pending(discord).unwrap().is_empty());

        // b went missing from a flaky source, then came back: not news.
        let second = [found("a.example.com"), found("c.example.com")];
        let new = store
            .record(&d, &second, "2026-01-02T00:00:00Z", false)
            .unwrap()
            .new;
        assert_eq!(names(&new), ["c.example.com"]);
        let third = [found("b.example.com"), found("*.d.example.com")];
        let new = store
            .record(&d, &third, "2026-01-03T00:00:00Z", false)
            .unwrap()
            .new;
        assert_eq!(names(&new), ["*.d.example.com"]);
        assert!(new[0].wildcard);

        let waiting = store.pending(discord).unwrap();
        assert_eq!(names(&waiting), ["c.example.com", "*.d.example.com"]);
        store.mark_sent(discord, &waiting[..1]).unwrap();
        assert_eq!(names(&store.pending(discord).unwrap()), ["*.d.example.com"]);

        let rows = store.domains().unwrap();
        assert_eq!(rows[0].names, 4);
        assert_eq!(rows[0].baseline.as_deref(), Some("2026-01-01T01:00:00Z"));
        let recent = store.seen(Some(&d), "2026-01-02T00:00:00Z").unwrap();
        assert_eq!(names(&recent), ["*.d.example.com", "c.example.com"]);

        assert!(store.remove_domain(&d).unwrap());
        assert!(store.pending(discord).unwrap().is_empty());
        assert!(store.seen(None, "").unwrap().is_empty());
    }

    #[test]
    fn muted_names_are_remembered_and_not_told() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let d = Domain::parse("example.com").unwrap();
        store.add_domain(&d, "t").unwrap();
        let id = store.add_channel("webhook", "https://x", "").unwrap();
        let waiting = [found("pr-1.example.com"), found("www.example.com")];
        assert_eq!(store.record(&d, &waiting, "t", false).unwrap().new.len(), 2);

        assert_eq!(store.mute("pr-*.example.com").unwrap(), Some(1));
        assert_eq!(store.mute("pr-*.example.com").unwrap(), None);
        assert_eq!(names(&store.pending(id).unwrap()), ["www.example.com"]);
        let more = [found("pr-2.example.com"), found("api.example.com")];
        let recorded = store.record(&d, &more, "t", false).unwrap();
        assert_eq!(names(&recorded.new), ["api.example.com"]);
        assert_eq!(recorded.muted, 1);

        // Unmuting does not bring old ones back as news.
        assert!(store.unmute("pr-*.example.com").unwrap());
        assert!(!store.unmute("pr-*.example.com").unwrap());
        let again = [found("pr-2.example.com"), found("pr-3.example.com")];
        let recorded = store.record(&d, &again, "t", false).unwrap();
        assert_eq!(names(&recorded.new), ["pr-3.example.com"]);
    }

    #[test]
    fn a_name_is_reported_dangling_once_per_target() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let d = Domain::parse("example.com").unwrap();
        store.add_domain(&d, "t").unwrap();
        let id = store.add_channel("webhook", "https://x", "").unwrap();
        store
            .record(&d, &[found("a.example.com")], "t", true)
            .unwrap();
        assert_eq!(store.names_of(&d).unwrap(), ["a.example.com"]);
        assert!(
            store
                .set_dangling(&d, "a.example.com", Some("x.net"), "n1")
                .unwrap()
        );
        assert!(
            !store
                .set_dangling(&d, "a.example.com", Some("x.net"), "n1")
                .unwrap()
        );
        let waiting = store.pending_takeovers(id).unwrap();
        assert_eq!(waiting.len(), 1);
        store.mark_takeovers_sent(id, &waiting).unwrap();
        assert!(store.pending_takeovers(id).unwrap().is_empty());
        // Fixed, then dangling again: news again.
        assert!(!store.set_dangling(&d, "a.example.com", None, "").unwrap());
        assert!(
            store
                .set_dangling(&d, "a.example.com", Some("x.net"), "n2")
                .unwrap()
        );
        assert!(
            store
                .set_dangling(&d, "a.example.com", Some("y.net"), "n3")
                .unwrap()
        );
        assert_eq!(store.pending_takeovers(id).unwrap()[0].2, "n3");
        assert!(
            !store
                .set_dangling(&d, "nope.example.com", Some("x"), "")
                .unwrap()
        );
    }

    #[test]
    fn files_from_0_1_are_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE domains (name TEXT PRIMARY KEY, added TEXT NOT NULL, baseline TEXT,
                 last_check TEXT, last_problem TEXT, cursor TEXT);
             CREATE TABLE names (domain TEXT NOT NULL, name TEXT NOT NULL, wildcard INTEGER NOT NULL,
                 first_seen TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (domain, name));
             INSERT INTO domains (name, added) VALUES ('example.com', 't');
             INSERT INTO names VALUES ('example.com', 'a.example.com', 0, 't', 'crt.sh');
             PRAGMA user_version = 1;",
        )
        .unwrap();
        drop(old);
        let mut store = Store::open(&path).unwrap();
        let d = Domain::parse("example.com").unwrap();
        assert!(
            store
                .set_dangling(&d, "a.example.com", Some("x.net"), "n")
                .unwrap()
        );
        drop(store);
        assert!(
            Store::open(&path).is_ok(),
            "opening twice must not upgrade twice"
        );
        // As 0.1 leaves a file it opened.
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 1;")
            .unwrap();
        assert!(
            Store::open(&path).is_ok(),
            "a file 0.1 opened again still works"
        );
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 99;")
            .unwrap();
        assert!(Store::open(&path).err().unwrap().contains("newer subwatch"));
    }

    #[test]
    fn a_failed_first_look_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.db")).unwrap();
        let d = Domain::parse("example.com").unwrap();
        store.add_domain(&d, "t0").unwrap();
        store
            .checked(&d, "t1", false, Some("crt.sh is busy"), None)
            .unwrap();
        let row = &store.domains().unwrap()[0];
        assert_eq!(row.baseline, None);
        assert_eq!(row.last_problem.as_deref(), Some("crt.sh is busy"));
        store.checked(&d, "t2", true, None, Some("42")).unwrap();
        store.checked(&d, "t3", true, None, None).unwrap();
        let row = &store.domains().unwrap()[0];
        assert_eq!(row.baseline.as_deref(), Some("t2"));
        assert_eq!(row.cursor.as_deref(), Some("42"));
        assert_eq!(row.last_problem, None);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join("s.db");
        Store::open(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn two_runs_cannot_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.db")).unwrap();
        let held = store.lock().unwrap();
        assert!(store.lock().is_err());
        drop(held);
        assert!(store.lock().is_ok());
    }
}
