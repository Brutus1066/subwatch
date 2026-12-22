//! One check of each watched domain: ask the sources, record what they found,
//! and say what is new. A domain no source could read is NOT CHECKED, never
//! "nothing new".

use crate::http::Web;
use crate::name::Domain;
use crate::source::{Batch, Source, certspotter, crtsh};
use crate::store::{DomainRow, NameRow, Store};

/// Domains checked at the same time; crt.sh is a free service, so few.
const AT_ONCE: usize = 3;
/// Certificates issued this many days before watching began still count as
/// new, because logs can be slow to show them.
const SLACK_DAYS: i64 = 2;

#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub certspotter_key: Option<String>,
    /// Ask Cert Spotter even without a key, for a few domains per hour.
    pub certspotter_always: bool,
    /// Skip crt.sh's unencrypted database fallback.
    pub no_database: bool,
}

/// Lets tests replace the crt.sh database.
pub type Database<'a> = &'a (dyn Fn(&Domain, Option<&str>) -> Result<Batch, String> + Sync);

pub struct Fetcher<'a> {
    pub web: &'a dyn Web,
    pub database: Database<'a>,
    pub settings: &'a Settings,
}

/// What each source answered.
#[derive(Debug, Default)]
pub struct Fetched {
    pub crtsh: Option<(Source, Batch)>,
    pub certspotter: Option<Batch>,
    pub failures: Vec<(Source, String)>,
}

impl Fetcher<'_> {
    pub fn fetch(&self, row: &DomainRow) -> Fetched {
        let domain = &row.domain;
        let history = row.baseline.is_none();
        let since = row.baseline.as_deref().and_then(days_before_slack);
        let since = since.as_deref();
        let mut fetched = Fetched::default();
        match crtsh::website(self.web, domain, since) {
            Ok(batch) => fetched.crtsh = Some((Source::CrtSh, batch)),
            Err(why) => {
                fetched.failures.push((Source::CrtSh, why));
                if !self.settings.no_database {
                    match (self.database)(domain, since) {
                        Ok(batch) => fetched.crtsh = Some((Source::CrtShDatabase, batch)),
                        Err(why) => fetched.failures.push((Source::CrtShDatabase, why)),
                    }
                }
            }
        }
        let key = self.settings.certspotter_key.as_deref();
        // crt.sh can lag behind the logs: on 2026-12-21 its website and its
        // database both answered no names for lazyfrog.io, whose certificates
        // were three days old. So Cert Spotter is asked as well on the first
        // look, which everything later is compared with, and whenever crt.sh
        // answered in part, through its database, or with nothing.
        let doubtful = fetched.crtsh.as_ref().is_some_and(|(source, b)| {
            !b.complete
                || *source == Source::CrtShDatabase
                || (b.names.is_empty() && b.old.is_empty())
        });
        let wanted = key.is_some()
            || self.settings.certspotter_always
            || history
            || fetched.crtsh.is_none()
            || doubtful;
        if wanted {
            let cursor = row.cursor.as_deref();
            match certspotter::issuances(self.web, domain, key, cursor, since) {
                Ok(batch) => fetched.certspotter = Some(batch),
                Err(why) => fetched.failures.push((Source::CertSpotter, why)),
            }
        }
        fetched
    }

    /// Several domains at once, in the order given.
    pub fn fetch_all(&self, rows: &[DomainRow]) -> Vec<Fetched> {
        let mut all = Vec::with_capacity(rows.len());
        for chunk in rows.chunks(AT_ONCE) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|row| scope.spawn(|| self.fetch(row)))
                    .collect();
                for handle in handles {
                    all.push(handle.join().unwrap_or_else(|_| Fetched {
                        failures: vec![(Source::CrtSh, "subwatch crashed while checking".into())],
                        ..Fetched::default()
                    }));
                }
            });
        }
        all
    }
}

fn days_before_slack(time: &str) -> Option<String> {
    let day: jiff::civil::Date = time.get(..10)?.parse().ok()?;
    let day = day.checked_sub(jiff::Span::new().days(SLACK_DAYS)).ok()?;
    Some(day.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// At least one source answered in full.
    Checked,
    /// Only part of an answer; the names found are real, but some may be missing.
    Partly,
    NotChecked,
}

#[derive(Debug)]
pub struct Outcome {
    pub domain: Domain,
    pub state: State,
    /// This was the first full look, so nothing is news yet.
    pub first_look: bool,
    pub new: Vec<NameRow>,
    /// New names that fit a muted pattern.
    pub muted: usize,
    /// Names the sources gave this time, under the domain.
    pub found: usize,
    pub answered: Vec<Source>,
    pub failures: Vec<(Source, String)>,
}

impl Outcome {
    pub fn problem(&self) -> Option<String> {
        let parts: Vec<String> = self
            .failures
            .iter()
            .map(|(source, why)| format!("{}: {why}", source.id()))
            .collect();
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// Records what was fetched and works out what is new.
pub fn apply(
    store: &mut Store,
    row: &DomainRow,
    fetched: Fetched,
    now: &str,
) -> Result<Outcome, String> {
    let domain = &row.domain;
    let first_look = row.baseline.is_none();
    let mut failures = fetched.failures;
    let mut answered = Vec::new();
    let mut new = Vec::new();
    let mut muted = 0;
    let mut found = std::collections::BTreeSet::new();
    let mut complete = false;
    if let Some((source, batch)) = &fetched.crtsh {
        let with_source = |set: &std::collections::BTreeSet<crate::name::Found>| {
            set.iter().map(|f| (f.clone(), *source)).collect::<Vec<_>>()
        };
        store.record(domain, &with_source(&batch.old), now, true)?;
        let recorded = store.record(domain, &with_source(&batch.names), now, first_look)?;
        new.extend(recorded.new);
        muted += recorded.muted;
        found.extend(batch.names.iter().chain(&batch.old).cloned());
        answered.push(*source);
        complete |= batch.complete;
        if let Some(problem) = &batch.problem {
            failures.push((*source, problem.clone()));
        }
    }
    let mut cursor = None;
    if let Some(batch) = &fetched.certspotter {
        let old: Vec<_> = batch
            .old
            .iter()
            .map(|f| (f.clone(), Source::CertSpotter))
            .collect();
        store.record(domain, &old, now, true)?;
        let list: Vec<_> = batch
            .names
            .iter()
            .map(|f| (f.clone(), Source::CertSpotter))
            .collect();
        let recorded = store.record(domain, &list, now, first_look)?;
        new.extend(recorded.new);
        muted += recorded.muted;
        found.extend(batch.names.iter().chain(&batch.old).cloned());
        answered.push(Source::CertSpotter);
        complete |= batch.complete;
        cursor = batch.cursor.clone();
        if let Some(problem) = &batch.problem {
            failures.push((Source::CertSpotter, problem.clone()));
        }
    }
    let state = match (complete, answered.is_empty()) {
        (true, _) => State::Checked,
        (false, false) => State::Partly,
        (false, true) => State::NotChecked,
    };
    let outcome = Outcome {
        domain: domain.clone(),
        state,
        first_look: first_look && state == State::Checked,
        new,
        muted,
        found: found.len(),
        answered,
        failures,
    };
    let problem = outcome.problem();
    store.checked(
        domain,
        now,
        state == State::Checked,
        problem.as_deref(),
        cursor.as_deref(),
    )?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;

    const CRT: &str = "https://crt.sh/";
    const CS: &str = "https://api.certspotter.com/";

    fn setup() -> (tempfile::TempDir, Store, DomainRow) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.db")).unwrap();
        let d = Domain::parse("example.com").unwrap();
        store.add_domain(&d, "2026-12-01T00:00:00Z").unwrap();
        let row = store.domains().unwrap().remove(0);
        (dir, store, row)
    }

    fn crt(names: &[&str]) -> String {
        let rows: Vec<_> = names
            .iter()
            .map(|n| serde_json::json!({ "common_name": n, "name_value": n }))
            .collect();
        serde_json::Value::Array(rows).to_string()
    }

    fn run(store: &mut Store, web: &Fake, database: Database, settings: &Settings) -> Outcome {
        let row = store.domains().unwrap().remove(0);
        let fetcher = Fetcher {
            web,
            database,
            settings,
        };
        let fetched = fetcher.fetch(&row);
        apply(store, &row, fetched, "2026-12-10T00:00:00Z").unwrap()
    }

    fn no_database(_: &Domain, _: Option<&str>) -> Result<Batch, String> {
        Err("refused".into())
    }

    fn names(outcome: &Outcome) -> Vec<&str> {
        outcome.new.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn first_look_then_only_new_names() {
        let (_dir, mut store, _) = setup();
        let web = Fake::default();
        let settings = Settings::default();
        web.answer(CRT, 200, &crt(&["a.example.com", "b.example.com"]));
        // The first look also asks Cert Spotter, which knows one name more.
        web.answer(
            CS,
            200,
            r#"[{"id":"1","not_before":"2026-12-09T00:00:00Z","dns_names":["late.example.com"]}]"#,
        );
        web.answer(CS, 200, "[]");
        let first = run(&mut store, &web, &no_database, &settings);
        assert_eq!(first.state, State::Checked);
        assert_eq!(first.answered, [Source::CrtSh, Source::CertSpotter]);
        assert!(first.first_look && first.new.is_empty());
        assert!(web.asked.lock().unwrap()[0].contains("deduplicate=Y"));
        assert!(!web.asked.lock().unwrap()[0].contains("exclude=expired"));

        // Later, a crt.sh answer with names is enough.
        let asked = web.asked.lock().unwrap().len();
        web.answer(
            CRT,
            200,
            &crt(&["a.example.com", "c.example.com", "late.example.com"]),
        );
        let second = run(&mut store, &web, &no_database, &settings);
        assert!(!second.first_look);
        assert_eq!(names(&second), ["c.example.com"]);
        let asked_now = web.asked.lock().unwrap()[asked..].to_vec();
        assert_eq!(asked_now.len(), 1, "{asked_now:?}");
        assert!(asked_now[0].contains("exclude=expired"));
    }

    #[test]
    fn an_empty_crtsh_answer_is_checked_with_cert_spotter() {
        let (_dir, mut store, _) = setup();
        let web = Fake::default();
        let settings = Settings::default();
        web.answer(CRT, 200, &crt(&["a.example.com"]));
        web.answer(CS, 200, "[]");
        run(&mut store, &web, &no_database, &settings);
        web.answer(CRT, 200, "[]");
        web.answer(
            CS,
            200,
            r#"[{"id":"2","not_before":"2099-01-01T00:00:00Z","dns_names":["fresh.example.com"]}]"#,
        );
        web.answer(CS, 200, "[]");
        let outcome = run(&mut store, &web, &no_database, &settings);
        assert_eq!(outcome.answered, [Source::CrtSh, Source::CertSpotter]);
        assert_eq!(names(&outcome), ["fresh.example.com"]);
    }

    #[test]
    fn when_everything_fails_it_is_not_checked_and_nothing_is_learned() {
        let (_dir, mut store, _) = setup();
        let web = Fake::default();
        for _ in 0..3 {
            web.answer(CRT, 502, "");
        }
        web.answer(CS, 429, "");
        let settings = Settings::default();
        let outcome = run(&mut store, &web, &no_database, &settings);
        assert_eq!(outcome.state, State::NotChecked);
        assert!(!outcome.first_look);
        let problem = outcome.problem().unwrap();
        assert!(
            problem.contains("crt.sh:") && problem.contains("crt.sh database:"),
            "{problem}"
        );
        assert!(problem.contains("Cert Spotter"), "{problem}");
        let row = store.domains().unwrap().remove(0);
        assert_eq!(row.baseline, None, "the first look is still to come");
        assert_eq!(row.last_problem, Some(problem));
    }

    #[test]
    fn the_database_and_cert_spotter_stand_in_for_the_website() {
        let (_dir, mut store, _) = setup();
        let web = Fake::default();
        let settings = Settings::default();
        let database = |d: &Domain, since: Option<&str>| {
            assert_eq!(since, None);
            let mut batch = Batch {
                complete: true,
                ..Batch::default()
            };
            batch.add("x.example.com", d);
            Ok(batch)
        };
        for _ in 0..3 {
            web.answer(CRT, 404, "");
        }
        // The database can lag behind the logs, so Cert Spotter is asked too.
        web.answer(
            CS,
            200,
            r#"[{"id":"3","not_before":"2026-12-09T00:00:00Z","dns_names":["late.example.com"]}]"#,
        );
        web.answer(CS, 200, "[]");
        let outcome = run(&mut store, &web, &database, &settings);
        assert_eq!(outcome.state, State::Checked);
        assert_eq!(
            outcome.answered,
            [Source::CrtShDatabase, Source::CertSpotter]
        );
        assert!(outcome.first_look);
        assert!(
            store
                .first_seen_of(&outcome.domain, "late.example.com")
                .unwrap()
                .is_some(),
            "a name only Cert Spotter knew is part of the first look"
        );
        let row = store.domains().unwrap().remove(0);
        assert!(
            row.last_problem
                .unwrap()
                .contains("crt.sh: crt.sh is too busy")
        );

        // With crt.sh wholly down, Cert Spotter answers alone.
        for _ in 0..3 {
            web.answer(CRT, 502, "");
        }
        web.answer(
            CS,
            200,
            r#"[{"id":"7","not_before":"2026-12-09T00:00:00Z","dns_names":["y.example.com"]}]"#,
        );
        web.answer(CS, 200, "[]");
        let outcome = run(&mut store, &web, &no_database, &settings);
        assert_eq!(outcome.state, State::Checked);
        assert_eq!(outcome.answered, [Source::CertSpotter]);
        assert_eq!(names(&outcome), ["y.example.com"]);
        let row = store.domains().unwrap().remove(0);
        assert_eq!(row.cursor.as_deref(), Some("7"));
    }

    #[test]
    fn cert_spotter_alone_reports_only_certificates_issued_since_watching() {
        let (_dir, mut store, _) = setup();
        let web = Fake::default();
        let settings = Settings {
            certspotter_key: Some("k".into()),
            ..Settings::default()
        };
        web.answer(CRT, 200, &crt(&["a.example.com"]));
        web.answer(CS, 200, "[]");
        run(&mut store, &web, &no_database, &settings);

        web.answer(CRT, 200, &crt(&["a.example.com"]));
        web.answer(
            CS,
            200,
            r#"[{"id":"1","not_before":"2026-01-01T00:00:00Z","dns_names":["old.example.com"]},
                {"id":"2","not_before":"2026-12-09T00:00:00Z","dns_names":["new.example.com"]}]"#,
        );
        web.answer(CS, 200, "[]");
        let outcome = run(&mut store, &web, &no_database, &settings);
        assert_eq!(names(&outcome), ["new.example.com"]);
        assert!(
            store
                .first_seen_of(&outcome.domain, "old.example.com")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn slack_is_two_days() {
        assert_eq!(
            days_before_slack("2026-03-01T10:00:00Z").as_deref(),
            Some("2026-02-27")
        );
        assert_eq!(days_before_slack("bad"), None);
    }
}
