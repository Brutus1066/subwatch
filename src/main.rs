use clap::{Args, Parser, Subcommand};
use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use subwatch::check::{self, Fetcher, Settings, State};
use subwatch::http::Https;
use subwatch::name::Domain;
use subwatch::report;
use subwatch::source::crtsh;
use subwatch::store::{DomainRow, NameRow, Store};

/// Get told once when a new subdomain of a domain you watch appears in
/// Certificate Transparency logs.
#[derive(Parser)]
#[command(
    version,
    after_help = "Examples:
  subwatch add example.com
  subwatch run
  subwatch seen --since 7d
  subwatch scan example.com"
)]
struct Cli {
    /// The file subwatch keeps everything in [env: SUBWATCH_DB]
    #[arg(long, global = true, value_name = "FILE")]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Watch domains; takes a first look now, so that only later names are news
    Add {
        #[arg(required = true, value_parser = Domain::parse)]
        domains: Vec<Domain>,
        #[command(flatten)]
        sources: Sources,
    },
    /// Stop watching domains and forget their names
    Remove {
        #[arg(required = true, value_parser = Domain::parse)]
        domains: Vec<Domain>,
    },
    /// The watched domains, and how their last check went
    List {
        #[arg(long)]
        json: bool,
    },
    /// Check every watched domain once and show what is new
    Run {
        #[command(flatten)]
        sources: Sources,
        #[arg(long)]
        json: bool,
    },
    /// Names recorded since a time, newest first
    Seen {
        /// Only this domain
        #[arg(value_parser = Domain::parse)]
        domain: Option<Domain>,
        /// Such as 7d, 24h, or a day like 2026-12-01
        #[arg(long, default_value = "7d")]
        since: String,
        #[arg(long)]
        json: bool,
    },
    /// Every name the logs know for a domain, once, without watching it
    Scan {
        #[arg(value_parser = Domain::parse)]
        domain: Domain,
        /// Only certificates that have not expired
        #[arg(long)]
        current: bool,
        #[command(flatten)]
        sources: Sources,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Clone)]
struct Sources {
    /// Also ask Cert Spotter without a key (few queries an hour)
    #[arg(long)]
    certspotter: bool,
    /// Never use crt.sh's unencrypted database when its website fails
    #[arg(long)]
    no_database: bool,
}

impl Sources {
    fn settings(&self) -> Settings {
        let key = std::env::var("SUBWATCH_CERTSPOTTER_KEY").ok();
        Settings {
            certspotter_key: key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty()),
            certspotter_always: self.certspotter,
            no_database: self.no_database,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(text) => {
            let mut out = anstream::stdout().lock();
            let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
            ExitCode::SUCCESS
        }
        Err(text) => {
            let _ = writeln!(anstream::stderr(), "error: {}", report::clean(&text));
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<String, String> {
    let open = || {
        let path = match &cli.db {
            Some(path) => path.clone(),
            None => Store::default_path()?,
        };
        Store::open(&path)
    };
    match cli.command {
        Command::Add { domains, sources } => {
            let mut store = open()?;
            let _lock = store.lock()?;
            let mut out = String::new();
            for domain in &domains {
                if !store.add_domain(domain, &now())? {
                    out.push_str(&format!("{domain} is already watched.\n"));
                }
            }
            let wanted: BTreeSet<&Domain> = domains.iter().collect();
            let rows: Vec<DomainRow> = store
                .domains()?
                .into_iter()
                .filter(|r| wanted.contains(&r.domain) && r.baseline.is_none())
                .collect();
            if !rows.is_empty() {
                progress(&format!(
                    "Taking a first look at {}...",
                    plural(rows.len(), "domain")
                ));
                let outcomes = check_rows(&mut store, &rows, &sources.settings())?;
                out.push_str(&report::run_text(&outcomes));
                if outcomes.iter().any(|o| o.state != State::Checked) {
                    out.push_str(
                        "The first look is not finished; the next run tries again, \
                         and nothing is news until it works.\n",
                    );
                }
            }
            Ok(out)
        }
        Command::Remove { domains } => {
            let store = open()?;
            let _lock = store.lock()?;
            let mut out = String::new();
            for domain in &domains {
                let done = store.remove_domain(domain)?;
                let text = if done {
                    "no longer watched"
                } else {
                    "was not watched"
                };
                out.push_str(&format!("{domain} {text}.\n"));
            }
            Ok(out)
        }
        Command::List { json } => {
            let rows = open()?.domains()?;
            Ok(if json {
                report::domains_json(&rows)
            } else {
                report::domains_text(&rows)
            })
        }
        Command::Run { sources, json } => {
            let mut store = open()?;
            let _lock = store.lock()?;
            let rows = store.domains()?;
            if !rows.is_empty() {
                progress(&format!("Checking {}...", plural(rows.len(), "domain")));
            }
            let outcomes = check_rows(&mut store, &rows, &sources.settings())?;
            Ok(if json {
                report::run_json(&outcomes, &now())
            } else {
                report::run_text(&outcomes)
            })
        }
        Command::Seen {
            domain,
            since,
            json,
        } => {
            let since = since_time(&since)?;
            let rows = open()?.seen(domain.as_ref(), &since)?;
            Ok(if json {
                report::names_json(&rows)
            } else {
                report::names_text(&rows, domain.is_none())
            })
        }
        Command::Scan {
            domain,
            current,
            sources,
            json,
        } => scan(&domain, current, &sources.settings(), json),
    }
}

fn check_rows(
    store: &mut Store,
    rows: &[DomainRow],
    settings: &Settings,
) -> Result<Vec<check::Outcome>, String> {
    let web = Https::new(Duration::from_secs(150), false);
    let fetcher = Fetcher {
        web: &web,
        database: &crtsh::database,
        settings,
    };
    let fetched = fetcher.fetch_all(rows);
    let now = now();
    rows.iter()
        .zip(fetched)
        .map(|(row, fetched)| check::apply(store, row, fetched, &now))
        .collect()
}

fn scan(domain: &Domain, current: bool, settings: &Settings, json: bool) -> Result<String, String> {
    let web = Https::new(Duration::from_secs(150), false);
    let fetcher = Fetcher {
        web: &web,
        database: &crtsh::database,
        settings,
    };
    let row = DomainRow {
        domain: domain.clone(),
        added: now(),
        baseline: current.then(now),
        last_check: None,
        last_problem: None,
        cursor: None,
        names: 0,
    };
    progress(&format!("Asking the logs about {domain}..."));
    let fetched = fetcher.fetch(&row);
    let mut found = Vec::new();
    let mut answered = Vec::new();
    if let Some((source, batch)) = &fetched.crtsh {
        found.extend(batch.names.iter().map(|f| (f.clone(), source.id())));
        answered.push(source.id());
    }
    if let Some(batch) = &fetched.certspotter {
        let all = batch.names.iter().chain(&batch.old);
        found.extend(all.map(|f| (f.clone(), "Cert Spotter")));
        answered.push("Cert Spotter");
    }
    for (source, why) in &fetched.failures {
        progress(&format!("{}: {why}", source.id()));
    }
    if answered.is_empty() {
        return Err(format!(
            "no source could be read for {domain}; try again later"
        ));
    }
    // One line per name, from the first source that had it.
    let mut seen = BTreeSet::new();
    let mut rows: Vec<NameRow> = found
        .into_iter()
        .filter(|(f, _)| seen.insert(f.name.clone()))
        .map(|(f, source)| NameRow {
            domain: domain.to_string(),
            name: f.name,
            wildcard: f.wildcard,
            first_seen: String::new(),
            source: source.into(),
        })
        .collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    if json {
        return Ok(report::names_json(&rows));
    }
    let mut out = String::new();
    for row in &rows {
        out.push_str(&report::link(&row.name).unwrap_or_else(|| row.name.clone()));
        out.push('\n');
    }
    progress(&format!(
        "{} from {}",
        plural(rows.len(), "name"),
        answered.join(" and ")
    ));
    Ok(out)
}

fn now() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// `7d`, `24h` or `2026-12-01`, as the RFC 3339 time it starts at.
fn since_time(text: &str) -> Result<String, String> {
    let text = text.trim();
    if let Ok(day) = text.parse::<jiff::civil::Date>() {
        return Ok(format!("{day}T00:00:00Z"));
    }
    let hours = parse_hours(text)
        .ok_or_else(|| format!("{text} is not a time; give such as 7d, 24h or 2026-12-01"))?;
    let then = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(hours);
    Ok(then.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn parse_hours(text: &str) -> Option<i64> {
    let (number, unit) = text.split_at(text.len().checked_sub(1)?);
    let number: i64 = number.parse().ok().filter(|n| (1..=36500).contains(n))?;
    match unit {
        "h" => Some(number),
        "d" => Some(number * 24),
        "w" => Some(number * 24 * 7),
        _ => None,
    }
}

fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// Progress goes to the terminal only, never into output meant for scripts.
fn progress(text: &str) {
    if std::io::stderr().is_terminal() {
        eprintln!("{}", report::clean(text));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_people_type() {
        assert_eq!(parse_hours("7d"), Some(168));
        assert_eq!(parse_hours("24h"), Some(24));
        assert_eq!(parse_hours("2w"), Some(336));
        for bad in ["", "d", "0d", "-1d", "7", "7y", "1.5d"] {
            assert_eq!(parse_hours(bad), None, "{bad}");
        }
        assert_eq!(since_time("2026-12-01").unwrap(), "2026-12-01T00:00:00Z");
        assert!(since_time("soon").is_err());
    }
}
