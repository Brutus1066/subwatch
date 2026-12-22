use clap::{Args, Parser, Subcommand};
use kindware_core::{alert, exit};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use subwatch::check::{self, Fetcher, Outcome, Settings, State};
use subwatch::dns::SystemDns;
use subwatch::http::Https;
use subwatch::name::{self, Domain};
use subwatch::notify::{self, Kind};
use subwatch::report;
use subwatch::resolve::{self, Dns};
use subwatch::source::crtsh;
use subwatch::store::{DomainRow, NameRow, Store};
use subwatch::takeover;

/// Get told once when a new subdomain of a domain you watch appears in
/// Certificate Transparency logs.
#[derive(Parser)]
#[command(
    version,
    after_help = "Examples:
  subwatch add example.com
  subwatch notify add discord -        (then paste the address)
  subwatch run
  subwatch watch --every 6h
  subwatch seen --since 7d
  subwatch run --takeover
  subwatch mute *.preview.example.com
  subwatch takeover example.com
  subwatch scan example.com

Exit codes: 0 nothing new, 3 new names, 1 a possible takeover or broken alias
(a name that points to something that does not exist), 2 a domain or DNS could
not be checked, or an alert was not delivered."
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
    /// Check every watched domain once, show what is new and send alerts
    Run {
        #[command(flatten)]
        run: RunOptions,
        #[arg(long)]
        json: bool,
    },
    /// Run again and again, for systems without cron
    Watch {
        /// Time between runs, such as 6h or 1d; at least 1h
        #[arg(long, default_value = "6h", value_parser = every)]
        every: Duration,
        #[command(flatten)]
        run: RunOptions,
    },
    /// Never report new names that fit a pattern, such as *.preview.example.com
    ///
    /// They are still recorded, shown by `seen` and checked for takeovers.
    /// Without a pattern, shows those set.
    Mute {
        #[arg(value_parser = name::parse_pattern)]
        patterns: Vec<String>,
    },
    /// Report names that fit a muted pattern again, from now on
    Unmute {
        #[arg(required = true, value_parser = name::parse_pattern)]
        patterns: Vec<String>,
    },
    /// Where alerts for new names are sent
    #[command(subcommand)]
    Notify(Notify),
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
    /// Takeover hints for every name of the watched domains, from DNS only
    Takeover {
        /// Only this domain
        #[arg(value_parser = Domain::parse)]
        domain: Option<Domain>,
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

#[derive(Subcommand)]
enum Notify {
    /// Add a place; give - as a secret to type or pipe it instead
    #[command(subcommand)]
    Add(Add),
    /// The places set up, with secrets hidden
    List,
    /// Remove one by its number
    Remove { id: i64 },
    /// Send a test message to every place
    Test,
}

#[derive(Subcommand)]
enum Add {
    /// A Discord channel webhook address
    Discord { address: String },
    /// A Slack incoming webhook address
    Slack { address: String },
    /// A Telegram bot token and a chat id
    Telegram {
        token: String,
        #[arg(allow_hyphen_values = true)]
        chat: String,
    },
    /// An ntfy topic
    Ntfy {
        topic: String,
        #[arg(long, default_value = "https://ntfy.sh")]
        server: String,
    },
    /// Any address; gets a JSON body with the text and the names
    Webhook { address: String },
}

#[derive(Args, Clone)]
struct RunOptions {
    /// Look up the DNS records of new names
    #[arg(long)]
    resolve: bool,
    /// Alert only for names with a DNS record; others wait up to 14 days
    #[arg(long)]
    only_live: bool,
    /// Follow every name's CNAME chain and warn once when one starts to
    /// point to something that does not exist (a possible takeover)
    #[arg(long)]
    takeover: bool,
    #[command(flatten)]
    sources: Sources,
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
        Ok((text, code)) => {
            let mut out = anstream::stdout().lock();
            let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
            code
        }
        Err(text) => {
            let _ = writeln!(anstream::stderr(), "error: {}", report::clean(&text));
            exit::could_not_run()
        }
    }
}

fn done(text: String) -> Result<(String, ExitCode), String> {
    Ok((text, ExitCode::SUCCESS))
}

fn run(cli: Cli) -> Result<(String, ExitCode), String> {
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
                out.push_str(&report::run_text(
                    &outcomes,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                ));
                let unchecked = outcomes.iter().any(|o| o.state != State::Checked);
                if unchecked {
                    out.push_str(
                        "The first look is not finished; the next run tries again, \
                         and nothing is news until it works.\n",
                    );
                }
                return Ok((out, exit::summary(false, unchecked, false)));
            }
            done(out)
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
            done(out)
        }
        Command::List { json } => {
            let rows = open()?.domains()?;
            done(if json {
                report::domains_json(&rows)
            } else {
                report::domains_text(&rows)
            })
        }
        Command::Run { run, json } => {
            let mut store = open()?;
            run_once(&mut store, &run, json)
        }
        Command::Watch { every, run } => loop {
            // Opened each round, so other commands work in between.
            let round = open().and_then(|mut store| run_once(&mut store, &run, false));
            let mut out = anstream::stdout().lock();
            let _ = match round {
                Ok((text, _)) => write!(out, "--- {}\n{text}", now()),
                Err(why) => writeln!(out, "--- {}\nerror: {}", now(), report::clean(&why)),
            };
            let _ = out.flush();
            drop(out);
            std::thread::sleep(every);
        },
        Command::Mute { patterns } => {
            let mut store = open()?;
            let _lock = store.lock()?;
            let mut out = String::new();
            for pattern in &patterns {
                out.push_str(&match store.mute(pattern)? {
                    None => format!("{pattern} is muted already.\n"),
                    Some(0) => format!("{pattern} is muted.\n"),
                    Some(count) => format!(
                        "{pattern} is muted, and {} no longer waiting to be sent.\n",
                        match count {
                            1 => "1 name is".to_string(),
                            _ => format!("{count} names are"),
                        }
                    ),
                });
            }
            if patterns.is_empty() {
                let muted = store.muted()?;
                out = muted.iter().map(|p| format!("{p}\n")).collect();
                if muted.is_empty() {
                    out.push_str(
                        "Nothing is muted. Example: subwatch mute *.preview.example.com\n",
                    );
                }
            }
            done(out)
        }
        Command::Unmute { patterns } => {
            let store = open()?;
            let _lock = store.lock()?;
            let mut out = String::new();
            for pattern in &patterns {
                let text = match store.unmute(pattern)? {
                    true => "is reported again, from now on",
                    false => "was not muted",
                };
                out.push_str(&format!("{pattern} {text}.\n"));
            }
            done(out)
        }
        Command::Notify(command) => notify_command(&open()?, command),
        Command::Seen {
            domain,
            since,
            json,
        } => {
            let since = since_time(&since)?;
            let rows = open()?.seen(domain.as_ref(), &since)?;
            done(if json {
                report::names_json(&rows)
            } else {
                report::names_text(&rows, domain.is_none())
            })
        }
        Command::Takeover { domain, json } => takeover_command(&open()?, domain.as_ref(), json),
        Command::Scan {
            domain,
            current,
            sources,
            json,
        } => scan(&domain, current, &sources.settings(), json),
    }
}

fn run_once(
    store: &mut Store,
    options: &RunOptions,
    json: bool,
) -> Result<(String, ExitCode), String> {
    let _lock = store.lock()?;
    let rows = store.domains()?;
    if !rows.is_empty() {
        progress(&format!("Checking {}...", plural(rows.len(), "domain")));
    }
    let outcomes = check_rows(store, &rows, &options.sources.settings())?;
    let mut dns: BTreeMap<String, Dns> = BTreeMap::new();
    let mut dns_incomplete = false;
    // Started once, and only when there is something to ask.
    let system = match options.resolve || options.only_live || options.takeover {
        true => Some(SystemDns::new()),
        false => None,
    };
    let system = match system.transpose() {
        Ok(system) => system,
        Err(why) => {
            note(&format!("DNS lookups skipped: {why}"));
            dns_incomplete = true;
            None
        }
    };
    if options.resolve || options.only_live {
        let mut names: BTreeSet<String> = outcomes
            .iter()
            .flat_map(|o| o.new.iter().map(|r| r.name.clone()))
            .collect();
        // Names held back earlier are asked about again.
        for channel in store.channels()? {
            names.extend(store.pending(channel.id)?.into_iter().map(|r| r.name));
        }
        let names: Vec<String> = names.into_iter().collect();
        dns = resolve::resolve(&names, |names| {
            system
                .as_ref()
                .map(|s| s.addresses(names))
                .unwrap_or_default()
        });
        let unknown = dns.values().filter(|d| **d == Dns::Unknown).count();
        if unknown > 0 {
            dns_incomplete = true;
            note(&format!(
                "DNS did not answer for {}",
                plural(unknown, "new name")
            ));
        }
    }
    let mut takeovers = report::Takeovers::new();
    if let Some(system) = system.as_ref().filter(|_| options.takeover) {
        // Every domain, also one whose certificates could not be read just
        // now: the names known so far can start to dangle on any day.
        for outcome in &outcomes {
            let survey = takeover::survey(store, system, &outcome.domain)?;
            if survey.unsure > 0 {
                dns_incomplete = true;
                note(&format!(
                    "{}: DNS did not answer for {}; their takeover check waits for the next run",
                    outcome.domain,
                    plural(survey.unsure, "name")
                ));
            }
            takeovers.insert(outcome.domain.to_string(), survey.found);
        }
    }
    let web = Https::new(Duration::from_secs(30), true);
    let sent = notify::send_pending(store, &web, &dns, options.only_live, &now())?;
    let text = if json {
        report::run_json(&outcomes, &dns, &takeovers, &sent, &now())
    } else {
        report::run_text(&outcomes, &dns, &takeovers) + &report::deliveries_text(&sent)
    };
    let code = run_code(&outcomes, &takeovers, &sent, dns_incomplete);
    Ok((text, code))
}

/// The exit code of `run`. A name that dangles now is a finding on every run
/// until it is fixed, though the alert about it is sent once.
fn run_code(
    outcomes: &[Outcome],
    takeovers: &report::Takeovers,
    sent: &[notify::Delivery],
    dns_incomplete: bool,
) -> ExitCode {
    let found = takeovers.values().flatten().any(|f| f.hint.is_dangling());
    let unchecked = dns_incomplete
        || outcomes.iter().any(|o| o.state != State::Checked)
        || sent.iter().any(|d| d.problem.is_some());
    let changed = outcomes.iter().any(|o| !o.new.is_empty());
    exit::summary(found, unchecked, changed)
}

/// Shows every hint now, without remembering anything or alerting.
fn takeover_command(
    store: &Store,
    only: Option<&Domain>,
    json: bool,
) -> Result<(String, ExitCode), String> {
    let domains: Vec<Domain> = store
        .domains()?
        .into_iter()
        .map(|row| row.domain)
        .filter(|d| only.is_none_or(|o| o == d))
        .collect();
    if let Some(only) = only.filter(|_| domains.is_empty()) {
        return Err(format!("{only} is not watched; add it first"));
    }
    let dns = SystemDns::new()?;
    let mut all = report::Takeovers::new();
    let mut unsure = false;
    for domain in &domains {
        let names = store.names_of(domain)?;
        progress(&format!(
            "Following the DNS of {} under {domain}...",
            plural(names.len(), "name")
        ));
        let checked = takeover::check(&dns, domain, &names);
        if !checked.unsure.is_empty() {
            unsure = true;
            note(&format!(
                "{}: DNS did not answer for {}",
                domain,
                plural(checked.unsure.len(), "name")
            ));
        }
        let found = checked
            .hints
            .into_iter()
            .map(|(name, hint)| takeover::Finding {
                name,
                hint,
                news: false,
            })
            .collect();
        all.insert(domain.to_string(), found);
    }
    let found = all.values().flatten().any(|f| f.hint.is_dangling());
    let code = exit::summary(found, unsure, false);
    if json {
        let value: serde_json::Map<String, serde_json::Value> = all
            .iter()
            .map(|(domain, found)| {
                let list = found.iter().map(report::finding_json).collect();
                (domain.clone(), serde_json::Value::Array(list))
            })
            .collect();
        return Ok((format!("{:#}\n", serde_json::Value::Object(value)), code));
    }
    let mut out = String::new();
    for (domain, found) in &all {
        let claimable = found.iter().filter(|f| f.hint.is_claimable()).count();
        let dangling = found.iter().filter(|f| f.hint.is_dangling()).count();
        let parts: Vec<String> = [
            (claimable, "POSSIBLE TAKEOVER"),
            (dangling - claimable, "BROKEN"),
            (found.len() - dangling, "to check"),
        ]
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{} {what}", plural(*count, "name")))
        .collect();
        let text = match parts.is_empty() {
            true => "no takeover hints".to_string(),
            false => parts.join(", "),
        };
        out.push_str(&format!("{domain}  {text}\n"));
        let mut found = found.clone();
        // The worst first.
        found.sort_by_key(|f| {
            (
                !f.hint.is_claimable(),
                !f.hint.is_dangling(),
                f.name.clone(),
            )
        });
        for finding in &found {
            report::finding_line(&mut out, finding);
        }
    }
    if domains.is_empty() {
        out.push_str("No domains are watched. Add one: subwatch add example.com\n");
    }
    Ok((out, code))
}

fn notify_command(store: &Store, command: Notify) -> Result<(String, ExitCode), String> {
    match command {
        Notify::Add(add) => {
            let (kind, first, second) = match add {
                Add::Discord { address } => (Kind::Discord, secret(address)?, String::new()),
                Add::Slack { address } => (Kind::Slack, secret(address)?, String::new()),
                Add::Webhook { address } => (Kind::Webhook, secret(address)?, String::new()),
                Add::Telegram { token, chat } => (Kind::Telegram, secret(token)?, chat),
                Add::Ntfy { topic, server } => (Kind::Ntfy, secret(topic)?, server),
            };
            let (target, extra) = notify::validate(kind, &first, &second)?;
            let id = store.add_channel(kind.id(), &target, &extra)?;
            done(format!(
                "Added {} #{id}. Names found from now on are sent there. Try it: subwatch notify test\n",
                kind.id()
            ))
        }
        Notify::List => done(report::channels_text(&store.channels()?)),
        Notify::Remove { id } => done(if store.remove_channel(id)? {
            format!("Removed #{id}.\n")
        } else {
            format!("There is no #{id}.\n")
        }),
        Notify::Test => {
            let channels = store.channels()?;
            if channels.is_empty() {
                return done(report::channels_text(&channels));
            }
            let web = Https::new(Duration::from_secs(30), true);
            let mut out = String::new();
            let mut failed = Vec::new();
            for c in &channels {
                match notify::send_test(&web, c) {
                    Ok(()) => out.push_str(&format!("{} #{}: sent\n", c.kind, c.id)),
                    Err(why) => failed.push(format!("{} #{}: {why}", c.kind, c.id)),
                }
            }
            if failed.is_empty() {
                done(out)
            } else {
                Err(failed.join("; "))
            }
        }
    }
}

/// `-` reads the value from standard input, which keeps it out of the shell
/// history.
fn secret(value: String) -> Result<String, String> {
    alert::secret(value)
}

fn every(text: &str) -> Result<Duration, String> {
    parse_hours(text.trim())
        .map(|hours| Duration::from_secs(hours.unsigned_abs() * 3600))
        .ok_or_else(|| "give a time of at least 1h, such as 6h or 1d".into())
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

fn scan(
    domain: &Domain,
    current: bool,
    settings: &Settings,
    json: bool,
) -> Result<(String, ExitCode), String> {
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
        let all = batch.names.iter().chain(&batch.old);
        found.extend(all.map(|f| (f.clone(), source.id())));
        answered.push(source.id());
    }
    if let Some(batch) = &fetched.certspotter {
        let all = batch.names.iter().chain(&batch.old);
        found.extend(all.map(|f| (f.clone(), "Cert Spotter")));
        answered.push("Cert Spotter");
    }
    // Said even when the output goes to a file: the list may not be complete.
    for (source, why) in &fetched.failures {
        note(&format!("{}: {why}", source.id()));
    }
    let crtsh_problem = fetched
        .crtsh
        .as_ref()
        .and_then(|(s, b)| Some((*s, b.problem.clone()?)));
    let spotter_problem = fetched.certspotter.as_ref().and_then(|b| b.problem.clone());
    for (source, why) in crtsh_problem
        .into_iter()
        .chain(spotter_problem.map(|p| (subwatch::source::Source::CertSpotter, p)))
    {
        note(&format!("{}: {why}", source.id()));
    }
    let complete = fetched.crtsh.as_ref().is_some_and(|(_, b)| b.complete)
        || fetched.certspotter.as_ref().is_some_and(|b| b.complete);
    let code = exit::summary(false, !complete, false);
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
        return Ok((report::names_json(&rows), code));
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
    Ok((out, code))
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

/// Something the reader must know, such as a source that failed: always on
/// standard error, so a cron mail or a log keeps it too.
fn note(text: &str) {
    eprintln!("note: {}", report::clean(text));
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

    fn outcome(state: State, new: &[&str]) -> Outcome {
        Outcome {
            domain: Domain::parse("example.com").unwrap(),
            state,
            first_look: false,
            new: new
                .iter()
                .map(|n| NameRow {
                    domain: "example.com".into(),
                    name: (*n).into(),
                    wildcard: false,
                    first_seen: "t".into(),
                    source: "crt.sh".into(),
                })
                .collect(),
            muted: 0,
            found: new.len(),
            answered: Vec::new(),
            failures: Vec::new(),
        }
    }

    fn delivery(problem: Option<&str>) -> notify::Delivery {
        notify::Delivery {
            id: 1,
            kind: "webhook".into(),
            sent: 0,
            warnings: 0,
            left: 0,
            problem: problem.map(Into::into),
        }
    }

    fn hints(dangling: bool) -> report::Takeovers {
        let chain = vec!["a.example.com".to_string(), "gone.example.net".to_string()];
        let hint = if dangling {
            takeover::Hint::Dangling {
                chain,
                claim: takeover::Claim::Domain("example.net".into()),
            }
        } else {
            takeover::Hint::CheckService {
                chain,
                service: "Example",
            }
        };
        let finding = takeover::Finding {
            name: "a.example.com".into(),
            hint,
            news: false,
        };
        report::Takeovers::from([("example.com".to_string(), vec![finding])])
    }

    #[test]
    fn run_exit_codes_follow_the_contract() {
        let quiet = [outcome(State::Checked, &[])];
        let news = [outcome(State::Checked, &["new.example.com"])];
        let none = report::Takeovers::new();
        let code = |o: &[Outcome], t: &report::Takeovers, s: &[notify::Delivery], i: bool| {
            run_code(o, t, s, i)
        };
        assert_eq!(code(&quiet, &none, &[], false), ExitCode::SUCCESS);
        assert_eq!(code(&news, &none, &[], false), ExitCode::from(3));
        // Partial, not checked, an undelivered alert or an unfinished
        // takeover check: the news may not be all the news.
        assert_eq!(
            code(
                &[outcome(State::Partly, &["n.example.com"])],
                &none,
                &[],
                false
            ),
            ExitCode::from(2)
        );
        assert_eq!(
            code(&[outcome(State::NotChecked, &[])], &none, &[], false),
            ExitCode::from(2)
        );
        assert_eq!(
            code(&news, &none, &[delivery(Some("refused"))], false),
            ExitCode::from(2)
        );
        assert_eq!(
            code(&news, &none, &[delivery(None)], false),
            ExitCode::from(3)
        );
        assert_eq!(code(&quiet, &none, &[], true), ExitCode::from(2));
        // A service worth a look is not a finding; a dangling name is, and wins.
        assert_eq!(code(&quiet, &hints(false), &[], false), ExitCode::SUCCESS);
        assert_eq!(
            code(
                &[outcome(State::NotChecked, &[])],
                &hints(true),
                &[delivery(Some("x"))],
                true
            ),
            ExitCode::from(1)
        );
    }
}
