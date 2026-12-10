use clap::{Args, Parser, Subcommand};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use subwatch::check::{self, Fetcher, Settings, State};
use subwatch::http::Https;
use subwatch::name::Domain;
use subwatch::notify::{self, Kind};
use subwatch::report;
use subwatch::resolve::{self, Dns};
use subwatch::source::crtsh;
use subwatch::store::{DomainRow, NameRow, Store};
use subwatch::takeover::{self, SystemDns};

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
  subwatch takeover example.com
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
                out.push_str(&report::run_text(
                    &outcomes,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                ));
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
        Command::Run { run, json } => {
            let mut store = open()?;
            run_once(&mut store, &run, json)
        }
        Command::Watch { every, run } => loop {
            // Opened each round, so other commands work in between.
            let round = open().and_then(|mut store| run_once(&mut store, &run, false));
            let mut out = anstream::stdout().lock();
            let _ = match round {
                Ok(text) => write!(out, "--- {}\n{text}", now()),
                Err(why) => writeln!(out, "--- {}\nerror: {}", now(), report::clean(&why)),
            };
            let _ = out.flush();
            drop(out);
            std::thread::sleep(every);
        },
        Command::Notify(command) => notify_command(&open()?, command),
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
        Command::Takeover { domain, json } => takeover_command(&open()?, domain.as_ref(), json),
        Command::Scan {
            domain,
            current,
            sources,
            json,
        } => scan(&domain, current, &sources.settings(), json),
    }
}

fn run_once(store: &mut Store, options: &RunOptions, json: bool) -> Result<String, String> {
    let _lock = store.lock()?;
    let rows = store.domains()?;
    if !rows.is_empty() {
        progress(&format!("Checking {}...", plural(rows.len(), "domain")));
    }
    let outcomes = check_rows(store, &rows, &options.sources.settings())?;
    let mut dns: BTreeMap<String, Dns> = BTreeMap::new();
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
        dns = resolve::resolve(&names, resolve::system);
    }
    let mut takeovers = report::Takeovers::new();
    if options.takeover {
        match SystemDns::new() {
            Ok(dns) => {
                for outcome in outcomes.iter().filter(|o| o.state != State::NotChecked) {
                    let found = takeover::survey(store, &dns, &outcome.domain)?;
                    takeovers.insert(outcome.domain.to_string(), found);
                }
            }
            Err(why) => progress(&format!("takeover check skipped: {why}")),
        }
    }
    let web = Https::new(Duration::from_secs(30), true);
    let sent = notify::send_pending(store, &web, &dns, options.only_live, &now())?;
    Ok(if json {
        report::run_json(&outcomes, &dns, &takeovers, &sent, &now())
    } else {
        report::run_text(&outcomes, &dns, &takeovers) + &report::deliveries_text(&sent)
    })
}

/// Shows every hint now, without remembering anything or alerting.
fn takeover_command(store: &Store, only: Option<&Domain>, json: bool) -> Result<String, String> {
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
    for domain in &domains {
        let names = store.names_of(domain)?;
        progress(&format!(
            "Following the DNS of {} under {domain}...",
            plural(names.len(), "name")
        ));
        let checked = takeover::check(&dns, domain, &names);
        if !checked.unsure.is_empty() {
            progress(&format!(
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
    if json {
        let value: serde_json::Map<String, serde_json::Value> = all
            .iter()
            .map(|(domain, found)| {
                let list = found.iter().map(report::finding_json).collect();
                (domain.clone(), serde_json::Value::Array(list))
            })
            .collect();
        return Ok(format!("{:#}\n", serde_json::Value::Object(value)));
    }
    let mut out = String::new();
    for (domain, found) in &all {
        let dangling = found.iter().filter(|f| f.hint.is_dangling()).count();
        let text = match (found.len(), dangling) {
            (0, _) => "no takeover hints".to_string(),
            (_, 0) => format!("{} to check", plural(found.len(), "name")),
            (_, n) => format!(
                "{} POSSIBLE TAKEOVER, {} in all",
                plural(n, "name"),
                found.len()
            ),
        };
        out.push_str(&format!("{domain}  {text}\n"));
        let mut found = found.clone();
        // Dangling names first.
        found.sort_by_key(|f| (!f.hint.is_dangling(), f.name.clone()));
        for finding in &found {
            report::finding_line(&mut out, finding);
        }
    }
    if domains.is_empty() {
        out.push_str("No domains are watched. Add one: subwatch add example.com\n");
    }
    Ok(out)
}

fn notify_command(store: &Store, command: Notify) -> Result<String, String> {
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
            Ok(format!(
                "Added {} #{id}. Names found from now on are sent there. Try it: subwatch notify test\n",
                kind.id()
            ))
        }
        Notify::List => Ok(report::channels_text(&store.channels()?)),
        Notify::Remove { id } => Ok(if store.remove_channel(id)? {
            format!("Removed #{id}.\n")
        } else {
            format!("There is no #{id}.\n")
        }),
        Notify::Test => {
            let channels = store.channels()?;
            if channels.is_empty() {
                return Ok(report::channels_text(&channels));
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
                Ok(out)
            } else {
                Err(failed.join("; "))
            }
        }
    }
}

/// `-` reads the value from standard input, which keeps it out of the shell
/// history.
fn secret(value: String) -> Result<String, String> {
    if value != "-" {
        return Ok(value);
    }
    if std::io::stdin().is_terminal() {
        eprint!("Paste it and press Enter: ");
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("could not read it: {e}"))?;
    Ok(line.trim().to_string())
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
