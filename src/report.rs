//! What the user sees.

use crate::check::{Outcome, State};
use crate::notify::{self, Delivery};
use crate::resolve::Dns;
use crate::store::{Channel, DomainRow, NameRow};
use crate::takeover::Finding;
use anstyle::{AnsiColor, Style};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write;

/// The address to open, or `None` for a wildcard, which has no page.
pub fn link(name: &str) -> Option<String> {
    (!name.starts_with("*.")).then(|| format!("https://{name}"))
}

fn style(color: AnsiColor) -> Style {
    Style::new().bold().fg_color(Some(color.into()))
}

fn name_line(out: &mut String, row: &NameRow, with_domain: bool, dns: Option<&Dns>) {
    let dim = Style::new().dimmed();
    let shown = match link(&row.name) {
        Some(url) => url,
        None => format!("{}  (wildcard)", row.name),
    };
    let when = row
        .first_seen
        .get(..16)
        .unwrap_or(&row.first_seen)
        .replace('T', " ");
    let domain = if with_domain {
        format!("{}, ", row.domain)
    } else {
        String::new()
    };
    let found = dns
        .map(|d| format!("  [{}]", d.short()))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  {}{found}  {dim}{domain}{when}, {}{dim:#}",
        clean(&shown),
        row.source
    );
}

/// Takeover hints by domain.
pub type Takeovers = BTreeMap<String, Vec<Finding>>;

/// One hint: `!` for a dangling name, `?` for one worth a look.
pub fn finding_line(out: &mut String, finding: &Finding) {
    let (mark, color) = if finding.hint.is_dangling() {
        ("!", AnsiColor::Red)
    } else {
        ("?", AnsiColor::Yellow)
    };
    let color = style(color);
    let dim = Style::new().dimmed();
    let news = if finding.news { "  (new)" } else { "" };
    let _ = writeln!(
        out,
        "  {color}{mark}{color:#} {}  {}{dim}{news}{dim:#}",
        clean(&finding.name),
        clean(&finding.hint.text())
    );
}

pub fn finding_json(finding: &Finding) -> Value {
    json!({
        "name": finding.name,
        "dangling": finding.hint.is_dangling(),
        "target": finding.hint.target(),
        "chain": finding.hint.chain(),
        "service": finding.hint.service(),
        "claimable": finding.hint.is_claimable(),
        "warning": finding.hint.text(),
        "new": finding.news,
    })
}

/// The result of `run`: news first, then the quiet ones, then problems.
pub fn run_text(
    outcomes: &[Outcome],
    dns: &BTreeMap<String, Dns>,
    takeovers: &Takeovers,
) -> String {
    let mut out = String::new();
    let mut order: Vec<&Outcome> = outcomes.iter().collect();
    order.sort_by_key(|o| {
        (
            o.new.is_empty(),
            o.state != State::NotChecked,
            o.domain.clone(),
        )
    });
    for outcome in order {
        let domain = outcome.domain.as_str();
        let bold = Style::new().bold();
        match outcome.state {
            State::NotChecked => {
                let red = style(AnsiColor::Red);
                let _ = writeln!(out, "{bold}{domain}{bold:#}  {red}NOT CHECKED{red:#}");
            }
            _ if outcome.first_look => {
                let _ = writeln!(
                    out,
                    "{bold}{domain}{bold:#}  first look: {} names recorded. News starts from now.",
                    outcome.found
                );
            }
            _ if !outcome.new.is_empty() => {
                let green = style(AnsiColor::Green);
                let count = outcome.new.len();
                let noun = if count == 1 { "new name" } else { "new names" };
                let _ = writeln!(
                    out,
                    "{bold}{domain}{bold:#}  {green}{count} {noun}{green:#}"
                );
                for row in &outcome.new {
                    name_line(&mut out, row, false, dns.get(&row.name));
                }
            }
            _ => {
                let _ = writeln!(out, "{bold}{domain}{bold:#}  nothing new");
            }
        }
        if outcome.muted > 0 {
            let dim = Style::new().dimmed();
            let _ = writeln!(out, "  {dim}and {} muted{dim:#}", outcome.muted);
        }
        // Every dangling name, and other hints only for names new this run.
        for finding in takeovers.get(domain).into_iter().flatten() {
            let is_new = outcome.new.iter().any(|row| row.name == finding.name);
            if finding.hint.is_dangling() || is_new {
                finding_line(&mut out, finding);
            }
        }
        if outcome.state == State::Partly {
            let yellow = style(AnsiColor::Yellow);
            let _ = writeln!(
                out,
                "  {yellow}Only partly checked; some names may come next run.{yellow:#}"
            );
        }
        if let Some(problem) = outcome.problem() {
            let dim = Style::new().dimmed();
            let _ = writeln!(out, "  {dim}{}{dim:#}", clean(&problem));
        }
    }
    if outcomes.is_empty() {
        out.push_str("No domains are watched. Add one: subwatch add example.com\n");
    }
    out
}

fn name_json(row: &NameRow) -> Value {
    json!({
        "domain": row.domain,
        "name": row.name,
        "url": link(&row.name),
        "wildcard": row.wildcard,
        "first_seen": row.first_seen,
        "source": row.source,
    })
}

pub fn run_json(
    outcomes: &[Outcome],
    dns: &BTreeMap<String, Dns>,
    takeovers: &Takeovers,
    deliveries: &[Delivery],
    now: &str,
) -> String {
    let domains: Vec<Value> = outcomes
        .iter()
        .map(|o| {
            json!({
                "domain": o.domain.as_str(),
                "state": match o.state {
                    State::Checked => "checked",
                    State::Partly => "partly_checked",
                    State::NotChecked => "not_checked",
                },
                "first_look": o.first_look,
                "muted": o.muted,
                "found": o.found,
                "new": o.new.iter().map(|row| {
                    let mut value = name_json(row);
                    if let Some(found) = dns.get(&row.name) {
                        value["dns"] = dns_json(found);
                    }
                    value
                }).collect::<Vec<_>>(),
                "takeover": takeovers.get(o.domain.as_str()).into_iter().flatten()
                    .map(finding_json).collect::<Vec<_>>(),
                "answered": o.answered.iter().map(|s| s.id()).collect::<Vec<_>>(),
                "problems": o.failures.iter()
                    .map(|(s, why)| json!({ "source": s.id(), "problem": why }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let sent: Vec<Value> = deliveries
        .iter()
        .map(|d| {
            json!({ "id": d.id, "kind": d.kind, "sent": d.sent, "warnings": d.warnings,
                    "left": d.left, "problem": d.problem })
        })
        .collect();
    let all = json!({ "checked_at": now, "domains": domains, "notifications": sent });
    format!("{all:#}\n")
}

pub fn domains_text(rows: &[DomainRow]) -> String {
    if rows.is_empty() {
        return "No domains are watched. Add one: subwatch add example.com\n".into();
    }
    let mut out = String::new();
    for row in rows {
        let bold = Style::new().bold();
        let last = match (&row.baseline, &row.last_check) {
            (None, None) => "not checked yet".to_string(),
            (None, Some(_)) => "first look not finished".to_string(),
            (Some(_), Some(at)) => format!("last checked {}", short_time(at)),
            (Some(_), None) => "checked".to_string(),
        };
        let _ = writeln!(
            out,
            "{bold}{}{bold:#}  {} names, {last}",
            row.domain, row.names
        );
        if let Some(problem) = &row.last_problem {
            let dim = Style::new().dimmed();
            let _ = writeln!(out, "  {dim}{}{dim:#}", clean(problem));
        }
    }
    out
}

pub fn domains_json(rows: &[DomainRow]) -> String {
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "domain": r.domain.as_str(),
                "names": r.names,
                "added": r.added,
                "first_look": r.baseline,
                "last_check": r.last_check,
                "last_problem": r.last_problem,
            })
        })
        .collect();
    format!("{:#}\n", Value::Array(list))
}

pub fn names_text(rows: &[NameRow], with_domain: bool) -> String {
    let mut out = String::new();
    for row in rows {
        name_line(&mut out, row, with_domain, None);
    }
    if rows.is_empty() {
        out.push_str("Nothing in that time.\n");
    }
    out
}

pub fn names_json(rows: &[NameRow]) -> String {
    format!("{:#}\n", Value::Array(rows.iter().map(name_json).collect()))
}

fn dns_json(dns: &Dns) -> Value {
    match dns {
        Dns::Addresses(all) => json!({ "answered": true, "addresses": all, "wildcard": false }),
        Dns::Wildcard(all) => json!({ "answered": true, "addresses": all, "wildcard": true }),
        Dns::None => json!({ "answered": true, "addresses": [], "wildcard": false }),
        Dns::Unknown => json!({ "answered": false, "addresses": [], "wildcard": false }),
    }
}

pub fn deliveries_text(deliveries: &[Delivery]) -> String {
    let mut out = String::new();
    for d in deliveries {
        if d.warnings > 0 {
            let noun = if d.warnings == 1 {
                "warning"
            } else {
                "warnings"
            };
            let _ = writeln!(
                out,
                "Sent {} takeover {noun} to {} #{}.",
                d.warnings, d.kind, d.id
            );
        }
        if d.sent > 0 {
            let noun = if d.sent == 1 { "name" } else { "names" };
            let _ = writeln!(out, "Sent {} {noun} to {} #{}.", d.sent, d.kind, d.id);
        }
        if let Some(why) = &d.problem {
            let yellow = style(AnsiColor::Yellow);
            let _ = writeln!(
                out,
                "{yellow}{} #{} not delivered{yellow:#}: {}. {} waiting for the next run.",
                d.kind,
                d.id,
                clean(why),
                d.left
            );
        } else if d.left > 0 {
            let _ = writeln!(out, "{} #{}: {} more next run.", d.kind, d.id, d.left);
        }
    }
    out
}

pub fn channels_text(channels: &[Channel]) -> String {
    if channels.is_empty() {
        return "No alerts are set up. Add one: subwatch notify add discord -\n".into();
    }
    channels
        .iter()
        .map(|c| {
            let secret = clean(&notify::redact(c));
            format!("{:>3}  {:<9} {secret}\n", c.id, clean(&c.kind))
        })
        .collect()
}

fn short_time(time: &str) -> String {
    time.get(..16).unwrap_or(time).replace('T', " ")
}

/// Text from outside must not move the cursor, change colours or reverse
/// the text around it.
pub fn clean(text: &str) -> String {
    kindware_core::text::plain(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_have_no_link() {
        assert_eq!(
            link("a.example.com").as_deref(),
            Some("https://a.example.com")
        );
        assert_eq!(link("*.example.com"), None);
        assert_eq!(clean("a\x1b[31m\u{202e}b"), "a [31m b");
    }
}
