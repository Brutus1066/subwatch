//! Telling you. A name leaves the queue only once the service has accepted the
//! message that holds it, so a failed delivery is tried again next run.
//!
//! Checking addresses, hiding secrets, building each service's message and
//! retrying are shared with the other Kindware tools (`kindware_core::alert`).

use crate::resolve::Dns;
use crate::store::{Channel, NameRow, Store, Warning};
use kindware_core::alert::{self, Line, MAX_MESSAGES, Post};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

pub use kindware_core::alert::{Kind, redact, validate};

/// With `--only-live`, a name that has not resolved after this long is given up.
const GIVE_UP_DAYS: i64 = 14;
const PAUSE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 1 });

fn sleep(wait: Duration) {
    if !cfg!(test) {
        std::thread::sleep(wait);
    }
}

/// A webhook always gets both lists, so a receiver can rely on them.
fn data(new: Vec<Value>, takeover: Vec<Value>) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("new".into(), Value::Array(new));
    data.insert("takeover".into(), Value::Array(takeover));
    data
}

fn names_data(names: &[NameRow]) -> Map<String, Value> {
    let list: Vec<_> = names
        .iter()
        .map(|n| {
            json!({
                "domain": n.domain,
                "name": n.name,
                "wildcard": n.wildcard,
                "first_seen": n.first_seen,
                "source": n.source,
            })
        })
        .collect();
    data(list, Vec::new())
}

/// (domain, name, note) rows as messages, each with the rows it holds,
/// grouped by domain.
fn takeover_messages(rows: &[Warning]) -> Vec<(String, Vec<Warning>)> {
    let lines: Vec<Line<Warning>> = rows
        .iter()
        .map(|row| Line {
            group: row.0.clone(),
            text: kindware_core::text::plain(&format!("  {}: {}", row.1, row.2)),
            item: row.clone(),
        })
        .collect();
    alert::messages("subwatch: check these now", &lines)
}

/// Sends the takeover warnings first: they matter most.
fn send_takeovers(
    store: &mut Store,
    post: &dyn Post,
    channel: &Channel,
    delivery: &mut Delivery,
) -> Result<bool, String> {
    let rows = store.pending_takeovers(channel.id)?;
    for (index, (text, held)) in takeover_messages(&rows)
        .into_iter()
        .take(MAX_MESSAGES)
        .enumerate()
    {
        if index > 0 {
            std::thread::sleep(PAUSE);
        }
        let list: Vec<_> = held
            .iter()
            .map(|(domain, name, note)| json!({ "domain": domain, "name": name, "warning": note }))
            .collect();
        let result = alert::request(channel, &text, data(Vec::new(), list))
            .and_then(|r| alert::deliver(post, &r, sleep));
        if let Err(why) = result {
            delivery.problem = Some(why);
            return Ok(false);
        }
        store.mark_takeovers_sent(channel.id, &held)?;
        delivery.warnings += held.len();
    }
    Ok(true)
}

fn line(row: &NameRow, dns: &BTreeMap<String, Dns>) -> String {
    match dns.get(&row.name) {
        Some(found) => format!("  {}  [{}]", row.name, found.short()),
        None => format!("  {}", row.name),
    }
}

/// Messages, each with the names it holds, grouped by domain.
fn messages(rows: &[NameRow], dns: &BTreeMap<String, Dns>) -> Vec<(String, Vec<NameRow>)> {
    let mut sorted: Vec<&NameRow> = rows.iter().collect();
    sorted.sort_by(|a, b| (&a.domain, &a.name).cmp(&(&b.domain, &b.name)));
    let lines: Vec<Line<NameRow>> = sorted
        .into_iter()
        .map(|row| Line {
            group: row.domain.clone(),
            text: line(row, dns),
            item: row.clone(),
        })
        .collect();
    let plural = if rows.len() == 1 { "" } else { "s" };
    alert::messages(
        &format!("subwatch: {} new name{plural}", rows.len()),
        &lines,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct Delivery {
    pub id: i64,
    pub kind: String,
    pub sent: usize,
    /// Takeover warnings sent.
    pub warnings: usize,
    /// Still waiting for a later run.
    pub left: usize,
    pub problem: Option<String>,
}

/// Sends each channel what it has not had. `dns` holds what was looked up;
/// with `only_live`, names without a DNS record wait.
pub fn send_pending(
    store: &mut Store,
    post: &dyn Post,
    dns: &BTreeMap<String, Dns>,
    only_live: bool,
    now: &str,
) -> Result<Vec<Delivery>, String> {
    let mut all = Vec::new();
    for channel in store.channels()? {
        let mut delivery = Delivery {
            id: channel.id,
            kind: channel.kind.clone(),
            sent: 0,
            warnings: 0,
            left: 0,
            problem: None,
        };
        let warned = send_takeovers(store, post, &channel, &mut delivery)?;
        let mut rows = store.pending(channel.id)?;
        let mut waiting = 0;
        if only_live {
            let (live, dead): (Vec<_>, Vec<_>) = rows
                .into_iter()
                .partition(|r| dns.get(&r.name).is_none_or(Dns::is_live));
            // A name is given up only when DNS says that it is not there, not
            // when nobody answered.
            let (expired, kept): (Vec<_>, Vec<_>) = dead.into_iter().partition(|r| {
                dns.get(&r.name) == Some(&Dns::None) && is_older(&r.first_seen, now)
            });
            store.mark_sent(channel.id, &expired)?;
            waiting = kept.len();
            rows = live;
        }
        delivery.left = rows.len() + waiting;
        if !warned || rows.is_empty() {
            if delivery.warnings > 0 || delivery.problem.is_some() {
                all.push(delivery);
            }
            continue;
        }
        let batches = messages(&rows, dns).into_iter().take(MAX_MESSAGES);
        for (index, (text, held)) in batches.enumerate() {
            if index > 0 {
                std::thread::sleep(PAUSE);
            }
            let result = alert::request(&channel, &text, names_data(&held))
                .and_then(|r| alert::deliver(post, &r, sleep));
            if let Err(why) = result {
                delivery.problem = Some(why);
                break;
            }
            store.mark_sent(channel.id, &held)?;
            delivery.sent += held.len();
            delivery.left -= held.len();
        }
        all.push(delivery);
    }
    Ok(all)
}

fn is_older(first_seen: &str, now: &str) -> bool {
    let day = |t: &str| t.get(..10)?.parse::<jiff::civil::Date>().ok();
    let limit = day(now).and_then(|d| d.checked_sub(jiff::Span::new().days(GIVE_UP_DAYS)).ok());
    matches!((day(first_seen), limit), (Some(seen), Some(limit)) if seen < limit)
}

pub fn send_test(post: &dyn Post, channel: &Channel) -> Result<(), String> {
    let text = "subwatch: test message. Alerts for new names will arrive here.";
    let request = alert::request(channel, text, data(Vec::new(), Vec::new()))?;
    alert::deliver(post, &request, sleep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;
    use crate::name::{Domain, Found};
    use crate::source::Source;

    const HOOK: &str = "https://hook.example/x";

    fn queued(name: &str, seen: &str) -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let domain = Domain::parse("example.com").unwrap();
        store.add_domain(&domain, "t").unwrap();
        let id = store.add_channel("webhook", HOOK, "").unwrap();
        let found = Found {
            name: name.into(),
            wildcard: false,
        };
        store
            .record(&domain, &[(found, Source::CrtSh)], seen, false)
            .unwrap();
        (dir, store, id)
    }

    #[test]
    fn long_lists_are_split_and_never_cut() {
        let rows: Vec<_> = (0..300)
            .map(|n| NameRow {
                domain: "example.com".into(),
                name: format!("host-{n:03}.example.com"),
                wildcard: false,
                first_seen: "t".into(),
                source: "crt.sh".into(),
            })
            .collect();
        let all = messages(&rows, &BTreeMap::new());
        assert!(all.len() > 1);
        assert!(
            all.iter()
                .all(|(text, _)| text.chars().count() <= alert::MESSAGE)
        );
        let held: usize = all.iter().map(|(_, held)| held.len()).sum();
        assert_eq!(held, 300);
    }

    #[test]
    fn names_stay_queued_until_a_message_is_accepted() {
        let now = "2026-12-10T00:00:00Z";
        let (_dir, mut store, id) = queued("new.example.com", now);
        let mut send =
            |web: &Fake| send_pending(&mut store, web, &BTreeMap::new(), false, now).unwrap();
        let web = Fake::default();
        web.answer("https://hook.example/", 500, "");
        let out = send(&web);
        assert_eq!((out[0].sent, out[0].left), (0, 1));
        assert!(!out[0].problem.as_ref().unwrap().contains("hook.example"));

        web.answer("https://hook.example/", 429, "");
        web.answer("https://hook.example/", 204, "");
        let out = send(&web);
        assert_eq!((out[0].sent, out[0].left), (1, 0));
        assert_eq!(out[0].problem, None);
        assert!(send(&web).is_empty());
        assert!(store.pending(id).unwrap().is_empty());
    }

    #[test]
    fn takeover_warnings_go_first_and_once() {
        let now = "2026-12-10T00:00:00Z";
        let (_dir, mut store, id) = queued("new.example.com", now);
        let domain = Domain::parse("example.com").unwrap();
        let note = "POSSIBLE TAKEOVER: points to gone.example.net, which does not exist";
        assert!(
            store
                .set_dangling(&domain, "new.example.com", Some("gone.example.net"), note)
                .unwrap()
        );
        let web = Fake::default();
        web.answer("https://hook.example/", 204, "");
        web.answer("https://hook.example/", 204, "");
        let out = send_pending(&mut store, &web, &BTreeMap::new(), false, now).unwrap();
        assert_eq!((out[0].warnings, out[0].sent), (1, 1));
        let posted = web.posted.lock().unwrap();
        let first: Value = serde_json::from_str(&posted[0].1).unwrap();
        assert_eq!(first["takeover"][0]["name"], "new.example.com");
        assert!(
            first["text"]
                .as_str()
                .unwrap()
                .contains("POSSIBLE TAKEOVER")
        );
        let second: Value = serde_json::from_str(&posted[1].1).unwrap();
        assert_eq!(second["new"][0]["name"], "new.example.com");
        drop(posted);
        assert!(store.pending_takeovers(id).unwrap().is_empty());
    }

    #[test]
    fn a_webhook_always_gets_both_lists() {
        let (_dir, mut store, _) = queued("new.example.com", "2026-12-10T00:00:00Z");
        let web = Fake::default();
        web.answer("https://hook.example/", 204, "");
        send_pending(
            &mut store,
            &web,
            &BTreeMap::new(),
            false,
            "2026-12-10T00:00:00Z",
        )
        .unwrap();
        let body: Value = serde_json::from_str(&web.posted.lock().unwrap()[0].1).unwrap();
        assert_eq!(body["takeover"], json!([]));
        assert_eq!(body["new"][0]["name"], "new.example.com");
    }

    #[test]
    fn only_live_holds_dead_names_back_then_gives_up() {
        let (_dir, mut store, id) = queued("dead.example.com", "2026-12-01T00:00:00Z");
        let dns = BTreeMap::from([("dead.example.com".to_string(), Dns::None)]);
        let web = Fake::default();
        let out = send_pending(&mut store, &web, &dns, true, "2026-12-05T00:00:00Z").unwrap();
        assert!(out.is_empty() && store.pending(id).unwrap().len() == 1);
        // Late, but DNS was down: the name must not be lost.
        let silent = BTreeMap::from([("dead.example.com".to_string(), Dns::Unknown)]);
        send_pending(&mut store, &web, &silent, true, "2026-12-20T00:00:00Z").unwrap();
        assert_eq!(store.pending(id).unwrap().len(), 1);
        send_pending(&mut store, &web, &dns, true, "2026-12-20T00:00:00Z").unwrap();
        assert!(store.pending(id).unwrap().is_empty());
        assert!(web.posted.lock().unwrap().is_empty());
    }
}
