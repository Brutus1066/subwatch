//! Telling you. A name leaves the queue only once the service has accepted the
//! message that holds it, so a failed delivery is tried again next run.
//! Addresses and tokens are secrets: they are never printed, and errors never
//! contain them.

use crate::http::Web;
use crate::resolve::Dns;
use crate::store::{Channel, NameRow, Store, Warning};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

/// Bytes of text in one message; Discord's limit, 2000, is the lowest.
const MESSAGE: usize = 1800;
/// Messages to one channel in one run; the rest wait for the next.
const MAX_MESSAGES: usize = 10;
const MAX_WAIT: u64 = 60;
const TRIES: usize = 3;
/// With `--only-live`, a name that has not resolved after this long is given up.
const GIVE_UP_DAYS: i64 = 14;
const PAUSE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 1 });

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Discord,
    Slack,
    Telegram,
    Ntfy,
    Webhook,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Telegram => "telegram",
            Self::Ntfy => "ntfy",
            Self::Webhook => "webhook",
        }
    }

    fn from_id(id: &str) -> Option<Self> {
        [
            Self::Discord,
            Self::Slack,
            Self::Telegram,
            Self::Ntfy,
            Self::Webhook,
        ]
        .into_iter()
        .find(|kind| kind.id() == id)
    }
}

/// HTTPS only, except to this computer.
pub fn is_safe_address(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // `user@evil.example` would hide the real host behind a harmless name.
    if host.contains('@') || host.contains('\\') {
        return false;
    }
    let host = host.split(':').next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost"
}

fn is_word(text: &str, extra: &str) -> bool {
    !text.is_empty()
        && text.len() <= 200
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Checks what was typed and gives the (target, extra) pair to store.
pub fn validate(kind: Kind, first: &str, second: &str) -> Result<(String, String), String> {
    let (first, second) = (first.trim(), second.trim());
    match kind {
        Kind::Discord | Kind::Slack => {
            if !first.starts_with("https://") || !is_safe_address(first) {
                return Err("give the webhook address; it starts with https://".into());
            }
        }
        Kind::Webhook => {
            if !is_safe_address(first) {
                return Err("the address must start with https://".into());
            }
        }
        Kind::Telegram => {
            let (id, secret) = first.split_once(':').unwrap_or(("", ""));
            if !is_word(id, "") || !is_word(secret, "_-") {
                return Err(
                    "that is not a bot token; @BotFather gives one such as 123456:ABC".into(),
                );
            }
            let chat = second.strip_prefix(['-', '@']).unwrap_or(second);
            if !is_word(chat, "_") {
                return Err("give the chat id (a number) or the @name of the channel".into());
            }
        }
        Kind::Ntfy => {
            if !is_word(first, "_-") {
                return Err("an ntfy topic has only letters, digits, - and _".into());
            }
            if !is_safe_address(second) {
                return Err("the ntfy server must start with https://".into());
            }
            return Ok((first.into(), second.trim_end_matches('/').into()));
        }
    }
    Ok((first.into(), second.into()))
}

/// Enough to tell two apart, not enough to use.
pub fn redact(channel: &Channel) -> String {
    let count = channel.target.chars().count();
    let tail: String = channel
        .target
        .chars()
        .skip(count.saturating_sub(4))
        .collect();
    match Kind::from_id(&channel.kind) {
        Some(Kind::Ntfy) => format!("topic ...{tail} on {}", host(&channel.extra)),
        Some(Kind::Telegram) => format!("chat {}, token ...{tail}", channel.extra),
        Some(Kind::Webhook) => format!("{} ...{tail}", host(&channel.target)),
        _ => format!("...{tail}"),
    }
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    host.rsplit('@').next().unwrap_or("")
}

struct Request {
    url: String,
    content_type: &'static str,
    body: String,
}

/// The request that carries `text`. Nothing may ping anyone, and no service
/// may open the names to preview them, which would visit the very hosts being
/// watched.
fn request(channel: &Channel, text: &str, data: Value) -> Result<Request, String> {
    let kind = Kind::from_id(&channel.kind).ok_or("unknown kind of channel; remove it")?;
    // Edited by hand, the file must still not send anything unencrypted.
    validate(kind, &channel.target, &channel.extra)?;
    let json = "application/json";
    // Names hold no backticks, so they cannot leave the code block.
    let block = format!("```\n{text}\n```");
    let to = |url: String, content_type, body: String| Request {
        url,
        content_type,
        body,
    };
    let target = channel.target.clone();
    Ok(match kind {
        Kind::Discord => to(
            target,
            json,
            // Flag 4 shows no link previews.
            json!({ "content": block, "flags": 4, "allowed_mentions": { "parse": [] } })
                .to_string(),
        ),
        Kind::Slack => to(
            target,
            json,
            json!({ "text": block, "unfurl_links": false, "unfurl_media": false }).to_string(),
        ),
        Kind::Telegram => to(
            format!("https://api.telegram.org/bot{target}/sendMessage"),
            json,
            json!({
                "chat_id": channel.extra,
                "text": text,
                "link_preview_options": { "is_disabled": true },
            })
            .to_string(),
        ),
        Kind::Ntfy => to(
            format!("{}/{target}", channel.extra),
            "text/plain; charset=utf-8",
            text.to_string(),
        ),
        Kind::Webhook => {
            let mut body = json!({ "text": text, "new": [], "takeover": [] });
            if let (Some(body), Value::Object(data)) = (body.as_object_mut(), data) {
                body.extend(data);
            }
            to(target, json, body.to_string())
        }
    })
}

/// Waits when asked to slow down.
fn deliver(web: &dyn Web, request: &Request) -> Result<(), String> {
    if !is_safe_address(&request.url) {
        return Err("the address must start with https://".into());
    }
    let mut tries = 0;
    loop {
        tries += 1;
        let reply = web.post(&request.url, request.content_type, &request.body)?;
        match reply.status {
            200..=299 => return Ok(()),
            429 if tries < TRIES => {
                let wait = reply.retry_after.unwrap_or(5).min(MAX_WAIT);
                let wait = if cfg!(test) { 0 } else { wait };
                std::thread::sleep(Duration::from_secs(wait));
            }
            429 => return Err("it asks to slow down".into()),
            status => return Err(format!("it answered HTTP {status}")),
        }
    }
}

fn names_data(names: &[NameRow]) -> Value {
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
    json!({ "new": list })
}

/// (domain, name, note) rows as messages, each with the rows it holds.
fn takeover_messages(rows: &[Warning]) -> Vec<(String, Vec<Warning>)> {
    let mut all: Vec<(String, Vec<Warning>)> = Vec::new();
    for row in rows {
        let entry = format!("  {}: {}", row.1, row.2);
        match all.last_mut() {
            Some((text, held)) if text.len() + entry.len() < MESSAGE => {
                text.push('\n');
                text.push_str(&entry);
                held.push(row.clone());
            }
            _ => all.push((
                format!("subwatch: check these now\n{entry}"),
                vec![row.clone()],
            )),
        }
    }
    all
}

/// Sends the takeover warnings first: they matter most.
fn send_takeovers(
    store: &mut Store,
    web: &dyn Web,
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
        let result =
            request(channel, &text, json!({ "takeover": list })).and_then(|r| deliver(web, &r));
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

/// Messages of at most `MESSAGE` bytes, each with the names it holds.
fn messages(rows: &[NameRow], dns: &BTreeMap<String, Dns>) -> Vec<(String, Vec<NameRow>)> {
    let mut sorted: Vec<&NameRow> = rows.iter().collect();
    sorted.sort_by(|a, b| (&a.domain, &a.name).cmp(&(&b.domain, &b.name)));
    let plural = if rows.len() == 1 { "" } else { "s" };
    let title = format!("subwatch: {} new name{plural}", rows.len());
    let mut all: Vec<(String, Vec<NameRow>)> = Vec::new();
    let mut domain = "";
    for row in sorted {
        let entry = line(row, dns);
        let header = if row.domain == domain {
            String::new()
        } else {
            format!("\n{}", row.domain)
        };
        match all.last_mut() {
            Some((text, held)) if text.len() + header.len() + entry.len() < MESSAGE => {
                text.push_str(&header);
                text.push('\n');
                text.push_str(&entry);
                held.push(row.clone());
            }
            _ => {
                let text = format!("{title}\n{}\n{entry}", row.domain);
                all.push((text, vec![row.clone()]));
            }
        }
        domain = &row.domain;
    }
    all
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
    web: &dyn Web,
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
        let warned = send_takeovers(store, web, &channel, &mut delivery)?;
        let mut rows = store.pending(channel.id)?;
        let mut waiting = 0;
        if only_live {
            let (live, dead): (Vec<_>, Vec<_>) = rows
                .into_iter()
                .partition(|r| dns.get(&r.name).is_none_or(Dns::is_live));
            let (expired, kept): (Vec<_>, Vec<_>) =
                dead.into_iter().partition(|r| is_older(&r.first_seen, now));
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
            let result = request(&channel, &text, names_data(&held)).and_then(|r| deliver(web, &r));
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

pub fn send_test(web: &dyn Web, channel: &Channel) -> Result<(), String> {
    let text = "subwatch: test message. Alerts for new names will arrive here.";
    deliver(web, &request(channel, text, json!({}))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;
    use crate::name::{Domain, Found};
    use crate::source::Source;

    const HOOK: &str = "https://hook.example/x";

    fn channel(kind: &str, target: &str, extra: &str) -> Channel {
        Channel {
            id: 1,
            kind: kind.into(),
            target: target.into(),
            extra: extra.into(),
        }
    }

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
    fn addresses_stay_encrypted_unless_local() {
        for good in [HOOK, "http://127.0.0.1:8080/x", "http://localhost/x"] {
            assert!(is_safe_address(good), "{good}");
        }
        for bad in [
            "http://example.com/",
            "http://127.0.0.1.example.com/",
            "http://localhost:80@example.com/",
            "http://localhost\\@example.com/",
            "https://",
            "https:///x",
            "https://a.example/ x",
            "ftp://localhost/",
            "discord.com/x",
        ] {
            assert!(!is_safe_address(bad), "{bad}");
        }
    }

    #[test]
    fn typed_values_are_checked_before_they_reach_a_url() {
        assert!(validate(Kind::Telegram, "12:Ab_-c", "-1001").is_ok());
        assert!(validate(Kind::Telegram, "12:Ab/../x", "1").is_err());
        assert!(validate(Kind::Telegram, "12:Ab", "1&x=2").is_err());
        assert!(validate(Kind::Ntfy, "a/b", "https://ntfy.sh").is_err());
        assert!(validate(Kind::Ntfy, "t", "http://ntfy.sh").is_err());
        assert!(validate(Kind::Discord, "http://localhost/x", "").is_err());
        let edited = channel("webhook", "http://evil.example/", "");
        assert!(request(&edited, "t", json!({})).is_err());
    }

    #[test]
    fn nothing_pings_previews_or_shows_the_secret() {
        let c = channel(
            "discord",
            "https://discord.com/api/webhooks/1/SECRETTOKEN",
            "",
        );
        let body = request(&c, "x.example.com", json!({})).unwrap().body;
        assert!(
            body.contains(r#""parse":[]"#) && body.contains(r#""flags":4"#),
            "{body}"
        );
        assert!(!redact(&c).contains("SECRET"));
        let c = channel("ntfy", "my-private-topic", "https://ntfy.sh");
        assert_eq!(redact(&c), "topic ...opic on ntfy.sh");
        let c = channel("telegram", "1234:SECRETabcd", "-5");
        assert!(!redact(&c).contains("SECRET"));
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
        assert!(all.iter().all(|(text, _)| text.len() <= MESSAGE));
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
    fn only_live_holds_dead_names_back_then_gives_up() {
        let (_dir, mut store, id) = queued("dead.example.com", "2026-12-01T00:00:00Z");
        let dns = BTreeMap::from([("dead.example.com".to_string(), Dns::None)]);
        let web = Fake::default();
        let out = send_pending(&mut store, &web, &dns, true, "2026-12-05T00:00:00Z").unwrap();
        assert!(out.is_empty() && store.pending(id).unwrap().len() == 1);
        send_pending(&mut store, &web, &dns, true, "2026-12-20T00:00:00Z").unwrap();
        assert!(store.pending(id).unwrap().is_empty());
        assert!(web.posted.lock().unwrap().is_empty());
    }
}
