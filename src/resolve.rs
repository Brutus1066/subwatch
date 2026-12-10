//! Whether new names have a DNS record, with the system resolver. A domain
//! with wildcard DNS answers for any name at all, so a made-up name is asked
//! about as well.

use std::collections::BTreeMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
const AT_ONCE: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dns {
    /// Sorted.
    Addresses(Vec<IpAddr>),
    /// The same answer a made-up name beside it gets.
    Wildcard(Vec<IpAddr>),
    /// No record, or no answer in time.
    None,
}

impl Dns {
    pub fn is_live(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn short(&self) -> String {
        let list = |all: &[IpAddr]| {
            let mut text: Vec<String> = all.iter().take(2).map(IpAddr::to_string).collect();
            if all.len() > 2 {
                text.push(format!("+{}", all.len() - 2));
            }
            text.join(", ")
        };
        match self {
            Self::Addresses(all) => list(all),
            Self::Wildcard(all) => format!("wildcard DNS: {}", list(all)),
            Self::None => "no DNS record".into(),
        }
    }
}

pub fn system(name: &str) -> Vec<IpAddr> {
    let mut all: Vec<IpAddr> = (name, 443u16)
        .to_socket_addrs()
        .map(|found| found.map(|a| a.ip()).collect())
        .unwrap_or_default();
    all.sort();
    all.dedup();
    all
}

/// Looks up many names at once; one that takes too long counts as no answer.
fn lookup<F>(names: &[String], ask: F) -> BTreeMap<String, Vec<IpAddr>>
where
    F: Fn(&str) -> Vec<IpAddr> + Clone + Send + 'static,
{
    let mut all = BTreeMap::new();
    for chunk in names.chunks(AT_ONCE) {
        let (send, receive) = mpsc::channel();
        for name in chunk {
            let (name, send, ask) = (name.clone(), send.clone(), ask.clone());
            // Not joined: the system resolver cannot be interrupted.
            std::thread::spawn(move || {
                let found = ask(&name);
                let _ = send.send((name, found));
            });
        }
        drop(send);
        let end = Instant::now() + TIMEOUT;
        while let Ok((name, found)) =
            receive.recv_timeout(end.saturating_duration_since(Instant::now()))
        {
            all.insert(name, found);
        }
    }
    all
}

/// A name no one would have registered, beside `name`.
fn probe(name: &str, seed: u128) -> Option<String> {
    let (_, parent) = name.split_once('.')?;
    parent
        .contains('.')
        .then(|| format!("sw-probe-{seed:x}.{parent}"))
}

/// Wildcard certificate names (`*.…`) have nothing to look up and are left out.
pub fn resolve<F>(names: &[String], ask: F) -> BTreeMap<String, Dns>
where
    F: Fn(&str) -> Vec<IpAddr> + Clone + Send + 'static,
{
    let seed = std::time::UNIX_EPOCH
        .elapsed()
        .map_or(7, |d| d.as_nanos() ^ u128::from(std::process::id()));
    let names: Vec<String> = names
        .iter()
        .filter(|n| !n.starts_with("*."))
        .cloned()
        .collect();
    let mut probes: Vec<String> = names.iter().filter_map(|n| probe(n, seed)).collect();
    probes.sort();
    probes.dedup();
    let wild = lookup(&probes, ask.clone());
    let found = lookup(&names, ask);
    names
        .into_iter()
        .map(|name| {
            let addresses = found.get(&name).cloned().unwrap_or_default();
            let beside = probe(&name, seed).and_then(|p| wild.get(&p));
            let dns = if addresses.is_empty() {
                Dns::None
            } else if beside.is_some_and(|w| addresses.iter().any(|a| w.contains(a))) {
                Dns::Wildcard(addresses)
            } else {
                Dns::Addresses(addresses)
            };
            (name, dns)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_dns_is_not_taken_for_a_real_host() {
        let ip = |last| IpAddr::from([10, 0, 0, last]);
        let ask = move |name: &str| match name {
            "real.wild.example.com" => vec![ip(9)],
            n if n.ends_with(".wild.example.com") => vec![ip(1)],
            "www.example.com" => vec![ip(2)],
            _ => Vec::new(),
        };
        let names: Vec<String> = [
            "any.wild.example.com",
            "real.wild.example.com",
            "www.example.com",
            "gone.example.com",
            "*.dev.example.com",
        ]
        .map(String::from)
        .to_vec();
        let found = resolve(&names, ask);
        assert_eq!(found["any.wild.example.com"], Dns::Wildcard(vec![ip(1)]));
        assert_eq!(found["real.wild.example.com"], Dns::Addresses(vec![ip(9)]));
        assert_eq!(found["www.example.com"], Dns::Addresses(vec![ip(2)]));
        assert_eq!(found["gone.example.com"], Dns::None);
        assert!(!found.contains_key("*.dev.example.com"));
        assert_eq!(probe("example.com", 1), None);
    }
}
