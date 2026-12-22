//! Whether new names have a DNS record. A domain
//! with wildcard DNS answers for any name at all, so a made-up name is asked
//! about as well.

use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dns {
    /// Sorted.
    Addresses(Vec<IpAddr>),
    /// The same answer a made-up name beside it gets.
    Wildcard(Vec<IpAddr>),
    /// There is no record.
    None,
    /// DNS did not answer, so nothing is known.
    Unknown,
}

impl Dns {
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Addresses(_) | Self::Wildcard(_))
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
            Self::Unknown => "DNS did not answer".into(),
        }
    }
}

/// A name no one would have registered, beside `name`.
fn probe(name: &str, seed: u128) -> Option<String> {
    let (_, parent) = name.split_once('.')?;
    parent
        .contains('.')
        .then(|| format!("sw-probe-{seed:x}.{parent}"))
}

/// Wildcard certificate names (`*.…`) have nothing to look up and are left out.
/// `ask` gives the addresses of each name, and leaves out those that got no
/// answer.
pub fn resolve(
    names: &[String],
    ask: impl Fn(&[String]) -> BTreeMap<String, Vec<IpAddr>>,
) -> BTreeMap<String, Dns> {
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
    let wild = ask(&probes);
    let found = ask(&names);
    names
        .into_iter()
        .map(|name| {
            let Some(addresses) = found.get(&name).cloned() else {
                return (name, Dns::Unknown);
            };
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
        let one = move |name: &str| match name {
            "real.wild.example.com" => vec![ip(9)],
            n if n.ends_with(".wild.example.com") => vec![ip(1)],
            "www.example.com" => vec![ip(2)],
            _ => Vec::new(),
        };
        let ask = |names: &[String]| {
            let answered = names.iter().filter(|n| *n != "slow.example.com");
            answered.map(|n| (n.clone(), one(n))).collect()
        };
        let names: Vec<String> = [
            "any.wild.example.com",
            "real.wild.example.com",
            "www.example.com",
            "gone.example.com",
            "slow.example.com",
            "*.dev.example.com",
        ]
        .map(String::from)
        .to_vec();
        let found = resolve(&names, ask);
        assert_eq!(found["any.wild.example.com"], Dns::Wildcard(vec![ip(1)]));
        assert_eq!(found["real.wild.example.com"], Dns::Addresses(vec![ip(9)]));
        assert_eq!(found["www.example.com"], Dns::Addresses(vec![ip(2)]));
        assert_eq!(found["gone.example.com"], Dns::None);
        assert_eq!(found["slow.example.com"], Dns::Unknown);
        assert!(!Dns::Unknown.is_live());
        assert!(!found.contains_key("*.dev.example.com"));
        assert_eq!(probe("example.com", 1), None);
    }
}
