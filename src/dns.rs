//! Questions to the system's DNS servers, many at a time and with a fixed time
//! limit. "There is no such name" and "nobody answered" are kept apart, since
//! only the first one says anything about the name.

use crate::takeover::{Answer, Lookup};
use hickory_resolver::TokioResolver;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(6);
const AT_ONCE: usize = 24;

pub struct SystemDns {
    resolver: TokioResolver,
    runtime: tokio::runtime::Runtime,
}

impl SystemDns {
    pub fn new() -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("could not start DNS lookups: {e}"))?;
        let resolver = runtime.block_on(async {
            let mut builder = hickory_resolver::Resolver::builder_tokio()
                .map_err(|e| format!("could not read the DNS settings: {e}"))?;
            let options = builder.options_mut();
            options.timeout = TIMEOUT;
            options.attempts = 2;
            // Names are asked exactly as given, never with a search suffix.
            options.ndots = 0;
            builder
                .build()
                .map_err(|e| format!("could not start DNS lookups: {e}"))
        })?;
        Ok(Self { resolver, runtime })
    }

    /// Asks one question about each name. A name without an entry in the
    /// result had no answer in time.
    fn ask<T, F>(
        &self,
        names: &[String],
        question: impl Fn(TokioResolver, Name) -> F,
    ) -> BTreeMap<String, T>
    where
        T: Send + 'static,
        F: Future<Output = Option<T>> + Send + 'static,
    {
        let mut all = BTreeMap::new();
        for chunk in names.chunks(AT_ONCE) {
            self.runtime.block_on(async {
                let mut set = tokio::task::JoinSet::new();
                for name in chunk {
                    let Ok(fqdn) = Name::from_ascii(format!("{name}.")) else {
                        continue;
                    };
                    let answer = question(self.resolver.clone(), fqdn);
                    let name = name.clone();
                    set.spawn(async move {
                        let answer = tokio::time::timeout(TIMEOUT * 2, answer).await;
                        Some((name, answer.ok()??))
                    });
                }
                while let Some(result) = set.join_next().await {
                    all.extend(result.ok().flatten());
                }
            });
        }
        all
    }

    /// The addresses of each name; an empty list when it has none.
    pub fn addresses(&self, names: &[String]) -> BTreeMap<String, Vec<IpAddr>> {
        self.ask(names, |resolver, name| async move {
            let mut all: Vec<IpAddr> = match resolver.lookup_ip(name).await {
                Ok(found) => found.iter().collect(),
                Err(error) => {
                    no_records(&error)?;
                    Vec::new()
                }
            };
            all.sort();
            all.dedup();
            Some(all)
        })
    }
}

/// The server's answer when it said that there is nothing.
fn no_records(error: &NetError) -> Option<ResponseCode> {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(none)) => {
            let code = none.response_code;
            matches!(code, ResponseCode::NXDomain | ResponseCode::NoError).then_some(code)
        }
        _ => None,
    }
}

impl Lookup for SystemDns {
    fn cnames(&self, names: &[String]) -> BTreeMap<String, Answer> {
        self.ask(names, |resolver, name| async move {
            match resolver.lookup(name.clone(), RecordType::CNAME).await {
                Ok(found) => {
                    let alias = found
                        .answers()
                        .iter()
                        .find_map(|record| match &record.data {
                            RData::CNAME(alias) if record.name == name => {
                                let target = alias.0.to_ascii().to_ascii_lowercase();
                                Some(target.trim_end_matches('.').to_string())
                            }
                            _ => None,
                        });
                    Some(alias.map_or(Answer::Exists, Answer::Alias))
                }
                Err(error) => Some(match no_records(&error)? {
                    ResponseCode::NXDomain => Answer::Missing,
                    _ => Answer::Exists,
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real DNS: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn the_system_resolver_tells_the_answers_apart() {
        let dns = SystemDns::new().unwrap();
        // `.invalid` never exists (RFC 6761); example.com answers any name.
        let names = ["www.github.com", "github.com", "no-such-name-sw.invalid"];
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let found = dns.cnames(&names);
        assert_eq!(found["www.github.com"], Answer::Alias("github.com".into()));
        assert_eq!(found["github.com"], Answer::Exists);
        assert_eq!(found["no-such-name-sw.invalid"], Answer::Missing);
        // What a claim rests on: endings exist, and a free domain does not.
        let above = ["net", "co.uk", "no-such-domain-subwatch-test.net"].map(String::from);
        let found_above = dns.cnames(&above);
        assert_eq!(found_above["net"], Answer::Exists);
        assert_eq!(found_above["co.uk"], Answer::Exists);
        assert_eq!(found_above[&above[2]], Answer::Missing);
        let found = dns.addresses(&names);
        assert!(!found["www.github.com"].is_empty());
        assert!(found["no-such-name-sw.invalid"].is_empty());
        // Asking for `*` itself gives the wildcard record.
        let wildcard = ["*.github.io".to_string()];
        assert!(!dns.addresses(&wildcard)[&wildcard[0]].is_empty());
    }
}
