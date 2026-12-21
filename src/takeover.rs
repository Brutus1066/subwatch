//! Subdomain takeover hints, from DNS alone: subwatch never visits the hosts.
//!
//! A name whose CNAME chain ends in a name that does not exist, outside your
//! own domain, is "dangling": whoever creates that name (registers the domain,
//! or claims the app or bucket on a cloud service) receives your visitors.

use crate::name::Domain;
use crate::store::Store;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// CNAME hops followed before giving up.
const MAX_HOPS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(6);
const AT_ONCE: usize = 24;

/// Services where a name can be claimed by anyone once its owner deleted it.
/// `dns_tells` is true where a deleted one no longer exists in DNS, so a
/// dangling CNAME is strong evidence. Elsewhere the name keeps resolving to
/// shared servers, so DNS can only say "check it". From the public list
/// can-i-take-over-xyz, kept to well-established entries.
const SERVICES: &[(&str, &str, bool)] = &[
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", true),
    ("cloudapp.net", "Azure", true),
    ("cloudapp.azure.com", "Azure", true),
    ("azurewebsites.net", "Azure App Service", true),
    ("blob.core.windows.net", "Azure Storage", true),
    ("azure-api.net", "Azure API Management", true),
    ("azurehdinsight.net", "Azure HDInsight", true),
    ("azureedge.net", "Azure CDN", true),
    ("azurecontainer.io", "Azure Container Instances", true),
    ("database.windows.net", "Azure SQL", true),
    ("search.windows.net", "Azure Search", true),
    ("azurecr.io", "Azure Container Registry", true),
    ("redis.cache.windows.net", "Azure Cache", true),
    ("servicebus.windows.net", "Azure Service Bus", true),
    ("trafficmanager.net", "Azure Traffic Manager", true),
    ("visualstudio.com", "Azure DevOps", true),
    ("s3.amazonaws.com", "AWS S3", false),
    ("s3-website", "AWS S3 website", false),
    ("github.io", "GitHub Pages", false),
    ("herokuapp.com", "Heroku", false),
    ("herokudns.com", "Heroku", false),
    ("bitbucket.io", "Bitbucket", false),
    ("ghost.io", "Ghost", false),
    ("surge.sh", "Surge", false),
    ("pantheonsite.io", "Pantheon", false),
    ("readme.io", "ReadMe", false),
    ("helpscoutdocs.com", "Help Scout", false),
    ("wordpress.com", "WordPress.com", false),
    ("myshopify.com", "Shopify", false),
    ("netlify.app", "Netlify", false),
    ("ngrok.io", "ngrok", false),
    ("agilecrm.com", "Agile CRM", false),
    ("domains.smugmug.com", "SmugMug", false),
];

/// What DNS says about one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It is an alias for this name.
    Alias(String),
    /// It exists and is not an alias.
    Exists,
    /// NXDOMAIN: no such name.
    Missing,
    /// No answer in time, or an error.
    Unknown,
}

/// Lets tests answer in DNS's place.
pub trait Lookup: Sync {
    /// Answers for many names, asked at the same time.
    fn cnames(&self, names: &[String]) -> BTreeMap<String, Answer>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hint {
    /// The chain ends in a name that does not exist, outside the domain.
    Dangling {
        chain: Vec<String>,
        service: Option<&'static str>,
        /// The service is one where a missing name is strong evidence.
        strong: bool,
    },
    /// It points to a service known for takeovers; DNS cannot tell whether
    /// the thing behind it still exists.
    CheckService {
        chain: Vec<String>,
        service: &'static str,
    },
}

impl Hint {
    pub fn is_dangling(&self) -> bool {
        matches!(self, Self::Dangling { .. })
    }

    pub fn chain(&self) -> &[String] {
        match self {
            Self::Dangling { chain, .. } | Self::CheckService { chain, .. } => chain,
        }
    }

    /// The last name in the chain, the one that matters.
    pub fn target(&self) -> &str {
        self.chain().last().map_or("", String::as_str)
    }

    pub fn service(&self) -> Option<&'static str> {
        match self {
            Self::Dangling { service, .. } => *service,
            Self::CheckService { service, .. } => Some(service),
        }
    }

    /// One line, for the screen and for chat messages.
    pub fn text(&self) -> String {
        let service = self
            .service()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        match self {
            Self::Dangling { .. } => format!(
                "POSSIBLE TAKEOVER: points to {}{service}, which does not exist",
                self.target()
            ),
            Self::CheckService { .. } => format!(
                "points to {}{service}; check that it is still yours",
                self.target()
            ),
        }
    }
}

fn service_of(chain: &[String]) -> Option<(&'static str, bool)> {
    chain.iter().rev().find_map(|name| {
        SERVICES.iter().find_map(|(suffix, service, strong)| {
            let matches = if suffix.contains('.') {
                name == suffix || name.ends_with(&format!(".{suffix}"))
            } else {
                // A label such as `s3-website` that appears with a region.
                name.split('.').any(|label| label.starts_with(suffix))
            };
            matches.then_some((*service, *strong))
        })
    })
}

/// What following the chains found.
#[derive(Debug, Default)]
pub struct Checked {
    pub hints: BTreeMap<String, Hint>,
    /// Names whose chain DNS could not follow to the end; nothing is known.
    pub unsure: BTreeSet<String>,
}

/// Follows the CNAME chains of `names` (all under `domain`) and gives a hint
/// for those that deserve one. Wildcard certificate names are skipped.
pub fn check(lookup: &dyn Lookup, domain: &Domain, names: &[String]) -> Checked {
    // name -> chain so far, for those still being followed
    let mut open: BTreeMap<String, Vec<String>> = names
        .iter()
        .filter(|n| !n.starts_with("*."))
        .map(|n| (n.clone(), Vec::new()))
        .collect();
    let mut ends: BTreeMap<String, (Vec<String>, Answer)> = BTreeMap::new();
    for _ in 0..=MAX_HOPS {
        if open.is_empty() {
            break;
        }
        let asked: Vec<String> = open
            .iter()
            .map(|(name, chain)| chain.last().unwrap_or(name).clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let answers = lookup.cnames(&asked);
        let mut next = BTreeMap::new();
        for (name, mut chain) in open {
            let current = chain.last().unwrap_or(&name).clone();
            match answers.get(&current).cloned().unwrap_or(Answer::Unknown) {
                Answer::Alias(target) if !chain.contains(&target) && target != name => {
                    chain.push(target);
                    next.insert(name, chain);
                }
                // A loop, or the end of the chain.
                Answer::Alias(_) => {
                    ends.insert(name, (chain, Answer::Unknown));
                }
                answer => {
                    ends.insert(name, (chain, answer));
                }
            }
        }
        open = next;
    }
    let mut checked = Checked::default();
    // Still open after MAX_HOPS: a chain too long to follow.
    checked.unsure.extend(open.into_keys());
    for (name, (chain, end)) in ends {
        if end == Answer::Unknown {
            checked.unsure.insert(name);
            continue;
        }
        let Some(target) = chain.last() else {
            continue;
        };
        let outside = !(target == domain.as_str() || target.ends_with(&format!(".{domain}")));
        let service = service_of(&chain);
        let hint = match end {
            // Inside your own domain it is only broken, not claimable.
            Answer::Missing if outside => Hint::Dangling {
                chain,
                service: service.map(|(s, _)| s),
                strong: service.is_some_and(|(_, strong)| strong),
            },
            Answer::Exists => match service {
                Some((service, false)) => Hint::CheckService { chain, service },
                _ => continue,
            },
            _ => continue,
        };
        checked.hints.insert(name, hint);
    }
    checked
}

/// A hint about one name, as a run reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub name: String,
    pub hint: Hint,
    /// It dangles now and did not at the last check: an alert is queued.
    pub news: bool,
}

/// What a survey of one domain found.
#[derive(Debug, Default)]
pub struct Survey {
    pub found: Vec<Finding>,
    /// Names whose chain DNS could not follow, so they were not judged.
    pub unsure: usize,
}

/// Checks every name of `domain`, remembers which dangle and queues an alert
/// for each that started to. A chain DNS could not follow changes nothing,
/// so a flaky resolver cannot make the same warning arrive twice.
pub fn survey(store: &mut Store, lookup: &dyn Lookup, domain: &Domain) -> Result<Survey, String> {
    let names = store.names_of(domain)?;
    let checked = check(lookup, domain, &names);
    let mut found = Vec::new();
    for name in &names {
        let hint = checked.hints.get(name);
        let news = match hint {
            Some(hint) if hint.is_dangling() => {
                store.set_dangling(domain, name, Some(hint.target()), &hint.text())?
            }
            _ if checked.unsure.contains(name) => false,
            _ => store.set_dangling(domain, name, None, "")?,
        };
        if let Some(hint) = hint {
            found.push(Finding {
                name: name.clone(),
                hint: hint.clone(),
                news,
            });
        }
    }
    Ok(Survey {
        found,
        unsure: checked.unsure.len(),
    })
}

/// The system's DNS servers, through hickory, with a fixed time limit.
pub struct SystemDns {
    resolver: hickory_resolver::TokioResolver,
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
}

impl Lookup for SystemDns {
    fn cnames(&self, names: &[String]) -> BTreeMap<String, Answer> {
        use hickory_resolver::net::{DnsError, NetError};
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::{RData, RecordType};

        let ask = |name: String| {
            let resolver = self.resolver.clone();
            async move {
                let Ok(fqdn) = hickory_resolver::proto::rr::Name::from_ascii(format!("{name}."))
                else {
                    return (name, Answer::Unknown);
                };
                let lookup = resolver.lookup(fqdn.clone(), RecordType::CNAME);
                let answer = match tokio::time::timeout(TIMEOUT * 2, lookup).await {
                    Ok(Ok(found)) => found
                        .answers()
                        .iter()
                        .find_map(|record| match &record.data {
                            RData::CNAME(alias)
                                if record.name.eq_case(&fqdn) || record.name == fqdn =>
                            {
                                let target = alias.0.to_ascii().to_ascii_lowercase();
                                Some(Answer::Alias(target.trim_end_matches('.').to_string()))
                            }
                            _ => None,
                        })
                        .unwrap_or(Answer::Exists),
                    Ok(Err(NetError::Dns(DnsError::NoRecordsFound(none)))) => {
                        if none.response_code == ResponseCode::NXDomain {
                            Answer::Missing
                        } else {
                            Answer::Exists
                        }
                    }
                    _ => Answer::Unknown,
                };
                (name, answer)
            }
        };
        let mut all = BTreeMap::new();
        for chunk in names.chunks(AT_ONCE) {
            let found = self.runtime.block_on(async {
                let mut set = tokio::task::JoinSet::new();
                for name in chunk {
                    set.spawn(ask(name.clone()));
                }
                let mut found = Vec::new();
                while let Some(result) = set.join_next().await {
                    found.extend(result.ok());
                }
                found
            });
            all.extend(found);
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(BTreeMap<&'static str, Answer>);

    impl Lookup for Fake {
        fn cnames(&self, names: &[String]) -> BTreeMap<String, Answer> {
            names
                .iter()
                .map(|n| {
                    let answer = self.0.get(n.as_str()).cloned().unwrap_or(Answer::Unknown);
                    (n.clone(), answer)
                })
                .collect()
        }
    }

    fn alias(to: &str) -> Answer {
        Answer::Alias(to.into())
    }

    #[test]
    fn only_missing_targets_outside_the_domain_are_dangling() {
        let dns = Fake(BTreeMap::from([
            ("shop.example.com", alias("gone.azurewebsites.net")),
            ("gone.azurewebsites.net", Answer::Missing),
            ("blog.example.com", alias("old-brand.net")),
            ("old-brand.net", Answer::Missing),
            ("docs.example.com", alias("me.github.io")),
            ("me.github.io", Answer::Exists),
            ("app.example.com", alias("lb.example.com")),
            ("lb.example.com", Answer::Missing),
            ("www.example.com", alias("cdn.example.net")),
            ("cdn.example.net", Answer::Exists),
            ("api.example.com", Answer::Exists),
            ("nothing.example.com", Answer::Missing),
            ("slow.example.com", alias("x.trafficmanager.net")),
            ("x.trafficmanager.net", Answer::Unknown),
            ("loop.example.com", alias("a.example.net")),
            ("a.example.net", alias("loop.example.com")),
        ]));
        let names: Vec<String> = [
            "shop", "blog", "docs", "app", "www", "api", "nothing", "slow", "loop",
        ]
        .iter()
        .map(|n| format!("{n}.example.com"))
        .chain(["*.example.com".to_string()])
        .collect();
        let domain = Domain::parse("example.com").unwrap();
        let hints = check(&dns, &domain, &names).hints;
        assert_eq!(
            hints["shop.example.com"],
            Hint::Dangling {
                chain: vec!["gone.azurewebsites.net".into()],
                service: Some("Azure App Service"),
                strong: true
            }
        );
        let blog = &hints["blog.example.com"];
        assert!(blog.is_dangling() && blog.service().is_none());
        assert!(blog.text().contains("old-brand.net, which does not exist"));
        assert_eq!(hints["docs.example.com"].service(), Some("GitHub Pages"));
        assert!(!hints["docs.example.com"].is_dangling());
        let keys: Vec<_> = hints.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["blog.example.com", "docs.example.com", "shop.example.com"]
        );
    }

    #[test]
    fn chains_are_followed_to_the_end() {
        let dns = Fake(BTreeMap::from([
            ("a.example.com", alias("b.example.com")),
            ("b.example.com", alias("c.cloudapp.net")),
            ("c.cloudapp.net", Answer::Missing),
        ]));
        let domain = Domain::parse("example.com").unwrap();
        let hints = check(&dns, &domain, &["a.example.com".into()]).hints;
        assert_eq!(
            hints["a.example.com"].chain(),
            ["b.example.com", "c.cloudapp.net"]
        );
        assert!(hints["a.example.com"].is_dangling());
    }

    #[test]
    fn unknown_answers_are_unsure_not_fixed() {
        let dns = Fake(BTreeMap::from([("a.example.com", alias("x.example.net"))]));
        let domain = Domain::parse("example.com").unwrap();
        let checked = check(&dns, &domain, &["a.example.com".into()]);
        assert!(checked.hints.is_empty());
        assert!(checked.unsure.contains("a.example.com"));
    }

    #[test]
    fn survey_alerts_once_and_survives_a_flaky_resolver() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let domain = Domain::parse("example.com").unwrap();
        store.add_domain(&domain, "t").unwrap();
        let id = store.add_channel("webhook", "https://x", "").unwrap();
        let found = crate::name::Found {
            name: "a.example.com".into(),
            wildcard: false,
        };
        store
            .record(&domain, &[(found, crate::source::Source::CrtSh)], "t", true)
            .unwrap();
        let dangling = Fake(BTreeMap::from([
            ("a.example.com", alias("gone.example.net")),
            ("gone.example.net", Answer::Missing),
        ]));
        let first = survey(&mut store, &dangling, &domain).unwrap();
        assert!(first.found[0].news && first.found[0].hint.is_dangling());
        assert_eq!(first.unsure, 0);
        // DNS does not answer: the warning is not repeated later, and the
        // survey says it could not judge the name.
        let silent = Fake(BTreeMap::new());
        let quiet = survey(&mut store, &silent, &domain).unwrap();
        assert!(quiet.found.is_empty());
        assert_eq!(quiet.unsure, 1);
        assert!(!survey(&mut store, &dangling, &domain).unwrap().found[0].news);
        assert_eq!(store.pending_takeovers(id).unwrap().len(), 1);
    }

    /// Real DNS: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn the_system_resolver_tells_the_three_answers_apart() {
        let dns = SystemDns::new().unwrap();
        let names = [
            "www.github.com",
            "github.com",
            // `.invalid` never exists (RFC 6761); example.com answers any name.
            "no-such-name-sw.invalid",
        ];
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let found = dns.cnames(&names);
        assert_eq!(found["www.github.com"], Answer::Alias("github.com".into()));
        assert_eq!(found["github.com"], Answer::Exists);
        assert_eq!(found["no-such-name-sw.invalid"], Answer::Missing);
    }

    #[test]
    fn s3_website_names_carry_a_region() {
        let chain = vec!["b.s3-website-eu-west-1.amazonaws.com".to_string()];
        assert_eq!(service_of(&chain), Some(("AWS S3 website", false)));
        assert_eq!(service_of(&["notgithub.io".to_string()]), None);
    }
}
