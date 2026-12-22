//! Subdomain takeover hints, from DNS alone: subwatch never visits the hosts.
//!
//! A name whose CNAME chain ends in a name that does not exist, outside your
//! own domain, is "dangling": whoever creates that name (registers the domain,
//! or claims the app or bucket on a cloud service) receives your visitors.

use crate::name::Domain;
use crate::store::Store;
use std::collections::{BTreeMap, BTreeSet};

/// CNAME hops followed before giving up.
const MAX_HOPS: usize = 8;

/// Endings under which anyone can register a domain, besides the single-label
/// ones such as `com`: these words before a two-letter country.
const SECOND_LEVEL: &[&str] = &[
    "ac", "co", "com", "edu", "gob", "gov", "ltd", "me", "ne", "net", "nom", "or", "org", "plc",
];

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
    ("azuredatalakestore.net", "Azure Data Lake", true),
    ("trydiscourse.com", "Discourse", true),
    ("azurecr.io", "Azure Container Registry", true),
    ("redis.cache.windows.net", "Azure Cache", true),
    ("servicebus.windows.net", "Azure Service Bus", true),
    ("trafficmanager.net", "Azure Traffic Manager", true),
    ("visualstudio.com", "Azure DevOps", true),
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
    ("airee.ru", "Airee", false),
    ("animaapp.io", "Anima", false),
    ("furyns.com", "Gemfury", false),
    ("hatenablog.com", "Hatena Blog", false),
    ("helpjuice.com", "Helpjuice", false),
    ("helprace.com", "Helprace", false),
    ("launchrock.com", "LaunchRock", false),
    ("read.uberflip.com", "Uberflip", false),
    ("s.strikinglydns.com", "Strikingly", false),
    ("stats.uptimerobot.com", "UptimeRobot", false),
    ("surveysparrow.com", "SurveySparrow", false),
    ("worksites.net", "Worksites", false),
    ("youtrack.cloud", "JetBrains YouTrack", false),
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

/// Who could create the name that is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// Anyone with an account at this service.
    Service(&'static str),
    /// Anyone who registers this domain, which does not exist.
    Domain(String),
    /// Whoever runs the names under this one. Mostly just a broken alias, but
    /// it may be a hosting service that is not on the list.
    Unclear(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hint {
    /// The chain ends in a name that does not exist, outside the domain.
    Dangling { chain: Vec<String>, claim: Claim },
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

    /// Dangling, and it is known how someone else could take it.
    pub fn is_claimable(&self) -> bool {
        matches!(
            self,
            Self::Dangling {
                claim: Claim::Service(_) | Claim::Domain(_),
                ..
            }
        )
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
            Self::Dangling {
                claim: Claim::Service(service),
                ..
            }
            | Self::CheckService { service, .. } => Some(service),
            Self::Dangling { .. } => None,
        }
    }

    /// One line, for the screen and for chat messages.
    pub fn text(&self) -> String {
        let target = self.target();
        match self {
            Self::Dangling { claim, .. } => match claim {
                Claim::Service(service) => format!(
                    "POSSIBLE TAKEOVER: points to {target} ({service}), which does not exist"
                ),
                Claim::Domain(domain) => format!(
                    "POSSIBLE TAKEOVER: points to {target}, and the domain {domain} does not \
                     exist, so someone else may be able to register it"
                ),
                Claim::Unclear(parent) => format!(
                    "BROKEN: points to {target}, which does not exist. A takeover is possible \
                     if others can create names under {parent}"
                ),
            },
            Self::CheckService { service, .. } => {
                format!("points to {target} ({service}); check that it is still yours")
            }
        }
    }
}

fn service_of(chain: &[String]) -> Option<(&'static str, bool)> {
    chain.iter().rev().find_map(|name| {
        let known = SERVICES.iter().find_map(|(suffix, service, strong)| {
            let matches = name == suffix || name.ends_with(&format!(".{suffix}"));
            matches.then_some((*service, *strong))
        });
        known.or_else(|| s3(name))
    })
}

/// S3 names carry a region in many ways: `b.s3.eu-west-1.amazonaws.com`,
/// `b.s3-website-eu-west-1.amazonaws.com`, `b.s3.amazonaws.com`.
fn s3(name: &str) -> Option<(&'static str, bool)> {
    let head = name
        .strip_suffix(".amazonaws.com")
        .or_else(|| name.strip_suffix(".amazonaws.com.cn"))?;
    let mut labels = head.split('.');
    if labels.clone().any(|label| label.starts_with("s3-website")) {
        return Some(("AWS S3 website", false));
    }
    labels
        .any(|label| label == "s3" || label.starts_with("s3-"))
        .then_some(("AWS S3", false))
}

/// `a.b.example.net`, `b.example.net`, `example.net` and `net`.
fn with_parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| name.split_once('.').map(|(_, up)| up))
}

/// Whether anyone can register a domain directly under this ending.
fn is_public_ending(name: &str) -> bool {
    match name.split_once('.') {
        None => true,
        Some((word, country)) => country.len() == 2 && SECOND_LEVEL.contains(&word),
    }
}

/// Who could create `target`, which does not exist. `answers` says which of
/// the names above it exist.
fn claim_of(target: &str, answers: &BTreeMap<String, Answer>) -> Claim {
    // Everything under a missing name is missing too, so the highest counts.
    let highest = with_parents(target)
        .take_while(|name| *name == target || answers.get(*name) == Some(&Answer::Missing))
        .last()
        .unwrap_or(target);
    match highest.split_once('.') {
        // Only when it is certain that the ending itself exists.
        Some((_, up)) if is_public_ending(up) && is_there(answers.get(up)) => {
            Claim::Domain(highest.into())
        }
        Some((_, up)) => Claim::Unclear(up.into()),
        None => Claim::Unclear(highest.into()),
    }
}

fn is_there(answer: Option<&Answer>) -> bool {
    matches!(answer, Some(Answer::Exists | Answer::Alias(_)))
}

/// What following the chains found.
#[derive(Debug, Default)]
pub struct Checked {
    pub hints: BTreeMap<String, Hint>,
    /// Names whose chain DNS could not follow to the end; nothing is known.
    pub unsure: BTreeSet<String>,
}

/// Follows the CNAME chains of `names` (all under `domain`) and gives a hint
/// for those that deserve one. A name such as `*.example.com` asks for the
/// wildcard record itself, which can dangle like any other.
pub fn check(lookup: &dyn Lookup, domain: &Domain, names: &[String]) -> Checked {
    // name -> chain so far, for those still being followed
    let mut open: BTreeMap<String, Vec<String>> =
        names.iter().map(|n| (n.clone(), Vec::new())).collect();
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
    let outside =
        |target: &str| target != domain.as_str() && !target.ends_with(&format!(".{domain}"));
    // For a missing name outside the domain: which names above it exist?
    let above: BTreeSet<String> = ends
        .values()
        .filter(|(chain, end)| *end == Answer::Missing && service_of(chain).is_none())
        .filter_map(|(chain, _)| chain.last().filter(|target| outside(target)))
        .flat_map(|target| with_parents(target).skip(1).map(String::from))
        .collect();
    let above = match above.is_empty() {
        true => BTreeMap::new(),
        false => lookup.cnames(&above.into_iter().collect::<Vec<_>>()),
    };
    for (name, (chain, end)) in ends {
        if end == Answer::Unknown {
            checked.unsure.insert(name);
            continue;
        }
        let Some(target) = chain.last() else {
            continue;
        };
        let service = service_of(&chain);
        let hint = match end {
            // Inside your own domain it is only broken, not claimable.
            Answer::Missing if outside(target) => Hint::Dangling {
                claim: match service {
                    Some((service, _)) => Claim::Service(service),
                    None => claim_of(target, &above),
                },
                chain,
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
            ("net", Answer::Exists),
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
        .collect();
        let domain = Domain::parse("example.com").unwrap();
        let hints = check(&dns, &domain, &names).hints;
        assert_eq!(
            hints["shop.example.com"],
            Hint::Dangling {
                chain: vec!["gone.azurewebsites.net".into()],
                claim: Claim::Service("Azure App Service"),
            }
        );
        let blog = &hints["blog.example.com"];
        assert!(blog.is_dangling() && blog.service().is_none());
        assert!(blog.text().contains("the domain old-brand.net does not"));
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

    #[test]
    fn s3_website_names_carry_a_region() {
        let chain = vec!["b.s3-website-eu-west-1.amazonaws.com".to_string()];
        assert_eq!(service_of(&chain), Some(("AWS S3 website", false)));
        assert_eq!(service_of(&["notgithub.io".to_string()]), None);
        for name in [
            "b.s3.amazonaws.com",
            "b.s3.eu-west-1.amazonaws.com",
            "s3-eu-west-1.amazonaws.com",
        ] {
            assert_eq!(
                service_of(&[name.into()]),
                Some(("AWS S3", false)),
                "{name}"
            );
        }
        for other in ["s3.example.net", "ec2-1.compute-1.amazonaws.com"] {
            assert_eq!(service_of(&[other.into()]), None, "{other}");
        }
    }

    #[test]
    fn who_could_create_a_missing_name() {
        let answers = |missing: &[&str], there: &[&str]| -> BTreeMap<String, Answer> {
            let missing = missing.iter().map(|n| (n.to_string(), Answer::Missing));
            missing
                .chain(there.iter().map(|n| (n.to_string(), Answer::Exists)))
                .collect()
        };
        for (target, missing, there, claim) in [
            // The whole domain is gone, also below a country's own endings.
            (
                "www.gone.net",
                &["gone.net"][..],
                &["net"][..],
                Claim::Domain("gone.net".into()),
            ),
            (
                "gone.co.uk",
                &[],
                &["co.uk", "uk"],
                Claim::Domain("gone.co.uk".into()),
            ),
            // The partner is there; only their server is not.
            (
                "old.partner.com",
                &[],
                &["partner.com", "com"],
                Claim::Unclear("partner.com".into()),
            ),
            (
                "a.b.partner.com",
                &["b.partner.com"],
                &["partner.com", "com"],
                Claim::Unclear("partner.com".into()),
            ),
            // DNS did not say, so nothing is claimed.
            (
                "www.gone.net",
                &[],
                &["net"],
                Claim::Unclear("gone.net".into()),
            ),
            ("gone.net", &[], &[], Claim::Unclear("net".into())),
            // An ending that nobody can register under.
            (
                "server.internal",
                &["internal"],
                &[],
                Claim::Unclear("internal".into()),
            ),
        ] {
            assert_eq!(
                claim_of(target, &answers(missing, there)),
                claim,
                "{target}"
            );
        }
    }

    #[test]
    fn a_wildcard_record_can_dangle() {
        let dns = Fake(BTreeMap::from([
            ("*.app.example.com", alias("gone.azurewebsites.net")),
            ("gone.azurewebsites.net", Answer::Missing),
            // A certificate for it, but no such record.
            ("*.example.com", Answer::Missing),
        ]));
        let domain = Domain::parse("example.com").unwrap();
        let names = ["*.app.example.com".to_string(), "*.example.com".to_string()];
        let hints = check(&dns, &domain, &names).hints;
        assert_eq!(hints.len(), 1);
        assert!(hints["*.app.example.com"].is_claimable());
    }
}
