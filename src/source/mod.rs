//! Where names come from: crt.sh (its website, or its public database when
//! the website fails) and SSLMate's Cert Spotter.

pub mod certspotter;
pub mod crtsh;

use crate::name::{Domain, Found, normalize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    CrtSh,
    CrtShDatabase,
    CertSpotter,
}

impl Source {
    pub fn id(self) -> &'static str {
        match self {
            Self::CrtSh => "crt.sh",
            Self::CrtShDatabase => "crt.sh database",
            Self::CertSpotter => "Cert Spotter",
        }
    }
}

/// Whether a certificate was issued before the day `since`. One without a
/// date was not, so that its names are not kept quiet.
fn is_before(issued: Option<&str>, since: Option<&str>) -> bool {
    let day = issued.and_then(|time| time.get(..10));
    matches!((day, since), (Some(day), Some(since)) if day < since)
}

/// What one source gave for one domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    pub names: BTreeSet<Found>,
    /// Names seen only on certificates issued before watching began, which
    /// are recorded but are not news.
    pub old: BTreeSet<Found>,
    /// Names that were not under the domain or were not valid names.
    pub dropped: usize,
    /// Cert Spotter: where to go on next time.
    pub cursor: Option<String>,
    /// False when it stopped part of the way, such as at a rate limit. The
    /// names it did give are still real.
    pub complete: bool,
    /// Why it is not complete.
    pub problem: Option<String>,
}

impl Batch {
    pub fn add(&mut self, raw: &str, domain: &Domain) {
        self.add_to(raw, domain, false);
    }

    fn add_to(&mut self, raw: &str, domain: &Domain, old: bool) {
        for part in raw.split(['\n', '\r']) {
            if part.trim().is_empty() {
                continue;
            }
            match normalize(part, domain) {
                Some(found) if old => {
                    self.old.insert(found);
                }
                Some(found) => {
                    self.names.insert(found);
                }
                None => self.dropped += 1,
            }
        }
    }

    /// A name on both an old and a new certificate is new.
    fn settle(&mut self) {
        let names = &self.names;
        self.old.retain(|found| !names.contains(found));
    }
}
