//! Domains you watch, and the names found for them. Everything that comes
//! from a log is untrusted and passes through here first.

use std::fmt;

const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// A domain to watch, such as `example.com`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Domain(String);

impl Domain {
    /// Accepts `example.com`, `*.example.com`, `https://example.com/path`
    /// and `EXAMPLE.com.`, and gives `example.com` for each.
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut text = input.trim().to_ascii_lowercase();
        for scheme in ["https://", "http://"] {
            if let Some(rest) = text.strip_prefix(scheme) {
                text = rest.to_string();
            }
        }
        let text = text.split(['/', '?', '#']).next().unwrap_or("");
        let text = text.rsplit('@').next().unwrap_or("");
        let text = text.split(':').next().unwrap_or("");
        let text = text.trim_start_matches("*.").trim_matches('.');
        if !input.is_ascii() {
            return Err(format!(
                "{} is not plain ASCII; give its xn-- form",
                input.trim()
            ));
        }
        if !text.contains('.') {
            return Err(format!(
                "{} is not a domain; give one such as example.com",
                input.trim()
            ));
        }
        if !is_hostname(text, false) {
            return Err(format!("{} is not a valid domain name", input.trim()));
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `name`, already lower-case and without `*.`, is this domain or
    /// under it.
    fn covers(&self, name: &str) -> bool {
        name == self.0
            || name
                .strip_suffix(&self.0)
                .is_some_and(|head| head.ends_with('.'))
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A name found in a certificate, kept only when it belongs to the domain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Found {
    /// Such as `api.example.com` or `*.dev.example.com`.
    pub name: String,
    pub wildcard: bool,
}

/// What a log gave, made safe: lower-case, no trailing dot, only DNS
/// characters, and under `domain`. `None` for anything else.
pub fn normalize(raw: &str, domain: &Domain) -> Option<Found> {
    let text = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let (wildcard, bare) = match text.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, text.as_str()),
    };
    if !is_hostname(bare, true) || !domain.covers(bare) {
        return None;
    }
    Some(Found {
        name: text.clone(),
        wildcard,
    })
}

/// Names not to be told about, such as `*.preview.example.com`. `*` stands for
/// anything, dots included.
pub fn parse_pattern(input: &str) -> Result<String, String> {
    let text = input.trim().trim_end_matches('.').to_ascii_lowercase();
    // The last two labels in full, so that nobody mutes everything by mistake.
    let labels: Vec<&str> = text.rsplit('.').collect();
    let is_fixed = labels.len() >= 2 && labels[..2].iter().all(|label| !label.contains('*'));
    if !is_fixed || !is_hostname(&text.replace('*', "x"), true) {
        return Err(format!(
            "{} is not a pattern; give one such as *.preview.example.com",
            input.trim()
        ));
    }
    Ok(text)
}

pub fn fits(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Letters, digits and inner hyphens in labels of 1 to 63, at most 253 in all.
/// Certificates sometimes carry `_` (such as `_dmarc`), so names may too.
fn is_hostname(text: &str, underscore: bool) -> bool {
    let is_ok = |c: char| c.is_ascii_alphanumeric() || c == '-' || (underscore && c == '_');
    !text.is_empty()
        && text.len() <= MAX_NAME
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(is_ok)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> Domain {
        Domain::parse("example.com").unwrap()
    }

    #[test]
    fn domains_are_read_the_way_people_paste_them() {
        for input in [
            "example.com",
            " EXAMPLE.com. ",
            "*.example.com",
            "https://example.com/login?x=1",
            "http://user@example.com:8443",
        ] {
            assert_eq!(
                Domain::parse(input).unwrap().as_str(),
                "example.com",
                "{input}"
            );
        }
        for bad in [
            "localhost",
            "",
            "exa mple.com",
            "-a.com",
            "a..com",
            "bücher.de",
            "a_b.com",
        ] {
            assert!(Domain::parse(bad).is_err(), "{bad}");
        }
        assert!(Domain::parse("xn--bcher-kva.de").is_ok());
    }

    #[test]
    fn patterns() {
        assert_eq!(
            parse_pattern(" *.Preview.example.com. ").as_deref(),
            Ok("*.preview.example.com")
        );
        for bad in [
            "*",
            "*.com",
            "a.*.com",
            "*.example.*",
            "com",
            "",
            "a b.example.com",
        ] {
            assert!(parse_pattern(bad).is_err(), "{bad}");
        }
        for (pattern, name, is_fit) in [
            ("*.pr.example.com", "a.b.pr.example.com", true),
            ("*.pr.example.com", "pr.example.com", false),
            ("pr-*.example.com", "pr-12.example.com", true),
            ("pr-*.example.com", "apr-12.example.com", false),
            ("a*b*.example.com", "axbyb.example.com", true),
            ("a*b*.example.com", "ax.example.com", false),
            ("x.example.com", "x.example.com", true),
            ("x.example.com", "x.example.com.y", false),
            // The two halves may not share characters.
            ("ab*b.example.com", "ab.example.com", false),
        ] {
            assert_eq!(fits(pattern, name), is_fit, "{pattern} {name}");
        }
    }

    #[test]
    fn only_names_under_the_domain_are_kept() {
        let d = domain();
        let found = |raw| normalize(raw, &d).map(|f| (f.name, f.wildcard));
        assert_eq!(
            found("API.Example.com."),
            Some(("api.example.com".into(), false))
        );
        assert_eq!(found("example.com"), Some(("example.com".into(), false)));
        assert_eq!(
            found("*.dev.example.com"),
            Some(("*.dev.example.com".into(), true))
        );
        assert_eq!(
            found("_dmarc.example.com"),
            Some(("_dmarc.example.com".into(), false))
        );
        for other in [
            "badexample.com",
            "example.com.evil.net",
            "evil.net",
            "*.com",
            "a b.example.com",
            "x\u{1b}[31m.example.com",
            "\u{202e}moc.example.com",
            "*.*.example.com",
            "a.@example.com",
            "",
        ] {
            assert_eq!(found(other), None, "{other:?}");
        }
        let long = format!("{}.example.com", "a".repeat(64));
        assert_eq!(found(&long), None);
    }
}
