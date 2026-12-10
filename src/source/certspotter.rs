//! SSLMate's Cert Spotter API: fast, but only certificates that have not
//! expired, and few queries an hour (10 for a whole domain with a free key).
//! Pages come in the order SSLMate found them, so the id of the last one
//! seen fetches only newer ones next time.

use super::Batch;
use crate::http::{Web, get_patiently};
use crate::name::Domain;
use serde_json::Value;
use std::time::Duration;

const WAITS: [Duration; 1] = [if cfg!(test) {
    Duration::ZERO
} else {
    Duration::from_secs(3)
}];

/// Each page is one query. A first look at a large domain stops here and
/// carries on next run, from where it got to.
pub const MAX_PAGES: usize = 8;

/// `since` is a day (`YYYY-MM-DD`): names only on certificates issued before
/// it go to `Batch::old`.
pub fn issuances(
    web: &dyn Web,
    domain: &Domain,
    key: Option<&str>,
    cursor: Option<&str>,
    since: Option<&str>,
) -> Result<Batch, String> {
    let mut batch = pages(web, domain, key, cursor, since)?;
    batch.settle();
    Ok(batch)
}

fn pages(
    web: &dyn Web,
    domain: &Domain,
    key: Option<&str>,
    cursor: Option<&str>,
    since: Option<&str>,
) -> Result<Batch, String> {
    let auth = key.map(|key| format!("Bearer {key}"));
    let mut headers = vec![("Accept", "application/json")];
    if let Some(auth) = &auth {
        headers.push(("Authorization", auth));
    }
    let mut batch = Batch {
        cursor: cursor.map(String::from),
        ..Batch::default()
    };
    for _ in 0..MAX_PAGES {
        let mut url = format!(
            "https://api.certspotter.com/v1/issuances?domain={domain}\
             &include_subdomains=true&match_wildcards=true&expand=dns_names"
        );
        if let Some(after) = &batch.cursor {
            url.push_str("&after=");
            url.push_str(after);
        }
        let reply = get_patiently(web, &url, &headers, &WAITS);
        let reply = match reply {
            Ok(reply) if reply.status == 200 => reply,
            Ok(reply) => {
                let why = refusal(reply.status, &reply.body);
                // Nothing at all is an error; some names are a partial answer.
                if batch.names.is_empty() && batch.cursor.as_deref() == cursor {
                    return Err(why);
                }
                batch.problem = Some(why);
                return Ok(batch);
            }
            Err(e) if batch.names.is_empty() => return Err(format!("Cert Spotter: {e}")),
            Err(e) => {
                batch.problem = Some(format!("Cert Spotter: {e}"));
                return Ok(batch);
            }
        };
        let page: Value = serde_json::from_slice(&reply.body)
            .map_err(|_| "Cert Spotter sent something that is not a list".to_string())?;
        let page = page
            .as_array()
            .ok_or("Cert Spotter sent something that is not a list")?;
        let Some(last) = page.last() else {
            batch.complete = true;
            return Ok(batch);
        };
        for issuance in page {
            let issued = issuance["not_before"].as_str().unwrap_or("");
            let old = since.is_some_and(|since| issued.get(..10).is_some_and(|day| day < since));
            for name in issuance["dns_names"].as_array().into_iter().flatten() {
                if let Some(name) = name.as_str() {
                    batch.add_to(name, domain, old);
                }
            }
        }
        let id = last["id"].as_str().filter(|id| is_id(id));
        let id = id.ok_or("Cert Spotter sent an issuance without a valid id")?;
        batch.cursor = Some(id.to_string());
    }
    batch.problem = Some(format!(
        "Cert Spotter: more than {MAX_PAGES} pages; the rest comes next run"
    ));
    Ok(batch)
}

/// Ids are decimal numbers; anything else must not reach a URL.
fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 30 && id.bytes().all(|b| b.is_ascii_digit())
}

fn refusal(status: u16, body: &[u8]) -> String {
    let code = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["code"].as_str().map(String::from));
    match (status, code.as_deref()) {
        (429, _) | (_, Some("rate_limited")) => {
            "Cert Spotter's hourly limit is used up; a free key raises it".into()
        }
        (401, _) | (403, _) => "Cert Spotter refused the key".into(),
        (status, _) => format!("Cert Spotter answered with status {status}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;

    const START: &str = "https://api.certspotter.com/v1/issuances?domain=example.com";

    fn domain() -> Domain {
        Domain::parse("example.com").unwrap()
    }

    #[test]
    fn follows_pages_and_remembers_where_it_stopped() {
        let web = Fake::default();
        web.answer(
            START,
            200,
            r#"[{"id":"11","dns_names":["a.example.com","other.org"]},{"id":"12","dns_names":["b.example.com"]}]"#,
        );
        web.answer(
            START,
            200,
            r#"[{"id":"20","dns_names":["*.c.example.com"]}]"#,
        );
        web.answer(START, 200, "[]");
        let batch = issuances(&web, &domain(), None, Some("10"), None).unwrap();
        assert!(batch.complete);
        assert_eq!(batch.cursor.as_deref(), Some("20"));
        assert_eq!(batch.names.len(), 3);
        assert_eq!(batch.dropped, 1);
        let asked = web.asked.lock().unwrap();
        assert!(asked[0].ends_with("&after=10"), "{}", asked[0]);
        assert!(asked[1].ends_with("&after=12"));
        assert!(asked[2].ends_with("&after=20"));
    }

    #[test]
    fn a_rate_limit_keeps_what_was_found() {
        let web = Fake::default();
        web.answer(START, 200, r#"[{"id":"5","dns_names":["a.example.com"]}]"#);
        web.answer(START, 429, r#"{"code":"rate_limited","message":"x"}"#);
        let batch = issuances(&web, &domain(), Some("k"), None, None).unwrap();
        assert!(!batch.complete);
        assert_eq!(batch.cursor.as_deref(), Some("5"));
        assert_eq!(batch.names.len(), 1);
        assert!(batch.problem.unwrap().contains("limit"));

        web.answer(START, 429, "");
        assert!(issuances(&web, &domain(), None, None, None).is_err());
    }

    #[test]
    fn names_on_certificates_from_before_watching_are_not_news() {
        let web = Fake::default();
        web.answer(
            START,
            200,
            r#"[{"id":"1","not_before":"2025-01-01T00:00:00Z","dns_names":["old.example.com","both.example.com"]},
                {"id":"2","not_before":"2026-12-10T00:00:00Z","dns_names":["new.example.com","both.example.com"]}]"#,
        );
        web.answer(START, 200, "[]");
        let batch = issuances(&web, &domain(), None, None, Some("2026-12-08")).unwrap();
        let list = |set: &std::collections::BTreeSet<crate::name::Found>| {
            set.iter().map(|f| f.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(list(&batch.names), ["both.example.com", "new.example.com"]);
        assert_eq!(list(&batch.old), ["old.example.com"]);
    }

    #[test]
    fn odd_ids_never_reach_a_url() {
        let web = Fake::default();
        web.answer(START, 200, r#"[{"id":"1&domain=evil.com","dns_names":[]}]"#);
        assert!(issuances(&web, &domain(), None, None, None).is_err());
    }
}
