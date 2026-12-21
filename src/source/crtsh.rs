//! crt.sh, by Sectigo: every certificate in the logs, back many years. Its
//! website is slow and often answers 502, so its public database is the
//! fallback.

use super::Batch;
use crate::http::{Web, get_patiently};
use crate::name::Domain;
use serde_json::Value;
use std::time::Duration;

/// Rows the database search returns at most.
const LIMIT: usize = 500_000;

/// Measured on 2026-12-10: 40 s for a small domain, and a 502 at once for
/// another that worked a minute later.
const WAITS: [Duration; 2] = if cfg!(test) {
    [Duration::ZERO; 2]
} else {
    [Duration::from_secs(5), Duration::from_secs(20)]
};

/// `history` asks for expired certificates too, which a first look needs so
/// that old names are not later taken for new ones.
pub fn website(web: &dyn Web, domain: &Domain, history: bool) -> Result<Batch, String> {
    let mut url = format!("https://crt.sh/?q=%25.{domain}&output=json&deduplicate=Y");
    if !history {
        url.push_str("&exclude=expired");
    }
    let reply = get_patiently(web, &url, &[("Accept", "application/json")], &WAITS)?;
    match reply.status {
        200 => {}
        429 => return Err("crt.sh is limiting requests".into()),
        // crt.sh also answers 404 when a search runs out of time.
        404 | 502..=504 => return Err("crt.sh is too busy to answer".into()),
        status => return Err(format!("crt.sh answered with status {status}")),
    }
    // crt.sh sometimes says 200 and sends an HTML error page.
    let rows: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| "crt.sh sent something that is not a list of certificates".to_string())?;
    let rows = rows
        .as_array()
        .ok_or("crt.sh sent something that is not a list of certificates")?;
    let mut batch = Batch {
        complete: true,
        ..Batch::default()
    };
    for row in rows {
        for field in ["common_name", "name_value"] {
            if let Some(text) = row[field].as_str() {
                batch.add(text, domain);
            }
        }
    }
    Ok(batch)
}

/// The same data straight from crt.sh's read-only Postgres. Public data over
/// an unencrypted connection, because crt.sh offers no other; a changed
/// answer could at worst hide or add names, which the website and Cert
/// Spotter would contradict later.
pub fn database(domain: &Domain, history: bool) -> Result<Batch, String> {
    let mut config = postgres::Config::new();
    config
        .host("crt.sh")
        .port(5432)
        .user("guest")
        .dbname("certwatch")
        .application_name(concat!("subwatch/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(20));
    let mut client = config
        .connect(postgres::NoTls)
        .map_err(|e| format!("could not reach the crt.sh database ({})", short(&e)))?;
    // The simple protocol, because crt.sh sits behind a connection pooler
    // that does not keep prepared statements.
    let messages = client
        .simple_query(&query(domain, history))
        .map_err(|e| format!("the crt.sh database refused the search ({})", short(&e)))?;
    let mut batch = Batch::default();
    let mut rows = 0;
    for message in messages {
        if let postgres::SimpleQueryMessage::Row(row) = message
            && let Some(text) = row.get(0)
        {
            rows += 1;
            batch.add(text, domain);
        }
    }
    finish(&mut batch, rows);
    Ok(batch)
}

/// A search that hit its limit may have left names out.
fn finish(batch: &mut Batch, rows: usize) {
    batch.complete = rows < LIMIT;
    if !batch.complete {
        batch.problem = Some(format!(
            "the crt.sh database stopped at {LIMIT} names; some may be missing"
        ));
    }
}

/// Only letters, digits, dots and hyphens can be in a `Domain`, so it is safe
/// inside quotes; the check is repeated here because this is SQL.
fn query(domain: &Domain, history: bool) -> String {
    let d = domain.as_str();
    assert!(
        d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
        "domain was not checked"
    );
    let current = if history {
        ""
    } else {
        " AND coalesce(x509_notAfter(cai.CERTIFICATE), 'infinity'::timestamp) >= now() AT TIME ZONE 'UTC'"
    };
    format!(
        "SELECT DISTINCT cai.NAME_VALUE FROM certificate_and_identities cai \
         WHERE plainto_tsquery('certwatch', '{d}') @@ identities(cai.CERTIFICATE) \
         AND cai.NAME_VALUE ILIKE '%.{d}' \
         AND cai.NAME_TYPE IN ('2.5.4.3', 'san:dNSName'){current} LIMIT {LIMIT}"
    )
}

/// Postgres errors can be long; the first line is enough.
fn short(error: &postgres::Error) -> String {
    let text = match error.as_db_error() {
        Some(db) => db.message().to_string(),
        None => match std::error::Error::source(error) {
            Some(cause) => cause.to_string(),
            None => error.to_string(),
        },
    };
    let line: String = text
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(160)
        .collect();
    crate::report::clean(&line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::Fake;

    fn domain() -> Domain {
        Domain::parse("example.com").unwrap()
    }

    #[test]
    fn reads_names_from_both_fields() {
        let web = Fake::default();
        web.answer(
            "https://crt.sh/?q=%25.example.com&output=json&deduplicate=Y&exclude=expired",
            200,
            r#"[{"common_name":"www.example.com","name_value":"www.example.com\nAPI.example.com\n*.dev.example.com\nexample.net"},
                {"common_name":"mail.example.com","name_value":"mail.example.com"}]"#,
        );
        let batch = website(&web, &domain(), false).unwrap();
        let names: Vec<_> = batch.names.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "*.dev.example.com",
                "api.example.com",
                "mail.example.com",
                "www.example.com"
            ]
        );
        assert_eq!(batch.dropped, 1);
        assert!(batch.complete);
    }

    #[test]
    fn an_error_page_is_an_error_not_an_empty_list() {
        let web = Fake::default();
        web.answer("https://crt.sh/", 200, "<html>502 Bad Gateway</html>");
        assert!(website(&web, &domain(), true).is_err());
        web.answer("https://crt.sh/", 404, "");
        assert!(website(&web, &domain(), true).is_err());
    }

    #[test]
    fn a_database_search_at_its_limit_is_not_complete() {
        let mut batch = Batch::default();
        finish(&mut batch, LIMIT - 1);
        assert!(batch.complete && batch.problem.is_none());
        finish(&mut batch, LIMIT);
        assert!(!batch.complete);
        assert!(batch.problem.unwrap().contains("500000"));
        assert!(query(&domain(), true).ends_with("LIMIT 500000"));
    }

    #[test]
    fn database_messages_are_cleaned() {
        assert_eq!(crate::report::clean("a\u{202e}b\u{200b}c\x1b"), "a b c ");
    }

    #[test]
    fn the_database_query_holds_only_the_checked_domain() {
        let sql = query(&domain(), false);
        assert!(sql.contains("'certwatch', 'example.com'"));
        assert!(sql.contains("ILIKE '%.example.com'"));
        assert!(sql.contains("x509_notAfter"));
        assert!(!query(&domain(), true).contains("x509_notAfter"));
    }
}
