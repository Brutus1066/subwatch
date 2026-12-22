//! subwatch: get told once when a new subdomain of a domain you watch appears
//! in Certificate Transparency logs.

pub mod check;
pub mod dns;
pub mod http;
pub mod name;
pub mod notify;
pub mod report;
pub mod resolve;
pub mod source;
pub mod store;
pub mod takeover;
