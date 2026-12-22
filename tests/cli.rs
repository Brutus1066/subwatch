//! The command itself, without a network.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(db: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_subwatch"))
        .arg("--db")
        .arg(db)
        .args(args)
        .env_remove("SUBWATCH_CERTSPOTTER_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn wrong_usage() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    for args in [
        &[][..],
        &["add"],
        &["add", "localhost"],
        &["watch", "--every", "5m"],
        &["mute", "*.com"],
        &["unmute"],
        &["seen", "--since", "soon"],
        &["notify", "add", "webhook", "http://example.com/"],
        &["notify", "add", "ntfy", "a/b"],
    ] {
        assert_eq!(run(&db, args, "").status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn empty_store_answers_without_the_network() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    for args in [&["list"][..], &["run"], &["seen"], &["notify", "list"]] {
        assert_eq!(run(&db, args, "").status.code(), Some(0), "{args:?}");
    }
    assert!(text(&run(&db, &["run"], "")).contains("subwatch add"));
    assert_eq!(text(&run(&db, &["list", "--json"], "")), "[]\n");
    assert!(text(&run(&db, &["remove", "example.com"], "")).contains("was not watched"));
}

#[test]
fn patterns_are_kept_until_unmuted() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    assert!(text(&run(&db, &["mute"], "")).contains("Nothing is muted"));
    let pattern = "*.preview.example.com";
    assert!(text(&run(&db, &["mute", pattern], "")).contains("is muted."));
    assert!(text(&run(&db, &["mute", pattern], "")).contains("already"));
    assert_eq!(text(&run(&db, &["mute"], "")), format!("{pattern}\n"));
    assert!(text(&run(&db, &["unmute", pattern], "")).contains("again"));
    assert!(text(&run(&db, &["unmute", pattern], "")).contains("was not muted"));
}

#[test]
fn secrets_are_read_from_input_and_never_shown() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let url = "https://hooks.example/services/TOPSECRETVALUE\n";
    let added = run(&db, &["notify", "add", "slack", "-"], url);
    assert_eq!(added.status.code(), Some(0));
    let list = text(&run(&db, &["notify", "list"], ""));
    assert!(list.contains("slack") && list.contains("...ALUE"), "{list}");
    assert!(!list.contains("TOPSECRET"));
    assert!(!text(&added).contains("TOPSECRET"));
    assert!(text(&run(&db, &["notify", "remove", "1"], "")).contains("Removed"));
}
