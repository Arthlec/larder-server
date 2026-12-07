//! The command line, run as the built binary.

use std::path::PathBuf;
use std::process::{Command, Output};

fn empty_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("larder-server-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `larder-server <args>` in `dir`, with the default database path.
fn run(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_larder-server"))
        .args(args)
        .current_dir(dir)
        .env_remove("LARDER_DATABASE")
        .output()
        .unwrap()
}

fn files_in(dir: &PathBuf) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[test]
fn help_and_mistyped_commands_create_nothing() {
    let dir = empty_dir();
    assert!(run(&dir, &["--help"]).status.success());
    assert!(!run(&dir, &["fingerprnt"]).status.success());
    assert_eq!(files_in(&dir), 0);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Run from another directory than the server, `fingerprint` used to make
/// a new database there and print the fingerprint of its new certificate:
/// one that no server uses, to compare phones against.
#[test]
fn commands_about_a_database_refuse_to_invent_one() {
    let dir = empty_dir();
    for command in [
        vec!["fingerprint"],
        vec!["reset-certificate"],
        vec!["revoke-sessions", "ana"],
        vec!["backup", "copy.db"],
        vec!["new-generation"],
    ] {
        let output = run(&dir, &command);
        assert!(!output.status.success(), "{command:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("there is no database"), "{command:?}: {said}");
        assert!(output.stdout.is_empty(), "{command:?}");
    }
    assert_eq!(files_in(&dir), 0);
    std::fs::remove_dir_all(dir).unwrap();
}
