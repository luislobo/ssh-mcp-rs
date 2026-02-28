#![cfg(unix)]

use std::fs;
use std::path::PathBuf;

fn read_repo_file(path: &[&str]) -> String {
    let mut full = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for part in path {
        full.push(part);
    }
    fs::read_to_string(full).expect("file should be readable")
}

#[test]
fn test_audit_config_tracks_only_unfixed_rustsec_ignore() {
    let audit_toml = read_repo_file(&[".cargo", "audit.toml"]);

    assert!(
        audit_toml.contains("RUSTSEC-2023-0071"),
        "expected unfixed transitive advisory to be tracked in audit ignore list"
    );
    assert!(
        !audit_toml.contains("RUSTSEC-2026-0007"),
        "fixed advisory for bytes should not be ignored"
    );
    assert!(
        !audit_toml.contains("RUSTSEC-2026-0009"),
        "fixed advisory for time should not be ignored"
    );
}

#[test]
fn test_ci_workflow_runs_cargo_audit() {
    let workflow = read_repo_file(&[".github", "workflows", "main.yml"]);

    assert!(
        workflow.contains("Install cargo-audit"),
        "workflow should install cargo-audit in CI"
    );
    assert!(
        workflow.contains("Run cargo audit"),
        "workflow should run cargo audit in CI"
    );
    assert!(
        workflow.contains("run: cargo audit"),
        "workflow should execute the cargo audit command"
    );
}
