#![cfg(unix)]

use std::fs;
use std::path::PathBuf;

fn read_main_workflow() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".github")
        .join("workflows")
        .join("main.yml");
    fs::read_to_string(path).expect("workflow file should be readable")
}

#[test]
fn test_all_github_actions_are_pinned_to_full_shas() {
    let workflow = read_main_workflow();

    for line in workflow.lines() {
        let trimmed = line.trim();
        let uses_value = trimmed
            .strip_prefix("- uses: ")
            .or_else(|| trimmed.strip_prefix("uses: "));

        let Some(uses) = uses_value else {
            continue;
        };

        let uses = uses.split('#').next().unwrap_or(uses).trim();
        let (_, reference) = uses
            .rsplit_once('@')
            .expect("uses entry must contain @reference");

        assert_eq!(
            reference.len(),
            40,
            "uses entry must pin a full 40-char SHA: {uses}"
        );
        assert!(
            reference.chars().all(|c| c.is_ascii_hexdigit()),
            "uses entry reference must be hex SHA: {uses}"
        );
        assert!(
            !uses.contains("@v"),
            "version tags must not be used in 'uses': {uses}"
        );
    }
}

#[test]
fn test_workflow_permissions_follow_least_privilege() {
    let workflow = read_main_workflow();

    assert!(
        workflow.contains("permissions:\n  contents: read"),
        "top-level workflow permissions should be read-only"
    );

    let rolling_section = workflow
        .split("release-rolling:")
        .nth(1)
        .expect("release-rolling section should exist")
        .split("\n  release-stable:")
        .next()
        .expect("release-rolling section should be bounded");
    assert!(
        rolling_section.contains("permissions:\n      contents: write"),
        "release-rolling should explicitly request contents: write"
    );

    let stable_section = workflow
        .split("release-stable:")
        .nth(1)
        .expect("release-stable section should exist");
    assert!(
        stable_section.contains("permissions:\n      contents: write"),
        "release-stable should explicitly request contents: write"
    );
}
