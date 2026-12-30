#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set at runtime"),
    )
}

fn collect_files_with_ext(dir: &Path, exts: &[&str], out: &mut BTreeSet<PathBuf>) {
    if !dir.exists() {
        return;
    }
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|e| panic!("failed to read directory entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if exts.contains(&ext) {
                    out.insert(path);
                }
            }
        } else if path.is_dir() {
            collect_files_with_ext(&path, exts, out);
        }
    }
}

#[test]
fn no_github_workflows_directory() {
    let root = repo_root();
    assert!(
        !root.join(".github").exists(),
        "repository must not contain a .github directory"
    );
}

#[test]
fn strict_tree_top_level_allowlist_when_enabled() {
    if std::env::var("RKV_STRICT_TREE").as_deref() != Ok("1") {
        return;
    }

    let root = repo_root();
    let docs_dir = root.join("docs");
    if docs_dir.exists() {
        for entry in fs::read_dir(&docs_dir).expect("read docs/") {
            let entry = entry.expect("docs entry");
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            assert_eq!(
                name_str, "assets",
                "unexpected entry under docs/: {name_str:?} (only docs/assets is allowed)"
            );
        }
    }

    let allowed: BTreeSet<&str> = [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "src",
        "tests",
        "scripts",
        "docs",
    ]
    .into_iter()
    .collect();

    let mut unexpected = Vec::new();
    for entry in fs::read_dir(&root).expect("read repo root") {
        let entry = entry.expect("root entry");
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip `.git` (whether directory or worktree file).
        if name_str == ".git" {
            continue;
        }
        if !allowed.contains(name_str.as_ref()) {
            unexpected.push(name_str.into_owned());
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected top-level entries under RKV_STRICT_TREE=1: {unexpected:?}"
    );
}

#[test]
fn crate_roots_forbid_unsafe_code() {
    let root = repo_root();
    let mut roots = vec![root.join("src/lib.rs"), root.join("src/main.rs")];
    let mut test_files = BTreeSet::new();
    collect_files_with_ext(&root.join("tests"), &["rs"], &mut test_files);
    roots.extend(test_files);

    let mut missing = Vec::new();
    for path in &roots {
        let rel = path.strip_prefix(&root).unwrap_or(path);
        let content = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));
        if !content.contains("#![forbid(unsafe_code)]") {
            missing.push(rel.display().to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "crate roots missing #![forbid(unsafe_code)]: {missing:?}"
    );
}

#[test]
fn no_internal_plan_or_review_breadcrumbs() {
    let root = repo_root();

    let mut files = BTreeSet::new();
    files.insert(root.join("README.md"));
    files.insert(root.join("Cargo.toml"));
    collect_files_with_ext(&root.join("src"), &["rs"], &mut files);
    collect_files_with_ext(&root.join("tests"), &["rs", "json"], &mut files);
    collect_files_with_ext(&root.join("scripts"), &["sh"], &mut files);
    collect_files_with_ext(&root.join("docs"), &["svg"], &mut files);
    assert!(
        files.len() >= 18,
        "expected source, test, script, and asset files to be scanned, found {}",
        files.len()
    );

    let forbidden: &[&str] = &[
        concat!("(", "B", "2", ")"),
        concat!("per ", "the ", "EB", "NF"),
        concat!("§", "5.2"),
        concat!("§", "7.1"),
        concat!("R", "2 ", "follow", "-up"),
        concat!("future ", "S", "1"),
        concat!("T", "17", ":"),
        concat!("temp_test_dir(\"", "t", "17", "\")"),
        concat!("fn ", "t", "03_"),
        concat!("fn ", "t", "06_"),
        concat!("fn ", "t", "08_"),
        concat!("fn ", "nc", "3_"),
        concat!("fn ", "nc", "4_"),
        concat!("fn ", "t", "16_"),
        concat!("fn ", "t", "18_"),
        concat!("fn ", "t", "21_"),
        concat!("fn ", "t", "22_"),
        concat!("_", "t", "17", "_"),
    ];

    let mut hits = Vec::new();
    for path in &files {
        let rel = path.strip_prefix(&root).unwrap_or(path);
        let content = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));
        for (idx, line) in content.lines().enumerate() {
            for &needle in forbidden {
                if line.contains(needle) {
                    hits.push(format!(
                        "{}:{}: matched {:?}",
                        rel.display(),
                        idx + 1,
                        needle
                    ));
                }
            }
        }
    }

    assert!(
        hits.is_empty(),
        "found forbidden internal breadcrumbs:\n{}",
        hits.join("\n")
    );
}

#[test]
fn readme_documents_rkv1_ebnf_and_accurate_arithmetic_claim() {
    let root = repo_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");

    let mut issues = Vec::new();
    if !readme.contains("## Trace Format (RKV1)") {
        issues.push("README.md must contain a `## Trace Format (RKV1)` section");
    }
    if !readme
        .lines()
        .any(|line| line.trim_start().starts_with("ws") && line.contains('='))
    {
        issues.push("README.md must document an EBNF `ws` rule line");
    }
    if readme.contains("Checked integer arithmetic on all counters, indices, and bounds.") {
        issues.push("README.md must not contain the overstated blanket arithmetic claim");
    }

    assert!(
        issues.is_empty(),
        "README.md documentation check failed:\n{}",
        issues.join("\n")
    );
}

#[test]
fn svg_assets_are_self_contained_and_safe() {
    let root = repo_root();
    let assets_dir = root.join("docs/assets");
    let mut svgs = BTreeSet::new();
    collect_files_with_ext(&assets_dir, &["svg"], &mut svgs);
    let names: Vec<String> = svgs
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
        .collect();
    assert_eq!(
        names,
        vec![
            "architecture.svg".to_string(),
            "policy-comparison.svg".to_string()
        ],
        "expected exactly architecture.svg and policy-comparison.svg"
    );

    for path in &svgs {
        let raw = fs::read_to_string(path).expect("read svg");
        assert!(
            raw.contains(r#"xmlns="http://www.w3.org/2000/svg""#),
            "{}: missing standard W3C SVG namespace",
            path.display()
        );
        assert!(
            raw.contains("viewBox="),
            "{}: missing viewBox attribute",
            path.display()
        );
        let stripped = raw.replace(r#"xmlns="http://www.w3.org/2000/svg""#, "");
        let lower = stripped.to_ascii_lowercase();
        for bad in [
            "<script",
            "<foreignobject",
            "http://",
            "https://",
            "javascript:",
            "data:",
            "file://",
            "onload=",
            "onclick=",
            "onerror=",
        ] {
            assert!(
                !lower.contains(bad),
                "{}: contains forbidden SVG token {bad:?}",
                path.display()
            );
        }
    }
}

#[test]
fn mit_license_and_zero_dependency_manifest_consistent() {
    let root = repo_root();
    let mut issues = Vec::new();

    let license_path = root.join("LICENSE");
    match fs::read_to_string(&license_path) {
        Ok(license) => {
            if !license.contains("MIT License") {
                issues.push("LICENSE must contain `MIT License`".to_string());
            }
            if !license.contains("Permission is hereby granted, free of charge") {
                issues.push("LICENSE must contain standard MIT permission text".to_string());
            }
            if license.contains('@') {
                issues.push("LICENSE must not contain email addresses".to_string());
            }
            let unix_home = concat!("/", "home", "/");
            let mac_users = concat!("/", "Users", "/");
            if license.contains(unix_home) || license.contains(mac_users) {
                issues.push("LICENSE must not contain local home directory paths".to_string());
            }
        }
        Err(e) => {
            issues.push(format!("LICENSE missing or unreadable: {e}"));
        }
    }

    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    if !manifest
        .lines()
        .any(|line| line.trim() == r#"license = "MIT""#)
    {
        issues.push("Cargo.toml must declare `license = \"MIT\"`".to_string());
    }
    if !manifest
        .lines()
        .any(|line| line.trim() == "publish = false")
    {
        issues.push("Cargo.toml must keep `publish = false`".to_string());
    }
    if !manifest
        .lines()
        .any(|line| line.trim() == r#"rust-version = "1.89.0""#)
    {
        issues.push("Cargo.toml must declare `rust-version = \"1.89.0\"`".to_string());
    }

    let lockfile = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let mut packages = Vec::new();
    let mut in_package = false;
    for raw_line in lockfile.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            in_package = true;
        } else if line.starts_with('[') {
            in_package = false;
        } else if in_package {
            if let Some(rest) = line.strip_prefix("name = ") {
                packages.push(rest.trim_matches('"').to_string());
            }
        }
    }
    if packages != vec!["radix-kv-scheduler".to_string()] {
        issues.push(format!(
            "Cargo.lock must contain only radix-kv-scheduler (zero external crates), found: {packages:?}"
        ));
    }

    assert!(
        issues.is_empty(),
        "license/manifest consistency check failed:\n{}",
        issues.join("\n")
    );
}
