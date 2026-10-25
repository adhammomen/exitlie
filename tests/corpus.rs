//! The fixture corpus: every program in `fixtures/` under every cell of the
//! default matrix must get the verdict `fixtures/EXPECTED.toml` names.
//!
//! The evidence is collected once and judged twice: by the real oracle, which
//! must match exactly, and by a deliberately wrong one, which must not — so
//! the check is shown able to fail on every run. Setting
//! `EXITLIE_CORPUS_ORACLE=exit0-is-correct` makes the classification test use
//! the wrong oracle, to see the red directly.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use exitlie::exec::{Spec, Termination, WorkDir};
use exitlie::failure::Failure;
use exitlie::matrix::{self, Evidence, Oracle};
use exitlie::oracle::{self, Baseline, Faulted, Judgement, Verdict};
use exitlie::sandbox::Sandbox;

type Expected = BTreeMap<String, BTreeMap<String, String>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// rustc from the toolchain running this test, else from PATH.
fn rustc() -> OsString {
    std::env::var_os("CARGO")
        .map(PathBuf::from)
        .and_then(|c| Some(c.parent()?.join("rustc")))
        .filter(|p| p.exists())
        .map(OsString::from)
        .unwrap_or_else(|| "rustc".into())
}

/// The programs the corpus needs besides rustc: the C compiler, the two
/// interpreters, and strace for the injection cells.
const NEEDED: &[&str] = &["cc", "python3", "node", "strace"];

fn require_programs() {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for prog in NEEDED {
        let found = std::env::split_paths(&path).any(|d| d.join(prog).is_file());
        assert!(
            found,
            "the corpus needs `{prog}` on PATH ({} are test prerequisites; see README, Tests)",
            NEEDED.join(", ")
        );
    }
}

fn build(cmd: &mut Command, what: &str) {
    let out = cmd.output().unwrap_or_else(|e| {
        panic!(
            "{what}: cannot run `{}`: {e}",
            cmd.get_program().to_string_lossy()
        )
    });
    assert!(
        out.status.success(),
        "{what}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The argv that runs a fixture, compiling it first if it is C or Rust.
fn argv_for(rel: &str) -> Vec<OsString> {
    let src = fixtures().join(rel);
    let bin_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fixtures");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let bin = bin_dir.join(rel.replace(['/', '.'], "-"));
    match src.extension().and_then(|e| e.to_str()) {
        Some("c") => {
            build(
                Command::new("cc")
                    .args(["-O2", "-Wall", "-Werror", "-o"])
                    .arg(&bin)
                    .arg(&src),
                rel,
            );
            vec![bin.into()]
        }
        Some("rs") => {
            build(
                Command::new(rustc())
                    .args(["--edition", "2021", "-O", "-o"])
                    .arg(&bin)
                    .arg(&src),
                rel,
            );
            vec![bin.into()]
        }
        Some("py") => vec!["python3".into(), src.into()],
        Some("js") => vec!["node".into(), src.into()],
        _ => panic!("{rel}: no rule to run this fixture"),
    }
}

fn expected() -> Expected {
    let text = std::fs::read_to_string(fixtures().join("EXPECTED.toml")).unwrap();
    toml::from_str(&text).expect("EXPECTED.toml")
}

/// Every source file under `fixtures/`, relative to it.
fn sources() -> Vec<String> {
    let mut v = Vec::new();
    for lang in std::fs::read_dir(fixtures()).unwrap() {
        let lang = lang.unwrap().path();
        if !lang.is_dir() {
            continue;
        }
        for f in std::fs::read_dir(&lang).unwrap() {
            let f = f.unwrap().path();
            v.push(
                f.strip_prefix(fixtures())
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    v.sort();
    v
}

/// Evidence for every fixture, collected once per test binary.
fn evidence() -> &'static BTreeMap<String, Evidence> {
    static EV: OnceLock<BTreeMap<String, Evidence>> = OnceLock::new();
    EV.get_or_init(|| {
        require_programs();
        sources()
            .into_iter()
            .map(|rel| {
                let argv = argv_for(&rel);
                let wd = WorkDir::new().unwrap();
                let sandbox = Sandbox::new(&wd.writable()).unwrap();
                let spec = Spec {
                    argv: &argv,
                    workdir: &wd,
                    timeout: Duration::from_secs(10),
                    sandbox: Some(&sandbox),
                    strace: false,
                };
                let ev = matrix::collect(&spec, &Failure::default_matrix()).unwrap();
                (rel, ev)
            })
            .collect()
    })
}

/// The wrong oracle: trusts every exit 0.
fn exit0_is_correct(cell: Failure, base: &Baseline, run: &Faulted) -> Judgement {
    if run.termination == Termination::Exited(0) {
        return Judgement {
            verdict: Verdict::Correct,
            rule: "broken",
        };
    }
    oracle::judge(cell, base, run)
}

/// Each (fixture, cell) whose verdict differs from EXPECTED.toml, as a line
/// with the evidence.
fn mismatches(oracle: Oracle) -> Vec<String> {
    let expected = expected();
    let mut bad = Vec::new();
    let names: Vec<String> = evidence().keys().cloned().collect();
    let listed: Vec<String> = expected.keys().cloned().collect();
    assert_eq!(
        names, listed,
        "EXPECTED.toml must list exactly the fixtures"
    );
    for (rel, ev) in evidence() {
        let want = &expected[rel];
        let report = matrix::judge(ev, oracle);
        let cells: Vec<String> = report.rows.iter().map(|r| r.failure.name()).collect();
        let named: Vec<String> = want.keys().cloned().collect();
        let mut sorted = cells.clone();
        sorted.sort();
        assert_eq!(sorted, named, "{rel}: EXPECTED.toml must name every cell");
        for row in &report.rows {
            let w = &want[&row.failure.name()];
            assert!(Verdict::from_name(w).is_some(), "{rel}: bad verdict {w}");
            if row.verdict.name() != w {
                bad.push(format!(
                    "{rel:<28} {:<22} want {w:<8} got {:<8} rule {:<6} {} delivered {}/{}  {}",
                    row.failure.name(),
                    row.verdict.name(),
                    row.rule.unwrap_or("-"),
                    row.termination
                        .map(matrix::termination)
                        .unwrap_or("-".into()),
                    row.delivered.map(|d| d.to_string()).unwrap_or("-".into()),
                    report.expected,
                    row.note
                ));
            }
        }
    }
    bad
}

#[test]
fn corpus_is_classified_as_expected() {
    let oracle: Oracle = match std::env::var("EXITLIE_CORPUS_ORACLE").as_deref() {
        Ok("exit0-is-correct") => exit0_is_correct,
        _ => oracle::judge,
    };
    let bad = mismatches(oracle);
    assert!(
        bad.is_empty(),
        "{} misclassified:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn a_broken_oracle_fails_the_corpus() {
    let bad = mismatches(exit0_is_correct);
    // Every LIE and DISCARD row in EXPECTED.toml is an exit 0 the broken
    // oracle calls CORRECT; so is every UNTESTED row that exited 0.
    let lies = expected()
        .values()
        .flat_map(|cells| cells.values())
        .filter(|v| *v == "LIE" || *v == "DISCARD")
        .count();
    assert!(
        bad.len() >= lies && lies > 0,
        "{} mismatches, {lies} LIE/DISCARD rows",
        bad.len()
    );
}
