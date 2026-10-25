//! `exitlie survey` end to end, on small lists written per test.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("survey-tests")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The first line `seq --version` prints here, so the lists pin the real build.
fn seq_version() -> String {
    let out = Command::new("seq").arg("--version").output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap()
        .to_string()
}

fn survey(d: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exitlie"))
        .arg("survey")
        .args(extra)
        .arg("--list")
        .arg(d.join("clis.toml"))
        .arg("--out")
        .arg(d.join("results.md"))
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn seq_entry(version: &str) -> String {
    format!(
        "[[cli]]\nargv = [\"seq\", \"3\"]\nversion_argv = [\"seq\", \"--version\"]\nversion = {version:?}\n"
    )
}

#[test]
fn writes_the_page_then_check_passes_and_a_changed_verdict_fails_it() {
    let d = dir("roundtrip");
    std::fs::write(d.join("clis.toml"), seq_entry(&seq_version())).unwrap();

    let out = survey(&d, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let page = std::fs::read_to_string(d.join("results.md")).unwrap();
    assert!(
        page.contains("| seq | `") && page.contains("| `seq 3` | CORRECT |"),
        "{page}"
    );

    let out = survey(&d, &["--check"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("is up to date (1 commands)"));

    // A page claiming a different verdict than a rerun gives must fail the
    // check and show the moved line.
    let tampered = page.replacen("| `seq 3` | CORRECT |", "| `seq 3` | **LIE** |", 1);
    std::fs::write(d.join("results.md"), &tampered).unwrap();
    let out = survey(&d, &["--check"]);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("differs from a fresh run"), "{err}");
    assert!(err.contains("-| seq |") && err.contains("**LIE**"), "{err}");
    assert!(err.contains("+| seq |"), "{err}");
}

#[test]
fn version_drift_and_missing_programs_fail_and_write_nothing() {
    let d = dir("drift");
    let list = format!(
        "{}\n[[cli]]\nargv = [\"no-such-program-exitlie\"]\nversion_argv = [\"no-such-program-exitlie\", \"--version\"]\nversion = \"1\"\n",
        seq_entry("seq (GNU coreutils) 0.0")
    );
    std::fs::write(d.join("clis.toml"), list).unwrap();
    let out = survey(&d, &[]);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("seq: version drift: clis.toml has \"seq (GNU coreutils) 0.0\""),
        "{err}"
    );
    assert!(
        err.contains("no-such-program-exitlie: not installed"),
        "{err}"
    );
    assert!(
        err.contains("2 of 2 commands could not be surveyed"),
        "{err}"
    );
    assert!(!d.join("results.md").exists());
}

#[test]
fn a_lie_gets_a_one_liner_whose_real_output_is_on_the_page() {
    // node's console.log discards write errors (a known LIE on /dev/full).
    let version = Command::new("node").arg("--version").output().unwrap();
    let version = text(&version.stdout).trim().to_string();
    let d = dir("lie");
    std::fs::write(
        d.join("clis.toml"),
        format!(
            "[[cli]]\nargv = [\"node\", \"-e\", \"console.log('x')\"]\nversion_argv = [\"node\", \"--version\"]\nversion = {version:?}\n"
        ),
    )
    .unwrap();
    let out = survey(&d, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let page = std::fs::read_to_string(d.join("results.md")).unwrap();
    assert!(
        page.contains(
            "### `node -e 'console.log('\\''x'\\'')'` under dev-full\n\n\
             LIE, rule 7, exit 0, 2 bytes expected, none can be delivered, stderr: (empty)\n\n\
             ```sh\nnode -e 'console.log('\\''x'\\'')' >/dev/full; echo \"exit $?\"\n```\n\
             ```\nexit 0\n```"
        ),
        "{page}"
    );
}

#[test]
fn a_bad_list_is_a_usage_level_error() {
    let d = dir("bad");
    std::fs::write(d.join("clis.toml"), "[[cli]]\nargv = [\"seq\"]\n").unwrap();
    let out = survey(&d, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("missing field `version_argv`"));
}

#[test]
fn the_page_does_not_depend_on_how_many_digits_the_pid_has() {
    use exitlie::exec::WorkDir;
    use exitlie::survey;
    // A program that prints its HOME, as `gpg --version` does, and exits 0
    // on /dev/full: its byte count is on the page.
    let version = Command::new("node").arg("--version").output().unwrap();
    let version = text(&version.stdout).trim().to_string();
    let d = dir("pid-width");
    std::fs::write(
        d.join("clis.toml"),
        format!(
            "[[cli]]\nargv = [\"node\", \"-e\", \"console.log(process.env.HOME)\"]\nversion_argv = [\"node\", \"--version\"]\nversion = {version:?}\n"
        ),
    )
    .unwrap();
    let list = survey::load(&d.join("clis.toml")).unwrap();
    let page = |pid: u32| {
        let workdir = WorkDir::for_pid(pid).unwrap();
        let s = survey::survey_in(&list.cli[0], std::time::Duration::from_secs(10), &workdir)
            .unwrap_or_else(|p| panic!("{p}"));
        survey::render(&list, &[s])
    };
    let (short, long) = (page(7), page(4_194_303));
    assert!(short.contains("bytes expected"), "{short}");
    assert_eq!(short, long);
}
