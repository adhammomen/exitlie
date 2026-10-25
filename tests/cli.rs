//! The binary end to end.

use std::fs::OpenOptions;
use std::process::{Command, Stdio};

fn exitlie() -> Command {
    Command::new(env!("CARGO_BIN_EXE_exitlie"))
}

#[test]
fn reports_every_failure_for_a_command() {
    let out = exitlie()
        .args(["run", "--", "printf", "hello"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("baseline: exit 0, 5 stdout bytes"), "{text}");
    for name in [
        "dev-full",
        "closed-stdout",
        "epipe-sigpipe-default",
        "epipe-sigpipe-ignored",
    ] {
        assert!(
            text.lines().any(|l| l.starts_with(name)),
            "{name} missing:\n{text}"
        );
    }
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        &["run"][..],
        &["run", "--failure", "nope", "--", "true"],
        &["bogus"],
        &["run", "--timeout", "1.8e19", "--", "true"],
        &["run", "--timeout", "18446744073709551615", "--", "true"],
    ] {
        let out = exitlie().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("usage: exitlie"), "{args:?}: {err}");
    }
}

#[test]
fn a_program_that_cannot_be_started_is_named() {
    let out = exitlie()
        .args(["run", "--", "no-such-program-xyz"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("cannot run `no-such-program-xyz`: No such file or directory"),
        "{err}"
    );
}

#[test]
fn a_process_that_outlives_the_program_gives_one_answer() {
    // The background child calls setsid at an unknown moment relative to
    // the group kill after `sh` exits. It holds stderr either way, so every
    // run must be the same harness error, not sometimes a HANG blamed on
    // the failure.
    let mut codes = Vec::new();
    for _ in 0..6 {
        let out = exitlie()
            .args(["run", "--timeout", "1", "--failure", "dev-full", "--"])
            .args(["sh", "-c", "echo hi; setsid sleep 3 &"])
            .output()
            .unwrap();
        codes.push(out.status.code());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("still held its output"), "{err}");
    }
    assert_eq!(codes, vec![Some(2); 6]);
}

#[test]
fn its_own_lost_output_is_an_error_not_a_panic() {
    let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
    let out = exitlie()
        .args(["run", "--failure", "dev-full", "--", "true"])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        err.trim(),
        "exitlie: write error: No space left on device (os error 28)"
    );
}

#[test]
fn exit_status_is_1_when_a_cell_lies_and_0_when_none_does() {
    // node's console.log discards write errors: dev-full is a LIE.
    let out = exitlie()
        .args(["run", "--failure", "dev-full", "--", "node", "-e"])
        .arg("console.log('x')")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("dev-full               LIE"), "{text}");

    // GNU seq reports the error and exits 1: CORRECT, so exitlie exits 0.
    let out = exitlie()
        .args(["run", "--failure", "dev-full", "--", "seq", "3"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("dev-full               CORRECT"), "{text}");
}

#[test]
fn json_output_parses_and_carries_the_evidence() {
    let out = exitlie()
        .args(["run", "--json", "--failure", "dev-full"])
        .args(["--failure", "inject-write-eio-1", "--", "seq", "3"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let check = "import json, sys\n\
r = json.load(sys.stdin)\n\
print(r['failed'], r['baseline']['stdout_bytes'], \
[(c['failure'], c['verdict'], c['rule'], c['termination'], c['injected']) for c in r['cells']])";
    let mut py = Command::new("python3")
        .args(["-c", check])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    py.stdin.take().unwrap().write_all(&out.stdout).unwrap();
    let parsed = py.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&parsed.stdout).trim(),
        "False 6 [('dev-full', 'CORRECT', '11', {'exit': 1}, None), \
         ('inject-write-eio-1', 'CORRECT', '11', {'exit': 1}, 1)]"
    );
}

#[test]
fn injection_cells_without_strace_are_skipped_with_the_reason() {
    // A PATH holding only the program under test: no strace.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-strace-path");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("seq");
    if !link.exists() {
        std::os::unix::fs::symlink("/usr/bin/seq", &link).unwrap();
    }
    let out = exitlie()
        .env("PATH", &dir)
        .args(["run", "--failure", "inject-write-eio-1", "--", "seq", "3"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("inject-write-eio-1     SKIPPED   -")
            && text.contains("strace not found on PATH"),
        "{text}"
    );
}
