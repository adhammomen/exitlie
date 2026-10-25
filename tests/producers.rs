//! Each failure producer does what it claims, observed from inside the child.

use std::ffi::OsString;
use std::time::{Duration, Instant};

use exitlie::exec::{self, Outcome, Spec, Stdout, Termination, WorkDir};
use exitlie::failure::{Call, Errno, Failure, Injection};
use exitlie::sandbox::Sandbox;

fn argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

fn run_with(parts: &[&str], stdout: Stdout, sandboxed: bool) -> Outcome {
    let wd = WorkDir::new().unwrap();
    let sandbox = sandboxed.then(|| Sandbox::new(&wd.writable()).unwrap());
    let a = argv(parts);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_secs(10),
        sandbox: sandbox.as_ref(),
        strace: false,
    };
    exec::run(&spec, stdout).unwrap()
}

fn run(parts: &[&str], stdout: Stdout) -> Outcome {
    run_with(parts, stdout, true)
}

fn stderr(o: &Outcome) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Python reports the errno of one raw write(2) to fd 1 on stderr.
const WRITE_ERRNO: &str = "import os, sys\n\
try:\n    os.write(1, b'x')\n    sys.stderr.write('ok')\n\
except OSError as e:\n    sys.stderr.write(str(e.errno))";

#[test]
fn capture_counts_stdout_bytes() {
    let o = run(&["printf", "abcde"], Stdout::Capture);
    assert_eq!(o.termination, Termination::Exited(0));
    assert_eq!(o.stdout_len, Some(5));
}

#[test]
fn each_failure_gives_its_errno() {
    for f in Failure::STDOUT {
        if f == Failure::EpipeSigpipeDefault {
            continue; // CPython ignores SIGPIPE itself; covered by the sh tests below
        }
        let o = run(&["python3", "-c", WRITE_ERRNO], Stdout::Fail(f));
        assert_eq!(stderr(&o), f.errno().to_string(), "{}", f.name());
    }
}

#[test]
fn dev_full_is_stdout() {
    let o = run(
        &[
            "python3",
            "-c",
            "import os, sys; sys.stderr.write(os.readlink('/proc/self/fd/1'))",
        ],
        Stdout::Fail(Failure::DevFull),
    );
    assert_eq!(stderr(&o), "/dev/full");
}

#[test]
fn closed_stdout_is_closed() {
    let o = run(
        &[
            "sh",
            "-c",
            "if [ -e /proc/$$/fd/1 ]; then echo open >&2; else echo closed >&2; fi",
        ],
        Stdout::Fail(Failure::ClosedStdout),
    );
    assert_eq!(stderr(&o).trim(), "closed");
}

fn sigpipe_ignored_in_child(f: Failure) -> bool {
    let o = run(
        &["sh", "-c", "grep ^SigIgn: /proc/$$/status >&2"],
        Stdout::Fail(f),
    );
    let text = stderr(&o);
    let hex = text.trim().trim_start_matches("SigIgn:").trim();
    let mask = u64::from_str_radix(hex, 16).unwrap();
    mask & (1 << (libc::SIGPIPE - 1)) != 0
}

#[test]
fn sigpipe_disposition_is_set_per_cell() {
    assert!(!sigpipe_ignored_in_child(Failure::EpipeSigpipeDefault));
    assert!(sigpipe_ignored_in_child(Failure::EpipeSigpipeIgnored));
}

#[test]
fn broken_pipe_kills_with_sigpipe_at_default() {
    let o = run(
        &["sh", "-c", "printf x"],
        Stdout::Fail(Failure::EpipeSigpipeDefault),
    );
    assert_eq!(
        o.termination,
        Termination::Signaled {
            signal: libc::SIGPIPE,
            core_dumped: false
        }
    );
}

#[test]
fn broken_pipe_is_epipe_when_ignored() {
    let o = run(
        &["sh", "-c", "printf x"],
        Stdout::Fail(Failure::EpipeSigpipeIgnored),
    );
    assert_ne!(o.termination, Termination::Exited(0));
    assert!(
        matches!(o.termination, Termination::Exited(_)),
        "{:?}",
        o.termination
    );
}

#[test]
fn timeout_kills_the_process_group() {
    let wd = WorkDir::new().unwrap();
    let a = argv(&["sh", "-c", "sleep 30; sleep 30"]);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_millis(300),
        sandbox: None,
        strace: false,
    };
    let t = Instant::now();
    let o = exec::run(&spec, Stdout::Capture).unwrap();
    assert_eq!(o.termination, Termination::TimedOut);
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn leftover_background_process_is_killed_and_does_not_hold_the_run_open() {
    let t = Instant::now();
    let o = run(
        &["sh", "-c", "sleep 30 >/dev/null 2>&1 & echo hi"],
        Stdout::Capture,
    );
    assert_eq!(o.termination, Termination::Exited(0));
    assert_eq!(o.stdout_len, Some(3));
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn leftover_background_process_holding_output_keeps_the_run_unfinished() {
    // Still in the group, so the kill would reach it; but a pipeline's
    // reader would wait for it, and a process that left the group is judged
    // the same way, so whether it called setsid first cannot matter.
    let wd = WorkDir::new().unwrap();
    let a = argv(&["sh", "-c", "sleep 30 & echo hi"]);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_secs(1),
        sandbox: None,
        strace: false,
    };
    let t = Instant::now();
    let o = exec::run(&spec, Stdout::Capture).unwrap();
    assert_eq!(o.termination, Termination::TimedOut);
    assert_eq!(o.stdout_len, Some(3));
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

#[test]
fn environment_is_rebuilt_not_inherited() {
    let o = run(
        &["sh", "-c", "echo \"$HOME|${GH_TOKEN-unset}|$LC_ALL\" >&2"],
        Stdout::Capture,
    );
    let text = stderr(&o);
    let parts: Vec<&str> = text.trim().split('|').collect();
    assert!(
        parts[0].contains("exitlie-") && parts[0].ends_with("/home"),
        "{text}"
    );
    assert_eq!(parts[1], "unset");
    assert_eq!(parts[2], "C");
}

#[test]
fn sandbox_denies_writes_outside_the_work_directory() {
    let outside = WorkDir::new().unwrap();
    let target = outside.root().join("escaped");
    let script = format!("echo x > {} && echo wrote >&2", target.display());
    let o = run(&["sh", "-c", &script], Stdout::Capture);
    assert_ne!(o.termination, Termination::Exited(0), "{}", stderr(&o));
    assert!(!target.exists());
    // The same script without the sandbox does write there: the denial is Landlock's.
    let o = run_with(&["sh", "-c", &script], Stdout::Capture, false);
    assert_eq!(o.termination, Termination::Exited(0), "{}", stderr(&o));
    assert!(target.exists());

    let o = run(
        &["sh", "-c", "echo x > inside && cat inside"],
        Stdout::Capture,
    );
    assert_eq!(o.termination, Termination::Exited(0), "{}", stderr(&o));
    assert_eq!(o.stdout_len, Some(2));
}

#[test]
fn sandbox_denies_tcp_connect() {
    let abi = exitlie::sandbox::landlock_abi().unwrap();
    if abi < 4 {
        eprintln!("Landlock ABI {abi} has no network rules; skipping");
        return;
    }
    let probe = "import socket, sys\n\
s = socket.socket()\n\
try:\n    s.connect(('127.0.0.1', 9))\nexcept OSError as e:\n    sys.stderr.write(str(e.errno))";
    let o = run(&["python3", "-c", probe], Stdout::Capture);
    assert_eq!(stderr(&o), libc::EACCES.to_string());
    // Without the sandbox the same probe reaches the kernel's TCP stack.
    let o = run_with(&["python3", "-c", probe], Stdout::Capture, false);
    assert_eq!(stderr(&o), libc::ECONNREFUSED.to_string());
}

fn inject(call: Call, errno: Errno, n: u32) -> Stdout {
    Stdout::Fail(Failure::Inject(Injection { call, errno, n }))
}

#[test]
fn injection_hits_only_stdout_and_only_the_nth_call() {
    // Two writes to stderr come first: a count over all descriptors would
    // fail one of them instead.
    let probe = "import os\n\
os.write(2, b'a'); os.write(2, b'b')\n\
for _ in range(3):\n    try:\n        os.write(1, b'x'); os.write(2, b'.')\n    \
except OSError as e:\n        os.write(2, str(e.errno).encode())";
    let o = run(
        &["python3", "-c", probe],
        inject(Call::Write, Errno::Eio, 2),
    );
    assert_eq!(stderr(&o), format!("ab.{}.", libc::EIO));
    assert_eq!(o.injected, Some(1));
    assert_eq!(o.stdout_len, Some(2));
}

#[test]
fn injection_follows_the_stdout_pipe_not_the_number_1() {
    // A child whose own fd 1 is a private pipe (a program running a helper
    // and reading its output) must not get the failure; a dup of stdout on
    // another descriptor is still stdout and must.
    let probe = "import os, subprocess\n\
r = subprocess.run(['python3', '-c', 'import os; os.write(1, b\"inner\")'], stdout=subprocess.PIPE)\n\
os.write(2, b'child=%d:%s ' % (r.returncode, r.stdout))\n\
d = os.dup(1)\n\
try:\n    os.write(d, b'x'); os.write(2, b'dup=ok')\n\
except OSError as e:\n    os.write(2, b'dup=%d' % e.errno)";
    let o = run(
        &["python3", "-c", probe],
        inject(Call::Write, Errno::Eio, 1),
    );
    assert_eq!(stderr(&o), format!("child=0:inner dup={}", libc::EIO));
    assert_eq!(o.injected, Some(1));
    assert_eq!(o.stdout_len, Some(0));
}

#[test]
fn injection_of_close_and_fsync() {
    let probe = "import os, sys\n\
for f in (os.fsync, os.close):\n    try:\n        f(1); os.write(2, b'ok ')\n    \
except OSError as e:\n        os.write(2, str(e.errno).encode() + b' ')";
    let o = run(
        &["python3", "-c", probe],
        inject(Call::Close, Errno::Enospc, 1),
    );
    // fsync on a pipe is EINVAL on its own; close is the injected one.
    assert_eq!(stderr(&o), format!("{} {} ", libc::EINVAL, libc::ENOSPC));
    assert_eq!(o.injected, Some(1));
    let o = run(
        &["python3", "-c", probe],
        inject(Call::Fsync, Errno::Eio, 1),
    );
    assert_eq!(stderr(&o), format!("{} ok ", libc::EIO));
}

#[test]
fn a_call_that_never_happens_is_not_injected() {
    // coreutils would fclose(stdout) at exit; a raw write never closes fd 1.
    let o = run(
        &["python3", "-c", "import os; os.write(1, b'x')"],
        inject(Call::Close, Errno::Eio, 1),
    );
    assert_eq!(o.injected, Some(0));
    assert_eq!(o.stdout_len, Some(1));
}

#[test]
fn traced_closed_stdout_is_still_closed_and_failed_writes_are_counted() {
    let wd = WorkDir::new().unwrap();
    let sandbox = Sandbox::new(&wd.writable()).unwrap();
    let probe = "import os\n\
os.write(2, b'open' if os.path.exists('/proc/self/fd/1') else b'closed')\n\
for _ in range(2):\n    try: os.write(1, b'x')\n    except OSError: pass";
    let a = argv(&["python3", "-c", probe]);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_secs(10),
        sandbox: Some(&sandbox),
        strace: true,
    };
    let o = exec::run(&spec, Stdout::Fail(Failure::ClosedStdout)).unwrap();
    assert_eq!(stderr(&o), "closed");
    assert_eq!(o.ebadf_writes, Some(2));
}

#[test]
fn a_process_that_leaves_the_group_cannot_hold_the_run_past_its_deadline() {
    // setsid puts `sleep` out of reach of the group kill; it keeps stdout
    // and stderr open. The readers stop at the deadline and the run is
    // reported as not finished. The shell waits until the child leads its
    // own session (field 6 of /proc/<pid>/stat), so this is the escaped
    // case and not the one above.
    let wd = WorkDir::new().unwrap();
    let a = argv(&[
        "sh",
        "-c",
        "echo hi; setsid sleep 8 & p=$!; \
         until [ \"$(cut -d' ' -f6 /proc/$p/stat)\" = \"$p\" ]; do :; done",
    ]);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_secs(1),
        sandbox: None,
        strace: false,
    };
    let t = Instant::now();
    let o = exec::run(&spec, Stdout::Capture).unwrap();
    assert_eq!(o.termination, Termination::TimedOut);
    assert_eq!(o.stdout_len, Some(3));
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

#[test]
fn the_programs_own_bytes_cannot_pose_as_strace_results() {
    // Printed text that ends like a strace result line: no injection
    // happened (the only write is the first, eio is aimed at the second).
    let o = run(
        &["printf", "x (INJECTED)\\n"],
        inject(Call::Write, Errno::Eio, 2),
    );
    assert_eq!(o.injected, Some(0));

    // fd 1 reopened on /dev/null, then a line that ends like a failed write.
    let wd = WorkDir::new().unwrap();
    let sandbox = Sandbox::new(&wd.writable()).unwrap();
    let a = argv(&[
        "sh",
        "-c",
        "exec >/dev/null; printf '= -1 EBADF (Bad file descriptor)\\n'",
    ]);
    let spec = Spec {
        argv: &a,
        workdir: &wd,
        timeout: Duration::from_secs(10),
        sandbox: Some(&sandbox),
        strace: true,
    };
    let o = exec::run(&spec, Stdout::Fail(Failure::ClosedStdout)).unwrap();
    assert_eq!(o.termination, Termination::Exited(0));
    assert_eq!(o.ebadf_writes, Some(0));
}
