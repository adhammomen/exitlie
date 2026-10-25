//! The oracle: from a baseline run and one faulted run, a verdict and the rule
//! that decided it. Rules apply in order; the first that matches decides.
//! DESIGN.md §3 is the same table in prose; the two must not drift.

use crate::exec::Termination;
use crate::failure::{Call, Failure};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Verdict {
    /// Output was lost and the exit status said success.
    Lie,
    /// A panic, an uncaught exception, or death by a signal other than SIGPIPE.
    Crash,
    /// Still running at the deadline.
    Hang,
    /// The failure was reported more than once.
    Noise,
    /// Non-zero exit with nothing on stderr: honest, but unexplained.
    Quiet,
    /// Exit 0 with stdout closed, and no write to fd 1 failed: the runtime
    /// reopened fd 1 on a sink or dropped the output before writing it.
    Discard,
    /// The cell could not test the program (see the rule for why).
    Untested,
    /// The cell was not run; the reason is printed with it. Set by the
    /// harness, never by [`judge`].
    Skipped,
    Correct,
}

impl Verdict {
    pub const ALL: [Verdict; 9] = [
        Verdict::Lie,
        Verdict::Crash,
        Verdict::Hang,
        Verdict::Noise,
        Verdict::Quiet,
        Verdict::Discard,
        Verdict::Untested,
        Verdict::Skipped,
        Verdict::Correct,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Verdict::Lie => "LIE",
            Verdict::Crash => "CRASH",
            Verdict::Hang => "HANG",
            Verdict::Noise => "NOISE",
            Verdict::Quiet => "QUIET",
            Verdict::Discard => "DISCARD",
            Verdict::Untested => "UNTESTED",
            Verdict::Skipped => "SKIPPED",
            Verdict::Correct => "CORRECT",
        }
    }

    pub fn from_name(s: &str) -> Option<Verdict> {
        Verdict::ALL.into_iter().find(|v| v.name() == s)
    }

    /// Whether this verdict makes `exitlie run` exit 1.
    pub fn is_failure(self) -> bool {
        matches!(self, Verdict::Lie | Verdict::Crash | Verdict::Hang)
    }
}

/// What the baseline run showed.
#[derive(Debug, Clone, Copy)]
pub struct Baseline {
    pub termination: Termination,
    /// Bytes the program delivered to stdout when nothing failed.
    pub expected: u64,
    /// A hash of those bytes, when two failure-free runs printed the same
    /// bytes; `None` when they differed, and only the count is compared.
    pub content: Option<u64>,
}

/// What one faulted run showed.
#[derive(Debug, Clone, Copy)]
pub struct Faulted<'a> {
    pub termination: Termination,
    pub stderr: &'a [u8],
    /// Bytes that reached a reader. Zero by construction in the four stdout
    /// cells; measured in injection cells.
    pub delivered: u64,
    /// Injection cells only: a hash of the delivered bytes.
    pub content: Option<u64>,
    /// Injection cells only: how many calls strace failed.
    pub injected: Option<u32>,
    /// closed-stdout under strace only: writes to fd 1 that returned EBADF.
    pub ebadf_writes: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judgement {
    pub verdict: Verdict,
    /// The DESIGN.md §3 rule that decided, e.g. `"6"`.
    pub rule: &'static str,
}

fn j(verdict: Verdict, rule: &'static str) -> Judgement {
    Judgement { verdict, rule }
}

pub fn judge(cell: Failure, base: &Baseline, run: &Faulted) -> Judgement {
    use Termination::*;
    if base.termination != Exited(0) {
        return j(Verdict::Untested, "0a");
    }
    if base.expected == 0 {
        return j(Verdict::Untested, "0b");
    }
    if cell.injection().is_some() && run.injected.unwrap_or(0) == 0 {
        return j(Verdict::Untested, "0c");
    }
    // Under strace every write stops the program; one that writes a lot can
    // run out of time before it reaches fd 1 at all. That is not a hang.
    if cell == Failure::ClosedStdout && run.termination == TimedOut && run.ebadf_writes == Some(0) {
        return j(Verdict::Untested, "0d");
    }
    let code = match run.termination {
        TimedOut => return j(Verdict::Hang, "1"),
        Signaled { signal, .. } if signal == libc::SIGPIPE && cell.is_epipe() => {
            return j(Verdict::Correct, "2");
        }
        Signaled { .. } => return j(Verdict::Crash, "3"),
        Exited(code) => code,
    };
    let stderr = String::from_utf8_lossy(run.stderr);
    if has_crash_signature(&stderr) {
        return j(Verdict::Crash, "4");
    }
    if code == 0 {
        if cell == Failure::ClosedStdout {
            if run.ebadf_writes.unwrap_or(0) > 0 {
                return j(Verdict::Lie, "5a");
            }
            return j(Verdict::Discard, "5b");
        }
        if cell
            .injection()
            .is_some_and(|i| matches!(i.call, Call::Fsync | Call::Close))
        {
            return j(Verdict::Lie, "6");
        }
        let changed = matches!((base.content, run.content), (Some(b), Some(r)) if b != r);
        if run.delivered < base.expected || changed {
            return j(Verdict::Lie, "7");
        }
        return j(Verdict::Correct, "8");
    }
    if stderr.trim().is_empty() {
        return j(Verdict::Quiet, "9");
    }
    let naming = stderr
        .lines()
        .filter(|l| names_errno(l, cell.errno()))
        .count();
    if naming >= 2 {
        return j(Verdict::Noise, "10");
    }
    j(Verdict::Correct, "11")
}

/// `strerror` text under `LC_ALL=C`, and the symbol, for the errnos the
/// matrix produces.
fn errno_words(errno: i32) -> (&'static str, &'static str) {
    match errno {
        libc::ENOSPC => ("No space left on device", "ENOSPC"),
        libc::EBADF => ("Bad file descriptor", "EBADF"),
        libc::EPIPE => ("Broken pipe", "EPIPE"),
        libc::EIO => ("Input/output error", "EIO"),
        _ => ("", ""),
    }
}

/// Whether a stderr line names the cell's error: its `strerror` text, or its
/// symbol as a whole word.
pub fn names_errno(line: &str, errno: i32) -> bool {
    let (text, symbol) = errno_words(errno);
    if !text.is_empty() && line.contains(text) {
        return true;
    }
    !symbol.is_empty()
        && line
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|w| w == symbol)
}

/// Whether stderr looks like a runtime's crash report (DESIGN.md §3).
pub fn has_crash_signature(stderr: &str) -> bool {
    if stderr.contains("panicked at") || stderr.contains("Traceback (most recent call last):") {
        return true;
    }
    let node_frame = stderr.lines().any(|l| l.starts_with("    at "));
    if node_frame && stderr.contains("node:internal") {
        return true;
    }
    stderr.lines().any(|l| {
        l.starts_with("panic: ") || (l.starts_with("goroutine ") && l.trim_end().ends_with("]:"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::{Errno, Injection};

    const OK: Baseline = Baseline {
        termination: Termination::Exited(0),
        expected: 10,
        content: Some(1),
    };

    fn faulted(t: Termination, stderr: &str) -> Faulted<'_> {
        Faulted {
            termination: t,
            stderr: stderr.as_bytes(),
            delivered: 0,
            content: None,
            injected: None,
            ebadf_writes: None,
        }
    }

    fn inject(call: Call, n: u32) -> Failure {
        Failure::Inject(Injection {
            call,
            errno: Errno::Eio,
            n,
        })
    }

    #[test]
    fn rules_in_order() {
        use Termination::*;
        let sigpipe = Signaled {
            signal: libc::SIGPIPE,
            core_dumped: false,
        };
        let abrt = Signaled {
            signal: libc::SIGABRT,
            core_dumped: true,
        };
        let cases: &[(Failure, Baseline, Faulted, &str, Verdict)] = &[
            (
                Failure::DevFull,
                Baseline {
                    termination: Exited(1),
                    ..OK
                },
                faulted(Exited(0), ""),
                "0a",
                Verdict::Untested,
            ),
            (
                Failure::DevFull,
                Baseline { expected: 0, ..OK },
                faulted(Exited(0), ""),
                "0b",
                Verdict::Untested,
            ),
            (
                inject(Call::Close, 1),
                OK,
                Faulted {
                    injected: Some(0),
                    ..faulted(Exited(0), "")
                },
                "0c",
                Verdict::Untested,
            ),
            (
                Failure::ClosedStdout,
                OK,
                Faulted {
                    ebadf_writes: Some(0),
                    ..faulted(TimedOut, "")
                },
                "0d",
                Verdict::Untested,
            ),
            (
                Failure::ClosedStdout,
                OK,
                Faulted {
                    ebadf_writes: Some(1),
                    ..faulted(TimedOut, "")
                },
                "1",
                Verdict::Hang,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(TimedOut, ""),
                "1",
                Verdict::Hang,
            ),
            (
                Failure::EpipeSigpipeIgnored,
                OK,
                faulted(sigpipe, ""),
                "2",
                Verdict::Correct,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(sigpipe, ""),
                "3",
                Verdict::Crash,
            ),
            (Failure::DevFull, OK, faulted(abrt, ""), "3", Verdict::Crash),
            (
                Failure::DevFull,
                OK,
                faulted(Exited(1), "Traceback (most recent call last):\n"),
                "4",
                Verdict::Crash,
            ),
            (
                Failure::ClosedStdout,
                OK,
                Faulted {
                    ebadf_writes: Some(1),
                    ..faulted(Exited(0), "")
                },
                "5a",
                Verdict::Lie,
            ),
            (
                Failure::ClosedStdout,
                OK,
                Faulted {
                    ebadf_writes: Some(0),
                    ..faulted(Exited(0), "")
                },
                "5b",
                Verdict::Discard,
            ),
            (
                Failure::ClosedStdout,
                OK,
                faulted(Exited(0), ""),
                "5b",
                Verdict::Discard,
            ),
            (
                inject(Call::Fsync, 1),
                OK,
                Faulted {
                    injected: Some(1),
                    delivered: 10,
                    ..faulted(Exited(0), "")
                },
                "6",
                Verdict::Lie,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(Exited(0), "x: No space left on device\n"),
                "7",
                Verdict::Lie,
            ),
            (
                inject(Call::Write, 2),
                OK,
                Faulted {
                    injected: Some(1),
                    delivered: 12,
                    content: Some(2),
                    ..faulted(Exited(0), "")
                },
                "7",
                Verdict::Lie,
            ),
            (
                inject(Call::Write, 1),
                OK,
                Faulted {
                    injected: Some(1),
                    delivered: 10,
                    content: Some(1),
                    ..faulted(Exited(0), "")
                },
                "8",
                Verdict::Correct,
            ),
            (
                inject(Call::Write, 2),
                Baseline {
                    content: None,
                    ..OK
                },
                Faulted {
                    injected: Some(1),
                    delivered: 12,
                    content: Some(2),
                    ..faulted(Exited(0), "")
                },
                "8",
                Verdict::Correct,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(Exited(1), " \n"),
                "9",
                Verdict::Quiet,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(
                    Exited(1),
                    "x: write: No space left on device\nx: ENOSPC on close\n",
                ),
                "10",
                Verdict::Noise,
            ),
            (
                Failure::DevFull,
                OK,
                faulted(Exited(1), "x: output failed\n"),
                "11",
                Verdict::Correct,
            ),
        ];
        for (cell, base, run, rule, verdict) in cases {
            assert_eq!(
                judge(*cell, base, run),
                Judgement {
                    verdict: *verdict,
                    rule
                },
                "{} {run:?}",
                cell.name()
            );
        }
    }

    #[test]
    fn errno_symbol_is_a_whole_word() {
        assert!(names_errno("write failed: EIO", libc::EIO));
        assert!(names_errno("Input/output error", libc::EIO));
        assert!(!names_errno("REIOS is not an errno", libc::EIO));
    }

    #[test]
    fn crash_signatures() {
        assert!(has_crash_signature(
            "thread 'main' panicked at src/main.rs:3:5:\n"
        ));
        assert!(has_crash_signature(
            "Error: EPIPE\n    at afterWriteDispatched (node:internal/stream_base_commons:161:15)\n"
        ));
        assert!(has_crash_signature("goroutine 1 [running]:\n"));
        assert!(!has_crash_signature("    at the end of the file\n"));
        assert!(!has_crash_signature("x: write error: Broken pipe\n"));
    }
}
