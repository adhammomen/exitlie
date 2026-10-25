//! The survey: a list of installed command-line programs, each run through
//! the default matrix, rendered as one Markdown page that a rerun must
//! reproduce line for line.
//!
//! Every LIE row carries a shell one-liner that shows the same lie without
//! exitlie. The survey runs each one-liner itself, under the same sandbox,
//! prints what it printed, and refuses to write the page if the one-liner
//! does not show `exit 0`.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Deserialize;

use crate::exec::{self, Spec, Stdout, WorkDir};
use crate::failure::{Call, Failure};
use crate::matrix::{self, Report, Row};
use crate::oracle::{self, Verdict};
use crate::sandbox::Sandbox;

/// `survey/clis.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub cli: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The exact command surveyed; `argv[0]` is looked up on PATH.
    pub argv: Vec<String>,
    /// The command whose first non-blank output line identifies the build.
    pub version_argv: Vec<String>,
    /// That line, as recorded. A different line on rerun is drift.
    pub version: String,
    /// Context written by hand, shown under the table.
    #[serde(default)]
    pub note: Option<String>,
}

pub fn load(path: &Path) -> Result<List, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let list: List = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(e) = list
        .cli
        .iter()
        .find(|e| e.argv.is_empty() || e.version_argv.is_empty())
    {
        return Err(format!("{}: empty argv in {e:?}", path.display()));
    }
    Ok(list)
}

/// A LIE row's one-liner and what it printed when the survey ran it.
#[derive(Debug, Clone)]
pub struct Repro {
    pub failure: Failure,
    pub line: String,
    pub output: String,
}

/// Why an entry could not be surveyed.
#[derive(Debug)]
pub enum Problem {
    /// About the program: not installed, a different version, or a LIE whose
    /// one-liner does not reproduce. `survey` exits 1.
    Finding(String),
    /// About the harness: no work directory, no sandbox, a spawn that
    /// failed, a failure-free run that did not finish. `survey` exits 2.
    Harness(String),
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Problem::Finding(s) | Problem::Harness(s) => f.write_str(s),
        }
    }
}

/// One surveyed program.
#[derive(Debug)]
pub struct Surveyed {
    pub report: Report,
    pub repros: Vec<Repro>,
}

/// Run every entry, `jobs` at a time. Results come back in list order; an
/// entry that could not be surveyed (not installed, version drift, a
/// one-liner that did not reproduce) is an `Err` with the reason.
pub fn run(list: &List, jobs: usize, timeout: Duration) -> Vec<Result<Surveyed, Problem>> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<Result<Surveyed, Problem>>>> =
        Mutex::new((0..list.cli.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(entry) = list.cli.get(i) else { break };
                    let r = survey_one(entry, timeout);
                    out.lock().unwrap()[i] = Some(r);
                }
            });
        }
    });
    out.into_inner()
        .unwrap()
        .into_iter()
        .map(|r| r.expect("every entry is surveyed"))
        .collect()
}

fn os(v: &[String]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn survey_one(entry: &Entry, timeout: Duration) -> Result<Surveyed, Problem> {
    let workdir = WorkDir::new()
        .map_err(|e| Problem::Harness(format!("{}: work directory: {e}", entry.argv[0])))?;
    survey_in(entry, timeout, &workdir)
}

/// Survey one entry inside `workdir`.
pub fn survey_in(entry: &Entry, timeout: Duration, workdir: &WorkDir) -> Result<Surveyed, Problem> {
    use Problem::{Finding, Harness};
    let name = &entry.argv[0];
    let sandbox =
        Sandbox::new(&workdir.writable()).map_err(|e| Harness(format!("{name}: Landlock: {e}")))?;
    let base = Spec {
        argv: &[],
        workdir,
        timeout,
        sandbox: Some(&sandbox),
        strace: false,
    };
    let fail = |e: io::Error| {
        if e.kind() == io::ErrorKind::NotFound {
            Finding(format!("{name}: not installed"))
        } else {
            Harness(format!("{name}: {e}"))
        }
    };

    let version_argv = os(&entry.version_argv);
    let v = exec::run(
        &Spec {
            argv: &version_argv,
            ..base
        },
        Stdout::Capture,
    )
    .map_err(fail)?;
    let found = first_line(&v.stdout_head)
        .or_else(|| first_line(&v.stderr))
        .unwrap_or_default();
    if found != entry.version {
        return Err(Finding(format!(
            "{name}: version drift: clis.toml has {:?}, `{}` now prints {found:?}",
            entry.version,
            entry.version_argv.join(" ")
        )));
    }

    let argv = os(&entry.argv);
    let evidence = matrix::collect(
        &Spec {
            argv: &argv,
            ..base
        },
        &Failure::default_matrix(),
    )
    .map_err(fail)?;
    if evidence.baseline.termination == exec::Termination::TimedOut {
        return Err(Harness(format!(
            "{name}: did not finish within {} s with nothing failing",
            timeout.as_secs()
        )));
    }
    let mut report = matrix::judge(&evidence, oracle::judge);
    // The work directory's name changes every run; a program that prints a
    // path under its HOME or TMPDIR would otherwise change the page.
    let root = workdir.root().to_string_lossy().into_owned();
    let unroot = |text: &str| text.replace(&root, "$WORK");
    for row in &mut report.rows {
        row.note = unroot(&row.note);
    }

    let mut repros = Vec::new();
    for row in report.rows.iter().filter(|r| r.verdict == Verdict::Lie) {
        let line = reproducer(row.failure, &entry.argv);
        // The reader pastes `line` into a terminal, where stdout and stderr
        // interleave; `exec 2>&1` gives the captured run the same order.
        let sh: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            format!("exec 2>&1\n{line}").into(),
        ];
        let o = exec::run(&Spec { argv: &sh, ..base }, Stdout::Capture)
            .map_err(|e| Harness(format!("{name}: reproducer: {e}")))?;
        let output = unpid(&unroot(&String::from_utf8_lossy(&o.stdout_head)));
        if let Some(why) = does_not_reproduce(row.failure, &output, report.expected) {
            return Err(Finding(format!(
                "{name}: the {} reproducer {why}:\n  {line}\n{}",
                row.failure.name(),
                shorten(&output)
            )));
        }
        repros.push(Repro {
            failure: row.failure,
            line,
            output: shorten(&output),
        });
    }
    Ok(Surveyed { report, repros })
}

fn first_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
}

/// Long one-liner output as shown on the page: the first 6 lines and the
/// last 2, with a count of what was left out. Checks run on the full text.
fn shorten(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= 10 {
        return lines.join("\n");
    }
    format!(
        "{}\n… ({} lines not shown)\n{}",
        lines[..6].join("\n"),
        lines.len() - 8,
        lines[lines.len() - 2..].join("\n")
    )
}

/// strace's `[pid 12345] ` line prefix with the number removed, and the
/// padding strace aligns after it collapsed: pids change on every run.
/// With `-Z`, strace sometimes leaves `[pid 12345] ???(` for a thread cut
/// off by the exit, and the next output joins that line; only the next
/// output is kept.
fn unpid(text: &str) -> String {
    let line = |l: &str| {
        let Some((n, rest)) = l.strip_prefix("[pid ").and_then(|r| r.split_once(']')) else {
            return l.to_string();
        };
        if !n.trim().chars().all(|c| c.is_ascii_digit()) {
            return l.to_string();
        }
        if let Some(after) = rest.strip_prefix(" ???(") {
            return after.to_string();
        }
        match rest.split_once(" = ") {
            Some((call, result)) => format!("[pid N]{} = {result}", call.trim_end()),
            None => format!("[pid N]{rest}"),
        }
    };
    text.lines().map(line).collect::<Vec<_>>().join("\n")
}

/// Why a one-liner's output fails to show the lie, if it does. It must
/// print `exit 0`; for closed stdout also a write that got `EBADF`; for an
/// injection, strace's line for the failed call, and for a failed write a
/// byte count (the last line) below `expected`, the failure-free count.
pub fn does_not_reproduce(f: Failure, output: &str, expected: u64) -> Option<&'static str> {
    if !output.lines().any(|l| l.trim() == "exit 0") {
        return Some("did not print `exit 0`");
    }
    if f == Failure::ClosedStdout && !output.contains("= -1 EBADF") {
        return Some("did not show a write failing with EBADF");
    }
    let i = f.injection()?;
    if !output
        .lines()
        .any(|l| l.trim_end().ends_with(" (INJECTED)"))
    {
        return Some("did not show the injected failure");
    }
    if i.call == Call::Write {
        let count = output
            .lines()
            .last()
            .and_then(|l| l.trim().parse::<u64>().ok());
        if !count.is_some_and(|n| n < expected) {
            return Some("did not show fewer bytes reaching the reader");
        }
    }
    None
}

/// Quote one word for a POSIX shell; plain words stay bare.
pub fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// A one-line shell command that puts `argv` in cell `f` and prints its exit
/// status as `exit <n>`. Pipe cells sleep so the reader (`true`) is gone
/// before the first write; `env --default-signal`/`--ignore-signal` (GNU
/// coreutils ≥ 8.31) set SIGPIPE whatever the pasting shell inherited.
pub fn reproducer(f: Failure, argv: &[String]) -> String {
    let cmd: Vec<String> = argv.iter().map(|w| shell_quote(w)).collect();
    let cmd = cmd.join(" ");
    match f {
        Failure::DevFull => format!("{cmd} >/dev/full; echo \"exit $?\""),
        Failure::ClosedStdout => {
            format!("strace -f -qq --trace-fds=1 -e trace=write,writev {cmd} >&-; echo \"exit $?\"")
        }
        Failure::EpipeSigpipeDefault => {
            format!("{{ sleep 1; env --default-signal=PIPE {cmd}; echo \"exit $?\" >&2; }} | true")
        }
        Failure::EpipeSigpipeIgnored => {
            format!("{{ sleep 1; env --ignore-signal=PIPE {cmd}; echo \"exit $?\" >&2; }} | true")
        }
        Failure::Inject(i) => {
            // `-P` names stdout's pipe as exitlie does; the inner shell's $$
            // is the process whose fd 1 is that pipe. `-Z` prints only the
            // failed calls, the injected one among them, on stderr.
            let call = i.call.name();
            let inner = format!(
                "strace -f -qq -Z -s 0 -e signal=none -P \"$(readlink /proc/$$/fd/1)\" -e trace={call} \
                 -e inject={call}:error={}:when={} {cmd}; echo \"exit $?\" >&2",
                i.errno.symbol(),
                i.n
            );
            format!("sh -c {} | wc -c", shell_quote(&inner))
        }
    }
}

/// Short column headers for the verdict table, in default-matrix order.
fn header(f: Failure) -> String {
    match f {
        Failure::DevFull => "full".into(),
        Failure::ClosedStdout => "closed".into(),
        Failure::EpipeSigpipeDefault => "pipe".into(),
        Failure::EpipeSigpipeIgnored => "pipe (ign)".into(),
        Failure::Inject(i) => format!("{} {} #{}", i.call.name(), i.errno.symbol(), i.n),
    }
}

/// How a LIE in an injection cell is labelled on the page. The injected
/// errnos are ones Linux never returns on a pipe (`pipe_write` fails with
/// EPIPE or EAGAIN; `fsync` of a pipe is EINVAL and its `close` does not
/// fail), and stdout is a pipe there, so such a LIE shows how the program
/// handles the error, not something a real pipeline can make it do.
pub const INJECTED_LIE: &str = "LIE (injected errno only)";

/// The label a row gets on the page: its verdict, except [`INJECTED_LIE`].
pub fn label(r: &Row) -> &'static str {
    if r.verdict == Verdict::Lie && r.failure.injection().is_some() {
        INJECTED_LIE
    } else {
        r.verdict.name()
    }
}

fn cell(r: &Row) -> String {
    if r.verdict.is_failure() || r.verdict == Verdict::Noise {
        format!("**{}**", label(r))
    } else {
        label(r).to_string()
    }
}

/// `argv` as a reader would type it.
fn command(argv: &[String]) -> String {
    argv.iter()
        .map(|w| shell_quote(w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Inline code that survives a `|` inside a table cell.
fn code(s: &str) -> String {
    format!("`{}`", s.replace('|', "\\|"))
}

/// The page. Everything on it is regenerated; nothing depends on time, the
/// work directory's path or the order the jobs finished in.
pub fn render(list: &List, results: &[Surveyed]) -> String {
    let cells = Failure::default_matrix();
    let mut out = String::new();
    let n = results.len();
    writeln!(
        out,
        "# exitlie survey: {n} installed command-line programs\n"
    )
    .unwrap();
    out.push_str(
        "Each program below was run once normally and once per cell of the default \
         matrix, and the oracle judged whether its exit status and stderr told the \
         truth about the lost output. Generated by `exitlie survey` from \
         `survey/clis.toml`; `exitlie survey --check` reruns everything and fails if \
         any line of this page would change, including a version. Behaviour is \
         version-specific: the version column is the build that was run.\n\n",
    );
    out.push_str(
        "Cells: **full** stdout is `/dev/full` (ENOSPC) · **closed** fd 1 closed (EBADF) · \
         **pipe** reader gone, SIGPIPE default · **pipe (ign)** reader gone, SIGPIPE \
         ignored (EPIPE) · **write/fsync/close ERRNO #n** the n-th such call on the \
         stdout pipe fails, through `strace --inject`, counted per process, while \
         exitlie drains the pipe. Linux never returns these errnos on a pipe, so a \
         LIE in one of these four cells is labelled **LIE (injected errno only)** and \
         counted apart: it shows the program ignoring the error, but only a file (a \
         full or failing disk, NFS) could return it, and a program may treat a pipe \
         differently from a file.\n\n\
         Verdicts: **LIE** output lost, exit 0 · **CRASH** panic, traceback or a \
         signal other than SIGPIPE · **NOISE** the error reported twice · **QUIET** \
         non-zero exit, empty stderr · **DISCARD** exit 0 with fd 1 closed and no \
         write to it failed · **UNTESTED** the cell could not test this command (the \
         baseline wrote nothing or failed, or the program never made the n-th call, \
         such as an `fsync` of stdout) · **CORRECT** non-zero exit \
         with a diagnostic, or death by SIGPIPE on a pipe. The rules are in DESIGN.md §3.\n\n",
    );

    // Totals first: they are what a reader wants on the first screen.
    let labels = Verdict::ALL.into_iter().flat_map(|v| match v {
        Verdict::Lie => vec![v.name(), INJECTED_LIE],
        _ => vec![v.name()],
    });
    out.push_str("| verdict | cells | programs with at least one |\n|---|---:|---:|\n");
    for l in labels {
        let rows = results
            .iter()
            .flat_map(|s| &s.report.rows)
            .filter(|r| label(r) == l)
            .count();
        let programs = results
            .iter()
            .filter(|s| s.report.rows.iter().any(|r| label(r) == l))
            .count();
        if rows > 0 {
            writeln!(out, "| {l} | {rows} | {programs} |").unwrap();
        }
    }
    out.push('\n');

    out.push_str("## Verdicts\n\n| program | version | command |");
    for &f in &cells {
        write!(out, " {} |", header(f)).unwrap();
    }
    out.push_str("\n|---|---|---|");
    for _ in &cells {
        out.push_str("---|");
    }
    out.push('\n');
    for (entry, s) in list.cli.iter().zip(results) {
        write!(
            out,
            "| {} | {} | {} |",
            entry.argv[0],
            code(&entry.version),
            code(&command(&entry.argv))
        )
        .unwrap();
        for &f in &cells {
            let v = s
                .report
                .rows
                .iter()
                .find(|r| r.failure == f)
                .map(cell)
                .unwrap_or("-".into());
            write!(out, " {v} |").unwrap();
        }
        out.push('\n');
    }

    out.push_str("\n## Every LIE, with a one-liner that shows it without exitlie\n\n");
    out.push_str(
        "Evidence is exitlie's: the label, the deciding oracle rule, how the program ended, bytes \
         delivered out of the baseline's, and the first stderr line. The one-liner's \
         output below it is what it printed when the survey ran it (same sandbox, \
         `LC_ALL=C`, stdout and stderr interleaved as in a terminal). `$WORK` stands \
         for the run's temporary directory, which holds the program's HOME and TMPDIR. \
         strace's `[pid 12345]` prefixes read `[pid N]`, and the `???(` it sometimes \
         leaves for a thread cut off at exit is removed: both change from run to run.\n",
    );
    let mut any = false;
    for (entry, s) in list.cli.iter().zip(results) {
        for repro in &s.repros {
            any = true;
            let row = s
                .report
                .rows
                .iter()
                .find(|r| r.failure == repro.failure)
                .expect("a reproducer belongs to a row");
            writeln!(
                out,
                "\n### {} under {}\n",
                code(&command(&entry.argv)),
                repro.failure.name()
            )
            .unwrap();
            writeln!(
                out,
                "{}, rule {}, {}, {}, stderr: {}\n",
                label(row),
                row.rule.unwrap_or("-"),
                matrix::termination(row.termination.expect("a judged row ran")),
                match row.delivered {
                    Some(d) => format!("delivered {d} of {} bytes", s.report.expected),
                    None => format!(
                        "{} bytes expected, none can be delivered",
                        s.report.expected
                    ),
                },
                if row.note.is_empty() {
                    "(empty)".to_string()
                } else {
                    code(&row.note)
                }
            )
            .unwrap();
            writeln!(
                out,
                "```sh\n{}\n```\n```\n{}\n```",
                repro.line, repro.output
            )
            .unwrap();
        }
    }
    if !any {
        out.push_str("\nNone.\n");
    }

    let others: Vec<String> = list
        .cli
        .iter()
        .zip(results)
        .flat_map(|(entry, s)| {
            s.report
                .rows
                .iter()
                .filter(|r| {
                    r.verdict != Verdict::Lie
                        && (r.verdict.is_failure() || r.verdict == Verdict::Noise)
                })
                .map(move |r| {
                    format!(
                        "| {} | {} | {} | {} | {} | {} |",
                        code(&command(&entry.argv)),
                        r.failure.name(),
                        r.verdict.name(),
                        r.rule.unwrap_or("-"),
                        r.termination.map(matrix::termination).unwrap_or("-".into()),
                        code(&r.note)
                    )
                })
        })
        .collect();
    out.push_str("\n## CRASH, HANG and NOISE rows\n\n");
    if others.is_empty() {
        out.push_str("None.\n");
    } else {
        out.push_str(
            "| command | cell | verdict | rule | result | stderr |\n|---|---|---|---|---|---|\n",
        );
        for line in others {
            writeln!(out, "{line}").unwrap();
        }
    }

    let notes: Vec<(&Entry, &String)> = list
        .cli
        .iter()
        .filter_map(|e| e.note.as_ref().map(|n| (e, n)))
        .collect();
    if !notes.is_empty() {
        out.push_str("\n## Notes\n\n");
        for (entry, note) in notes {
            writeln!(out, "- {}: {}", code(&command(&entry.argv)), note.trim()).unwrap();
        }
    }
    out
}

/// Lines of `new` that differ from `old`, as `-`/`+` pairs in page order,
/// at most `max` of them: enough to see which verdict or version moved.
pub fn diff(old: &str, new: &str, max: usize) -> Vec<String> {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let mut out = Vec::new();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        if x != y {
            if let Some(x) = x {
                out.push(format!("-{x}"));
            }
            if let Some(y) = y {
                out.push(format!("+{y}"));
            }
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::{Call, Errno, Injection};

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("--version"), "--version");
        assert_eq!(shell_quote("/usr/bin/true"), "/usr/bin/true");
        assert_eq!(shell_quote("[range(5)]"), "'[range(5)]'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn reproducers() {
        let argv = ["jq".to_string(), "-n".into(), "1 | 2".into()];
        assert_eq!(
            reproducer(Failure::DevFull, &argv),
            "jq -n '1 | 2' >/dev/full; echo \"exit $?\""
        );
        let f = Failure::Inject(Injection {
            call: Call::Close,
            errno: Errno::Eio,
            n: 1,
        });
        assert_eq!(
            reproducer(f, &argv),
            r#"sh -c 'strace -f -qq -Z -s 0 -e signal=none -P "$(readlink /proc/$$/fd/1)" -e trace=close -e inject=close:error=EIO:when=1 jq -n '\''1 | 2'\''; echo "exit $?" >&2' | wc -c"#
        );
    }

    #[test]
    fn pids_are_removed_with_their_padding() {
        assert_eq!(
            unpid("[pid 123] write(1, \"\"..., 7)      = -1 EIO\n[pid 9] x\nplain"),
            "[pid N] write(1, \"\"..., 7) = -1 EIO\n[pid N] x\nplain"
        );
        assert_eq!(unpid("[pid 12] ???(exit 0\n0"), "exit 0\n0");
    }

    #[test]
    fn a_reproducer_must_show_the_lie() {
        use crate::failure::{Errno, Injection};
        assert_eq!(does_not_reproduce(Failure::DevFull, "exit 0", 5), None);
        assert!(does_not_reproduce(Failure::DevFull, "exit 1", 5).is_some());
        assert!(does_not_reproduce(Failure::DevFull, "exit 00", 5).is_some());
        assert!(does_not_reproduce(Failure::ClosedStdout, "exit 0", 5).is_some());
        assert_eq!(
            does_not_reproduce(
                Failure::ClosedStdout,
                "write(1, \"x\\n\", 2) = -1 EBADF (Bad file descriptor)\nexit 0",
                5
            ),
            None
        );
        let inject = |call| {
            Failure::Inject(Injection {
                call,
                errno: Errno::Eio,
                n: 1,
            })
        };
        let failed = "write(1, \"\"..., 5) = -1 EIO (Input/output error) (INJECTED)";
        let close = "close(1) = -1 EIO (Input/output error) (INJECTED)";
        // exit 0 alone proves nothing: the injection may never have happened
        assert!(does_not_reproduce(inject(Call::Close), "exit 0\n2", 5).is_some());
        assert_eq!(
            does_not_reproduce(inject(Call::Close), &format!("{close}\nexit 0\n5"), 5),
            None
        );
        // a failed write the program recovered from lost nothing
        assert!(
            does_not_reproduce(inject(Call::Write), &format!("{failed}\nexit 0\n5"), 5).is_some()
        );
        assert_eq!(
            does_not_reproduce(inject(Call::Write), &format!("{failed}\nexit 0\n0"), 5),
            None
        );
    }

    #[test]
    fn diff_shows_the_moved_line() {
        assert_eq!(diff("a\nb\nc\n", "a\nB\nc\nd\n", 10), ["-b", "+B", "+d"]);
        assert!(diff("same\n", "same\n", 10).is_empty());
    }
}
