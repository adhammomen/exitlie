//! A whole matrix for one command: the baseline, each cell, and the verdicts,
//! rendered as a text table or JSON.

use std::fmt::Write as _;
use std::io;

use crate::exec::{self, Outcome, Spec, Stdout, Termination};
use crate::failure::{Call, Errno, Failure, Injection};
use crate::oracle::{Baseline, Faulted, Judgement, Verdict};

/// One cell of the report, with the evidence behind its verdict.
#[derive(Debug, Clone)]
pub struct Row {
    pub failure: Failure,
    pub verdict: Verdict,
    /// The deciding oracle rule, or `None` for a skipped cell.
    pub rule: Option<&'static str>,
    pub termination: Option<Termination>,
    /// Bytes read from stdout; `None` where stdout was not a pipe exitlie
    /// read (the four stdout cells, skipped cells): nothing was measured.
    pub delivered: Option<u64>,
    pub injected: Option<u32>,
    pub ebadf_writes: Option<u32>,
    /// First non-blank stderr line, or the reason a cell was skipped.
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub baseline: Termination,
    pub expected: u64,
    /// Two failure-free runs printed the same bytes, so the bytes delivered
    /// in injection cells are compared, not only counted.
    pub deterministic: bool,
    pub baseline_stderr_len: u64,
    pub rows: Vec<Row>,
}

impl Report {
    pub fn has_failure(&self) -> bool {
        self.rows.iter().any(|r| r.verdict.is_failure())
    }
}

/// Why strace cannot be used here, or `None` when it can: it must be on PATH
/// and able to trace a child under the same sandbox. Without it injection
/// cells are skipped and closed-stdout runs untraced.
pub fn injection_unavailable(spec: &Spec) -> Option<String> {
    let argv = ["true".into()];
    let probe = Spec {
        argv: &argv,
        ..*spec
    };
    let cell = Stdout::Fail(Failure::Inject(Injection {
        call: Call::Write,
        errno: Errno::Eio,
        n: 1,
    }));
    match exec::run(&probe, cell) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some("strace not found on PATH".into()),
        Err(e) => Some(format!("strace failed to start: {e}")),
        Ok(o) if o.termination == Termination::Exited(0) && o.stderr_len == 0 => None,
        Ok(o) => Some(format!(
            "strace cannot trace here ({}): {}",
            termination(o.termination),
            first_line(&o)
        )),
    }
}

/// The oracle's signature; tests pass a deliberately wrong one to show the
/// corpus catches it.
pub type Oracle = fn(Failure, &Baseline, &Faulted) -> Judgement;

/// Everything observed for one command, before any verdict.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub baseline: Outcome,
    /// A second failure-free run, to learn whether the output is stable.
    pub baseline_again: Outcome,
    pub cells: Vec<(Failure, Result<Outcome, String>)>,
}

/// Run the baseline and every cell. A cell that cannot run here (no usable
/// strace for an injection cell) carries the reason instead of an outcome.
pub fn collect(spec: &Spec, cells: &[Failure]) -> io::Result<Evidence> {
    let baseline = exec::run(spec, Stdout::Capture)?;
    if baseline.termination == Termination::TimedOut {
        // Nothing can be judged against a run that did not finish.
        return Ok(Evidence {
            baseline_again: baseline.clone(),
            baseline,
            cells: Vec::new(),
        });
    }
    let baseline_again = exec::run(spec, Stdout::Capture)?;
    let wants_strace = cells
        .iter()
        .any(|&c| c.injection().is_some() || c == Failure::ClosedStdout);
    let no_strace = if wants_strace {
        injection_unavailable(spec)
    } else {
        None
    };
    let spec = &Spec {
        strace: wants_strace && no_strace.is_none(),
        ..*spec
    };
    let mut out = Vec::new();
    for &f in cells {
        if let (Some(_), Some(why)) = (f.injection(), &no_strace) {
            out.push((f, Err(why.clone())));
            continue;
        }
        let o = exec::run(spec, Stdout::Fail(f))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", f.name())))?;
        out.push((f, Ok(o)));
    }
    Ok(Evidence {
        baseline,
        baseline_again,
        cells: out,
    })
}

/// Give every cell its verdict.
pub fn judge(ev: &Evidence, oracle: Oracle) -> Report {
    let (a, b) = (&ev.baseline, &ev.baseline_again);
    let deterministic = a.stdout_len == b.stdout_len && a.stdout_hash == b.stdout_hash;
    let baseline = Baseline {
        termination: a.termination,
        expected: a.stdout_len.unwrap_or(0),
        content: a.stdout_hash.filter(|_| deterministic),
    };
    let rows = ev
        .cells
        .iter()
        .map(|(f, cell)| match cell {
            Err(why) => Row {
                failure: *f,
                verdict: Verdict::Skipped,
                rule: None,
                termination: None,
                delivered: None,
                injected: None,
                ebadf_writes: None,
                note: why.clone(),
            },
            Ok(o) => {
                let faulted = Faulted {
                    termination: o.termination,
                    stderr: &o.stderr,
                    delivered: o.stdout_len.unwrap_or(0),
                    content: o.stdout_hash,
                    injected: o.injected,
                    ebadf_writes: o.ebadf_writes,
                };
                let Judgement { verdict, rule } = oracle(*f, &baseline, &faulted);
                Row {
                    failure: *f,
                    verdict,
                    rule: Some(rule),
                    termination: Some(o.termination),
                    delivered: o.stdout_len,
                    injected: o.injected,
                    ebadf_writes: o.ebadf_writes,
                    note: first_line(o),
                }
            }
        })
        .collect();
    Report {
        baseline: ev.baseline.termination,
        expected: baseline.expected,
        deterministic,
        baseline_stderr_len: ev.baseline.stderr_len,
        rows,
    }
}

pub fn termination(t: Termination) -> String {
    match t {
        Termination::Exited(c) => format!("exit {c}"),
        Termination::Signaled {
            signal,
            core_dumped,
        } => {
            let core = if core_dumped { " (core)" } else { "" };
            format!("signal {signal}{core}")
        }
        Termination::TimedOut => "timed out".into(),
    }
}

fn first_line(o: &Outcome) -> String {
    let text = String::from_utf8_lossy(&o.stderr);
    text.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim_end()
        .to_string()
}

/// At most `max` characters, with control characters (a program's escape
/// sequences) shown as `\xNN` rather than sent to the terminal.
fn clip(s: &str, max: usize) -> String {
    let shown: String = s
        .chars()
        .map(|c| {
            if c.is_control() {
                format!("\\x{:02x}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect();
    if shown.chars().count() <= max {
        return shown;
    }
    let mut t: String = shown.chars().take(max - 1).collect();
    t.push('…');
    t
}

pub fn render_text(r: &Report) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "baseline: {}, {} stdout bytes, {} stderr bytes{}",
        termination(r.baseline),
        r.expected,
        r.baseline_stderr_len,
        if r.deterministic {
            ""
        } else {
            " (output differs between two runs: only byte counts are compared)"
        }
    )
    .unwrap();
    writeln!(
        out,
        "{:<22} {:<9} {:<5} {:<12} {:>9} {:>9}  stderr",
        "failure", "verdict", "rule", "result", "expected", "delivered"
    )
    .unwrap();
    for row in &r.rows {
        writeln!(
            out,
            "{:<22} {:<9} {:<5} {:<12} {:>9} {:>9}  {}",
            row.failure.name(),
            row.verdict.name(),
            row.rule.unwrap_or("-"),
            row.termination.map(termination).unwrap_or("-".into()),
            r.expected,
            row.delivered.map(|d| d.to_string()).unwrap_or("-".into()),
            clip(&row.note, 60)
        )
        .unwrap();
    }
    out
}

/// A JSON string literal (RFC 8259): quotes, backslash and control
/// characters escaped; everything else passes through as UTF-8.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_termination(t: Option<Termination>) -> String {
    match t {
        None => "null".into(),
        Some(Termination::Exited(c)) => format!("{{\"exit\":{c}}}"),
        Some(Termination::Signaled {
            signal,
            core_dumped,
        }) => format!("{{\"signal\":{signal},\"core_dumped\":{core_dumped}}}"),
        Some(Termination::TimedOut) => "{\"timed_out\":true}".into(),
    }
}

fn json_opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|v| v.to_string()).unwrap_or("null".into())
}

pub fn render_json(r: &Report) -> String {
    let rows: Vec<String> = r
        .rows
        .iter()
        .map(|row| {
            format!(
                "{{\"failure\":{},\"verdict\":{},\"rule\":{},\"termination\":{},\
                 \"expected\":{},\"delivered\":{},\"injected\":{},\"ebadf_writes\":{},\"note\":{}}}",
                json_str(&row.failure.name()),
                json_str(row.verdict.name()),
                row.rule.map(json_str).unwrap_or("null".into()),
                json_termination(row.termination),
                r.expected,
                json_opt(row.delivered),
                json_opt(row.injected),
                json_opt(row.ebadf_writes),
                json_str(&row.note)
            )
        })
        .collect();
    format!(
        "{{\"baseline\":{{\"termination\":{},\"stdout_bytes\":{},\"stderr_bytes\":{},\
         \"deterministic\":{}}},\"failed\":{},\"cells\":[{}]}}\n",
        json_termination(Some(r.baseline)),
        r.expected,
        r.baseline_stderr_len,
        r.deterministic,
        r.has_failure(),
        rows.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::{clip, json_str};

    #[test]
    fn clip_shows_control_characters() {
        assert_eq!(clip("\u{1b}[31mred\u{7}", 60), "\\x1b[31mred\\x07");
        assert_eq!(clip("abcdef", 4), "abc…");
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_str("a\"b\\c\nd\u{1}é"), r#""a\"b\\c\nd\u0001é""#);
    }
}
