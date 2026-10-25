use std::ffi::OsString;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use exitlie::exec::{self, Spec, Termination, WorkDir};
use exitlie::failure::Failure;
use exitlie::sandbox::Sandbox;
use exitlie::{matrix, oracle, survey};

const USAGE: &str = "\
usage: exitlie run [--failure <name>]... [--json] [--timeout <secs>] [--unsandboxed] -- <cmd> [<args>...]
       exitlie survey [--check] [--list <clis.toml>] [--out <results.md>] [--jobs <n>]

failures: dev-full, closed-stdout, epipe-sigpipe-default, epipe-sigpipe-ignored,
          inject-<write|fsync|close>-<enospc|eio>-<n>
          (default: the four above plus inject-write-enospc-1, inject-write-eio-2,
          inject-fsync-eio-1, inject-close-eio-1)

run exits 0 when no cell is LIE, CRASH or HANG, 1 when one is, 2 on a usage
or harness error (including a program that does not finish in time with
nothing failing).

survey runs every command in the list (default survey/clis.toml) through the
default matrix and writes the page (default survey/results.md). With --check
it writes nothing and exits 1 if the page it would write differs from the one
on disk, or if any command is missing, has drifted from its recorded version,
or has a LIE its one-liner does not reproduce; 2 on a usage or harness error.";

enum Error {
    /// Bad command line: print the usage.
    Usage(String),
    /// The harness itself failed.
    Harness(String),
}

impl From<String> for Error {
    fn from(msg: String) -> Error {
        Error::Harness(msg)
    }
}

struct RunArgs {
    failures: Vec<Failure>,
    timeout: Duration,
    unsandboxed: bool,
    json: bool,
    argv: Vec<OsString>,
}

fn parse_run(mut args: impl Iterator<Item = OsString>) -> Result<RunArgs, String> {
    let mut failures = Vec::new();
    let mut timeout = Duration::from_secs(10);
    let mut unsandboxed = false;
    let mut json = false;
    loop {
        let Some(a) = args.next() else {
            return Err("missing `--` and command".into());
        };
        match a.to_str() {
            Some("--") => break,
            Some("--failure") => {
                let v = args.next().ok_or("--failure needs a value")?;
                let v = v.to_string_lossy();
                failures.push(Failure::from_name(&v).ok_or(format!("unknown failure `{v}`"))?);
            }
            Some("--timeout") => {
                let v = args.next().ok_or("--timeout needs a value")?;
                let secs: f64 = v
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "--timeout takes seconds")?;
                timeout = Duration::try_from_secs_f64(secs)
                    .ok()
                    .filter(|t| exec::timeout_fits(*t))
                    .ok_or("--timeout is out of range")?;
            }
            Some("--unsandboxed") => unsandboxed = true,
            Some("--json") => json = true,
            _ => return Err(format!("unexpected argument `{}`", a.to_string_lossy())),
        }
    }
    let argv: Vec<OsString> = args.collect();
    if argv.is_empty() {
        return Err("no command after `--`".into());
    }
    if failures.is_empty() {
        failures = Failure::default_matrix();
    }
    Ok(RunArgs {
        failures,
        timeout,
        unsandboxed,
        json,
        argv,
    })
}

fn cmd_run(a: RunArgs) -> Result<ExitCode, Error> {
    let workdir = WorkDir::new().map_err(|e| format!("work directory: {e}"))?;
    let sandbox = if a.unsandboxed {
        None
    } else {
        Some(Sandbox::new(&workdir.writable()).map_err(|e| {
            format!(
                "Landlock sandbox unavailable ({e}); rerun with --unsandboxed to accept the risk"
            )
        })?)
    };
    match &sandbox {
        Some(s) if !s.network_denied => {
            eprintln!(
                "exitlie: Landlock ABI {} cannot deny TCP; network stays open",
                s.abi
            )
        }
        None => eprintln!("exitlie: running unsandboxed"),
        _ => {}
    }
    let spec = Spec {
        argv: &a.argv,
        workdir: &workdir,
        timeout: a.timeout,
        sandbox: sandbox.as_ref(),
        strace: false,
    };
    let evidence = matrix::collect(&spec, &a.failures).map_err(|e| e.to_string())?;
    if evidence.baseline.termination == Termination::TimedOut {
        return Err(format!(
            "the program did not finish within {} s with nothing failing, or a process it started still held its output; no cell can be judged (raise --timeout)",
            a.timeout.as_secs_f64()
        )
        .into());
    }
    let report = matrix::judge(&evidence, oracle::judge);
    let text = if a.json {
        matrix::render_json(&report)
    } else {
        matrix::render_text(&report)
    };
    emit(&text)?;
    Ok(if report.has_failure() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

struct SurveyArgs {
    check: bool,
    list: PathBuf,
    out: PathBuf,
    jobs: usize,
}

fn parse_survey(mut args: impl Iterator<Item = OsString>) -> Result<SurveyArgs, String> {
    let mut a = SurveyArgs {
        check: false,
        list: "survey/clis.toml".into(),
        out: "survey/results.md".into(),
        jobs: std::thread::available_parallelism().map_or(2, |n| (n.get() / 2).clamp(1, 8)),
    };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check") => a.check = true,
            Some("--list") => a.list = args.next().ok_or("--list needs a path")?.into(),
            Some("--out") => a.out = args.next().ok_or("--out needs a path")?.into(),
            Some("--jobs") => {
                a.jobs = args
                    .next()
                    .and_then(|v| v.to_str()?.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or("--jobs takes a positive number")?;
            }
            _ => return Err(format!("unexpected argument `{}`", arg.to_string_lossy())),
        }
    }
    Ok(a)
}

fn cmd_survey(a: SurveyArgs) -> Result<ExitCode, Error> {
    let list = survey::load(&a.list)?;
    let results = survey::run(&list, a.jobs, Duration::from_secs(20));
    let mut surveyed = Vec::new();
    let mut problems = Vec::new();
    let mut harness = false;
    for r in results {
        match r {
            Ok(s) => surveyed.push(s),
            Err(e) => {
                harness |= matches!(e, survey::Problem::Harness(_));
                problems.push(e);
            }
        }
    }
    if !problems.is_empty() {
        for p in &problems {
            eprintln!("exitlie survey: {p}");
        }
        eprintln!(
            "exitlie survey: {} of {} commands could not be surveyed; {} not {}",
            problems.len(),
            list.cli.len(),
            a.out.display(),
            if a.check { "checked" } else { "written" }
        );
        return Ok(ExitCode::from(if harness { 2 } else { 1 }));
    }
    let page = survey::render(&list, &surveyed);
    if !a.check {
        std::fs::write(&a.out, &page).map_err(|e| format!("{}: {e}", a.out.display()))?;
        emit(&format!(
            "wrote {} ({} commands)\n",
            a.out.display(),
            list.cli.len()
        ))?;
        return Ok(ExitCode::SUCCESS);
    }
    let old = std::fs::read_to_string(&a.out).map_err(|e| format!("{}: {e}", a.out.display()))?;
    if old == page {
        emit(&format!(
            "{} is up to date ({} commands)\n",
            a.out.display(),
            list.cli.len()
        ))?;
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "exitlie survey: {} differs from a fresh run; rerun `exitlie survey` and review the change:",
        a.out.display()
    );
    for line in survey::diff(&old, &page, 40) {
        eprintln!("  {line}");
    }
    Ok(ExitCode::from(1))
}

/// Write the report and flush it, turning a failed write into an error
/// instead of the panic `println!` would give: exitlie holds itself to the
/// rule it checks.
fn emit(text: &str) -> Result<(), Error> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| Error::Harness(format!("write error: {e}")))
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next().as_ref().and_then(|s| s.to_str()) {
        Some("run") => parse_run(args).map_err(Error::Usage).and_then(cmd_run),
        Some("survey") => parse_survey(args)
            .map_err(Error::Usage)
            .and_then(cmd_survey),
        Some("-h" | "--help") => emit(&format!("{USAGE}\n")).map(|()| ExitCode::SUCCESS),
        _ => Err(Error::Usage("expected a subcommand".into())),
    };
    match result {
        Ok(code) => code,
        Err(Error::Usage(msg)) => {
            eprintln!("exitlie: {msg}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Error::Harness(msg)) => {
            eprintln!("exitlie: {msg}");
            ExitCode::from(2)
        }
    }
}
