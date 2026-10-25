//! Running one program once, with stdout either captured or made to fail.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::hash::Hasher;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::failure::{Failure, Injection};
use crate::sandbox::{self, Sandbox};

/// Bytes of stderr (and of a drained stdout) kept for evidence; the full
/// length is still counted.
pub const KEEP: usize = 16 * 1024;

/// What the child's fd 1 is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stdout {
    /// A pipe the harness drains and counts: the baseline run.
    Capture,
    /// One of the output failures.
    Fail(Failure),
}

/// How the child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    Exited(i32),
    Signaled {
        signal: i32,
        core_dumped: bool,
    },
    /// Killed by the harness at the deadline, or still holding stdout or
    /// stderr open through a process that left its group.
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub termination: Termination,
    /// The first [`KEEP`] bytes of stderr.
    pub stderr: Vec<u8>,
    pub stderr_len: u64,
    /// Bytes read from stdout; `Some` when stdout is a pipe the harness
    /// drains (the baseline and injection cells).
    pub stdout_len: Option<u64>,
    /// The first [`KEEP`] bytes of a drained stdout (empty otherwise).
    pub stdout_head: Vec<u8>,
    /// A hash of the whole drained stdout, to tell different bytes from the
    /// same number of bytes.
    pub stdout_hash: Option<u64>,
    /// In an injection cell, how many calls strace reports it failed.
    pub injected: Option<u32>,
    /// In a traced closed-stdout cell, how many writes to fd 1 returned EBADF.
    pub ebadf_writes: Option<u32>,
    pub elapsed: Duration,
}

/// A private directory the program runs in and may write beneath. Removed on drop.
#[derive(Debug)]
pub struct WorkDir {
    root: PathBuf,
}

impl WorkDir {
    pub fn new() -> io::Result<WorkDir> {
        WorkDir::for_pid(std::process::id())
    }
    /// A work directory named for `pid`. Both numbers in the name are
    /// zero-padded, so its length is the same on every run: a program that
    /// prints a path under its HOME (`gpg --version` does) prints the same
    /// number of bytes whatever the pid.
    pub fn for_pid(pid: u32) -> io::Result<WorkDir> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("exitlie-{pid:010}-{nanos:020}"));
        std::fs::create_dir(&root)?;
        let wd = WorkDir { root };
        std::fs::create_dir(wd.writable())?;
        std::fs::create_dir(wd.home())?;
        std::fs::create_dir(wd.tmp())?;
        std::fs::create_dir(wd.cwd())?;
        Ok(wd)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// The directory the sandbox lets the program write beneath: its HOME,
    /// TMPDIR, working directory, and the strace logs (strace runs inside
    /// the sandbox too).
    pub fn writable(&self) -> PathBuf {
        self.root.join("box")
    }
    pub fn home(&self) -> PathBuf {
        self.writable().join("home")
    }
    pub fn tmp(&self) -> PathBuf {
        self.writable().join("tmp")
    }
    pub fn cwd(&self) -> PathBuf {
        self.writable().join("cwd")
    }
    /// A fresh path for one strace log, outside the program's HOME, TMPDIR
    /// and working directory. A program that goes looking for it can still
    /// write to it: exitlie tests careless programs, not malicious ones.
    fn trace_log(&self) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        self.writable().join(format!(
            "strace-{}.log",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Everything about a run that does not change between cells.
#[derive(Debug)]
pub struct Spec<'a> {
    pub argv: &'a [OsString],
    pub workdir: &'a WorkDir,
    pub timeout: Duration,
    pub sandbox: Option<&'a Sandbox>,
    /// strace works here: closed-stdout runs are traced to see whether the
    /// program's writes to fd 1 failed (EBADF) or went to a reopened sink.
    pub strace: bool,
}

impl Spec<'_> {
    /// The child's whole environment. Starting from empty keeps tokens and
    /// colour/pager settings out, and `LC_ALL=C` keeps diagnostics in English
    /// so the oracle can match errno text.
    pub fn env(&self) -> Vec<(OsString, OsString)> {
        let mut env: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), self.workdir.home().into()),
            ("TMPDIR".into(), self.workdir.tmp().into()),
            ("LC_ALL".into(), "C".into()),
            ("LANG".into(), "C".into()),
            ("TERM".into(), "dumb".into()),
            ("NO_COLOR".into(), "1".into()),
        ];
        for key in ["PATH", "USER", "LOGNAME"] {
            if let Some(v) = std::env::var_os(key) {
                env.push((key.into(), v));
            }
        }
        env
    }
}

/// Held from creating a cell's pipes until its child has exec'd. A fork
/// from another thread in between would give that child a copy of the read
/// end of the EPIPE pipe until its own exec, and the pipe would briefly have
/// a reader. Every child exitlie starts is started by [`run`], under it.
/// `Command::spawn` returns once the child has exec'd (or failed to), so no
/// fork is in flight when the lock is released.
static SPAWN: Mutex<()> = Mutex::new(());

/// Run the program once. Errors are harness errors (spawn failed, pipe
/// failed); everything the program itself does is in the [`Outcome`].
pub fn run(spec: &Spec, stdout: Stdout) -> io::Result<Outcome> {
    let (program, args) = spec
        .argv
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty command"))?;
    let held = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    // Injection cells get a pipe made here rather than by `Stdio::piped`, so
    // its inode is known before spawn: strace fails calls on that pipe only.
    let inject_pipe = match stdout {
        Stdout::Fail(Failure::Inject(_)) => {
            let (reader, writer) = io::pipe()?;
            // SAFETY: zeroed stat is a valid out-parameter for fstat.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: valid fd and pointer.
            if unsafe { libc::fstat(writer.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Some((reader, writer, st.st_ino))
        }
        _ => None,
    };
    let trace = match (stdout, &inject_pipe) {
        (Stdout::Fail(Failure::Inject(i)), Some((_, _, inode))) => Some(Trace::Inject(i, *inode)),
        (Stdout::Fail(Failure::ClosedStdout), _) if spec.strace => Some(Trace::Observe),
        _ => None,
    };
    let trace_log = trace.map(|_| spec.workdir.trace_log());
    let mut cmd = match (trace, &trace_log) {
        (Some(t), Some(log)) => {
            let mut c = Command::new("strace");
            c.args(strace_args(t, log)).arg("--").arg(program);
            c
        }
        _ => Command::new(program),
    };
    cmd.args(args)
        .current_dir(spec.workdir.cwd())
        .env_clear()
        .envs(spec.env())
        .stdin(Stdio::null())
        .stderr(Stdio::piped());

    let mut close_stdout = false;
    let mut ignore_sigpipe = false;
    let mut inject_reader = None;
    match stdout {
        Stdout::Capture => {
            cmd.stdout(Stdio::piped());
        }
        Stdout::Fail(Failure::Inject(_)) => {
            let (reader, writer, _) = inject_pipe.expect("made above for injection cells");
            cmd.stdout(writer);
            inject_reader = Some(reader);
        }
        Stdout::Fail(Failure::DevFull) => {
            cmd.stdout(OpenOptions::new().write(true).open("/dev/full")?);
        }
        Stdout::Fail(Failure::ClosedStdout) => {
            // std dup2()s a valid fd onto 1 first; the pre_exec hook closes it.
            cmd.stdout(Stdio::null());
            close_stdout = true;
        }
        Stdout::Fail(f @ (Failure::EpipeSigpipeDefault | Failure::EpipeSigpipeIgnored)) => {
            // Drop the read end before the child exists: the pipe has no
            // reader from the first write on. Both ends are close-on-exec, so
            // the child cannot hold the read end open, and [`SPAWN`] keeps
            // children of other threads from forking with a copy of it.
            let (reader, writer) = io::pipe()?;
            drop(reader);
            cmd.stdout(writer);
            ignore_sigpipe = f.sigpipe_ignored();
        }
    }

    let ruleset_fd = spec.sandbox.map(Sandbox::ruleset_fd);
    // SAFETY: the hook only makes async-signal-safe calls (setpgid, signal,
    // close, prctl, landlock_restrict_self) and does not allocate.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let action = if ignore_sigpipe {
                libc::SIG_IGN
            } else {
                libc::SIG_DFL
            };
            if libc::signal(libc::SIGPIPE, action) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            if close_stdout && libc::close(1) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = ruleset_fd {
                sandbox::restrict_self(fd)?;
            }
            Ok(())
        });
    }

    let started = Instant::now();
    if !timeout_fits(spec.timeout) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout out of range",
        ));
    }
    let deadline = started + spec.timeout;
    let mut child = cmd.spawn().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot run `{}`: {e}", program.to_string_lossy()),
        )
    })?;
    drop(cmd); // release the parent's copy of any stdout fd
    drop(held);
    let pid = child.id() as libc::pid_t;

    let stdout_reader = match (child.stdout.take(), inject_reader) {
        (Some(out), _) => Some(thread::spawn(move || drain(out, deadline))),
        (None, Some(out)) => Some(thread::spawn(move || drain(out, deadline))),
        (None, None) => None,
    };
    let err = child.stderr.take().expect("stderr is piped");
    let stderr_reader = thread::spawn(move || drain(err, deadline));

    let timed_out = wait_exited(pid, deadline)?;
    // The readers finish before anything is killed: a process the program
    // started that still holds stdout or stderr keeps the run unfinished (as
    // it would keep a pipeline's reader waiting) until the deadline, whether
    // or not it has left the group. Killing first would make the verdict
    // depend on whether it called setsid before the kill landed.
    let out = stdout_reader.map(|h| h.join().expect("stdout reader panicked"));
    let err = stderr_reader.join().expect("stderr reader panicked");
    let held_open = err.held_open || out.as_ref().is_some_and(|o| o.held_open);
    // The child is exited but not reaped, so its pid still names the process
    // group: kill whatever it left behind without any risk of the id having
    // been reused. A process that left the group (setsid) survives this.
    // SAFETY: plain syscall.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let status = child.wait()?;
    let elapsed = started.elapsed();

    let termination = if timed_out || held_open {
        Termination::TimedOut
    } else if let Some(code) = status.code() {
        Termination::Exited(code)
    } else {
        Termination::Signaled {
            signal: status.signal().unwrap_or(0),
            core_dumped: status.core_dumped(),
        }
    };
    let log = trace_log.map(|log| {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&log);
        text
    });
    // `-s 0` keeps the program's bytes out of the log, and each call is
    // judged by how its own line ends, so output cannot pose as a result.
    let count = |suffix: &str| {
        log.as_ref()
            .map(|t| t.lines().filter(|l| l.trim_end().ends_with(suffix)).count() as u32)
    };
    let (injected, ebadf_writes) = match trace {
        Some(Trace::Inject(..)) => (count(" (INJECTED)"), None),
        Some(Trace::Observe) => (None, count(" = -1 EBADF (Bad file descriptor)")),
        None => (None, None),
    };
    Ok(Outcome {
        termination,
        stderr: err.head,
        stderr_len: err.len,
        stdout_len: out.as_ref().map(|o| o.len),
        stdout_hash: out.as_ref().map(|o| o.hash),
        stdout_head: out.map(|o| o.head).unwrap_or_default(),
        injected,
        ebadf_writes,
        elapsed,
    })
}

/// What was read from one pipe.
struct Drained {
    /// The first [`KEEP`] bytes.
    head: Vec<u8>,
    len: u64,
    hash: u64,
    /// The deadline passed with a writer still holding the pipe open.
    held_open: bool,
}

/// Whether a deadline `timeout` from now, and the reading grace after it,
/// can be represented as an `Instant`.
pub fn timeout_fits(timeout: Duration) -> bool {
    timeout
        .checked_add(GRACE)
        .and_then(|t| Instant::now().checked_add(t))
        .is_some()
}

/// How long past the deadline a reader keeps reading what is already buffered.
const GRACE: Duration = Duration::from_secs(1);

/// Read a pipe to EOF or until the deadline, whichever comes first. Past
/// the deadline, whatever is already buffered is still read.
fn drain(mut pipe: impl Read + AsRawFd, deadline: Instant) -> Drained {
    let mut d = Drained {
        head: Vec::new(),
        len: 0,
        hash: 0,
        held_open: false,
    };
    let mut hasher = std::hash::DefaultHasher::new();
    let mut buf = [0u8; 64 * 1024];
    let give_up = deadline + GRACE;
    loop {
        let now = Instant::now();
        if now >= give_up {
            d.held_open = true;
            break;
        }
        let ms = deadline.saturating_duration_since(now).as_millis();
        let mut pfd = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, ms.min(1000) as libc::c_int) };
        if r == 0 {
            if now >= deadline {
                d.held_open = true;
                break;
            }
            continue;
        }
        if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                let room = KEEP.saturating_sub(d.head.len());
                d.head.extend_from_slice(&buf[..k.min(room)]);
                hasher.write(&buf[..k]);
                d.len += k as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    d.hash = hasher.finish();
    d
}

/// What strace is there for in a traced run.
#[derive(Debug, Clone, Copy)]
enum Trace {
    /// Fail one call on the stdout pipe, named by its inode.
    Inject(Injection, u64),
    /// Only record what writes to fd 1 returned.
    Observe,
}

/// strace arguments for a traced run. `-f` follows children, each with its
/// own count; `-qq` keeps strace's attach and exit notices off stderr;
/// `-s 0` keeps written bytes out of the log; `--seccomp-bpf` stops the
/// program only at the traced calls, so tracing slows it far less.
///
/// Injection names the stdout pipe with `-P pipe:[<inode>]`, which selects
/// calls by the file their descriptor refers to, not by its number: a dup of
/// stdout is included, and a child whose own fd 1 is some other pipe (a
/// helper whose output the program reads) is not. Observing closed stdout
/// has no file to name, so it uses `--trace-fds=1`.
fn strace_args(t: Trace, log: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "-f".into(),
        "-qq".into(),
        "-s".into(),
        "0".into(),
        "--seccomp-bpf".into(),
        "-o".into(),
        log.into(),
    ];
    let Trace::Inject(i, inode) = t else {
        args.extend::<[OsString; 3]>([
            "--trace-fds=1".into(),
            "-e".into(),
            "trace=write,writev".into(),
        ]);
        return args;
    };
    let call = i.call.name();
    args.extend::<[OsString; 6]>([
        "-P".into(),
        format!("pipe:[{inode}]").into(),
        "-e".into(),
        format!("trace={call}").into(),
        "-e".into(),
        format!("inject={call}:error={}:when={}", i.errno.symbol(), i.n).into(),
    ]);
    args
}

/// Wait until `pid` has exited, without reaping it. At the deadline, kill
/// its process group and wait for that. Returns whether the deadline hit.
fn wait_exited(pid: libc::pid_t, deadline: Instant) -> io::Result<bool> {
    loop {
        // SAFETY: zeroed siginfo_t is a valid out-parameter for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer; WNOWAIT leaves the child reapable.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // SAFETY: si_pid is set (non-zero) only when the child changed state.
        if unsafe { info.si_pid() } != 0 {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            // SAFETY: plain syscall.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: as above, blocking this time.
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                );
            }
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(2));
    }
}
