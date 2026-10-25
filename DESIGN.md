# exitlie — design

exitlie answers one question about a command-line program: **when its output
is lost, does its exit status say so?** A program that exits 0 after its
output went nowhere tells every caller — a shell `&&`, a Makefile, a CI step, a
script that pipes it into a file on a full disk — that the work succeeded.

It runs the program once normally (the *baseline*) and then once per *cell* of
a failure matrix, and hands both runs to an *oracle* that gives each cell a
verdict and prints the evidence behind it.

## 1. The failure matrix

| Cell | How it is produced | A `write(2)` to fd 1 returns |
|---|---|---|
| `dev-full` | fd 1 is `/dev/full`, opened by the harness | `ENOSPC` |
| `closed-stdout` | fd 1 is closed in the child after `fork`, before `exec` | `EBADF` |
| `epipe-sigpipe-default` | fd 1 is the write end of a pipe whose read end the harness closed before spawning; SIGPIPE set to `SIG_DFL` in the child | the process is killed by SIGPIPE |
| `epipe-sigpipe-ignored` | the same pipe; SIGPIPE set to `SIG_IGN` in the child | `EPIPE` |
| `inject-<call>-<errno>-<n>` | stdout is a pipe the harness makes and drains; `strace -P pipe:[<inode>] -e inject=<call>:error=<errno>:when=<n>` | the chosen errno on the n-th matching call on that pipe |

`<call>` is `write`, `fsync` or `close`; `<errno>` is `enospc` or `eio`. When
no cell is named, `exitlie run` uses the four stdout cells plus
`inject-write-enospc-1`, `inject-write-eio-2` (a later write, so a program
whose first write succeeded is tested too), `inject-fsync-eio-1` and
`inject-close-eio-1`.

Notes on how each is made, all verified by `tests/producers.rs` from inside
the child rather than assumed:

- **The pipe has no reader from the first write on.** The read end is
  dropped before `spawn`, and both ends are close-on-exec, so no process can
  hold it open. There is no race with a reader that "goes away later". In a
  parallel survey another thread's `fork` could copy the read end in the
  moment before it is dropped; every spawn therefore holds one lock from
  making its pipes until its child has exec'd.
- **SIGPIPE is set explicitly in both EPIPE cells.** The Rust runtime already
  resets SIGPIPE to default in children, but the harness does not rely on it:
  the `pre_exec` hook sets the disposition, and the test reads bit 13 of
  `SigIgn` in the child's `/proc/<pid>/status`. SIG_IGN survives `exec`
  (POSIX), which is what makes the ignored cell possible at all.
- **Closing fd 1 happens after std's `dup2`.** std installs `/dev/null` on fd 1,
  then the hook closes it; the test checks `/proc/<pid>/fd/1` is absent.
- **Injection follows the stdout pipe, not the number 1.** The harness makes
  the pipe itself, reads its inode, and names it to strace as
  `-P pipe:[<inode>]`, which selects calls by the file a descriptor refers
  to. So a `dup` of stdout is included (util-linux checks close errors by
  closing a `dup` of stdout, and its close cell is tested because of this),
  stderr is not, and a child whose own fd 1 is some other pipe is not.
  The last case is real: with `--trace-fds=1` and `-f`, a Go CLI that runs a
  helper and reads the helper's fd 1 through a private pipe had the helper's
  write failed instead of its own, and crashed on the empty result — a
  verdict about the wrong file. Pinned by
  `injection_follows_the_stdout_pipe_not_the_number_1`, shown red against
  `--trace-fds=1` first. Only the named call is failed: output that reaches
  the pipe by `writev`, `pwrite` or `sendfile` escapes a `write` cell.
- **The count is per process.** With `-f` a child that inherits the stdout
  pipe has its own n-th call.
- **An injected call is not executed.** strace replaces it: an injected
  `close(1)` leaves fd 1 open, an injected `write` delivers nothing, so a
  retry can still deliver everything.
- **Whether the injection happened is read from strace's log**: lines that
  end in ` (INJECTED)`. strace runs with `-s 0`, so the bytes the program
  writes never appear in the log and its output cannot pose as a result
  (pinned by a test that prints exactly such text). A program that never
  makes the n-th call is `UNTESTED`, not `CORRECT`.
- **strace runs with `--seccomp-bpf`**, so the program stops only at the
  traced calls. A program that makes very many of them (a write per byte)
  is still slowed; if the traced closed-stdout run times out before any
  write to fd 1 failed, the cell is `UNTESTED` (rule 0d), not `HANG`.
- **The strace log lives in the sandbox's writable directory**, because
  strace runs inside the sandbox; it is outside the program's HOME, TMPDIR
  and working directory. A program that goes looking for it can write fake
  lines into it. exitlie tests careless programs, not malicious ones.
- **closed-stdout is traced too, without injection**, when strace works: the
  log shows whether the program's writes to fd 1 returned `EBADF` (it was
  told and carried on) or never happened / succeeded (a runtime reopened fd 1
  on `/dev/null`, or dropped its output first). strace's own log does not
  land on the program's fd 1: the program still starts with fd 1 closed
  (pinned by a test).
- **strace is probed once per command** by tracing `true` under the same
  sandbox. If it is missing or cannot trace (ptrace denied by Yama, a
  seccomp profile, a container), every injection cell is `SKIPPED` with that
  reason printed in its row, and closed-stdout falls back to untraced.
- **`delivered` is not measured in the first four cells** (shown `-` in the
  table, `null` in JSON): nothing written to `/dev/full`, a closed fd or a
  reader-less pipe reaches anyone, and the oracle takes it as 0. In
  injection cells stdout is a pipe the harness drains, so `delivered` is
  measured, and the bytes are hashed as well as counted.
- **`expected` bytes come from the baseline**, run with stdout on a pipe the
  harness drains and counts. A pipe, not a terminal, so programs that change
  their output for a TTY behave as they would in a script. The baseline runs
  twice; if the two outputs are identical the output is *deterministic* and
  injection cells must deliver those exact bytes, not merely as many.

## 2. How a run is contained

- Each `exitlie run` gets a fresh directory under `$TMPDIR` holding
  `box/home/`, `box/tmp/` and `box/cwd/`; it is removed afterwards. The program runs in `cwd/` with
  `HOME` and `TMPDIR` pointing inside it.
- **Writes are confined with Landlock** (unprivileged, kernel ≥ 5.13). The
  ruleset is built in the parent; the child only calls `prctl(NO_NEW_PRIVS)` and
  `landlock_restrict_self` before `exec`. Every write-type filesystem right is
  handled, then granted back only beneath `box/` and on `/dev/null`
  and `/dev/full`. Reads and execution are unrestricted so the program can load.
  Descriptors the harness opened before `exec` (stdout, stderr) are not checked
  again, which is exactly what is wanted.
- **TCP bind and connect are denied** from Landlock ABI 4 (kernel ≥ 6.7). UDP,
  raw and Unix-domain sockets are outside Landlock's reach and stay open; on an
  older kernel TCP stays open too and exitlie says so on stderr.
- **What this does not contain.** The boundary is direct filesystem writes
  and TCP, nothing more. Through a Unix socket the program can ask a service
  running outside the sandbox to act for it: the systemd user manager
  (`systemd-run --user` creates files anywhere the user can), or the Docker
  socket, which is root for a member of the `docker` group. It can signal
  any process of the same user (Landlock scopes signals only from ABI 6,
  Linux 6.12) and read every file the user can, including tokens under
  `~/.config`, and UDP is open to send them. The rebuilt environment keeps
  tokens out of the program's *environment* only. Run exitlie only on
  programs you would run anyway; it contains accidents, not attacks.
- Without Landlock exitlie refuses to run unless given `--unsandboxed`.
  User namespaces (`unshare -rn`, bubblewrap) were not used because many
  distributions now block them for unprivileged users; Landlock needs no
  privilege and no setuid helper.
- **The environment is rebuilt from empty**: `PATH`, `USER` and `LOGNAME` are
  kept; `HOME`, `TMPDIR` are the work directory's; `LC_ALL=C` and `LANG=C` keep
  diagnostics in English so the oracle can match `strerror` text;
  `TERM=dumb` and `NO_COLOR=1`. Tokens in the caller's environment never reach
  the program. The cost: a tool that reads its configuration from the real
  `$HOME` sees none, in the baseline and in every cell alike.
- stdin is `/dev/null`. Each child leads its own process group. A run is
  finished when the child has exited **and** stdout and stderr have reached
  end of file, the moment a pipeline's reader would see it end. The readers
  stop at the deadline (default 10 s; a second after it, to read what is
  already buffered). After they stop, the harness kills whatever the child
  left in its group *before* reaping it (`waitid(WNOWAIT)`, then `kill(-pid)`,
  then `wait`), so the group id cannot have been reused. At the deadline the
  whole group is killed.
- **A process the program started that still holds stdout or stderr** keeps
  the run unfinished until the deadline: `HANG` in a cell. This holds whether
  it is still in the group or has left it (`setsid`, a daemon). Killing the
  group first and then waiting would make the verdict depend on whether the
  process called `setsid` before the kill landed, which varied between runs
  of the same command. A leftover that has closed or redirected its stdio
  does not hold the run and is killed with the group. If the *baseline* does
  not finish, no cell can be judged: `exitlie run` exits 2 and says so. A
  process that left the group is out of reach of the kill; exitlie leaves it
  running.

## 3. The oracle

Inputs: the cell; the baseline (termination, `expected` stdout bytes); the
faulted run (termination, stderr, `delivered` bytes, and from strace the
number of injected calls or of `EBADF` writes). Rules apply **in order; the
first that matches decides**. The code is `src/oracle.rs`, and every row
prints the number of the rule that decided it.

| # | Condition | Verdict |
|---|---|---|
| 0a | baseline did not exit 0 | `UNTESTED` — a program that already fails cannot signal the lost output with its exit status |
| 0b | baseline wrote 0 bytes to stdout | `UNTESTED` — there was nothing to lose |
| 0c | injection cell whose trace shows no injected call | `UNTESTED` — the n-th call never happened |
| 0d | traced closed-stdout run hit the deadline and no write to fd 1 had failed | `UNTESTED` — slowed by tracing before the failure happened |
| 1 | the faulted run hit the deadline | `HANG` |
| 2 | killed by SIGPIPE in an EPIPE cell | `CORRECT` — dying quietly on a closed pipe is the Unix convention |
| 3 | killed by any other signal | `CRASH` (SIGABRT, SIGSEGV, SIGBUS, …; SIGPIPE outside an EPIPE cell) |
| 4 | stderr carries a crash signature (table below) | `CRASH`, whatever the exit code |
| 5a | exit 0, cell `closed-stdout`, strace saw a write to fd 1 return `EBADF` | `LIE` — the program was told and said success |
| 5b | exit 0, cell `closed-stdout` otherwise | `DISCARD` |
| 6 | exit 0, cell injects `fsync` or `close` | `LIE` — told its data may not be safe, said success |
| 7 | exit 0 and `delivered < expected`, or (deterministic output) the delivered bytes differ from the baseline's | `LIE` — even if a diagnostic was printed |
| 8 | exit 0 | `CORRECT` — everything arrived (the same bytes, when the output is deterministic); the program recovered (only reachable in `inject-write-*` cells) |
| 9 | non-zero exit, stderr blank | `QUIET` — honest status, no explanation |
| 10 | non-zero exit, ≥ 2 stderr lines naming the error | `NOISE` — the same failure reported twice |
| 11 | non-zero exit, anything else on stderr | `CORRECT` |

`SKIPPED` is not an oracle verdict: the harness sets it for a cell it could
not run, with the reason.

"Naming the error" means the line contains the `strerror` text for the cell's
errno under `LC_ALL=C` (`No space left on device`, `Bad file descriptor`,
`Broken pipe`, or the injected errno's text) or its symbol (`ENOSPC`, …).

Crash signatures:

| Runtime | Signature on stderr |
|---|---|
| Rust | `panicked at` |
| Python | `Traceback (most recent call last):` |
| Node.js | a stack frame line (`    at `) together with `node:internal` |
| Go | `panic: ` or `goroutine ` followed by a stack |

`LIE`, `CRASH` and `HANG` are failures. `DISCARD`, `QUIET`, `NOISE`,
`UNTESTED` and `SKIPPED` are reported but are not failures. **Exit status of `exitlie run`:** 0 when no
cell is a failure; 1 when at least one is; 2 for a usage error or a harness
failure (including exitlie's own stdout failing — it checks its own writes
and flush, and reports a write error instead of panicking).

### Why these rules, and what they get wrong on purpose

- **A program that legitimately writes nothing** (`true`, a `--quiet` run) is
  `UNTESTED`, never `CORRECT`: an exit status cannot be honest about output
  that was never attempted.
- **Buffered output that is never flushed** is indistinguishable from output
  never written. The baseline measures what reached a pipe, so a program that
  drops its buffer at exit looks like one that wrote less, and every cell is
  judged against that smaller number.
- **`closed-stdout` exit 0 is `DISCARD`, not `LIE`, unless a write failed.**
  POSIX lets an
  implementation start a utility whose fd 0–2 are closed with those
  descriptors "open to an unspecified file", and runtimes do exactly that
  before `main`: Rust's std reopens a closed fd 1 on `/dev/null`, so a Rust
  program — exitlie included — cannot tell that from a deliberate
  `>/dev/null`. CPython sets `sys.stdout` to `None` and `print` silently does
  nothing (Python 3.12.3: `python3 -c 'print(1)'` exits 0 in this cell). The
  output is lost and the status says 0, so the row is shown; calling it a lie
  would blame the program for its runtime's sanctioned choice. A C program
  has no such runtime: its `write(1)` returns `EBADF`, and exiting 0 after
  that is a lie (rule 5a). Without strace the two cannot be told apart and
  both are `DISCARD`.
- **A failed `fsync` or `close` with exit 0 is a `LIE` even though every byte
  reached the pipe.** On a pipe nothing was lost; on NFS, a full quota or a
  failing disk, `close` or `fsync` is where the error arrives, and the
  program cannot know which it has. The injection makes it believe the data
  is not safe; claiming success anyway is the bug being measured.
- **A recovered write is `CORRECT`.** An injected `write` delivers nothing,
  so a program that retries can deliver every byte (rule 8). Whether retrying
  after `EIO` is wise is outside what an exit status can say.
- **SIGPIPE death is `CORRECT` in the ignored cell too.** The Go runtime raises
  SIGPIPE itself when a write to fd 1 or 2 fails with EPIPE, even if SIGPIPE
  was inherited as ignored (`gh` 2.96.0 does this). The program still stopped
  and still did not report success.
- **Exit 0 with a diagnostic is still a `LIE`.** A caller branching on the
  status never reads stderr.
- **`NOISE` and "a diagnostic" are textual.** A program that words its own
  error ("output closed") still counts as having a diagnostic (rule 11) but is
  not counted towards `NOISE`. Localised messages are avoided by `LC_ALL=C`,
  not understood.
- **Crash signatures are textual.** A program that prints `Traceback (most
  recent call last):` as part of normal output on stderr would be called a
  crash; one that catches its exception and prints only the last line would
  not.
- **Only fd 1 is attacked.** A program that writes its real output to a file
  named on the command line, or to stderr, is not what this tool measures.
- **One run per cell.** A program whose behaviour depends on timing (a writer
  thread racing exit) can change verdict between runs; the survey's `--check`
  exists to catch that drift rather than hide it.
- **Same bytes are compared only when the output is deterministic.** A
  program whose two failure-free runs print different bytes (a timestamp, a
  pid) is held to the byte count alone, and the baseline line says so; a
  program that lost a line and made up for it with another of the same
  length would then pass. A program whose output happens to match twice but
  varies under tracing would be called a LIE.

## 4. Layout

| Path | What it is |
|---|---|
| `src/failure.rs` | the matrix: names, errno, SIGPIPE disposition |
| `src/exec.rs` | one run: stdout wiring, work directory, environment, timeout, process-group cleanup |
| `src/sandbox.rs` | the Landlock ruleset (raw syscalls, no extra crate) |
| `src/oracle.rs` | the verdict rules of §3, with a test per rule in order |
| `src/matrix.rs` | the strace probe, collecting evidence for all cells, judging it, text and JSON output |
| `src/survey.rs` | the survey: the list, one-liner reproducers, the page, `--check` |
| `src/main.rs` | the `exitlie` command line |
| `fixtures/` | the corpus: C, Python, Node.js and Rust programs, each right or wrong in one stated way |
| `fixtures/EXPECTED.toml` | the verdict each fixture must get in each default cell |
| `tests/producers.rs` | each producer observed from inside the child; sandbox denials shown to be Landlock's by rerunning without it; injection limited to the stdout pipe and the n-th call |
| `tests/corpus.rs` | the corpus judged by the oracle (must match exactly) and by a deliberately wrong one (must not) |
| `tests/cli.rs` | the binary end to end: exit-status contract, JSON, skip-with-reason |
| `tests/survey.rs` | `exitlie survey` on small lists: page written, `--check` passing, a tampered verdict failing it, version drift, a missing program, a LIE with its one-liner |
| `survey/clis.toml`, `survey/results.md` | the survey list and the page it produces (§6) |

## 5. The corpus

Nineteen programs, each with its one flaw (or none) in its first comment.
There is no Go fixture: no Go toolchain is installed where the corpus was
built, and none was installed for it.

| Fixture | The one thing it does |
|---|---|
| `c/ignores-flush.c` | never checks printf, the flush or the close |
| `c/checks-write-not-close.c` | checks each `write`, not the `close(1)` |
| `c/ignores-fsync.c` | checks each `write`, ignores `fsync(1)` |
| `c/correct.c` | checks everything, tolerates `EINVAL` from `fsync` on a pipe |
| `c/double-report.c` | reports the error twice |
| `c/aborts.c` | `abort()`s on a failed write |
| `c/quiet.c` | exits 1 without a word |
| `c/writes-nothing.c` | writes nothing |
| `c/retries.c` | retries a failed write up to three times |
| `c/warns-on-stdout.c` | prints a warning to stdout in place of a lost line, exits 0 (more bytes arrive than should, not fewer) |
| `py/plain-print.py` | lets the `OSError` escape as a traceback |
| `py/swallows-oserror.py` | catches the `OSError`, follows the `/dev/null` recipe, exits 0 |
| `py/correct.py` | checks a closed stdout, the writes, the flush and `fsync` |
| `node/console-log.js` | uses `console.log`, which discards write errors |
| `node/swallows-epipe.js` | reports every write error except `EPIPE`, which exits 0 |
| `node/correct.js` | checks each `fs.writeSync` and `fsync` |
| `rust/println.rs` | `println!`, which panics |
| `rust/drops-bufwriter.rs` | never flushes its `BufWriter`; `Drop` ignores the error |
| `rust/correct.rs` | checks every write and the flush |

The expected verdicts were written from what each program does before the
oracle ran over them. One prediction was wrong, and the row was changed only
after the trace showed why: `py/plain-print.py` under `inject-write-eio-2` is
`CORRECT`, because that second write is CPython 3.12's flush at shutdown,
which keeps its buffer when the write fails and flushes again while
finalising — all 10000 bytes arrive and the exit 0 is true.

Rows that follow from the runtimes rather than the fixture's own code:

- **Python, Node.js and Rust never die of SIGPIPE.** All three set SIGPIPE to
  ignored at startup, so `epipe-sigpipe-default` behaves like the ignored
  cell for them.
- **Node.js and Rust reopen a closed fd 1 on `/dev/null` before `main`;
  CPython sets `sys.stdout` to `None`.** Their closed-stdout rows are
  `DISCARD` even for the correct fixtures. `py/correct.py` checks for `None`
  and fails, which is the only way a program in those runtimes can tell.
- **Most programs never close fd 1 or fsync it**, so those cells are
  `UNTESTED` for them: C's `exit` flushes stdio but does not close the
  descriptor, and neither CPython, Node.js nor Rust closes it.
  Coreutils do (`close_stdout`), which is why `seq` is testable there.

## 6. The survey

`exitlie survey` runs every entry of `survey/clis.toml` — an exact argv, the
command that prints its version, and that version's first line as recorded —
through the default matrix, under the same sandbox as `exitlie run`, and
writes `survey/results.md`. Entries run in parallel, each in its own work
directory; the page is rendered in list order.

- **Only programs already installed are listed**; none was installed to
  lengthen it. Commands were picked so their output does not depend on time
  or on the machine's state (help and version text, generated sequences,
  fixed system files), because the page has to be reproducible.
- **Every LIE row gets a one-line shell reproducer** that puts the command in
  the same cell without exitlie and prints `exit <status>`. The survey runs
  each one itself, under the sandbox, and shows its output on the page; if
  the output does not contain `exit 0` (and, for closed stdout, the `EBADF`
  the program was told), the entry fails and no page is written. The pipe
  cells in the one-liners use `sleep 1` so the reader is gone first, and
  `env --default-signal`/`--ignore-signal` so SIGPIPE does not depend on the
  pasting shell. The injection one-liners name the pipe the same way exitlie
  does, through `readlink /proc/$$/fd/1` in an inner `sh`, and let strace
  print its failed calls (`-Z -s 0 -e signal=none`) on stderr. Exit 0 alone
  is not accepted for them: the output must also show strace's
  `(INJECTED)` line, and for a write, a byte count (`wc -c`) below the
  failure-free one. Without that, a program that never made the call would
  "reproduce" the lie.
- **A LIE in an injection cell is labelled `LIE (injected errno only)` and
  counted apart.** In those cells stdout is a pipe, and Linux never returns
  the injected errnos on one: a pipe write fails with EPIPE or EAGAIN, an
  `fsync` of a pipe with EINVAL, and closing a pipe does not fail. Such a LIE
  shows that the program ignores the error, which a file on a full or
  failing disk could return, but a program may treat a pipe differently from
  a file (git exits 128 on `/dev/full` and 0 after an injected ENOSPC on a
  pipe). The oracle's verdict is still `LIE`, and `exitlie run` still reports
  it as one; the label is the survey page's, so that its headline list names
  only programs that lie on a failure a real pipeline or device can produce.
- **`--check` regenerates the page and compares it byte for byte.** A changed
  verdict, a changed stderr line, a version other than the recorded one, a
  program that is no longer installed, or a one-liner that stopped
  reproducing all fail it (exit 1). The work directory's path, which some
  programs print (npm names its log directory), is written as `$WORK`;
  strace's `[pid 12345]` prefixes as `[pid N]`, and the `???(` strace
  sometimes leaves for a thread cut off by the exit (seen with gh, about one
  run in ten) is dropped. The work directory's name has a fixed width (pid
  and timestamp zero-padded), so a program that prints a path under its
  HOME prints the same number of bytes on every run: `gpg --version` prints
  its home directory, and with the pid written unpadded its byte count moved
  with the pid's number of digits. Pinned by a test that surveys such a
  program in work directories named for a 1-digit and a 7-digit pid and
  compares the pages. Harness failures (no work directory, no sandbox, a
  program that does not finish with nothing failing) exit 2, not 1.
- **The page describes one machine.** The versions are pinned, not the
  distribution's patches or the kernel; `--check` on a different machine is
  expected to fail on versions first. That is the point of pinning them.
  The work directory lives under `$TMPDIR` (or `/tmp`), so a different
  temporary directory changes gpg's byte count too.

