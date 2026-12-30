# exitlie

Runs a command-line program with its standard output failing — a full disk,
a closed descriptor, a reader that went away, a `write`/`fsync`/`close` that
returns an error — and says whether the exit status told the truth.

A program that exits 0 after its output went nowhere tells every caller (a
shell `&&`, `make`, a deploy script redirecting to a file on a full disk) that
the work succeeded. exitlie finds those programs and prints the evidence.

## What it found on one Ubuntu 24.04 machine

55 installed programs, 8 failure cells each, from
[`survey/results.md`](survey/results.md) (regenerated and checked by
`exitlie survey --check`; a test fails if this table and the page disagree):

<!-- summary:begin -->
| verdict | cells | programs with at least one |
|---|---:|---:|
| LIE | 70 | 25 |
| LIE (injected errno only) | 31 | 24 |
| CRASH | 1 | 1 |
| NOISE | 4 | 2 |
| QUIET | 3 | 1 |
| DISCARD | 8 | 8 |
| UNTESTED | 116 | 55 |
| CORRECT | 207 | 51 |
<!-- summary:end -->

<!-- count:begin -->
25 programs exit 0 after output was lost on a real failure; 2 more do so only under an injected errno.
<!-- count:end -->

Programs with a LIE on a real failure (a full device, a closed descriptor, a
pipe with no reader):
<!-- liars:begin -->
curl, wget, perl, node, npm, npx, gh, tar, xz, openssl, gpg, make, gcc, readelf, objdump, nm, strings, hexdump, iconv, rsync, vim, less, systemctl, strace, unzip
<!-- liars:end -->

Programs whose only LIE is under an injected errno:
<!-- injected-only:begin -->
busybox, git
<!-- injected-only:end -->

The four injection cells fail a `write`, `fsync` or `close` on the stdout pipe
with ENOSPC or EIO through `strace --inject`. Linux never returns those errnos
on a pipe (a pipe write fails with EPIPE or EAGAIN), so these LIEs are labelled
`LIE (injected errno only)` and counted apart. They show that a program ignores
the error, which a file on a full or failing disk could return, but a program
may treat a pipe differently from a file.

Every GNU coreutils program surveyed, jq, gzip, bzip2, zstd, sed, gawk, grep,
diff, xxd and docker had no LIE of either kind. Each LIE on the page carries a
one-line shell command that shows it without exitlie, and the output that
command printed. Two of them:

```console
$ tar --version >/dev/full; echo "exit $?"
exit 0
$ { sleep 1; env --ignore-signal=PIPE objdump -d /usr/bin/true; echo "exit $?" >&2; } | true
exit 0
```

Versions matter: these are GNU tar 1.35 and GNU binutils 2.42 as shipped by
Ubuntu 24.04. Most LIE rows are `--version` or `--help` output, which is
where the survey could get deterministic text; they are leads about how a
program handles a failing stdout, not claims about its main output path.

A later check of the real jobs shows how much that matters: with their real
output, curl, wget, tar, gpg, make and gcc report the loss. Only their version
output does not (for make, only when stdout is closed).

## The verdicts

| verdict | meaning | failure? |
|---|---|---|
| LIE | exit 0 and output was lost (or a failed `fsync`/`close` was ignored) | yes |
| CRASH | panic, traceback, or a signal other than SIGPIPE | yes |
| HANG | still running at the deadline | yes |
| NOISE | non-zero exit, the same error reported on two or more stderr lines, counted over every process in the run (two processes each reporting once is NOISE) | no |
| QUIET | non-zero exit, nothing on stderr | no |
| DISCARD | exit 0 with fd 1 closed and no write to it failed | no |
| UNTESTED | the baseline wrote nothing or failed, or the n-th call never happened | no |
| SKIPPED | the cell needs strace and strace cannot trace here (reason printed) | no |
| CORRECT | non-zero exit with a diagnostic, or death by SIGPIPE on a pipe | no |

The rules are applied in order and each row prints the number of the rule
that decided it; the table of rules and the reasoning behind each is in
[DESIGN.md §3](DESIGN.md#3-the-oracle), the code in `src/oracle.rs`.

## Quickstart

Needs Linux with Landlock enabled (kernel 5.13+, on by default in current
Ubuntu, Fedora and Debian kernels), a Rust toolchain, and `strace` for the
injection cells.

```console
$ cargo build --release --locked
$ ./target/release/exitlie run -- tar --version
baseline: exit 0, 313 stdout bytes, 0 stderr bytes
failure                verdict   rule  result        expected delivered  stderr
dev-full               LIE       7     exit 0             313         -  
closed-stdout          LIE       5a    exit 0             313         -  
epipe-sigpipe-default  CORRECT   2     signal 13          313         -  
epipe-sigpipe-ignored  LIE       7     exit 0             313         -  
inject-write-enospc-1  LIE       7     exit 0             313         0  
inject-write-eio-2     UNTESTED  0c    exit 0             313       313  
inject-fsync-eio-1     UNTESTED  0c    exit 0             313       313  
inject-close-eio-1     UNTESTED  0c    exit 0             313       313  
$ echo $?
1
$ ./target/release/exitlie run --failure dev-full -- seq 1 20000
baseline: exit 0, 108894 stdout bytes, 0 stderr bytes
failure                verdict   rule  result        expected delivered  stderr
dev-full               CORRECT   11    exit 1          108894         -  seq: write error: No space left on device
$ echo $?
0
$ ./target/release/exitlie run --json --failure dev-full -- tar --version
{"baseline":{"termination":{"exit":0},"stdout_bytes":313,"stderr_bytes":0,"deterministic":true},"failed":true,"cells":[{"failure":"dev-full","verdict":"LIE","rule":"7","termination":{"exit":0},"expected":313,"delivered":null,"injected":null,"ebadf_writes":null,"note":""}]}
```

**Exit status of `exitlie run`:** 0 when no cell is LIE, CRASH or HANG; 1
when one is; 2 on a usage or harness error (including exitlie's own stdout
failing — it checks its own writes). This contract is tested end to end in
`tests/cli.rs`.

The cells (`--failure`, repeatable; the default is all eight). `exitlie run`
reports a LIE in an injection cell as `LIE`: your program's real output may
be a file, where those errnos happen. Only the survey page labels them apart.

| cell | how it is produced |
|---|---|
| `dev-full` | stdout opened on `/dev/full`; every write fails with ENOSPC |
| `closed-stdout` | fd 1 closed before `exec`; traced to see whether a write got EBADF |
| `epipe-sigpipe-default` | stdout is a pipe whose reader is closed; SIGPIPE at default |
| `epipe-sigpipe-ignored` | the same with SIGPIPE ignored, so writes fail with EPIPE |
| `inject-<write\|fsync\|close>-<enospc\|eio>-<n>` | the n-th such call on the stdout pipe fails, through `strace --inject`; the pipe is named by inode, so a `dup` of stdout is caught and a child's unrelated fd 1 is not. The count is per process: under `sh -c 'a; b'` both `a` and `b` have their own n-th call, so two calls can fail |

`exitlie survey` regenerates `survey/results.md` from `survey/clis.toml`;
`--check` writes nothing and exits 1 if any byte would change, a version
drifted, or a LIE one-liner stopped reproducing (2 on a harness error). The
page describes one machine; elsewhere `--check` fails on versions first.

## What the oracle can and cannot know

It sees: how the program ended (exit code or signal), stderr, which bytes
reached the pipe compared with an unfaulted baseline run, and from strace how
many calls were failed and whether a write got EBADF. It does not read the
program's source or guess intent. `delivered` is `-` (JSON `null`) where
nothing was measured. Its known blind spots, on purpose:

- **Buffered output that is never flushed looks like output never written.**
  The baseline measures what reached a pipe, so a program that drops its
  buffer at exit is judged against the smaller number and can pass.
- **A program that writes nothing cannot lie about it**: UNTESTED.
- **Closed stdout is DISCARD, not LIE, unless a write failed.** Rust and
  Node reopen a closed fd 1 on `/dev/null`, CPython sets `sys.stdout` to
  `None`: the runtime chose to discard. Without strace the two look the same.
- **Crash signatures and "naming the error" are textual**, matched under
  `LC_ALL=C`, not understood.
- **Only fd 1 is attacked**; files named on the command line are not.
- **One run per cell.** A program whose behaviour depends on timing can
  change verdict between runs; `survey --check` exists to surface that.
- **Bytes are compared only if two clean runs print the same bytes**;
  otherwise only their count, and the baseline line says so.
- **Exit 0 after a recovered write is CORRECT**, wise or not.

## How a run is contained

Every run gets a fresh temporary directory (`HOME` and `TMPDIR` point into
it) and an environment rebuilt from empty (`PATH`, `USER`, `LOGNAME`,
`LC_ALL=C`, `TERM=dumb`, `NO_COLOR=1`), so no tokens reach the program's
environment. A Landlock ruleset, applied with raw syscalls, denies direct
writes outside that directory (except `/dev/null`, `/dev/full`) and TCP bind
and connect (Landlock ABI 4, Linux 6.7+). exitlie refuses to run without
Landlock unless given `--unsandboxed`. A run ends when the program has
exited and stdout and stderr are closed, as a pipeline's reader would see it.
A background process still holding either one keeps the run going until the
deadline (the cell is HANG), whether it stayed in the process group or left
it with `setsid`. The group is killed after that; a process that left it is
not, and keeps running.

**This contains accidents, not attacks**: the program can still read your
files, signal your processes, use UDP, and act through Unix-socket services
(`systemd-run --user`, the Docker socket). See DESIGN.md §2.

## Tests

```console
$ cargo test --locked
```

The tests need `gcc` (as `cc`), `python3`, `node` and `strace` on `PATH`: the
corpus is written in C, Python, Node and Rust, and the injection cells run
under strace. A missing program fails the corpus test with its name.

- `tests/corpus.rs` — 19 fixture programs in C, Python, Node and Rust under
  `fixtures/`, each right or wrong in one known way, run through every cell
  and compared with `fixtures/EXPECTED.toml` (152 rows). The same test runs a
  deliberately wrong oracle that trusts every exit 0 and asserts it
  misclassifies the corpus, so the corpus is known to be able to fail.
- `tests/producers.rs` — each cell really produces its failure (ENOSPC,
  EBADF, EPIPE, SIGPIPE, the n-th injected call and only that one); the
  deadline holds against `setsid`; a leftover holding output keeps the run
  unfinished; printed text cannot pose as strace's.
- `tests/cli.rs` — the exit-status contract (an out-of-range `--timeout`
  and a program that cannot start are exit 2, and the program is named),
  `--json` parsed back, a missing strace reported as SKIPPED with the
  reason, and six runs of a `setsid` leftover giving one exit status.
- `tests/survey.rs` — the survey on small lists: page round trip, a changed
  verdict failing `--check`, version drift and a missing program, a LIE's
  one-liner and its real output on the page.
- `tests/readme.rs` — the findings table above against `survey/results.md`.
- `tests/public_vocabulary.rs` — no shipped file, by name or content, holds
  a term from a fixed list kept as sha256 digests; the file scans itself.

## Versions

Built and surveyed with rustc 1.98.1 and cargo 1.98.1 (minimum supported
Rust 1.88, edition 2024), strace 6.8, Linux 6.8, glibc 2.39, on Ubuntu 24.04.
Dependencies are pinned in `Cargo.lock`: `libc`, `toml` and `serde`.

## Limitations

- Linux only: Landlock, `/dev/full`, `/proc` and strace are all Linux.
- The survey page is machine-specific. `.github/workflows/ci.yml` is written
  to run the test suite (not the survey) on GitHub's ubuntu-24.04 runner, but
  it has not yet run on a hosted runner; whether that runner's kernel gives
  Landlock ABI 4 and ptrace is untested.
- Injection needs ptrace. Where Yama or a container forbids it, the
  injection cells are SKIPPED with strace's own error, not dropped.
- The matrix attacks the first few calls (`write` #1 and #2, `fsync` #1,
  `close` #1); a program that fails only on a later write is not found
  unless you ask for `inject-write-enospc-<n>` yourself.

## License

MIT — see [LICENSE](LICENSE).
