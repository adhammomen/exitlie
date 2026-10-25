# Self-review

Scope: `src/*.rs`, `tests/*.rs`, README.md, DESIGN.md, `fixtures/EXPECTED.toml`, `survey/`. Linux 6.8 (Landlock ABI 4), strace 6.8, release build; `E=./target/release/exitlie`. Every finding has a command that was executed; its output is pasted as printed (table header lines trimmed).

## Findings

**1. HIGH: the deadline does not bound a run; a process that leaves the group hangs exitlie** (`src/exec.rs:254-272`)
`wait_exited` returns when the direct child exits; `kill(-pid)` then only reaches the child's process group, and the reader threads are joined with no deadline. A descendant that calls `setsid` (any daemonising tool: key daemons, servers, `systemd-run`) keeps the stdout/stderr pipes open, so `h.join()` blocks until it exits, forever for a real daemon. This hits `survey` too. DESIGN §2 says "a stray background process cannot keep the stderr pipe open"; the test `leftover_background_process_does_not_hold_the_run_open` only uses a same-group `sleep &`.
```
$ /usr/bin/time -f "wall %es" $E run --timeout 2 --failure dev-full -- sh -c 'echo hi; setsid sleep 20 &'
dev-full               LIE       7     exit 0               3         0  sh: 1: echo: echo: I/O error
wall 40.00s
```
Fix: give the drains a deadline too (read with `poll` against `started + timeout`, then close the read ends and mark the run as having held stdio open), or have the child set `PR_SET_CHILD_SUBREAPER` in exitlie and kill every descendant by walking `/proc/*/stat` for its pid tree. Add a test with `setsid sleep 30 &`.

**2. HIGH: "lets it write only under that directory" is not true; the sandbox is escaped through Unix sockets, and signals and reads are open** (`src/sandbox.rs:1-8`, README "How a run is contained")
The README mentions that Unix sockets are not covered but not what follows from it: any user service reachable over a pathname socket can write for the program. The systemd user manager runs a command outside Landlock; `/var/run/docker.sock` is root for a user in the `docker` group. The program can also kill any process of the same user (Landlock scopes signals only from ABI 6), and read every file, so "no tokens or user configuration reach the program" is true of the environment only: a `.netrc` outside the box, created for the probe, is readable and UDP is open to carry it out.
```
$ $E run --failure dev-full -- sh -c "echo hi; XDG_RUNTIME_DIR=/run/user/\$(id -u) systemd-run --user --quiet --wait touch $PWD/target/review-scratch/escaped-systemd"
dev-full               LIE       7     exit 0               3         0  sh: 1: echo: echo: I/O error
$ ls target/review-scratch
escaped-systemd
$ sleep 300 & V=$!; $E run --failure dev-full -- sh -c "echo hi; kill -9 $V"; sleep 0.2; kill -0 $V 2>/dev/null || echo "victim $V killed from inside the sandbox"
/bin/bash: line 1: 2669868 Killed                  sleep 300
victim 2669868 killed from inside the sandbox
$ printf 'machine example.com login probe password not-a-secret\n' > target/review-scratch/.netrc
$ $E run --failure dev-full -- sh -c "wc -c < $PWD/target/review-scratch/.netrc >&2; echo x" | tail -1
dev-full               CORRECT   11    exit 1               2         -  54
```
Fix: state the real boundary in README and DESIGN ("confines direct filesystem writes and TCP; a program can still act through any Unix-socket service, signal your processes and read your files: run only programs you would run anyway"). Where available, add a seccomp filter denying `connect` on `AF_UNIX` and use Landlock ABI 6 scopes (`LANDLOCK_SCOPE_SIGNAL`, abstract sockets); optionally hide `$HOME` reads with a read rule set.

**3. MEDIUM: strace evidence is counted by substring over a log that holds the program's own bytes and that the program can write** (`src/exec.rs:289-292`, `src/exec.rs:340-359`, `src/main.rs:400`)
`count("(INJECTED)")` and `count("= -1 EBADF")` search the whole log, and strace prints the first 32 bytes of every traced `write`. Output that contains either string moves the verdict. Separately, the log lives in the work directory root, which Landlock grants in full, so the program can append to it.
```
$ $E run --failure inject-write-eio-2 -- printf '(INJECTED)\n'
inject-write-eio-2     CORRECT   8     exit 0              11        11      # same program printing 'plain text': UNTESTED 0c
$ $E run --failure closed-stdout -- node -e 'console.log("= -1 EBADF")'
closed-stdout          LIE       5a    exit 0              11         0      # node reopens fd 1 on /dev/null: should be DISCARD 5b
$ $E run --failure inject-close-eio-1 -- sh -c 'echo hi; echo "(INJECTED)" >> ../strace-0.log'
inject-close-eio-1     LIE       6     exit 0               3         3      # without the append: UNTESTED 0c
```
The second case is a false LIE, so `exitlie run` exits 1 for a program the rules call DISCARD; `injected` in the JSON is also wrong.
Fix: pass `-s 0` (or `-e write=none -e abbrev=all`) and count only lines whose suffix is ` (INJECTED)` / whose return field is `-1 EBADF`; write the log outside the Landlock-writable tree (a directory beside the work directory, or an fd strace inherits via `-o /proc/self/fd/N`).

**4. MEDIUM: rule 8 compares byte counts, not bytes, so a lost write followed by extra output is CORRECT** (`src/oracle.rs:137-140`)
`delivered >= expected` is taken as "everything arrived". A program that loses a write, prints a warning to stdout and exits 0 lied, and says so on stderr (DESIGN: "Exit 0 with a diagnostic is still a LIE"), but is judged CORRECT.
```
$ $E run --failure inject-write-eio-2 -- sh -c 'echo hello; echo world || echo "warning: some output was lost"'
inject-write-eio-2     CORRECT   8     exit 0              12        36  sh: 1: echo: echo: I/O error
$ sh -c 'strace -f -qq -o /dev/null -P "$(readlink /proc/$$/fd/1)" -e trace=write -e inject=write:error=EIO:when=2 sh -c '"'"'echo hello; echo world || echo "warning: some output was lost"'"'"'; echo "exit $?" >&2' | cat
hello
sh: 1: echo: echo: I/O error
warning: some output was lost
exit 0
```
Fix: hash the full drained stream in `drain` (baseline and cell) and require equality for rule 8; keep `delivered < expected` as the explanation shown for rule 7. Add this program to the corpus with `LIE`.

**5. MEDIUM: traced cells share the untraced deadline, so strace's per-syscall stops produce false HANGs** (`src/exec.rs:254`, `src/exec.rs:341`)
strace is run without `--seccomp-bpf`, so every syscall of every process stops twice. A correct program that takes 0.35 s alone times out in the traced closed-stdout cell, is HANG (a failure, exit 1), and its inject cells time out before the n-th call and become UNTESTED 0c instead of showing the slowdown.
```
$ time (dd if=/dev/zero bs=1 count=300000 of=/dev/null 2>/dev/null)
real	0m0.352s
$ $E run --timeout 3 -- sh -c 'dd if=/dev/zero bs=1 count=300000 of=/dev/null 2>/dev/null; echo done'
dev-full               CORRECT   11    exit 1               5         0  sh: 1: echo: echo: I/O error
closed-stdout          HANG      1     timed out            5         0
inject-write-enospc-1  UNTESTED  0c    timed out            5         0
...
real	0m16.553s      (exit status 1)
```
With the default 10 s the same happens for programs that take about a second. Fix: add `--seccomp-bpf` (valid with `-f`) so only traced calls stop; scale the traced deadline from the baseline's `elapsed`; and order a timed-out run before rule 0c, or mark it UNTESTED with "timed out under strace" instead of silently.

**6. MEDIUM: survey one-liners for injection cells cannot fail when the injection never happens** (`src/survey.rs:215-223`, `src/survey.rs:256-266`)
`does_not_reproduce` only looks for `exit 0` (plus `EBADF` for closed stdout). The injection one-liner sends strace's log to `/dev/null` and prints a byte count nobody compares, so for `inject-fsync`/`inject-close` rows any program that exits 0 "reproduces", including one that never closes fd 1. So the `--check` promise "a LIE one-liner stopped reproducing" cannot go red for fsync/close rows, and only on the exit status for write rows.
```
$ $E run --failure inject-close-eio-1 -- python3 -c 'print(1)'
inject-close-eio-1     UNTESTED  0c    exit 0               2         2
$ sh -c 'strace -f -qq -o /dev/null -P "$(readlink /proc/$$/fd/1)" -e trace=close -e inject=close:error=EIO:when=1 python3 -c '"'"'print(1)'"'"'; echo "exit $?" >&2' | wc -c
exit 0
2
```
Fix: have the injection one-liner log to stderr (`-o /dev/stderr -e trace=... -s 0`) and require an `(INJECTED)` line; for write rows also require the printed `wc -c` to be below the baseline count; for dev-full/pipe rows require a failed write in the output (`-e trace=write` with the error text).

**7. LOW: a program that hangs in the baseline is never HANG; `exitlie run` exits 0** (`src/oracle.rs:103-105`)
```
$ $E run --timeout 1 --failure dev-full -- sh -c 'echo hi; sleep 5'; echo "exit $?"
baseline: timed out, 3 stdout bytes, 0 stderr bytes
dev-full               UNTESTED  0a    timed out            3         0  sh: 1: echo: echo: I/O error
exit 0
```
Fix: treat a timed-out baseline as a harness-level finding (exit 2, "baseline did not finish within N s; raise --timeout"), or document it next to rule 0a.

**8. LOW: `survey` exits 1, not 2, on harness errors** (`src/main.rs:481-492`, `src/survey.rs:107-108`)
Work directory, Landlock and reproducer-spawn failures become per-entry `Err` strings and share exit 1 with "page differs", although the usage text says 2 on a harness error; `run` gets this right.
```
$ TMPDIR=/nonexistent $E run -- true; echo "run exit $?"
exitlie: work directory: No such file or directory (os error 2)
run exit 2
$ TMPDIR=/nonexistent $E survey --check; echo "survey exit $?"
exitlie survey: seq: work directory: No such file or directory (os error 2)
...
exitlie survey: 55 of 55 commands could not be surveyed; survey/results.md not checked
survey exit 1
```
Fix: split `survey_one`'s error into "finding" (not installed, drift, no repro) and harness errors, and exit 2 on the second.

**9. LOW: `delivered` is printed as a measured 0 where nothing was measured** (`src/matrix.rs:124`, `src/matrix.rs:133`)
For the four stdout cells and SKIPPED rows the text and JSON show `"delivered":0`; it is an assumption ("0 by construction"), not a reading, and the JSON cannot tell the two apart. In the closed-stdout case the program's bytes did go somewhere (`/dev/null`). Output shown in findings 1-3 (`delivered 0`). Fix: `"delivered": null` (and `-` in text) unless stdout was drained; keep the rule-7 logic on the assumed 0 internally.

**10. LOW: text output passes the program's stderr control sequences to the terminal** (`src/matrix.rs:217`)
`note` is written raw; ANSI/OSC sequences (window title, OSC 52 clipboard writes on some terminals) from the program under test reach the reviewer's terminal. The JSON path escapes correctly.
```
$ $E run --failure dev-full -- sh -c 'printf x 2>/dev/null; printf "\033[31mred\033[0m \033]0;title\007\n" >&2' | od -c | tail -3
0000300                                   0         033   [   3   1   m
0000320   r   e   d 033   [   0   m     033   ]   0   ;   t   i   t   l
0000340   e  \a  \n
```
Fix: replace C0/C1 controls with `\x..` or U+FFFD in `clip`. Related lead, not reproduced: `survey::code` escapes `|` but not a backtick, so a stderr line containing one would break its table cell (none on the current page).

**11. LOW (lead, not reproduced): the EPIPE pipe can have a reader during a parallel survey** (`src/exec.rs:204-210`, DESIGN.md:31-33)
The read end is dropped before spawn, but under `survey --jobs N` another thread may `fork` between `io::pipe()` and `drop(reader)`; its child holds the read end until its own `execve`, so an early write could succeed and a correct program exiting 0 would be a LIE. 16 threads x 300 spawns of `/bin/echo hi` in `epipe-sigpipe-default` produced 0 exits 0 of 4800 (probe in `target/review-scratch/race`). Fix: create the EPIPE pipe inside a lock shared with every `spawn` in the process, or hand the write end over and close the read end in the child's `pre_exec` via a pipe made with `pipe2` there; or reword DESIGN to "no race in a single-threaded run".

## Checked and fine

- `cargo test --locked`: 44 tests pass (9 unit, 6 cli, 2 corpus, 17 producers, 2 vocabulary, 4 readme, 4 survey).
- README Quickstart output for `tar --version` (text and `--json`) matches a real invocation byte for byte, exit status 1.
- `survey --check` passes on this machine, three times at `--jobs 32` and once at the default; ~13 s.
- JSON escaping: quotes, backslash, C0 controls, DEL, invalid UTF-8 and U+2028 in stderr all parse back with `json.load`.
- Exit contract of `run`: usage errors 2, own stdout on `/dev/full` 2 with a message, LIE 1, all CORRECT 0.
- A hang after an injected write is HANG (rule 1), not UNTESTED; checked with dash and CPython.
- Oracle rule order matches DESIGN §3 row for row; `rules_in_order` covers every rule including 5b without strace.
- `a_broken_oracle_fails_the_corpus` can go red: the exit-0 oracle is applied to the same evidence and must mismatch at least every LIE/DISCARD row.
- Landlock: direct writes outside the work directory are denied; the ruleset fd is close-on-exec; `/dev/null` and `/dev/full` get file-write rights only; TCP connect is denied on ABI 4 (tested).
- Pipes from `io::pipe()` are close-on-exec, and `drop(cmd)` releases the parent's write ends, so drains see EOF when the group is gone.
- Injection is limited to the stdout pipe by inode, including `dup`s, and to the n-th call (`tests/producers.rs`).

## Resolution

Each finding's reproducer was rerun against the changed code; outputs below are from that rerun.

1. **Fixed.** The stdout and stderr readers poll against the run's deadline and stop one second after it (reading what is already buffered); a run whose pipes are still held open then counts as not finished. A baseline that does not finish is a harness error: `exitlie run` exits 2 and names `--timeout`; the survey fails that entry with exit 2. The escaped process is left running (it is outside the group). Test: `a_process_that_leaves_the_group_cannot_hold_the_run_past_its_deadline` (red before: `left: Exited(0) right: TimedOut`).
   ```
   $ /usr/bin/time -f "wall %es" $E run --timeout 2 --failure dev-full -- sh -c 'echo hi; setsid sleep 6 &'
   exitlie: the program did not finish within 2 s with nothing failing; no cell can be judged (raise --timeout)
   ```
2. **Documented, not fixed.** README and DESIGN §2 now state the boundary: direct filesystem writes and TCP only; reads, signals, UDP and Unix-socket services are open ("contains accidents, not attacks"). A seccomp filter on `AF_UNIX` connect and Landlock scopes (ABI 6, Linux 6.12; this kernel has ABI 4) are left for later.
3. **Fixed for the program's output; documented for deliberate forgery.** strace runs with `-s 0`, so written bytes never reach the log, and a call counts only if its own line ends in ` (INJECTED)` or ` = -1 EBADF (Bad file descriptor)`. The log could not be moved out of the writable tree: strace runs inside the sandbox and must write it (tried: `Can't fopen ... Permission denied`, every injection cell SKIPPED). It now sits outside the program's HOME, TMPDIR and cwd; DESIGN says a program that looks for it can forge it. Test: `the_programs_own_bytes_cannot_pose_as_strace_results` (red before: `left: Some(1) right: Some(0)`).
   ```
   inject-write-eio-2     UNTESTED  0c    exit 0              11        11
   closed-stdout          DISCARD   5b    exit 0              11         -
   ```
4. **Fixed.** The baseline runs twice; when both outputs hash the same, rule 7 also fires on delivered bytes that differ from the baseline's. Nondeterministic output falls back to counts and the baseline line says so. New corpus fixture `c/warns-on-stdout.c` (152 rows now); with the old rule 7 the corpus test fails: `c/warns-on-stdout.c inject-write-enospc-1 want LIE got CORRECT rule 8 exit 0 delivered 10020/10000` (and the same for `inject-write-eio-2`).
   ```
   inject-write-eio-2     LIE       7     exit 0              12        36  sh: 1: echo: echo: I/O error
   ```
5. **Mitigated.** strace runs with `--seccomp-bpf`. A traced closed-stdout run that times out before any write to fd 1 failed is UNTESTED (new rule 0d), not HANG; after a failed write it is still HANG. A program that writes one byte at a time is still slowed past a short deadline: the dd example now gives `closed-stdout UNTESTED 0d`, UNTESTED 0c for the write injections, and exit 0. Raising `--timeout` remains the answer; the deadline is not scaled.
6. **Fixed.** Injection one-liners let strace print failed calls on stderr (`-Z -s 0 -e signal=none`). The survey requires strace's `(INJECTED)` line, and for write cells a `wc -c` count below the failure-free count. strace's `[pid N]` prefixes and its occasional `???(` fragment (gh, about 1 in 10 runs) are normalised. Unit tests: `a_reproducer_must_show_the_lie`, `pids_are_removed_with_their_padding`.
   ```
   write(1, ""..., 313)                    = -1 ENOSPC (No space left on device) (INJECTED)
   exit 0
   0
   ```
7. **Fixed** with 1: exit 2 and a message instead of UNTESTED rows and exit 0.
8. **Fixed.** Survey problems are either findings (not installed, drift, no reproduction: exit 1) or harness errors (exit 2). `TMPDIR=/nonexistent ... survey --check` now exits 2.
9. **Fixed.** `delivered` is `-` in text and `null` in JSON where nothing was measured; the page says "N bytes expected, none can be delivered".
10. **Fixed.** Control characters in the stderr column are shown as `\xNN`. Unit test `clip_shows_control_characters`. The backtick lead in `survey::code` is not addressed (no such line on the page).
11. **Fixed.** Every spawn holds one lock from creating its pipes until the child has exec'd (`Command::spawn` returns after exec), so no fork in another thread can copy the EPIPE read end. Not reproduced before or after.

After all changes: 48 tests pass (11 unit, 6 cli, 2 corpus, 19 producers, 2 vocabulary, 4 readme, 4 survey); the corpus verdict table and the survey's verdict table are unchanged apart from the new fixture; `survey --check` passes at `--jobs` 3, 6, 8, 12 and 16.
