//! The output failures a program is run under.

/// A system call on stdout that fault injection can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    Write,
    Fsync,
    Close,
}

impl Call {
    pub const ALL: [Call; 3] = [Call::Write, Call::Fsync, Call::Close];

    /// The syscall name, as strace spells it.
    pub fn name(self) -> &'static str {
        match self {
            Call::Write => "write",
            Call::Fsync => "fsync",
            Call::Close => "close",
        }
    }
}

/// An errno fault injection can return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    Enospc,
    Eio,
}

impl Errno {
    pub const ALL: [Errno; 2] = [Errno::Enospc, Errno::Eio];

    /// The symbol, as strace spells it.
    pub fn symbol(self) -> &'static str {
        match self {
            Errno::Enospc => "ENOSPC",
            Errno::Eio => "EIO",
        }
    }

    pub fn raw(self) -> i32 {
        match self {
            Errno::Enospc => libc::ENOSPC,
            Errno::Eio => libc::EIO,
        }
    }
}

/// Fail the `n`-th `call` on the stdout pipe with `errno`, through `strace --inject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Injection {
    pub call: Call,
    pub errno: Errno,
    /// 1-based index of the matching call that fails; later calls succeed.
    pub n: u32,
}

/// One way of making the program's standard output fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// stdout is `/dev/full`: every `write` fails with ENOSPC.
    DevFull,
    /// fd 1 is closed before `exec`: every `write` fails with EBADF.
    ClosedStdout,
    /// stdout is a pipe whose read end is already closed, SIGPIPE at its default action.
    EpipeSigpipeDefault,
    /// stdout is a pipe whose read end is already closed, SIGPIPE ignored: `write` fails with EPIPE.
    EpipeSigpipeIgnored,
    /// stdout is a pipe the harness drains; one call on it is made to fail.
    Inject(Injection),
}

impl Failure {
    /// The four failures made by wiring fd 1, without a tracer.
    pub const STDOUT: [Failure; 4] = [
        Failure::DevFull,
        Failure::ClosedStdout,
        Failure::EpipeSigpipeDefault,
        Failure::EpipeSigpipeIgnored,
    ];

    /// The injection cells run when none are named: each call and each errno
    /// at least once, and one later write so a program whose first write
    /// succeeded is also tested.
    pub const INJECT_DEFAULT: [Injection; 4] = [
        Injection {
            call: Call::Write,
            errno: Errno::Enospc,
            n: 1,
        },
        Injection {
            call: Call::Write,
            errno: Errno::Eio,
            n: 2,
        },
        Injection {
            call: Call::Fsync,
            errno: Errno::Eio,
            n: 1,
        },
        Injection {
            call: Call::Close,
            errno: Errno::Eio,
            n: 1,
        },
    ];

    /// Every cell run when none are named.
    pub fn default_matrix() -> Vec<Failure> {
        let mut v = Failure::STDOUT.to_vec();
        v.extend(Failure::INJECT_DEFAULT.map(Failure::Inject));
        v
    }

    pub fn name(self) -> String {
        match self {
            Failure::DevFull => "dev-full".into(),
            Failure::ClosedStdout => "closed-stdout".into(),
            Failure::EpipeSigpipeDefault => "epipe-sigpipe-default".into(),
            Failure::EpipeSigpipeIgnored => "epipe-sigpipe-ignored".into(),
            Failure::Inject(i) => format!(
                "inject-{}-{}-{}",
                i.call.name(),
                i.errno.symbol().to_ascii_lowercase(),
                i.n
            ),
        }
    }

    /// Parse a cell name: one of the four stdout failures, or
    /// `inject-<write|fsync|close>-<enospc|eio>-<n>` with `n >= 1`.
    pub fn from_name(name: &str) -> Option<Failure> {
        if let Some(f) = Failure::STDOUT.into_iter().find(|f| f.name() == name) {
            return Some(f);
        }
        let mut parts = name.strip_prefix("inject-")?.split('-');
        let call = parts.next()?;
        let errno = parts.next()?;
        let n: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some() || n == 0 {
            return None;
        }
        Some(Failure::Inject(Injection {
            call: Call::ALL.into_iter().find(|c| c.name() == call)?,
            errno: Errno::ALL
                .into_iter()
                .find(|e| e.symbol().eq_ignore_ascii_case(errno))?,
            n,
        }))
    }

    /// The errno the failing call on fd 1 returns under this failure.
    pub fn errno(self) -> i32 {
        match self {
            Failure::DevFull => libc::ENOSPC,
            Failure::ClosedStdout => libc::EBADF,
            Failure::EpipeSigpipeDefault | Failure::EpipeSigpipeIgnored => libc::EPIPE,
            Failure::Inject(i) => i.errno.raw(),
        }
    }

    /// Whether the child starts with SIGPIPE ignored.
    pub fn sigpipe_ignored(self) -> bool {
        self == Failure::EpipeSigpipeIgnored
    }

    /// Whether stdout is a pipe with no reader.
    pub fn is_epipe(self) -> bool {
        matches!(
            self,
            Failure::EpipeSigpipeDefault | Failure::EpipeSigpipeIgnored
        )
    }

    pub fn injection(self) -> Option<Injection> {
        match self {
            Failure::Inject(i) => Some(i),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for f in Failure::default_matrix() {
            assert_eq!(Failure::from_name(&f.name()), Some(f));
        }
        assert_eq!(
            Failure::from_name("inject-close-enospc-3"),
            Some(Failure::Inject(Injection {
                call: Call::Close,
                errno: Errno::Enospc,
                n: 3
            }))
        );
        for bad in [
            "dev-null",
            "inject-write-enospc-0",
            "inject-read-eio-1",
            "inject-write-eperm-1",
            "inject-write-eio",
            "inject-write-eio-1-2",
        ] {
            assert_eq!(Failure::from_name(bad), None, "{bad}");
        }
    }
}
