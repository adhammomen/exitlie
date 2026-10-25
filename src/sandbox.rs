//! Write and network confinement for the program under test, using Landlock.
//!
//! The ruleset is built in the parent. The child only calls `prctl` and
//! `landlock_restrict_self` between `fork` and `exec`, both async-signal-safe.
//! Reads and execution stay unrestricted: the program must be able to load
//! itself. Writes are allowed beneath the work directory and to `/dev/null`
//! and `/dev/full`. From Landlock ABI 4, TCP bind and connect are denied.
//! UDP and Unix sockets are not covered by Landlock and stay open.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const FS_WRITE_FILE: u64 = 1 << 1;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13; // ABI 2
const FS_TRUNCATE: u64 = 1 << 14; // ABI 3

const NET_BIND_TCP: u64 = 1 << 0; // ABI 4
const NET_CONNECT_TCP: u64 = 1 << 1; // ABI 4

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A prepared Landlock ruleset, applied to each child just before `exec`.
#[derive(Debug)]
pub struct Sandbox {
    ruleset: OwnedFd,
    /// Landlock ABI version the kernel reports.
    pub abi: i32,
    /// Whether TCP bind/connect are denied (ABI 4 and later).
    pub network_denied: bool,
}

/// The Landlock ABI version, or an error when Landlock is unavailable.
pub fn landlock_abi() -> io::Result<i32> {
    // SAFETY: the version query takes a null attribute pointer and size 0.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if v < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(v as i32)
    }
}

impl Sandbox {
    /// Build a ruleset that allows writes only beneath `writable`.
    pub fn new(writable: &Path) -> io::Result<Sandbox> {
        let abi = landlock_abi()?;
        let mut write_access = FS_WRITE_FILE
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            write_access |= FS_REFER;
        }
        if abi >= 3 {
            write_access |= FS_TRUNCATE;
        }
        let network_denied = abi >= 4;
        let attr = RulesetAttr {
            handled_access_fs: write_access,
            handled_access_net: if network_denied {
                NET_BIND_TCP | NET_CONNECT_TCP
            } else {
                0
            },
        };
        // With ABI < 4 the kernel rejects a struct that carries the net field,
        // so pass only the fs half.
        let attr_size = if network_denied {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        // SAFETY: `attr` is a valid, initialised ruleset attribute of `attr_size` bytes.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                attr_size,
                0u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the syscall returned a fresh fd that we now own.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };

        let file_write = FS_WRITE_FILE | if abi >= 3 { FS_TRUNCATE } else { 0 };
        add_path_rule(&ruleset, writable, write_access)?;
        add_path_rule(&ruleset, Path::new("/dev/null"), file_write)?;
        add_path_rule(&ruleset, Path::new("/dev/full"), file_write)?;
        Ok(Sandbox {
            ruleset,
            abi,
            network_denied,
        })
    }

    /// The raw ruleset fd, for [`restrict_self`] in the child.
    pub fn ruleset_fd(&self) -> RawFd {
        self.ruleset.as_raw_fd()
    }
}

fn add_path_rule(ruleset: &OwnedFd, path: &Path, access: u64) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `c` is a valid NUL-terminated path.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh fd from `open`.
    let parent = unsafe { OwnedFd::from_raw_fd(fd) };
    let rule = PathBeneathAttr {
        allowed_access: access,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: `rule` is a valid path-beneath attribute; both fds are open.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &rule as *const PathBeneathAttr,
            0u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Confine the calling process with a prepared ruleset. Async-signal-safe:
/// meant to run in the child between `fork` and `exec`.
pub fn restrict_self(ruleset_fd: RawFd) -> io::Result<()> {
    // SAFETY: plain syscalls with integer arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
