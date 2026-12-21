//! Safe wrappers over macOS `libproc` for the `FindProcess` port in
//! `common/net/find_process_darwin.rs`.
//!
//! The Go baseline reaches `proc_pidinfo` / `proc_pidfdinfo` /
//! `proc_pidpath` through assembly trampolines plus `//go:linkname`
//! (see `common/net/find_process_darwin.s`). Rust links the C ABI
//! directly, so no trampoline is needed; this crate exists because the
//! main xray-rs crate forbids `unsafe` code. Every function here is a
//! safe API returning owned data, mirroring the xray-rs-window helper
//! used for the Windows table lookups.
//!
//! On non-macOS targets every function returns `Unsupported`, which
//! keeps this crate type-checkable on the Linux dev/VPS hosts. The
//! macOS FFI itself can only be exercised on a Mac.

use std::io;

/// `PROC_PIDLISTFDS` flavor for `proc_pidinfo`.
pub const PROC_PID_LIST_FDS: i32 = 1;
/// `PROC_PIDFDSOCKETINFO` flavor for `proc_pidfdinfo`.
pub const PROC_PID_FD_SOCKET_INFO: i32 = 3;
/// `PROC_ALL_PIDS` type for `proc_listpids`.
pub const PROC_ALL_PIDS: u32 = 1;
/// `PROC_PIDPATHINFO_MAXSIZE`.
pub const PROC_PID_PATH_MAX_SIZE: usize = 4096;

#[cfg(not(target_os = "macos"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "libproc is only available on macOS",
    )
}

/// All process IDs, the equivalent of the baseline's
/// `unix.SysctlKinfoProcSlice("kern.proc.all")` PID list.
pub fn list_all_pids() -> io::Result<Vec<i32>> {
    imp::list_all_pids()
}

/// Raw `proc_fdinfo` array for `pid` (`PROC_PIDLISTFDS`), sized with a
/// first query call exactly like the baseline's `darwinProcessFDs`.
/// An empty vec means the process reported no descriptors.
pub fn process_fds(pid: i32) -> io::Result<Vec<u8>> {
    imp::process_fds(pid)
}

/// Raw `socket_fdinfo` for one descriptor (`PROC_PIDFDSOCKETINFO`)
/// into a caller-sized buffer; returns the bytes the kernel wrote.
pub fn fd_socket_info(pid: i32, fd: i32, buffer_size: usize) -> io::Result<Vec<u8>> {
    imp::fd_socket_info(pid, fd, buffer_size)
}

/// Absolute executable path for `pid` (`proc_pidpath`).
pub fn process_path(pid: i32) -> io::Result<String> {
    imp::process_path(pid)
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::unsupported;
    use std::io;

    pub fn list_all_pids() -> io::Result<Vec<i32>> {
        Err(unsupported())
    }
    pub fn process_fds(_pid: i32) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }
    pub fn fd_socket_info(_pid: i32, _fd: i32, _buffer_size: usize) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }
    pub fn process_path(_pid: i32) -> io::Result<String> {
        Err(unsupported())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{
        PROC_ALL_PIDS, PROC_PID_FD_SOCKET_INFO, PROC_PID_LIST_FDS, PROC_PID_PATH_MAX_SIZE,
    };
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;

    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_listpids(
            type_: c_uint,
            typeinfo: c_uint,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }

    pub fn list_all_pids() -> io::Result<Vec<i32>> {
        // Sizing call first, then fill; retry once if the process table
        // grew between the two calls.
        for _ in 0..2 {
            // SAFETY: null buffer with size 0 is the documented sizing query.
            let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
            if needed <= 0 {
                return Err(last_error());
            }
            let mut pids = vec![0i32; needed as usize / size_of::<i32>() + 16];
            let capacity = (pids.len() * size_of::<i32>()) as c_int;
            // SAFETY: buffer holds `capacity` writable bytes.
            let written = unsafe {
                proc_listpids(
                    PROC_ALL_PIDS,
                    0,
                    pids.as_mut_ptr().cast::<c_void>(),
                    capacity,
                )
            };
            if written <= 0 {
                return Err(last_error());
            }
            if written < capacity {
                pids.truncate(written as usize / size_of::<i32>());
                return Ok(pids);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "process list kept growing",
        ))
    }

    pub fn process_fds(pid: i32) -> io::Result<Vec<u8>> {
        // SAFETY: null buffer with size 0 is the documented sizing query,
        // mirroring the baseline's darwinProcessFDs.
        let needed = unsafe { proc_pidinfo(pid, PROC_PID_LIST_FDS, 0, std::ptr::null_mut(), 0) };
        if needed < 0 {
            return Err(last_error());
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: buffer holds `needed` writable bytes.
        let written = unsafe {
            proc_pidinfo(
                pid,
                PROC_PID_LIST_FDS,
                0,
                buffer.as_mut_ptr().cast::<c_void>(),
                needed,
            )
        };
        if written < 0 {
            return Err(last_error());
        }
        buffer.truncate(written as usize);
        Ok(buffer)
    }

    pub fn fd_socket_info(pid: i32, fd: i32, buffer_size: usize) -> io::Result<Vec<u8>> {
        let mut buffer = vec![0u8; buffer_size];
        // SAFETY: buffer holds `buffer_size` writable bytes.
        let written = unsafe {
            proc_pidfdinfo(
                pid,
                fd,
                PROC_PID_FD_SOCKET_INFO,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer_size as c_int,
            )
        };
        if written < 0 {
            return Err(last_error());
        }
        buffer.truncate(written as usize);
        Ok(buffer)
    }

    pub fn process_path(pid: i32) -> io::Result<String> {
        let mut buffer = vec![0u8; PROC_PID_PATH_MAX_SIZE];
        // SAFETY: buffer holds PROC_PID_PATH_MAX_SIZE writable bytes.
        let written = unsafe {
            proc_pidpath(
                pid,
                buffer.as_mut_ptr().cast::<c_void>(),
                PROC_PID_PATH_MAX_SIZE as u32,
            )
        };
        if written < 0 {
            return Err(last_error());
        }
        buffer.truncate(written as usize);
        while buffer.last() == Some(&0) {
            buffer.pop();
        }
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
}
