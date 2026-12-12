//! A safe, narrow boundary around macOS kernel process incarnation queries.
//!
//! Kernel process identities and original argv boundaries are not exposed by `ps`. These FFI calls avoid
//! depending on an installed Python runtime while keeping ciao-host's unsafe-code prohibition.

#![deny(unsafe_op_in_unsafe_fn)]

/// Configures a child `Command` to start in a new POSIX session (`setsid`) before `exec`,
/// detaching it from the parent's controlling terminal and process group so `SIGINT`/`SIGHUP`
/// directed at an interactive setup session cannot terminate a detached background daemon.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn detach_session(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    // SAFETY: `setsid(2)` is async-signal-safe per POSIX.1-2008 and performs no heap allocation
    // or locking between `fork` and `exec`.
    unsafe {
        command.pre_exec(|| {
            if nix::libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(any(target_os = "macos", test))]
const MAX_KERNEL_ARGUMENT_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "macos", test))]
const MAX_ARGUMENT_BYTES: usize = 64 * 1024;
#[cfg(any(target_os = "macos", test))]
const MAX_ARGUMENTS: usize = 256;
#[cfg(target_os = "macos")]
const MAX_SAME_USER_PIDS: usize = 8192;

/// Lists positive PIDs owned by the effective user via `proc_listpids(PROC_UID_ONLY)` without
/// spawning `ps`. Returns `None` on kernel error or buffer saturation so callers can fall back to
/// bounded `ps` rather than miss a matching process on an overloaded table.
#[cfg(target_os = "macos")]
pub fn same_user_process_ids() -> Option<Vec<u32>> {
    use nix::libc;
    // XNU `<sys/proc_info.h>`: `#define PROC_UID_ONLY 4`
    const PROC_UID_ONLY: u32 = 4;

    let uid = nix::unistd::Uid::effective().as_raw();
    let mut pids = vec![0 as libc::pid_t; MAX_SAME_USER_PIDS];
    let byte_capacity =
        libc::c_int::try_from(pids.len().checked_mul(std::mem::size_of::<libc::pid_t>())?).ok()?;
    // SAFETY: `pids` is a contiguous initialized buffer of `byte_capacity` bytes; `proc_listpids`
    // writes at most `byte_capacity` bytes of `pid_t` entries and retains no pointer.
    let bytes_written =
        unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, pids.as_mut_ptr().cast(), byte_capacity) };
    if bytes_written <= 0 || bytes_written >= byte_capacity {
        return None;
    }
    let count = usize::try_from(bytes_written).ok()? / std::mem::size_of::<libc::pid_t>();
    let mut out: Vec<u32> = pids[..count]
        .iter()
        .copied()
        .filter(|&pid| pid > 0)
        .filter_map(|pid| u32::try_from(pid).ok())
        .collect();
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// Kernel-reported executable path, independent of argv[0] and the caller's PATH.
/// The path can change on disk, so it is not a handle to the running image.
#[cfg(target_os = "macos")]
pub fn executable_path(pid: u32) -> Option<std::path::PathBuf> {
    use nix::libc;
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

    let pid = libc::pid_t::try_from(pid).ok().filter(|&pid| pid > 0)?;
    let mut buffer = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is writable for its full length and proc_pidpath retains no pointer.
    let size = unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    let bytes = buffer.get(..usize::try_from(size).ok()?)?;
    let path = Path::new(OsStr::from_bytes(bytes));
    (bytes.len() < buffer.len() && path.is_absolute()).then(|| path.to_owned())
}

/// Returns original argv only. The bounded kernel buffer also contains environment data; parsing
/// stops at argc and never returns, logs, or includes that remainder in an error.
#[cfg(target_os = "macos")]
pub fn native_arguments(pid: u32) -> Option<Vec<String>> {
    use nix::libc;

    if pid == 0 {
        return None;
    }
    let pid = libc::pid_t::try_from(pid).ok()?;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buffer = vec![0u8; MAX_KERNEL_ARGUMENT_BYTES];
    let mut size = buffer.len();
    // SAFETY: mib has the three integers required by KERN_PROCARGS2. buffer is writable for
    // size bytes, size points to its initialized length, and no new kernel value is supplied.
    let read = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    // XNU can return a full-size suffix when its argument area exceeds the supplied buffer.
    // Reject saturation, even on syscall success, rather than parse environment as argv.
    if read != 0 || size >= buffer.len() {
        return None;
    }
    parse_arguments(&buffer[..size])
}

#[cfg(any(target_os = "macos", test))]
fn parse_arguments(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() >= MAX_KERNEL_ARGUMENT_BYTES {
        return None;
    }
    let argc = i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok()?;
    if argc == 0 || argc > MAX_ARGUMENTS {
        return None;
    }
    let executable_end = bytes.get(4..)?.iter().position(|&byte| byte == 0)? + 4;
    let executable_bytes = executable_end - 4 + 1;
    if executable_bytes <= 1 || executable_bytes > 4096 {
        return None;
    }
    std::str::from_utf8(&bytes[4..executable_end]).ok()?;
    // XNU aligns the executable_path= string region to an 8-byte pointer before argv.
    // Its hidden prefix is 16 bytes, so the exposed path has the same alignment. Skipping
    // every NUL instead would lose an empty argv[0] and spill one environment entry into argv.
    let start = 4 + executable_bytes.next_multiple_of(8);
    if bytes
        .get(executable_end + 1..start)?
        .iter()
        .any(|&byte| byte != 0)
    {
        return None;
    }
    let mut cursor = start;
    let mut arguments = Vec::with_capacity(argc);
    for _ in 0..argc {
        let end = bytes.get(cursor..)?.iter().position(|&byte| byte == 0)? + cursor;
        if end + 1 - start > MAX_ARGUMENT_BYTES {
            return None;
        }
        arguments.push(std::str::from_utf8(&bytes[cursor..end]).ok()?.to_owned());
        cursor = end + 1;
    }
    Some(arguments)
}

/// Returns a canonical boot UUID and kernel process-unique ID, or no identity when inspection
/// is incomplete or the PID changed incarnation between reads. The caller separately binds PID.
#[cfg(target_os = "macos")]
pub fn native_identity(pid: u32) -> Option<String> {
    use nix::libc;

    if pid == 0 {
        return None;
    }
    let pid = libc::pid_t::try_from(pid).ok()?;
    let mut boot = [0u8; 37];
    let mut size = boot.len();
    // SAFETY: boot is a writable buffer of size bytes; no new sysctl value is supplied.
    let read = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            boot.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 || size != boot.len() {
        return None;
    }
    identity_from_records(&boot, unique_id(pid)?, unique_id(pid)?)
}

#[cfg(target_os = "macos")]
fn unique_id(pid: nix::libc::pid_t) -> Option<u64> {
    Some(lineage(pid)?.0)
}

#[cfg(target_os = "macos")]
fn lineage(pid: nix::libc::pid_t) -> Option<(u64, u64)> {
    // XNU proc_uniqidentifierinfo (PROC_PIDUNIQIDENTIFIERINFO, flavor 17).
    #[repr(C)]
    #[derive(Default)]
    struct UniqueInfo {
        executable_uuid: [u8; 16],
        unique_id: u64,
        parent_unique_id: u64,
        reserved: [u64; 3],
    }
    const _: () = assert!(
        std::mem::size_of::<UniqueInfo>() == 56
            && std::mem::align_of::<UniqueInfo>() == 8
            && std::mem::offset_of!(UniqueInfo, unique_id) == 16
            && std::mem::offset_of!(UniqueInfo, parent_unique_id) == 24
            && std::mem::offset_of!(UniqueInfo, reserved) == 32
    );
    let mut info = UniqueInfo::default();
    let size = 56;
    // SAFETY: info has the checked size and alignment of the flavor-17 kernel structure;
    // proc_pidinfo writes at most size bytes and retains no pointer to the stack buffer.
    let read =
        unsafe { nix::libc::proc_pidinfo(pid, 17, 1, std::ptr::from_mut(&mut info).cast(), size) };
    (read == size && info.unique_id != 0).then_some((info.unique_id, info.parent_unique_id))
}

/// Find the nearest recognized signer in the running, same-user process tree. Check
/// kernel parent identities across every hop, including through unsigned shells.
/// Neither executable paths on disk nor a reused PID can supply the signature.
#[cfg(target_os = "macos")]
pub fn signed_ancestor<T>(
    pid: u32,
    max_depth: usize,
    classify: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    use nix::libc;

    let uid = nix::unistd::Uid::effective().as_raw();
    let mut pid = libc::pid_t::try_from(pid).ok()?;
    let mut expected = None;
    for _ in 0..max_depth {
        if pid <= 1 {
            return None;
        }
        let (id, parent) = lineage(pid)?;
        if expected.is_some_and(|prior| prior != id) {
            return None;
        }
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = std::mem::size_of_val(&info) as libc::c_int;
        // SAFETY: proc_pidinfo fills the complete C structure on a full-sized read.
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if read != size {
            return None;
        }
        // SAFETY: a short or failed read returned above.
        let info = unsafe { info.assume_init() };
        if info.pbi_uid != uid || info.pbi_pid != pid as u32 {
            return None;
        }
        let found = signing_identifier(pid).as_deref().and_then(&classify);
        if lineage(pid)? != (id, parent) {
            return None;
        }
        if found.is_some() {
            return found;
        }
        expected = Some(parent);
        pid = libc::pid_t::try_from(info.pbi_ppid).ok()?;
    }
    None
}

#[cfg(target_os = "macos")]
fn signing_identifier(pid: nix::libc::pid_t) -> Option<String> {
    use nix::libc;
    unsafe extern "C" {
        fn csops(pid: libc::pid_t, op: u32, buf: *mut libc::c_void, len: usize) -> libc::c_int;
    }
    // XNU codesign.h. Exclude ad hoc signatures, including binaries merely
    // renamed or locally re-signed with a matching identifier.
    const CS_OPS_STATUS: u32 = 0;
    const CS_OPS_IDENTITY: u32 = 11;
    const CS_VALID: u32 = 1;
    const CS_ADHOC: u32 = 2;
    let mut flags = 0u32;
    let mut blob = [0u8; 256];
    // SAFETY: both query-only operations take writable buffers of the indicated sizes.
    unsafe {
        if csops(pid, CS_OPS_STATUS, std::ptr::from_mut(&mut flags).cast(), 4) != 0
            || flags & (CS_VALID | CS_ADHOC) != CS_VALID
            || csops(pid, CS_OPS_IDENTITY, blob.as_mut_ptr().cast(), blob.len()) != 0
        {
            return None;
        }
    }
    // CS_GenericBlob has a big-endian length including its header and trailing NUL.
    let len = u32::from_be_bytes(blob[4..8].try_into().ok()?) as usize;
    let name = std::ffi::CStr::from_bytes_with_nul(blob.get(8..len)?).ok()?;
    Some(name.to_str().ok()?.to_owned())
}

#[cfg(any(target_os = "macos", test))]
fn identity_from_records(boot: &[u8], first: u64, second: u64) -> Option<String> {
    if boot.len() != 37 || boot[36] != 0 || first == 0 || first != second {
        return None;
    }
    let boot = std::str::from_utf8(&boot[..36]).ok()?;
    if !boot.bytes().enumerate().all(|(index, byte)| {
        if [8, 13, 18, 23].contains(&index) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    }) {
        return None;
    }
    Some(format!("macos:{}:{first}", boot.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argument_record(executable: &[u8], arguments: &[&[u8]], environment: &[u8]) -> Vec<u8> {
        let mut bytes = i32::try_from(arguments.len())
            .unwrap()
            .to_ne_bytes()
            .to_vec();
        bytes.extend_from_slice(executable);
        bytes.push(0);
        while (bytes.len() - 4) % 8 != 0 {
            bytes.push(0);
        }
        for argument in arguments {
            bytes.extend_from_slice(argument);
            bytes.push(0);
        }
        bytes.extend_from_slice(environment);
        bytes
    }

    #[test]
    fn arguments_keep_boundaries_empty_values_and_never_include_environment() {
        for length in 1..=8 {
            let executable = vec![b'x'; length];
            for expected in [
                vec![
                    b"codex".as_slice(),
                    b"-c",
                    b"notify=[\"a b\"]",
                    b"app-server",
                    b"",
                ],
                vec![b"".as_slice(), b"", b"argument with spaces", b""],
            ] {
                let record = argument_record(
                    &executable,
                    &expected,
                    b"CIAO_TEST_SECRET=must_not_be_an_argument\0\xff\0",
                );
                assert_eq!(
                    parse_arguments(&record).unwrap(),
                    expected
                        .iter()
                        .map(|value| std::str::from_utf8(value).unwrap().to_string())
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn arguments_refuse_incomplete_invalid_or_oversized_kernel_records() {
        for header in [-1i32, 0, 257] {
            let mut record = argument_record(b"/x", &[b"codex"], b"");
            record[..4].copy_from_slice(&header.to_ne_bytes());
            assert!(parse_arguments(&record).is_none());
        }
        for malformed in [
            Vec::new(),
            vec![1, 0, 0],
            argument_record(b"", &[b"codex"], b""),
            argument_record(b"\xff", &[b"codex"], b""),
            argument_record(b"/x", &[b"\xff"], b""),
        ] {
            assert!(parse_arguments(&malformed).is_none());
        }
        let mut missing_nul = argument_record(b"/x", &[b"codex"], b"");
        missing_nul.pop();
        assert!(parse_arguments(&missing_nul).is_none());
        let mut bad_padding = argument_record(b"/x", &[b"codex"], b"");
        bad_padding[7] = b'x';
        assert!(parse_arguments(&bad_padding).is_none());
        let mut missing_argument = argument_record(b"/x", &[b"codex"], b"");
        missing_argument[..4].copy_from_slice(&2i32.to_ne_bytes());
        assert!(parse_arguments(&missing_argument).is_none());

        let maximum = vec![b'x'; MAX_ARGUMENT_BYTES - 1];
        assert!(parse_arguments(&argument_record(b"/x", &[&maximum], b"")).is_some());
        let oversized = vec![b'x'; MAX_ARGUMENT_BYTES];
        assert!(parse_arguments(&argument_record(b"/x", &[&oversized], b"")).is_none());
        assert_eq!(
            parse_arguments(&argument_record(
                b"/x",
                &vec![b"".as_slice(); MAX_ARGUMENTS],
                b""
            ))
            .unwrap()
            .len(),
            MAX_ARGUMENTS
        );
        let mut saturated = argument_record(b"/x", &[b"codex"], b"");
        saturated.resize(MAX_KERNEL_ARGUMENT_BYTES, 0);
        assert!(parse_arguments(&saturated).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_arguments_preserve_empty_argv_zero_and_all_executable_path_alignments() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        assert!(native_arguments(0).is_none());
        assert!(native_arguments(u32::MAX).is_none());
        let directory =
            std::env::temp_dir().join(format!("ciao-native-argv-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        for length in 1..=8 {
            let executable = directory.join("x".repeat(length));
            std::os::unix::fs::symlink("/bin/sleep", &executable).unwrap();
            let alias = if length % 2 == 0 {
                ""
            } else {
                "sleep with spaces"
            };
            let mut child = Command::new(&executable)
                .arg0(alias)
                .arg("30")
                .env_clear()
                .env("CIAO_TEST_SECRET", "must_not_be_an_argument")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let arguments = native_arguments(pid);
            child.kill().unwrap();
            child.wait().unwrap();
            std::fs::remove_file(&executable).unwrap();
            assert_eq!(arguments, Some(vec![alias.to_owned(), "30".to_owned()]));
            assert!(native_arguments(pid).is_none());
        }
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn identity_requires_a_complete_boot_uuid_and_consistent_unique_id() {
        let boot = b"12345678-1234-1234-1234-123456789ABC\0";
        let identity = identity_from_records(boot, 12345, 12345).unwrap();
        assert_eq!(identity, "macos:12345678-1234-1234-1234-123456789abc:12345");
        assert_ne!(
            Some(identity.clone()),
            identity_from_records(boot, 12346, 12346)
        );
        assert_ne!(
            Some(identity),
            identity_from_records(b"12345678-1234-1234-1234-123456789ABD\0", 12345, 12345)
        );
        assert!(identity_from_records(boot, 12345, 12346).is_none());
        assert!(identity_from_records(boot, 0, 0).is_none());
        for malformed in [
            b"".as_slice(),
            b"12345678-1234-1234-1234-123456789ABC",
            b"12345678-1234-1234-1234-123456789ABC\n",
            b"12345678-1234-1234-1234-123456789ABG\0",
            b"12345678-1234-1234-1234-123456789ABC\0\0",
            b"12345678-1234-1234-1234-123456789AB\0\0",
        ] {
            assert!(identity_from_records(malformed, 1, 1).is_none());
        }
        assert_eq!(
            identity_from_records(boot, u64::MAX, u64::MAX)
                .unwrap()
                .len(),
            63
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn signed_lineage_uses_kernel_identity_through_a_live_child_only() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        // Block each shell on its open stdin until the test finishes inspection.
        let mut parent = Command::new("/bin/bash")
            .env_clear()
            .args(["-c", "/bin/bash -c 'echo $$; read line'; exit 0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pid = String::new();
        BufReader::new(parent.stdout.take().unwrap())
            .read_line(&mut pid)
            .unwrap();
        let pid = pid.trim().parse().unwrap();
        let seen = std::cell::Cell::new(0);
        let result = signed_ancestor(pid, 2, |id| {
            if id == "com.apple.bash" {
                seen.set(seen.get() + 1);
            }
            (seen.get() == 2).then_some(())
        });
        drop(parent.stdin.take());
        parent.wait().unwrap();
        assert_ne!(pid, parent.id());
        assert_eq!(result, Some(()));
        assert_eq!(signed_ancestor(pid, 2, |_| Some(())), None);
        assert_eq!(signed_ancestor(0, 2, |_| Some(())), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_identity_is_stable_distinguishes_processes_and_disappears_after_exit() {
        use std::process::{Command, Stdio};

        assert!(native_identity(0).is_none());
        assert!(native_identity(u32::MAX).is_none());
        let own = native_identity(std::process::id()).expect("the kernel identifies this process");
        assert_eq!(native_identity(std::process::id()), Some(own.clone()));
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let first = native_identity(pid);
        let second = native_identity(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        let first = first.expect("the kernel identifies a live child");
        assert_ne!(
            first, own,
            "simultaneous PIDs have distinct kernel unique IDs"
        );
        assert_eq!(second, Some(first), "a live incarnation stays unchanged");
        assert!(
            native_identity(pid).is_none(),
            "a reaped PID has no kernel identity"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn detach_session_makes_child_its_own_session_leader() {
        use std::process::{Command, Stdio};

        let mut command = Command::new("/bin/sleep");
        command
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach_session(&mut command);
        let mut child = command.spawn().unwrap();
        let pid = child.id() as nix::libc::pid_t;
        // SAFETY: `getsid` reads only kernel process metadata for the live child and self.
        let child_sid = unsafe { nix::libc::getsid(pid) };
        let parent_sid = unsafe { nix::libc::getsid(0) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(child_sid, pid);
        assert_ne!(child_sid, parent_sid);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn same_user_process_ids_includes_current_process() {
        let pids = same_user_process_ids().expect("effective user process list should succeed");
        assert!(pids.contains(&std::process::id()));
        assert!(!pids.contains(&0));
    }
}
