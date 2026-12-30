//! Windows building blocks shared by the CLI and the agent.
//!
//! The named pipe that replaces the Unix socket, process helpers, and what
//! keeps other accounts and programs away from the unlocked vault.

pub mod hello;
pub mod prompt;
mod ui;

use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;

use windows::core::{Owned, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_ACCESS_DENIED, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_SHARING_VIOLATION, HANDLE, HANDLE_FLAGS,
    HANDLE_FLAG_INHERIT, HLOCAL, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    SECURITY_IDENTIFICATION,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess,
    OpenEventW, OpenProcess, OpenProcessToken, SetEvent,
    SetProcessWorkingSetSize, WaitForMultipleObjects, WaitForSingleObject,
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
    EVENT_MODIFY_STATE, INFINITE, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};

pub(crate) fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn raw_handle(file: &std::fs::File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

// ---------------------------------------------------------------- identity

fn sid_string(sid: PSID) -> windows::core::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: `sid` is valid for the call; the returned string is freed
    // below, after it was copied.
    unsafe {
        ConvertSidToStringSidW(sid, &raw mut text)?;
        let res = text.to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(res.unwrap_or_default())
    }
}

/// The SID of the account this process runs as, e.g. `S-1-5-21-…-1001`.
pub fn user_sid() -> windows::core::Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: plain calls with valid out pointers. The buffer is u64 so that
    // the TOKEN_USER at its start is aligned.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token)?;
        let token = Owned::new(token);
        let mut len = 0;
        // fails with ERROR_INSUFFICIENT_BUFFER and reports the size
        let _ = GetTokenInformation(*token, TokenUser, None, 0, &raw mut len);
        let mut buf =
            vec![0_u64; usize::try_from(len).unwrap_or(0).div_ceil(8).max(8)];
        let size = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        GetTokenInformation(
            *token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            size,
            &raw mut len,
        )?;
        sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// A security descriptor parsed from SDDL.
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: an owned, never modified heap allocation.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> windows::core::Result<Self> {
        let sddl = wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: NUL-terminated input, valid out pointer; freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &raw mut sd,
                None,
            )?;
        }
        Ok(Self(sd))
    }

    /// Full access for this account, nothing for anybody else. The default
    /// for a named pipe lets every account on the computer read from it.
    pub fn current_user_only() -> windows::core::Result<Self> {
        let sid = user_sid()?;
        Self::from_sddl(&format!("O:{sid}G:{sid}D:P(A;;GA;;;{sid})"))
    }

    /// Valid while `self` is alive.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
                .unwrap_or(0),
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptor…, freed once.
        unsafe {
            LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

// ---------------------------------------------------------------- pipe

/// Connect to one of the agent's named pipes.
///
/// Pipe names are global to the computer, so another account could create
/// ours before the agent does: refuse a pipe this account does not own.
pub fn connect_pipe(
    path: &std::path::Path,
) -> std::io::Result<std::fs::File> {
    let name = wide(path);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(10);
    let pipe = loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            // the server may learn who we are, not act as us
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(path)
        {
            Ok(pipe) => break pipe,
            // every instance is taken: the agent creates the next one as
            // soon as it has accepted a client
            Err(e)
                if e.raw_os_error() == win32_code(ERROR_PIPE_BUSY.0)
                    && std::time::Instant::now() < deadline =>
            {
                // SAFETY: NUL-terminated name.
                let _ = unsafe {
                    windows::Win32::System::Pipes::WaitNamedPipeW(
                        PCWSTR(name.as_ptr()),
                        1000,
                    )
                };
            }
            Err(e) => return Err(e),
        }
    };
    if owner_sid(&pipe)? != user_sid()? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} belongs to another account", path.display()),
        ));
    }
    Ok(pipe)
}

/// The agent's end of a named pipe only this account can open.
pub struct PipeListener {
    name: std::path::PathBuf,
    sd: SecurityDescriptor,
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl std::fmt::Debug for PipeListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name.display())
    }
}

impl PipeListener {
    /// Fails if the pipe already exists, whoever created it. Must be called
    /// from within a tokio runtime.
    pub fn bind(name: std::path::PathBuf) -> std::io::Result<Self> {
        let sd = SecurityDescriptor::current_user_only()?;
        let next = Self::instance(&name, &sd, true)?;
        Ok(Self { name, sd, next })
    }

    fn instance(
        name: &std::path::Path,
        sd: &SecurityDescriptor,
        first: bool,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer>
    {
        let mut attributes = sd.attributes();
        // SAFETY: a valid SECURITY_ATTRIBUTES that outlives the call.
        unsafe {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    name,
                    (&raw mut attributes).cast(),
                )
        }
    }

    pub async fn accept(
        &mut self,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer>
    {
        loop {
            let connected = self.next.connect().await;
            // Always have an instance waiting, or clients would find no pipe
            // at all and think that the agent is gone.
            let pipe = std::mem::replace(
                &mut self.next,
                Self::instance(&self.name, &self.sd, false)?,
            );
            match connected {
                Ok(()) => return Ok(pipe),
                // that client left again before it was accepted
                Err(e) if e.raw_os_error() == win32_code(ERROR_NO_DATA.0) => {
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Wait until somebody listens on the pipe `path`; false if nobody does in
/// time.
pub fn wait_for_pipe(
    path: &std::path::Path,
    timeout: std::time::Duration,
) -> bool {
    let name = wide(path);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // SAFETY: NUL-terminated name.
        let listening = unsafe {
            windows::Win32::System::Pipes::WaitNamedPipeW(
                PCWSTR(name.as_ptr()),
                100,
            )
        };
        if listening.as_bool() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn win32_code(code: u32) -> Option<i32> {
    i32::try_from(code).ok()
}

fn owner_sid(pipe: &std::fs::File) -> windows::core::Result<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid handle and out pointers; `owner` points into `sd`, which
    // is freed after use.
    unsafe {
        GetSecurityInfo(
            raw_handle(pipe),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            Some(&raw mut sd),
        )
        .ok()?;
        let sid = sid_string(owner);
        LocalFree(Some(HLOCAL(sd.0)));
        sid
    }
}

// ---------------------------------------------------------------- processes

/// A process the caller can wait for. Opened once, so a reused process id
/// cannot be mistaken for it.
pub struct Process(Owned<HANDLE>);

impl Process {
    /// `None` when no such process is running.
    pub fn open(pid: u32) -> Option<Self> {
        // SAFETY: plain call; the handle is owned from here on.
        let process = unsafe {
            Self(Owned::new(
                OpenProcess(PROCESS_SYNCHRONIZE, false, pid).ok()?,
            ))
        };
        process.is_running().then_some(process)
    }

    pub fn is_running(&self) -> bool {
        // SAFETY: valid handle.
        unsafe { WaitForSingleObject(*self.0, 0) == WAIT_TIMEOUT }
    }

    pub fn wait(&self) {
        // SAFETY: valid handle.
        unsafe {
            WaitForSingleObject(*self.0, INFINITE);
        }
    }
}

/// Executable names of this process's ancestors, nearest first.
pub fn ancestors(limit: usize) -> Vec<String> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW,
        PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };

    let mut table = std::collections::HashMap::new();
    // SAFETY: the entry's size is set as the API requires.
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        else {
            return Vec::new();
        };
        let snapshot = Owned::new(snapshot);
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
            ..Default::default()
        };
        let mut more = Process32FirstW(*snapshot, &raw mut entry);
        while more.is_ok() {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            table.insert(
                entry.th32ProcessID,
                (
                    entry.th32ParentProcessID,
                    String::from_utf16_lossy(&entry.szExeFile[..len]),
                ),
            );
            more = Process32NextW(*snapshot, &raw mut entry);
        }
    }

    let mut names = Vec::new();
    let mut pid = std::process::id();
    while names.len() < limit {
        // remove: process ids are reused, so the chain could have a loop
        let Some((parent, _)) = table.remove(&pid) else {
            break;
        };
        let Some((_, name)) = table.get(&parent) else {
            break;
        };
        names.push(
            name.strip_suffix(".exe")
                .map_or_else(|| name.clone(), str::to_string),
        );
        pid = parent;
    }
    names
}

/// Rename `from` over `to`, which other processes may be reading.
///
/// Readers of the old file keep it. Virus scanners and indexers open new files
/// for a moment without allowing that, hence the retries.
pub fn replace_file(
    from: tempfile::NamedTempFile,
    to: &std::path::Path,
) -> std::io::Result<()> {
    let from = from.into_temp_path();
    let mut attempts = 0;
    loop {
        match std::fs::rename(&from, to) {
            Err(e)
                if attempts < 50
                    && [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION]
                        .iter()
                        .any(|c| e.raw_os_error() == win32_code(c.0)) =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

/// Take an exclusive lock that lasts until `file` is closed; false when
/// another process has it.
///
/// Windows locks are mandatory, so the locked byte is far past the end of the
/// file: other processes must still be able to read the contents.
pub fn try_lock_exclusive(file: &std::fs::File) -> bool {
    use windows::Win32::System::IO::{
        OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0,
    };

    let mut overlapped = OVERLAPPED {
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: 0,
                OffsetHigh: 1,
            },
        },
        ..Default::default()
    };
    // SAFETY: valid handle; the call is synchronous, so `overlapped` outlives
    // it.
    unsafe {
        LockFileEx(
            raw_handle(file),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            None,
            1,
            0,
            &raw mut overlapped,
        )
        .is_ok()
    }
}

// ---------------------------------------------------------------- agent start

/// Signalled by the agent once it is listening.
pub struct StartupEvent {
    name: String,
    handle: Owned<HANDLE>,
}

impl StartupEvent {
    pub fn new() -> windows::core::Result<Self> {
        let name =
            format!(r"Local\bitwarden-use-agent-{}", uuid::Uuid::new_v4());
        let wide_name = wide(&name);
        let sd = SecurityDescriptor::current_user_only()?;
        let attributes = sd.attributes();
        // SAFETY: NUL-terminated name; the attributes outlive the call.
        let handle = unsafe {
            Owned::new(CreateEventW(
                Some(&raw const attributes),
                true,
                false,
                PCWSTR(wide_name.as_ptr()),
            )?)
        };
        Ok(Self { name, handle })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn signal(name: &str) -> windows::core::Result<()> {
        let name = wide(name);
        // SAFETY: NUL-terminated name; the handle is closed on drop.
        unsafe {
            let event = Owned::new(OpenEventW(
                EVENT_MODIFY_STATE,
                false,
                PCWSTR(name.as_ptr()),
            )?);
            SetEvent(*event)
        }
    }
}

pub enum Started {
    /// The agent signalled `event`.
    Ready,
    /// The agent exited first, with this code.
    Exited(i32),
}

/// Run `exe arg` in the background and wait until it signals `event` or
/// exits.
///
/// It inherits no handles at all. `std::process::Command` always lets a child
/// inherit, and the agent outlives the command that started it: holding on to
/// that command's stdout pipe would leave whoever is reading it (a script, an
/// AI agent) waiting for an end of file that never comes.
pub fn spawn_background(
    exe: &std::path::Path,
    arg: &str,
    event: &StartupEvent,
) -> windows::core::Result<Started> {
    let exe_wide = wide(exe);
    let command_line = {
        let mut s = std::ffi::OsString::from("\"");
        s.push(exe);
        s.push("\" ");
        s.push(arg);
        s
    };
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        ..Default::default()
    };
    // Never the caller's directory: a running process keeps its current
    // directory from being renamed or deleted.
    let directory = exe.parent().map(wide);
    let create = |flags: PROCESS_CREATION_FLAGS| {
        let mut command_line = wide(&command_line);
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: NUL-terminated strings, a mutable command line as the API
        // requires, and valid structures that outlive the call.
        unsafe {
            CreateProcessW(
                PCWSTR(exe_wide.as_ptr()),
                Some(PWSTR(command_line.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                None,
                directory
                    .as_ref()
                    .map_or_else(PCWSTR::null, |d| PCWSTR(d.as_ptr())),
                &raw const startup,
                &raw mut info,
            )?;
            drop(Owned::new(info.hThread));
            Ok::<_, windows::core::Error>(Owned::new(info.hProcess))
        }
    };
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    // Terminals and AI tools often run commands in a job that is killed when
    // the command ends. Leave it if the job allows that.
    let process = match create(flags | CREATE_BREAKAWAY_FROM_JOB) {
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
            create(flags)?
        }
        other => other?,
    };
    // SAFETY: valid handles and out pointer.
    unsafe {
        let which = WaitForMultipleObjects(
            &[*event.handle, *process],
            false,
            INFINITE,
        );
        if which == WAIT_OBJECT_0 {
            return Ok(Started::Ready);
        }
        let mut code = 1;
        GetExitCodeProcess(*process, &raw mut code)?;
        Ok(Started::Exited(i32::try_from(code).unwrap_or(1)))
    }
}

/// Send this process's stdout or stderr to `file` from now on.
pub fn redirect_std(
    which: windows::Win32::System::Console::STD_HANDLE,
    file: std::fs::File,
) -> windows::core::Result<()> {
    let handle = raw_handle(&file);
    // SAFETY: the handle stays valid: `file` is deliberately leaked below.
    unsafe {
        SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;
        windows::Win32::System::Console::SetStdHandle(which, handle)?;
    }
    std::mem::forget(file);
    Ok(())
}

// ---------------------------------------------------------------- hardening

/// Keep other programs of the same account from reading this process's
/// memory, which holds the vault keys, and keep Windows from writing it to a
/// crash dump.
///
/// Only waiting for the process, asking whether it runs and ending it stay
/// possible. The `OWNER RIGHTS` entry matters: without it the owner of a
/// process may always give itself more access. An administrator can still get
/// through, as root can elsewhere.
pub fn deny_memory_access() -> windows::core::Result<()> {
    use windows::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };

    // PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE
    const ALLOWED: &str = "0x101001";

    // SAFETY: only changes this process's own settings.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    let sid = user_sid()?;
    let sd = SecurityDescriptor::from_sddl(&format!(
        "D:P(A;;{ALLOWED};;;{sid})(A;;{ALLOWED};;;OW)"
    ))?;
    let mut present = windows::core::BOOL::default();
    let mut defaulted = windows::core::BOOL::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `dacl` points into `sd`, which outlives both calls.
    unsafe {
        GetSecurityDescriptorDacl(
            sd.0,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )?;
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
        .ok()
    }
}

/// Windows only lets a process lock about as much memory as its minimum
/// working set, 200 KB by default. Every secret has its own locked pages, so
/// ask for more before the first one.
pub fn allow_locked_memory() {
    const MIN: usize = 16 * 1024 * 1024;
    const MAX: usize = 256 * 1024 * 1024;
    // SAFETY: only changes this process's own limits.
    if let Err(e) =
        unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), MIN, MAX) }
    {
        log::warn!("couldn't raise the locked memory limit: {e}");
    }
}

/// Is this session's screen locked?
pub fn session_is_locked() -> bool {
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx,
        WTSINFOEXW, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
    };

    let mut buf = PWSTR::null();
    let mut len = 0;
    // SAFETY: on success `buf` holds a WTSINFOEXW, checked by its length and
    // level, and is freed once.
    unsafe {
        if WTSQuerySessionInformationW(
            None,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &raw mut buf,
            &raw mut len,
        )
        .is_err()
        {
            return false;
        }
        let buf = buf.0.cast::<std::ffi::c_void>();
        let locked = usize::try_from(len)
            .is_ok_and(|len| len >= size_of::<WTSINFOEXW>())
            && {
                let info = buf.cast::<WTSINFOEXW>().read_unaligned();
                info.Level == 1
                    && u32::try_from(info.Data.WTSInfoExLevel1.SessionFlags)
                        == Ok(WTS_SESSIONSTATE_LOCK)
            };
        WTSFreeMemory(buf);
        locked
    }
}

// ---------------------------------------------------------------- commands

/// Leave Ctrl-C to the child process: both receive it, and this process must
/// survive to hand back the child's exit code.
pub fn ignore_ctrl_c() {
    unsafe extern "system" fn handler(event: u32) -> windows::core::BOOL {
        use windows::Win32::System::Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT,
        };
        (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT).into()
    }
    // SAFETY: the handler only looks at its argument.
    let _ = unsafe {
        windows::Win32::System::Console::SetConsoleCtrlHandler(
            Some(handler),
            true,
        )
    };
}

/// Resolve a command name the way a Windows shell does, `PATHEXT` included.
///
/// `std::process::Command` only ever adds `.exe`, which misses npm, code and
/// everything else installed as a `.cmd` file. Returned unchanged when
/// nothing matches, so that the caller reports the name the user typed.
pub fn resolve_command(
    name: &std::ffi::OsStr,
    path: Option<&std::ffi::OsStr>,
    pathext: Option<&std::ffi::OsStr>,
) -> std::path::PathBuf {
    let given = std::path::Path::new(name);
    let extensions: Vec<String> = pathext
        .and_then(std::ffi::OsStr::to_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(".COM;.EXE;.BAT;.CMD")
        .split(';')
        .filter(|s| s.starts_with('.'))
        .map(str::to_ascii_lowercase)
        .collect();
    let find = |base: &std::path::Path| {
        let has_extension = base
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|e| {
                extensions
                    .iter()
                    .any(|known| known[1..].eq_ignore_ascii_case(e))
            });
        if has_extension && base.is_file() {
            return Some(base.to_path_buf());
        }
        extensions.iter().find_map(|extension| {
            let mut candidate = base.as_os_str().to_owned();
            candidate.push(extension);
            let candidate = std::path::PathBuf::from(candidate);
            candidate.is_file().then_some(candidate)
        })
    };
    let found = if given.components().count() > 1 {
        find(given)
    } else {
        path.and_then(|path| {
            std::env::split_paths(path)
                .filter(|dir| dir.is_absolute())
                .find_map(|dir| find(&dir.join(given)))
        })
    };
    found.unwrap_or_else(|| given.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn user_sid_is_an_account() {
        let sid = user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        assert_eq!(sid, user_sid().unwrap());
    }

    #[test]
    fn lock_is_exclusive_and_leaves_the_file_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pidfile");
        std::fs::write(&path, "123\n").unwrap();
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let first = open();
        assert!(try_lock_exclusive(&first));
        let second = open();
        assert!(!try_lock_exclusive(&second));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "123\n");
        drop(first);
        assert!(try_lock_exclusive(&second));
    }

    #[test]
    fn processes_are_seen_until_they_exit() {
        assert!(Process::open(std::process::id()).is_some());
        let mut child = std::process::Command::new("cmd")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .unwrap();
        let process = Process::open(child.id());
        child.wait().unwrap();
        if let Some(process) = process {
            process.wait();
            assert!(!process.is_running());
        }
        assert_eq!(ancestors(1).len(), 1);
    }

    #[test]
    fn commands_resolve_through_pathext() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for file in ["tool.cmd", "both.cmd", "both.exe", "plain"] {
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        std::fs::write(other.path().join("tool.exe"), "").unwrap();
        let path = std::env::join_paths([dir.path(), other.path()]).unwrap();
        let resolve = |name: &str| {
            resolve_command(
                name.as_ref(),
                Some(&path),
                Some(".COM;.EXE;.BAT;.CMD".as_ref()),
            )
        };
        // the first directory wins over the first extension
        assert_eq!(resolve("tool"), dir.path().join("tool.cmd"));
        assert_eq!(resolve("both"), dir.path().join("both.exe"));
        assert_eq!(resolve("both.CMD"), dir.path().join("both.CMD"));
        // not something Windows can run
        assert_eq!(resolve("plain"), std::path::PathBuf::from("plain"));
        assert_eq!(resolve("missing"), std::path::PathBuf::from("missing"));
        let full = dir.path().join("tool");
        assert_eq!(
            resolve_command(full.as_os_str(), None, None),
            dir.path().join("tool.cmd")
        );
    }

    #[test]
    fn pipe_serves_clients_and_absence_is_not_found() {
        let name = std::path::PathBuf::from(format!(
            r"\\.\pipe\bitwarden-use-test-{}",
            uuid::Uuid::new_v4()
        ));
        assert_eq!(
            connect_pipe(&name).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut listener = PipeListener::bind(name.clone()).unwrap();
            // nobody else may squat on the name
            assert!(PipeListener::bind(name.clone()).is_err());
            let clients = tokio::task::spawn_blocking(move || {
                use std::io::{Read as _, Write as _};
                // gone before it says anything
                drop(connect_pipe(&name).unwrap());
                let threads: Vec<_> = (0..8_u8)
                    .map(|i| {
                        let name = name.clone();
                        std::thread::spawn(move || {
                            let mut pipe = connect_pipe(&name).unwrap();
                            pipe.write_all(&[i]).unwrap();
                            let mut answer = Vec::new();
                            // the agent closes its end after the answer
                            pipe.read_to_end(&mut answer).unwrap();
                            assert_eq!(answer, vec![i; 70_000]);
                        })
                    })
                    .collect();
                for thread in threads {
                    thread.join().unwrap();
                }
            });
            let mut served = 0;
            while served < 8 {
                let mut pipe = listener.accept().await.unwrap();
                let mut request = [0];
                if pipe.read_exact(&mut request).await.is_ok() {
                    served += 1;
                    tokio::spawn(async move {
                        let answer = vec![request[0]; 70_000];
                        pipe.write_all(&answer).await.unwrap();
                    });
                }
            }
            clients.await.unwrap();
        });
    }
}
