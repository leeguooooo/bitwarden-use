//! What only exists on Windows, through the real binaries: the background
//! agent behind its named pipe, and the installer. Every test has its own
//! home directory and profile, so a real vault or agent is never touched.
#![cfg(windows)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CLI: &str = env!("CARGO_BIN_EXE_bitwarden-use");
const AGENT: &str = env!("CARGO_BIN_EXE_bitwarden-use-agent");

struct Home {
    dir: tempfile::TempDir,
    profile: String,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
            profile: format!("test-{}", uuid::Uuid::new_v4()),
        };
        let config = home.file("config");
        std::fs::create_dir_all(&config).unwrap();
        // port 9 is "discard": nothing answers there
        std::fs::write(
            config.join("config.json"),
            r#"{"email": "test@example.com",
                "base_url": "http://127.0.0.1:9", "sync_interval": 0}"#,
        )
        .unwrap();
        home
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir
            .path()
            .join(".bitwarden-use")
            .join(format!("rbw-{}", self.profile))
            .join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(CLI);
        cmd.args(args)
            .env("USERPROFILE", self.dir.path())
            .env("HOME", self.dir.path())
            .env_remove("XDG_CACHE_HOME")
            .env("RBW_PROFILE", &self.profile)
            .env("RBW_AGENT", AGENT)
            .env("BITWARDEN_USE_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn agent_pid(&self) -> u32 {
        std::fs::read_to_string(self.file("run/pidfile"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["stop-agent"]);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn agent_starts_once_answers_and_stops() {
    let home = Home::new();
    let out = home.run(&["unlocked"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("agent not running"));

    // Several commands at once must end up with one agent. Reading their
    // output to the end also proves that the agent, which keeps running, did
    // not inherit it: these calls would never return.
    let commands: Vec<_> = (0..4)
        .map(|_| home.command(&["lock"]).spawn().unwrap())
        .collect();
    for command in commands {
        let out = command.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
    let pid = home.agent_pid();
    assert!(home.run(&["lock"]).status.success());
    assert_eq!(home.agent_pid(), pid);

    let out = home.run(&["unlocked"]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("locked"),
        "{}",
        text(&out.stderr)
    );

    let agent = rbw::win::Process::open(pid).expect("agent is running");
    assert!(home.run(&["stop-agent"]).status.success());
    assert!(!agent.is_running());
    let out = home.run(&["unlocked"]);
    assert!(text(&out.stderr).contains("agent not running"));
}

/// Administrators can turn this privilege on, PowerShell does so and passes it
/// on to what it starts, and it overrides every access check on processes.
fn give_up_debug_privilege() {
    use windows::core::{w, Owned};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_REMOVED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcessToken,
    };

    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
    let mut token = HANDLE::default();
    // SAFETY: valid out pointers; the token is closed on drop.
    unsafe {
        LookupPrivilegeValueW(
            None,
            w!("SeDebugPrivilege"),
            &raw mut privileges.Privileges[0].Luid,
        )
        .unwrap();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES,
            &raw mut token,
        )
        .unwrap();
        let token = Owned::new(token);
        // succeeds without doing anything where there is no such privilege
        AdjustTokenPrivileges(
            *token,
            false,
            Some(&raw const privileges),
            0,
            None,
            None,
        )
        .unwrap();
    }
}

#[test]
fn agent_memory_is_closed_to_other_programs() {
    use windows::core::Owned;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_DUP_HANDLE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    };

    give_up_debug_privilege();
    let home = Home::new();
    assert!(home.run(&["lock"]).status.success());
    let pid = home.agent_pid();
    let open = |access| {
        // SAFETY: the handle is closed right away.
        unsafe {
            OpenProcess(access, false, pid).map(|h| drop(Owned::new(h)))
        }
    };
    assert!(open(PROCESS_QUERY_LIMITED_INFORMATION).is_ok());
    // WRITE_DAC: the owner could otherwise simply grant itself the rest
    let write_dac = PROCESS_ACCESS_RIGHTS(0x4_0000);
    for access in [
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_DUP_HANDLE,
        write_dac,
    ] {
        assert!(open(access).is_err(), "{access:?}");
    }
}

/// Serves `files` over HTTP until the test ends.
fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let request = text(&request);
            let path = request.split(' ').nth(1).unwrap_or("");
            let body = files.iter().find(|(name, _)| path[1..] == **name);
            let (status, body) = body
                .map_or(("404 Not Found", &[][..]), |(_, b)| ("200 OK", b));
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    base
}

fn system32(program: &str) -> PathBuf {
    Path::new(&std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join(program)
}

/// A release archive with the binaries under test, as release.yml packs it.
fn archive(dir: &Path, with_agent: bool) -> Vec<u8> {
    let name = "bitwarden-use-x86_64-pc-windows-msvc";
    let root = dir.join(name);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(CLI, root.join("bitwarden-use.exe")).unwrap();
    if with_agent {
        std::fs::copy(AGENT, root.join("bitwarden-use-agent.exe")).unwrap();
    }
    // Windows' own tar; a GNU tar on PATH cannot write zip files
    let status = Command::new(system32("tar.exe"))
        .current_dir(dir)
        .args(["-a", "-c", "-f", "release.zip", name])
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(dir.join("release.zip")).unwrap()
}

fn sha256(data: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(data);
    format!("{digest:x}  bitwarden-use-win32-x64.zip\n")
}

fn installer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("install.ps1")
}

fn install(base: &str, dir: &Path) -> Output {
    Command::new(system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy"])
        .args(["Bypass", "-File"])
        .arg(installer())
        .env("BITWARDEN_DOWNLOAD_BASE", base)
        .env("BITWARDEN_INSTALL_DIR", dir)
        .env("BITWARDEN_NO_MODIFY_PATH", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn installer_refuses_bad_downloads_and_keeps_what_is_installed() {
    const ZIP: &str = "bitwarden-use-win32-x64.zip";
    const SUM: &str = "bitwarden-use-win32-x64.zip.sha256";

    let temp = tempfile::tempdir().unwrap();
    let good = archive(&temp.path().join("good"), true);
    let partial = archive(&temp.path().join("partial"), false);
    let sum = sha256(&good).into_bytes();
    let other = sha256(b"something else").into_bytes();
    let cases = [
        ("download failed", vec![]),
        ("download failed", vec![(ZIP, good.clone())]),
        ("checksum mismatch", vec![(ZIP, good.clone()), (SUM, other)]),
        (
            "invalid checksum",
            vec![(ZIP, good.clone()), (SUM, sum.repeat(2))],
        ),
        (
            "invalid checksum",
            vec![
                (ZIP, good.clone()),
                (SUM, format!("{}  wrong.zip", sha256(&good)).into_bytes()),
            ],
        ),
        (
            "agent.exe missing",
            vec![(ZIP, partial.clone()), (SUM, sha256(&partial).into())],
        ),
    ];
    std::thread::scope(|scope| {
        for (i, (expected, files)) in cases.into_iter().enumerate() {
            let dir = temp.path().join(format!("bin{i}"));
            scope.spawn(move || {
                std::fs::create_dir_all(&dir).unwrap();
                let installed = dir.join("bitwarden-use.exe");
                std::fs::write(&installed, "existing").unwrap();
                let out = install(&serve(files), &dir);
                // PowerShell wraps long messages
                let err = text(&out.stderr).replace("\r\n", "");
                assert!(!out.status.success(), "{expected}");
                assert!(err.contains(expected), "{expected}: {err}");
                assert_eq!(files_in(&dir), ["bitwarden-use.exe"]);
                assert_eq!(std::fs::read(&installed).unwrap(), b"existing");
            });
        }
    });

    let dir = temp.path().join("new").join("bin");
    let out = install(&serve(vec![(ZIP, good), (SUM, sum)]), &dir);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        files_in(&dir),
        ["bitwarden-use-agent.exe", "bitwarden-use.exe", "bwu.exe"]
    );
    let out = Command::new(dir.join("bwu.exe"))
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(
        text(&out.stdout).trim(),
        concat!("bitwarden-use ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn upgrade_replaces_the_program_that_is_running_it() {
    let home = Home::new();
    let bin = home.dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let cli = bin.join("bitwarden-use.exe");
    std::fs::copy(CLI, &cli).unwrap();
    // marks the installed file: programs may have anything after their end
    let mut file =
        std::fs::OpenOptions::new().append(true).open(&cli).unwrap();
    file.write_all(b"old").unwrap();
    drop(file);
    std::fs::write(bin.join("bitwarden-use-agent.exe"), "old").unwrap();

    let zip = archive(&home.dir.path().join("release"), true);
    let sum = sha256(&zip).into_bytes();
    let base = serve(vec![
        ("bitwarden-use-win32-x64.zip", zip),
        ("bitwarden-use-win32-x64.zip.sha256", sum),
    ]);
    let upgrade = |base: &str| {
        let mut cmd = home.command(&["upgrade", "--tag", "v0.0.1"]);
        let mut real = Command::new(&cli);
        real.args(cmd.get_args())
            .stdin(Stdio::null())
            .env(
                "BITWARDEN_USE_INSTALLER_URL",
                reqwest::Url::from_file_path(installer()).unwrap().as_str(),
            )
            .env("BITWARDEN_DOWNLOAD_BASE", base);
        for (key, value) in cmd.get_envs() {
            match value {
                Some(value) => real.env(key, value),
                None => real.env_remove(key),
            };
        }
        cmd = real;
        cmd.output().unwrap()
    };

    let out = upgrade("http://127.0.0.1:9");
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("verify the installation"));
    assert!(std::fs::read(&cli).unwrap().ends_with(b"old"));

    // The archive holds this version, not 0.0.1, and `upgrade` must notice.
    let out = upgrade(&base);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("expected 0.0.1"));
    assert_eq!(std::fs::read(&cli).unwrap(), std::fs::read(CLI).unwrap());
    assert_eq!(
        std::fs::read(bin.join("bitwarden-use-agent.exe")).unwrap(),
        std::fs::read(AGENT).unwrap()
    );
}

#[test]
fn installer_serializes_writers_and_preserves_failed_restores() {
    let out =
        Command::new(system32(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy"])
            .args(["Bypass", "-File"])
            .arg(installer().with_file_name("tools").join("test_install.ps1"))
            .env_remove("PSModulePath")
            .output()
            .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
}
