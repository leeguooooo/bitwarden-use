use crate::prelude::*;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

pub fn make_all() -> Result<()> {
    create_dir_all_with_permissions(&cache_dir(), 0o700)?;
    create_dir_all_with_permissions(&runtime_dir(), 0o700)?;
    create_dir_all_with_permissions(&data_dir(), 0o700)?;

    Ok(())
}

// The user's profile directory already keeps other accounts out, and
// everything created in it inherits that.
#[cfg(windows)]
fn create_dir_all_with_permissions(
    path: &std::path::Path,
    _mode: u32,
) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|source| Error::CreateDirectory {
        source,
        file: path.to_path_buf(),
    })
}

#[cfg(unix)]
fn create_dir_all_with_permissions(
    path: &std::path::Path,
    mode: u32,
) -> Result<()> {
    // ensure the initial directory creation happens with the correct mode,
    // to avoid race conditions
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(|source| Error::CreateDirectory {
            source,
            file: path.to_path_buf(),
        })?;
    // but also make sure to forcibly set the mode, in case the directory
    // already existed
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|source| Error::CreateDirectory {
            source,
            file: path.to_path_buf(),
        })?;
    Ok(())
}

pub fn config_file() -> std::path::PathBuf {
    config_dir().join("config.json")
}

const INVALID_PATH: &percent_encoding::AsciiSet =
    &percent_encoding::CONTROLS.add(b'/').add(b'%').add(b':');

#[cfg(unix)]
pub fn db_file(server: &str, email: &str) -> std::path::PathBuf {
    let server =
        percent_encoding::percent_encode(server.as_bytes(), INVALID_PATH)
            .to_string();
    cache_dir().join(format!("{server}:{email}.json"))
}

/// Windows reserves more characters, and what follows a colon would name an
/// alternate data stream of the file `server` instead of a file.
#[cfg(windows)]
pub fn db_file(server: &str, email: &str) -> std::path::PathBuf {
    const INVALID: &percent_encoding::AsciiSet = &INVALID_PATH
        .add(b'\\')
        .add(b'*')
        .add(b'?')
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'|')
        .add(b'!');
    let encode = |s: &str| {
        percent_encoding::percent_encode(s.as_bytes(), INVALID).to_string()
    };
    cache_dir().join(format!("{}!{}.json", encode(server), encode(email)))
}

pub fn pid_file() -> std::path::PathBuf {
    runtime_dir().join("pidfile")
}

pub fn agent_stdout_file() -> std::path::PathBuf {
    data_dir().join("agent.out")
}

pub fn agent_stderr_file() -> std::path::PathBuf {
    data_dir().join("agent.err")
}

pub fn device_id_file() -> std::path::PathBuf {
    data_dir().join("device_id")
}

#[cfg(unix)]
pub fn socket_file() -> std::path::PathBuf {
    runtime_dir().join("socket")
}

#[cfg(unix)]
pub fn ssh_agent_socket_file() -> std::path::PathBuf {
    runtime_dir().join("ssh-agent-socket")
}

#[cfg(windows)]
pub fn socket_file() -> std::path::PathBuf {
    pipe("agent")
}

#[cfg(windows)]
pub fn ssh_agent_socket_file() -> std::path::PathBuf {
    pipe("ssh-agent")
}

/// Pipe names are shared by the whole computer, hence the account in them.
#[cfg(windows)]
fn pipe(name: &str) -> std::path::PathBuf {
    let sid = crate::win::user_sid().unwrap_or_default();
    let profile = profile();
    let profile = percent_encoding::percent_encode(
        profile.as_bytes(),
        percent_encoding::NON_ALPHANUMERIC,
    );
    format!(r"\\.\pipe\bitwarden-use-{sid}-{profile}-{name}").into()
}

/// The master password, sealed with Windows Hello.
#[cfg(windows)]
pub fn hello_file() -> std::path::PathBuf {
    data_dir().join("hello.json")
}

/// `%USERPROFILE%\.bitwarden-use`.
///
/// Not `AppData`: for a program started from an app installed as an MSIX package
/// (the Claude desktop app is one), Windows silently redirects new folders in
/// `AppData` to a private copy. The CLI run by an AI agent and the CLI run in a
/// terminal would then each have their own configuration and vault.
#[cfg(windows)]
pub fn home_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .filter(|home| !home.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf())
        })
        .unwrap()
        .join(".bitwarden-use")
}

#[cfg(windows)]
fn config_dir() -> std::path::PathBuf {
    home_dir().join(profile()).join("config")
}

#[cfg(windows)]
fn cache_dir() -> std::path::PathBuf {
    home_dir().join(profile()).join("cache")
}

#[cfg(windows)]
fn data_dir() -> std::path::PathBuf {
    home_dir().join(profile()).join("data")
}

#[cfg(windows)]
fn runtime_dir() -> std::path::PathBuf {
    home_dir().join(profile()).join("run")
}

#[cfg(unix)]
fn config_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.config_dir().to_path_buf()
}

#[cfg(unix)]
fn cache_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.cache_dir().to_path_buf()
}

#[cfg(unix)]
fn data_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.data_dir().to_path_buf()
}

#[cfg(unix)]
fn runtime_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.runtime_dir().map_or_else(
        || {
            format!(
                "{}/{}-{}",
                std::env::temp_dir().to_string_lossy(),
                &profile(),
                rustix::process::getuid().as_raw()
            )
            .into()
        },
        std::path::Path::to_path_buf,
    )
}

pub fn profile() -> String {
    // keep "rbw" dir name so we reuse the existing rbw/Vaultwarden login
    // (the RBW_PROFILE env var name is likewise kept for compatibility).
    match std::env::var("RBW_PROFILE") {
        Ok(profile) if !profile.is_empty() => format!("rbw-{profile}"),
        _ => "rbw".to_string(),
    }
}

#[cfg(windows)]
#[test]
fn windows_paths_are_valid_and_distinct() {
    let file = db_file("https://vault.example.com:8443/a?b", "a|b@c.d");
    let name = file.file_name().unwrap().to_str().unwrap();
    assert_eq!(
        name,
        "https%3A%2F%2Fvault.example.com%3A8443%2Fa%3Fb!a%7Cb@c.d.json"
    );
    let pipe = socket_file().into_os_string().into_string().unwrap();
    assert!(pipe.starts_with(r"\\.\pipe\bitwarden-use-S-1-"));
    assert_ne!(socket_file(), ssh_agent_socket_file());
}
