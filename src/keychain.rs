//! Explicit opt-in master-password storage, scoped to server, email and profile:
//! the login keychain on macOS, a file only Windows Hello can open on Windows.
#[cfg(any(target_os = "macos", windows, test))]
use anyhow::Context as _;

#[cfg(any(target_os = "macos", windows, test))]
fn account(
    config: &crate::config::Config,
    profile: &str,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string(&(
        profile,
        config
            .base_url
            .as_deref()
            .unwrap_or("https://api.bitwarden.com"),
        config.email.as_deref().context("email not configured")?,
    ))?)
}

#[cfg(target_os = "macos")]
fn login_keychain(
) -> anyhow::Result<security_framework::os::macos::keychain::SecKeychain> {
    let dirs =
        directories::BaseDirs::new().context("home directory unavailable")?;
    security_framework::os::macos::keychain::SecKeychain::open(
        dirs.home_dir().join("Library/Keychains/login.keychain-db"),
    )
    .context("cannot open macOS login keychain")
}

pub fn read() -> anyhow::Result<crate::locked::Password> {
    #[cfg(target_os = "macos")]
    {
        let config = crate::config::Config::load()?;
        let account = account(&config, &crate::dirs::profile())?;
        // A process running as the user must not unlock silently: the owner
        // confirms with Touch ID (or the login password) every time, unless
        // they marked this computer as trusted (`require_touch_id false`).
        if config.require_touch_id {
            crate::touchid::confirm(
                "unlock the Bitwarden vault (bitwarden-use)",
            )?;
        }
        let (value, _) = login_keychain()?.find_generic_password("bitwarden-use.master-password", &account)
            .context("master password unavailable in login keychain; enroll with unlock --keychain-store")?;
        anyhow::ensure!(
            !value.is_empty() && value.len() <= 4096,
            "invalid keychain password length"
        );
        let mut bytes = crate::locked::Vec::new();
        bytes.extend(value.iter().copied());
        Ok(crate::locked::Password::new(bytes))
    }
    // Opening it is what asks for Windows Hello, so `require_touch_id false`
    // cannot turn that off here.
    #[cfg(windows)]
    {
        let config = crate::config::Config::load()?;
        let account = account(&config, &crate::dirs::profile())?;
        let saved = std::fs::read(crate::dirs::hello_file()).context(
            "no master password saved for Windows Hello; enroll with unlock \
            --keychain-store",
        )?;
        let saved: crate::win::hello::Sealed = serde_json::from_slice(&saved)
            .context("invalid saved master password")?;
        Ok(crate::locked::Password::new(saved.open(&account)?))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    anyhow::bail!("--keychain is only supported on macOS and Windows")
}

/// Called only after the supplied password successfully decrypts the local vault.
pub fn store(password: &crate::locked::Password) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let config = crate::config::Config::load()?;
        let account = account(&config, &crate::dirs::profile())?;
        login_keychain()?
            .set_generic_password(
                "bitwarden-use.master-password",
                &account,
                password.password(),
            )
            .context("failed to save verified password in login keychain")
    }
    #[cfg(windows)]
    {
        use std::io::Write as _;

        let config = crate::config::Config::load()?;
        let account = account(&config, &crate::dirs::profile())?;
        let sealed =
            crate::win::hello::Sealed::new(&account, password.password())?;
        let path = crate::dirs::hello_file();
        // unwrap is safe: it is a file in the data directory
        let dir = path.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&serde_json::to_vec(&sealed)?)?;
        crate::win::replace_file(file, &path)
            .context("failed to save the sealed master password")?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = password;
        anyhow::bail!("--keychain is only supported on macOS and Windows")
    }
}

#[test]
fn identity_is_scoped_without_collisions() {
    let mut c = crate::config::Config::default();
    c.email = Some("test@example.com".into());
    let first = account(&c, "main").unwrap();
    assert_ne!(first, account(&c, "work").unwrap());
    c.base_url = Some("https://vault.example.com".into());
    assert_ne!(first, account(&c, "main").unwrap());
    c.email = None;
    assert!(account(&c, "main").is_err());
}
