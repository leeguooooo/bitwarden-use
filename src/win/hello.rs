//! Windows Hello: confirming that the owner is there, and keeping the master
//! password in a form that only Windows Hello can open.

use anyhow::Context as _;
use sha2::Digest as _;
use windows::core::{factory, w, RuntimeType, HSTRING};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier,
    UserConsentVerifierAvailability,
};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
    KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::FindWindowExW;
use windows_future::{AsyncStatus, IAsyncOperation};
use zeroize::Zeroizing;

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Blocks until the owner confirms with their face, fingerprint or PIN.
/// `reason` is shown in the prompt.
///
/// Refuses, rather than letting the caller through, when Windows Hello is not
/// set up.
pub fn confirm(reason: &str) -> anyhow::Result<()> {
    super::ui::ensure_desktop()?;
    super::ui::on_ui_thread(|| {
        match wait(&UserConsentVerifier::CheckAvailabilityAsync()?)? {
            UserConsentVerifierAvailability::Available => {}
            UserConsentVerifierAvailability::DisabledByPolicy => {
                anyhow::bail!(
                    "Windows Hello is disabled by this computer's policy"
                )
            }
            UserConsentVerifierAvailability::DeviceBusy => {
                anyhow::bail!("Windows Hello is busy; try again")
            }
            _ => return Err(not_set_up()),
        }
        let owner = super::ui::Owner::new()?;
        let interop =
            factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        // SAFETY: `owner` is a window of this thread and outlives the prompt.
        let prompt: IAsyncOperation<UserConsentVerificationResult> = unsafe {
            interop.RequestVerificationForWindowAsync(
                owner.0,
                &HSTRING::from(format!("bitwarden-use: {reason}")),
            )?
        };
        match wait(&prompt)? {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => {
                anyhow::bail!("confirmation refused: cancelled")
            }
            UserConsentVerificationResult::RetriesExhausted => {
                anyhow::bail!("confirmation refused: too many attempts")
            }
            UserConsentVerificationResult::DeviceBusy => {
                anyhow::bail!("Windows Hello is busy; try again")
            }
            _ => anyhow::bail!("Windows Hello is unavailable"),
        }
    })
}

/// A secret that can only be read again with Windows Hello.
///
/// Neither the Credential Manager nor DPAPI asks anybody anything: every
/// program running as the user can read what is stored there. Instead a
/// Windows Hello key (in the TPM where there is one) signs `challenge`, and
/// the signature, which is always the same for the same challenge, is what
/// the encryption key is derived from. Bitwarden's own desktop app unlocks
/// with Windows Hello the same way.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Sealed {
    challenge: String,
    secret: String,
}

impl Sealed {
    /// Asks for Windows Hello, twice the first time: once to create the key
    /// and once to use it.
    pub fn new(account: &str, secret: &[u8]) -> anyhow::Result<Self> {
        let challenge = rand::random::<[u8; 32]>();
        let keys = derive(account, &challenge, true)?;
        Self::seal(&challenge, &keys, secret)
    }

    /// Asks for Windows Hello.
    pub fn open(&self, account: &str) -> anyhow::Result<crate::locked::Vec> {
        let challenge = crate::base64::decode(&self.challenge)?;
        self.unseal(&derive(account, &challenge, false)?)
    }

    fn seal(
        challenge: &[u8],
        keys: &crate::locked::Keys,
        secret: &[u8],
    ) -> anyhow::Result<Self> {
        Ok(Self {
            challenge: crate::base64::encode(challenge),
            secret: crate::cipherstring::CipherString::encrypt_symmetric(
                keys, secret,
            )?
            .to_string(),
        })
    }

    fn unseal(
        &self,
        keys: &crate::locked::Keys,
    ) -> anyhow::Result<crate::locked::Vec> {
        let mut secret =
            crate::cipherstring::CipherString::new(&self.secret)?
                .decrypt_locked_symmetric(keys)
                .context(
                    "the saved master password does not open with this \
                    Windows Hello key; enroll again with unlock \
                    --keychain-store",
                )?;
        // It checks the padding but leaves it in place: the last byte says
        // how long it is.
        let len = secret.data().len();
        let padding = secret.data().last().copied().unwrap_or(0);
        secret.truncate(len.saturating_sub(padding.into()));
        Ok(secret)
    }
}

fn derive(
    account: &str,
    challenge: &[u8],
    create: bool,
) -> anyhow::Result<crate::locked::Keys> {
    super::ui::ensure_desktop()?;
    let signature = super::ui::on_ui_thread(|| {
        if !wait(&KeyCredentialManager::IsSupportedAsync()?)? {
            return Err(not_set_up());
        }
        // Keeps this process in front: these prompts take no parent window.
        let _owner = super::ui::Owner::new()?;
        sign(&credential(account, create)?, challenge)
    })?;
    keys_from(&signature, account, challenge)
}

fn keys_from(
    signature: &[u8],
    account: &str,
    challenge: &[u8],
) -> anyhow::Result<crate::locked::Keys> {
    let mut keys = crate::locked::Vec::new();
    keys.extend(std::iter::repeat_n(0, 64));
    hkdf::Hkdf::<pbkdf2::sha2::Sha256>::new(Some(challenge), signature)
        .expand_multi_info(
            &[b"bitwarden-use master password\0", account.as_bytes()],
            keys.data_mut(),
        )
        .map_err(|_| anyhow::anyhow!("failed to derive the key"))?;
    Ok(crate::locked::Keys::new(keys))
}

/// The Windows Hello key for `account`. The name is hashed because Windows
/// lists it in clear text.
fn credential(account: &str, create: bool) -> anyhow::Result<KeyCredential> {
    let digest = sha2::Sha256::digest(account.as_bytes());
    let name = HSTRING::from(format!(
        "bitwarden-use.master-password.{}",
        crate::base64::encode_url_safe_no_pad(digest)
    ));
    let result = wait(&KeyCredentialManager::OpenAsync(&name)?)?;
    let result =
        if create && result.Status()? == KeyCredentialStatus::NotFound {
            wait(&KeyCredentialManager::RequestCreateAsync(
                &name,
                KeyCredentialCreationOption::ReplaceExisting,
            )?)?
        } else {
            result
        };
    check(result.Status()?)?;
    Ok(result.Credential()?)
}

fn sign(
    credential: &KeyCredential,
    challenge: &[u8],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let buffer = CryptographicBuffer::CreateFromByteArray(challenge)?;
    let result = wait(&credential.RequestSignAsync(&buffer)?)?;
    check(result.Status()?)?;
    let mut signature = windows::core::Array::new();
    CryptographicBuffer::CopyToByteArray(&result.Result()?, &mut signature)?;
    let copy = Zeroizing::new(signature.to_vec());
    zeroize::Zeroize::zeroize(&mut signature[..]);
    anyhow::ensure!(!copy.is_empty(), "Windows Hello returned no signature");
    Ok(copy)
}

fn check(status: KeyCredentialStatus) -> anyhow::Result<()> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::NotFound => anyhow::bail!(
            "no master password saved for Windows Hello; enroll with \
            unlock --keychain-store"
        ),
        KeyCredentialStatus::UserCanceled
        | KeyCredentialStatus::UserPrefersPassword => {
            anyhow::bail!("confirmation refused: cancelled")
        }
        KeyCredentialStatus::SecurityDeviceLocked => anyhow::bail!(
            "Windows Hello is locked after too many attempts; sign in to \
            Windows with your PIN or password first"
        ),
        _ => anyhow::bail!("Windows Hello failed (status {})", status.0),
    }
}

fn not_set_up() -> anyhow::Error {
    anyhow::anyhow!(
        "Windows Hello is not set up: add a PIN, fingerprint or face in \
        Settings > Accounts > Sign-in options"
    )
}

/// Wait for a Windows Hello operation while keeping this thread's windows
/// alive, and make sure its prompt is not hidden behind another window.
fn wait<T: RuntimeType + 'static>(
    operation: &IAsyncOperation<T>,
) -> anyhow::Result<T> {
    let start = std::time::Instant::now();
    // left over from a request that timed out or was killed
    let others = prompts();
    let mut raised = false;
    while operation.Status()? == AsyncStatus::Started {
        if start.elapsed() > TIMEOUT {
            // Cancelling does not close the prompt, and Windows lets nobody
            // but the user do it. Answering it later has no effect.
            let _ = operation.Cancel();
            anyhow::bail!(
                "confirmation timed out; close the Windows Hello prompt if \
                it is still open, and try again"
            );
        }
        if !raised {
            if let Some(prompt) =
                prompts().iter().find(|prompt| !others.contains(prompt))
            {
                super::ui::bring_to_front(*prompt);
                raised = true;
            }
        }
        super::ui::pump(50);
    }
    Ok(operation.GetResults()?)
}

fn prompts() -> Vec<HWND> {
    let class = w!("Credential Dialog Xaml Host");
    let mut found = Vec::new();
    // SAFETY: NUL-terminated literal. A window that closes in the meantime
    // ends the loop early.
    while let Ok(prompt) =
        unsafe { FindWindowExW(None, found.last().copied(), class, None) }
    {
        found.push(prompt);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_depend_on_every_input() {
        let keys = |signature: &[u8], account, challenge: &[u8]| {
            let keys = keys_from(signature, account, challenge).unwrap();
            [keys.enc_key(), keys.mac_key()].concat()
        };
        let first = keys(b"signature", "account", b"challenge");
        assert_eq!(first, keys(b"signature", "account", b"challenge"));
        assert_ne!(first, keys(b"other", "account", b"challenge"));
        assert_ne!(first, keys(b"signature", "other", b"challenge"));
        assert_ne!(first, keys(b"signature", "account", b"other"));
        assert_ne!(first[..32], first[32..]);
    }

    #[test]
    fn sealed_secret_opens_unchanged_with_the_same_keys_only() {
        let keys = keys_from(b"signature", "account", b"challenge").unwrap();
        let other = keys_from(b"other", "account", b"challenge").unwrap();
        for secret in
            ["", "short", "exactly 16 bytes", "T\u{e9}st \u{1f511} 1"]
        {
            let sealed =
                Sealed::seal(b"challenge", &keys, secret.as_bytes()).unwrap();
            let sealed: Sealed = serde_json::from_str(
                &serde_json::to_string(&sealed).unwrap(),
            )
            .unwrap();
            assert_eq!(
                sealed.unseal(&keys).unwrap().data(),
                secret.as_bytes()
            );
            assert!(sealed.unseal(&other).is_err());
        }
    }
}
