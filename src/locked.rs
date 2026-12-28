use zeroize::Zeroize as _;

const LEN: usize = 4096;

static REGION_LOCK_WORKS: std::sync::OnceLock<bool> =
    std::sync::OnceLock::new();

/// Windows does not count how often a page was locked: releasing one secret
/// would also unlock a neighbour on the same page. Page alignment gives every
/// secret its own pages there.
#[cfg_attr(windows, repr(align(4096)))]
struct Storage(arrayvec::ArrayVec<u8, LEN>);

pub struct Vec {
    // Dropped in this order: unlocked, then freed. The other way around,
    // another secret could get the memory in between and be unlocked instead.
    _lock: Option<region::LockGuard>,
    data: Box<Storage>,
}

impl Default for Vec {
    fn default() -> Self {
        #[cfg(windows)]
        {
            static LIMIT: std::sync::Once = std::sync::Once::new();
            LIMIT.call_once(crate::win::allow_locked_memory);
        }

        let data = Box::new(Storage(arrayvec::ArrayVec::new()));
        let region = (data.0.as_ptr(), data.0.capacity());
        let lock = match REGION_LOCK_WORKS.get() {
            Some(true) => Some(region::lock(region.0, region.1).unwrap()),
            Some(false) => None,
            None => match region::lock(region.0, region.1) {
                Ok(lock) => {
                    let _ = REGION_LOCK_WORKS.set(true);
                    Some(lock)
                }
                Err(e) => {
                    if REGION_LOCK_WORKS.set(false).is_ok() {
                        eprintln!("failed to lock memory region: {e}");
                    }
                    None
                }
            },
        };
        Self { _lock: lock, data }
    }
}

impl Vec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data(&self) -> &[u8] {
        self.data.0.as_slice()
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        self.data.0.as_mut_slice()
    }

    pub fn zero(&mut self) {
        self.truncate(0);
        self.data.0.extend(std::iter::repeat_n(0, LEN));
    }

    pub fn extend(&mut self, it: impl Iterator<Item = u8>) {
        self.data.0.extend(it);
    }

    pub fn truncate(&mut self, len: usize) {
        self.data.0.truncate(len);
    }
}

impl Drop for Vec {
    fn drop(&mut self) {
        self.zero();
        self.data.0.zeroize();
    }
}

impl Clone for Vec {
    fn clone(&self) -> Self {
        let mut new_vec = Self::new();
        new_vec.extend(self.data().iter().copied());
        new_vec
    }
}

#[derive(Clone)]
pub struct Password {
    password: Vec,
}

impl Password {
    pub fn new(password: Vec) -> Self {
        Self { password }
    }

    pub fn password(&self) -> &[u8] {
        self.password.data()
    }
}

#[derive(Clone)]
pub struct Keys {
    keys: Vec,
}

impl Keys {
    pub fn new(keys: Vec) -> Self {
        Self { keys }
    }

    pub fn enc_key(&self) -> &[u8] {
        &self.keys.data()[0..32]
    }

    pub fn mac_key(&self) -> &[u8] {
        &self.keys.data()[32..64]
    }
}

#[derive(Clone)]
pub struct PasswordHash {
    hash: Vec,
}

impl PasswordHash {
    pub fn new(hash: Vec) -> Self {
        Self { hash }
    }

    pub fn hash(&self) -> &[u8] {
        self.hash.data()
    }
}

#[derive(Clone)]
pub struct PrivateKey {
    private_key: Vec,
}

impl PrivateKey {
    pub fn new(private_key: Vec) -> Self {
        Self { private_key }
    }

    pub fn private_key(&self) -> &[u8] {
        self.private_key.data()
    }
}

#[derive(Clone)]
pub struct ApiKey {
    client_id: Password,
    client_secret: Password,
}

impl ApiKey {
    pub fn new(client_id: Password, client_secret: Password) -> Self {
        Self {
            client_id,
            client_secret,
        }
    }

    pub fn client_id(&self) -> &[u8] {
        self.client_id.password()
    }

    pub fn client_secret(&self) -> &[u8] {
        self.client_secret.password()
    }
}
