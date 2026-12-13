//! AES-256-GCM envelopes and an in-memory replay guard.
//!
//! The wire layout is `version || nonce || ciphertext`, with version `1` and a
//! 12-byte nonce. The ciphertext includes the 16-byte GCM tag. Every seal and
//! open authenticates the caller-supplied associated data under the domain
//! string `omnicontext-aead-v1`, so a ciphertext cannot be moved to another
//! protocol that happens to use the same key.

use std::collections::HashSet;
use std::sync::Mutex;

use aes_gcm::{
    aead::{Aead, Key, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use zeroize::Zeroize;

use super::{CryptoError, Result};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const DOMAIN: &[u8] = b"omnicontext-aead-v1\0";

fn bound_associated_data(associated_data: &[u8]) -> Result<Vec<u8>> {
    if associated_data.is_empty() {
        return Err(CryptoError::EmptyAssociatedData);
    }
    let mut bound = Vec::with_capacity(DOMAIN.len() + associated_data.len());
    bound.extend_from_slice(DOMAIN);
    bound.extend_from_slice(associated_data);
    Ok(bound)
}

/// Persistent or in-memory record of nonces already accepted for one session key.
///
/// [`ReplayGuard`] is the process-local implementation. A store that must survive
/// restart implements this trait and fails closed when it cannot remember a nonce.
pub trait NonceStore: Send + Sync {
    /// Records `nonce` after the ciphertext has authenticated.
    ///
    /// Returns [`CryptoError::Replay`] when the nonce was already accepted and
    /// [`CryptoError::ReplayCapacity`] when the store cannot retain another one.
    fn check_and_record(&self, nonce: &[u8; NONCE_LEN]) -> Result<()>;
}

/// A 256-bit AES-256-GCM session key.
///
/// The key is wiped when dropped. Debug output redacts the bytes. Derive it
/// from an authenticated key exchange; this type does not negotiate one.
pub struct AeadKey([u8; 32]);

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey([REDACTED])")
    }
}

impl Drop for AeadKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl AeadKey {
    /// Imports exactly 32 bytes of key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Imports a 32-byte key from a slice, such as a shared secret that an
    /// authenticated key exchange already produced.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("AES-256-GCM key must be 32 bytes"))?;
        Ok(Self(bytes))
    }

    /// Generates a key using the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|_| CryptoError::Randomness)?;
        Ok(Self(bytes))
    }

    /// Encrypts a payload and authenticates non-empty associated data.
    ///
    /// The associated data is bound to this crate's domain string before it reaches AES-GCM.
    pub fn seal(&self, plaintext: &[u8], associated_data: &[u8]) -> Result<EncryptedEnvelope> {
        let aad = bound_associated_data(associated_data)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| CryptoError::Randomness)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Authentication)?;
        Ok(EncryptedEnvelope {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Authenticates and decrypts an envelope. Does not record the nonce.
    ///
    /// Session receivers use [`Self::open_once`]. This method is for a caller that
    /// records the nonce in its own [`NonceStore`] after a successful open.
    pub fn open_without_replay(
        &self,
        envelope: &EncryptedEnvelope,
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let aad = bound_associated_data(associated_data)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        cipher
            .decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Authentication)
    }

    /// Decrypts an envelope and records its nonce only after authentication succeeds.
    ///
    /// A replayed authentic envelope returns [`CryptoError::Replay`] and does not
    /// yield plaintext. Failed authentication does not consume replay capacity.
    pub fn open_once(
        &self,
        envelope: &EncryptedEnvelope,
        associated_data: &[u8],
        guard: &impl NonceStore,
    ) -> Result<Vec<u8>> {
        let plaintext = self.open_without_replay(envelope, associated_data)?;
        guard.check_and_record(envelope.nonce())?;
        Ok(plaintext)
    }
}

/// Versioned authenticated ciphertext. The nonce is public and must never repeat for a given key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl EncryptedEnvelope {
    /// Returns the 12-byte nonce.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Returns ciphertext including the authentication tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encodes the envelope as version || nonce || ciphertext.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + NONCE_LEN + self.ciphertext.len());
        out.push(VERSION);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes a versioned envelope.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + NONCE_LEN + 16 || bytes[0] != VERSION {
            return Err(CryptoError::InvalidEnvelope);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[1..1 + NONCE_LEN]);
        Ok(Self {
            nonce,
            ciphertext: bytes[1 + NONCE_LEN..].to_vec(),
        })
    }
}

/// Bounded in-memory nonce replay detector. Use one per authenticated receive session.
#[derive(Debug)]
pub struct ReplayGuard {
    seen: Mutex<HashSet<[u8; NONCE_LEN]>>,
    capacity: usize,
}

impl ReplayGuard {
    /// Creates a replay guard that remembers at most `capacity` nonces.
    ///
    /// `capacity` must be greater than zero. This guard lives in process memory.
    /// It is not a shared replay database. When it is full, recording fails and
    /// older nonces stay recorded.
    pub fn new(capacity: usize) -> Self {
        assert!(
            capacity > 0,
            "replay guard capacity must be greater than zero"
        );
        Self {
            seen: Mutex::new(HashSet::new()),
            capacity,
        }
    }

    /// Records a nonce, rejecting duplicates and failing closed when full.
    pub fn check_and_record(&self, nonce: [u8; NONCE_LEN]) -> Result<()> {
        NonceStore::check_and_record(self, &nonce)
    }

    fn record(&self, nonce: &[u8; NONCE_LEN]) -> Result<()> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| CryptoError::Provider("replay guard lock poisoned".into()))?;
        if seen.contains(nonce) {
            return Err(CryptoError::Replay);
        }
        if seen.len() >= self.capacity {
            return Err(CryptoError::ReplayCapacity);
        }
        seen.insert(*nonce);
        Ok(())
    }

    /// Clears remembered nonces. Call only when replacing the authenticated session.
    pub fn clear(&self) -> Result<()> {
        self.seen
            .lock()
            .map_err(|_| CryptoError::Provider("replay guard lock poisoned".into()))?
            .clear();
        Ok(())
    }
}

impl NonceStore for ReplayGuard {
    fn check_and_record(&self, nonce: &[u8; NONCE_LEN]) -> Result<()> {
        self.record(nonce)
    }
}
