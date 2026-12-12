//! AES-256-GCM envelopes and an in-memory replay guard.
//!
//! The wire layout is `version || nonce || ciphertext`, with version `1` and a
//! 12-byte nonce. The ciphertext includes the 16-byte GCM tag.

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

    /// Encrypts a payload and authenticates caller-provided associated data.
    pub fn seal(&self, plaintext: &[u8], associated_data: &[u8]) -> Result<EncryptedEnvelope> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| CryptoError::Randomness)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Authentication)?;
        Ok(EncryptedEnvelope {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Authenticates and decrypts an envelope using the same associated data.
    ///
    /// This does not record the nonce. Use [`Self::open_once`] when the session
    /// must reject replays.
    pub fn open(&self, envelope: &EncryptedEnvelope, associated_data: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0));
        cipher
            .decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: associated_data,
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
        guard: &ReplayGuard,
    ) -> Result<Vec<u8>> {
        let plaintext = self.open(envelope, associated_data)?;
        guard.check_and_record(envelope.nonce)?;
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
    /// Creates a replay guard with a maximum number of remembered nonces.
    ///
    /// A capacity of zero is raised to one so the guard can remember a nonce.
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            capacity: capacity.max(1),
        }
    }

    /// Records a nonce, rejecting duplicates and failing closed when full.
    pub fn check_and_record(&self, nonce: [u8; NONCE_LEN]) -> Result<()> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| CryptoError::Provider("replay guard lock poisoned".into()))?;
        if seen.contains(&nonce) {
            return Err(CryptoError::Replay);
        }
        if seen.len() >= self.capacity {
            return Err(CryptoError::Provider(
                "replay guard capacity reached; rotate session".into(),
            ));
        }
        seen.insert(nonce);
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
