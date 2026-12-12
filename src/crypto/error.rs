//! Errors from envelopes, replay checks, and provider selection.

/// Result type for cryptographic operations.
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Cryptographic operation errors.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Random number generation failed.
    #[error("secure random number generation failed")]
    Randomness,
    /// Authentication failed or the envelope was modified.
    #[error("authentication failed")]
    Authentication,
    /// Envelope encoding is malformed or unsupported.
    #[error("invalid or unsupported envelope")]
    InvalidEnvelope,
    /// The nonce has already been accepted by this replay guard.
    #[error("replayed envelope")]
    Replay,
    /// Key or ciphertext material has the wrong length or encoding.
    #[error("invalid key material: {0}")]
    InvalidKey(&'static str),
    /// A provider operation failed or no provider is configured.
    #[error("cryptographic provider error: {0}")]
    Provider(String),
}
