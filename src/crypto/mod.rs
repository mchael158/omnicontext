//! Authenticated payload envelopes and provider interfaces for post-quantum cryptography.
//!
//! AES-256-GCM protects payloads when supplied with a session key that was already
//! established. It is symmetric encryption, not post-quantum key establishment.
//!
//! With the `pq` feature, `MlKem768Provider` (FIPS 203), `MlDsa65Provider` (FIPS 204)
//! and `SlhDsaSha2_128sProvider` (FIPS 205) wrap RustCrypto's `ml-kem`, `ml-dsa` and
//! `slh-dsa` crates; nothing here implements lattice or hash-tree math by hand. Those
//! crates are unaudited. No hybrid combiner ships: [`kem_provider`] fails closed for
//! `X25519MlKem768`, and without `pq` every PQ algorithm fails closed. For network
//! sessions, use a reviewed TLS implementation configured for a hybrid
//! X25519 + ML-KEM-768 key exchange.

mod envelope;
mod error;
mod pq;

pub use envelope::{AeadKey, EncryptedEnvelope, NonceStore, ReplayGuard};
pub use error::{CryptoError, Result};
pub use pq::{
    kem_provider, provider_required, signature_provider, KemAlgorithm, PqKeyEncapsulation,
    PqSignature, SignatureAlgorithm,
};
#[cfg(feature = "pq")]
#[cfg_attr(docsrs, doc(cfg(feature = "pq")))]
pub use pq::{MlDsa65Provider, MlKem768Provider, SlhDsaSha2_128sProvider};
pub use zeroize::Zeroizing;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_associated_data_authentication() {
        let key = AeadKey::generate().expect("OS RNG should be available");
        let envelope = key
            .seal(b"secret", b"session-1")
            .expect("encryption should work");
        let decoded =
            EncryptedEnvelope::from_bytes(&envelope.to_bytes()).expect("encoding should decode");
        assert_eq!(
            key.open_without_replay(&decoded, b"session-1")
                .expect("decryption should work"),
            b"secret"
        );
        assert!(key.open_without_replay(&decoded, b"session-2").is_err());
        assert!(matches!(
            key.seal(b"secret", b""),
            Err(CryptoError::EmptyAssociatedData)
        ));
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let key = AeadKey::generate().expect("OS RNG should be available");
        let envelope = key.seal(b"secret", b"session-1").expect("seal");
        let mut bytes = envelope.to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        let decoded = EncryptedEnvelope::from_bytes(&bytes).expect("structure still valid");
        assert!(matches!(
            key.open_without_replay(&decoded, b"session-1"),
            Err(CryptoError::Authentication)
        ));
    }

    #[test]
    fn replay_guard_fails_closed_when_full_without_evicting() {
        let guard = ReplayGuard::new(2);
        guard.check_and_record([1u8; 12]).expect("first");
        guard.check_and_record([2u8; 12]).expect("second");
        assert!(matches!(
            guard.check_and_record([3u8; 12]),
            Err(CryptoError::ReplayCapacity)
        ));
        // The oldest nonce was not evicted to make room.
        assert!(matches!(
            guard.check_and_record([1u8; 12]),
            Err(CryptoError::Replay)
        ));
    }

    #[test]
    fn unimplemented_algorithms_fail_closed() {
        assert!(matches!(
            kem_provider(KemAlgorithm::X25519MlKem768),
            Err(CryptoError::Provider(_))
        ));
        assert!(provider_required("anything").is_err());
    }

    #[cfg(feature = "pq")]
    #[test]
    fn every_signature_algorithm_has_a_provider_with_pq() {
        for algorithm in [
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::SlhDsaSha2_128s,
        ] {
            let provider = signature_provider(algorithm).expect("provider");
            assert_eq!(provider.algorithm(), algorithm);
            let signature = provider.sign(b"manifest").expect("sign");
            provider
                .verify(&provider.public_key(), b"manifest", &signature)
                .expect("verify");
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn ml_kem_secret_can_key_an_envelope() {
        let receiver = kem_provider(KemAlgorithm::MlKem768).expect("provider");
        let sender = kem_provider(KemAlgorithm::MlKem768).expect("provider");
        let (ciphertext, sent) = sender
            .encapsulate(&receiver.public_key())
            .expect("encapsulate");
        let received = receiver.decapsulate(&ciphertext).expect("decapsulate");
        let sealing = AeadKey::try_from_slice(&sent).expect("32-byte secret");
        let opening = AeadKey::try_from_slice(&received).expect("32-byte secret");
        let envelope = sealing.seal(b"result", b"aad").expect("seal");
        let guard = ReplayGuard::new(4);
        assert_eq!(
            opening.open_once(&envelope, b"aad", &guard).expect("open"),
            b"result"
        );
        assert!(AeadKey::try_from_slice(&[0u8; 31]).is_err());
    }

    #[test]
    fn replay_guard_rejects_duplicate_nonce() {
        let guard = ReplayGuard::new(4);
        let nonce = [7u8; 12];
        guard
            .check_and_record(nonce)
            .expect("first nonce should pass");
        assert!(matches!(
            guard.check_and_record(nonce),
            Err(CryptoError::Replay)
        ));
    }

    #[test]
    fn open_once_rejects_a_second_delivery() {
        let key = AeadKey::generate().expect("OS RNG should be available");
        let envelope = key.seal(b"secret", b"session-1").expect("seal");
        let guard = ReplayGuard::new(4);
        assert_eq!(
            key.open_once(&envelope, b"session-1", &guard)
                .expect("first open"),
            b"secret"
        );
        assert!(matches!(
            key.open_once(&envelope, b"session-1", &guard),
            Err(CryptoError::Replay)
        ));
    }

    #[test]
    fn failed_authentication_does_not_consume_replay_capacity() {
        let key = AeadKey::generate().expect("OS RNG should be available");
        let envelope = key.seal(b"secret", b"session-1").expect("seal");
        let guard = ReplayGuard::new(1);
        assert!(key.open_once(&envelope, b"other-session", &guard).is_err());
        assert_eq!(
            key.open_once(&envelope, b"session-1", &guard)
                .expect("slot still free"),
            b"secret"
        );
    }
}
