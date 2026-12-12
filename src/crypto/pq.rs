use zeroize::Zeroizing;

use super::{CryptoError, Result};

/// Supported post-quantum key-encapsulation policy identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// NIST FIPS 203 ML-KEM-768.
    MlKem768,
    /// Hybrid classical and post-quantum X25519MLKEM768 TLS key exchange.
    ///
    /// No provider ships for this identifier: a hybrid needs a reviewed combiner,
    /// which belongs in a TLS stack, not in this crate. [`kem_provider`] fails closed.
    X25519MlKem768,
}

/// Supported post-quantum signature policy identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-65.
    MlDsa65,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s.
    ///
    /// Available with the `pq` feature through `SlhDsaSha2_128sProvider`.
    /// Signatures are 7856 bytes and signing is slow. Use ML-DSA-65 on
    /// interactive paths.
    SlhDsaSha2_128s,
}

/// Provider boundary for an ML-KEM implementation. No home-grown fallback is provided.
///
/// The provider holds the local decapsulation (private) key. Shared secrets are
/// returned in [`Zeroizing`] buffers.
pub trait PqKeyEncapsulation: Send + Sync {
    /// Returns the algorithm implemented by this provider.
    fn algorithm(&self) -> KemAlgorithm;
    /// Returns the local encapsulation (public) key to send to peers.
    fn public_key(&self) -> Vec<u8>;
    /// Encapsulates to a peer public key, returning ciphertext and shared secret.
    fn encapsulate(&self, peer_public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
    /// Decapsulates a ciphertext using the locally held private key.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Provider boundary for a post-quantum digital-signature implementation.
pub trait PqSignature: Send + Sync {
    /// Returns the signature algorithm implemented by this provider.
    fn algorithm(&self) -> SignatureAlgorithm;
    /// Returns the local verifying (public) key.
    fn public_key(&self) -> Vec<u8>;
    /// Signs a message using the locally held private key.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    /// Verifies a signature against a public key.
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()>;
}

fn missing(name: &str) -> CryptoError {
    CryptoError::Provider(format!(
        "{name} provider is not configured; refusing insecure fallback"
    ))
}

/// Returns an explicit error when an algorithm has been selected without a provider.
pub fn provider_required(name: &str) -> Result<()> {
    Err(missing(name))
}

/// Creates a KEM provider with a freshly generated key pair, or fails closed.
///
/// [`KemAlgorithm::MlKem768`] is available with the `pq` feature. The hybrid
/// [`KemAlgorithm::X25519MlKem768`] always fails: use a TLS stack that implements it.
pub fn kem_provider(algorithm: KemAlgorithm) -> Result<Box<dyn PqKeyEncapsulation>> {
    match algorithm {
        #[cfg(feature = "pq")]
        KemAlgorithm::MlKem768 => Ok(Box::new(MlKem768Provider::generate()?)),
        #[cfg(not(feature = "pq"))]
        KemAlgorithm::MlKem768 => Err(missing("ML-KEM-768 (enable the `pq` feature)")),
        KemAlgorithm::X25519MlKem768 => Err(missing("X25519MLKEM768 hybrid")),
    }
}

/// Creates a signature provider with a freshly generated key pair, or fails closed.
///
/// [`SignatureAlgorithm::MlDsa65`] and [`SignatureAlgorithm::SlhDsaSha2_128s`] are
/// available with the `pq` feature. Without that feature both fail closed.
pub fn signature_provider(algorithm: SignatureAlgorithm) -> Result<Box<dyn PqSignature>> {
    match algorithm {
        #[cfg(feature = "pq")]
        SignatureAlgorithm::MlDsa65 => Ok(Box::new(MlDsa65Provider::generate()?)),
        #[cfg(not(feature = "pq"))]
        SignatureAlgorithm::MlDsa65 => Err(missing("ML-DSA-65 (enable the `pq` feature)")),
        #[cfg(feature = "pq")]
        SignatureAlgorithm::SlhDsaSha2_128s => Ok(Box::new(SlhDsaSha2_128sProvider::generate())),
        #[cfg(not(feature = "pq"))]
        SignatureAlgorithm::SlhDsaSha2_128s => {
            Err(missing("SLH-DSA-SHA2-128s (enable the `pq` feature)"))
        }
    }
}

#[cfg(feature = "pq")]
pub use providers::{MlDsa65Provider, MlKem768Provider, SlhDsaSha2_128sProvider};

#[cfg(feature = "pq")]
mod providers {
    use ml_dsa::{
        common::{getrandom::SysRng, rand_core::UnwrapErr},
        EncodedVerifyingKey, KeyExport, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey,
    };
    use ml_kem::{
        kem::{Decapsulate, Encapsulate},
        ml_kem_768,
    };
    use zeroize::Zeroizing;

    use super::{KemAlgorithm, PqKeyEncapsulation, PqSignature, SignatureAlgorithm};
    use crate::crypto::{CryptoError, Result};

    fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
        let mut bytes = Zeroizing::new([0u8; N]);
        getrandom::getrandom(bytes.as_mut()).map_err(|_| CryptoError::Randomness)?;
        Ok(bytes)
    }

    /// ML-KEM-768 (FIPS 203) provider backed by RustCrypto's `ml-kem` crate.
    ///
    /// Holds one decapsulation key, stored as its 64-byte seed and zeroized on drop.
    /// `ml-kem` has not been independently audited.
    pub struct MlKem768Provider {
        dk: ml_kem_768::DecapsulationKey,
    }

    impl std::fmt::Debug for MlKem768Provider {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("MlKem768Provider([REDACTED])")
        }
    }

    impl MlKem768Provider {
        /// Size in bytes of an encoded encapsulation key.
        pub const PUBLIC_KEY_LEN: usize = 1184;
        /// Size in bytes of a ciphertext.
        pub const CIPHERTEXT_LEN: usize = 1088;

        /// Generates a key pair from the operating-system CSPRNG.
        pub fn generate() -> Result<Self> {
            let seed = random::<64>()?;
            Ok(Self::from_seed(&seed))
        }

        /// Derives the key pair from a 64-byte `d || z` seed (FIPS 203 `ML-KEM.KeyGen_internal`).
        ///
        /// The seed is the private key: keep it secret and uniformly random.
        pub fn from_seed(seed: &[u8; 64]) -> Self {
            Self {
                dk: ml_kem_768::DecapsulationKey::from_seed((*seed).into()),
            }
        }
    }

    impl PqKeyEncapsulation for MlKem768Provider {
        fn algorithm(&self) -> KemAlgorithm {
            KemAlgorithm::MlKem768
        }

        fn public_key(&self) -> Vec<u8> {
            self.dk.encapsulation_key().to_bytes().to_vec()
        }

        /// Encapsulates with randomness from the OS RNG.
        ///
        /// `ml-kem` panics if the OS RNG fails during encapsulation.
        fn encapsulate(&self, peer_public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let encoded = peer_public_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 encapsulation key length"))?;
            let ek = ml_kem_768::EncapsulationKey::new(encoded)
                .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 encapsulation key encoding"))?;
            let (ciphertext, shared) = ek.encapsulate();
            Ok((ciphertext.to_vec(), Zeroizing::new(shared.to_vec())))
        }

        /// Decapsulates. A well-formed but wrong ciphertext yields an unrelated secret
        /// (FIPS 203 implicit rejection), not an error; authenticate the derived key.
        fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let ciphertext: &ml_kem_768::Ciphertext = ciphertext
                .try_into()
                .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 ciphertext length"))?;
            Ok(Zeroizing::new(self.dk.decapsulate(ciphertext).to_vec()))
        }
    }

    /// ML-DSA-65 (FIPS 204) provider backed by RustCrypto's `ml-dsa` crate.
    ///
    /// Signs with the hedged (randomized) variant and an empty context string.
    /// `ml-dsa` has not been independently audited.
    pub struct MlDsa65Provider {
        sk: SigningKey<MlDsa65>,
    }

    impl std::fmt::Debug for MlDsa65Provider {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("MlDsa65Provider([REDACTED])")
        }
    }

    impl MlDsa65Provider {
        /// Generates a signing key from the operating-system CSPRNG.
        pub fn generate() -> Result<Self> {
            let seed = random::<32>()?;
            Ok(Self::from_seed(&seed))
        }

        /// Derives the signing key from a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`).
        ///
        /// The seed is the private key: keep it secret and uniformly random.
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            Self {
                sk: SigningKey::from_seed(&(*seed).into()),
            }
        }
    }

    impl PqSignature for MlDsa65Provider {
        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::MlDsa65
        }

        fn public_key(&self) -> Vec<u8> {
            self.sk.verifying_key().to_bytes().to_vec()
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            self.sk
                .expanded_key()
                .sign_randomized(message, &[], &mut SysRng)
                .map(|signature| signature.encode().to_vec())
                .map_err(|_| CryptoError::Provider("ML-DSA-65 signing failed".into()))
        }

        fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
            let encoded: &EncodedVerifyingKey<MlDsa65> = public_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKey("ML-DSA-65 public key length"))?;
            let key = VerifyingKey::<MlDsa65>::decode(encoded);
            let signature = Signature::<MlDsa65>::try_from(signature)
                .map_err(|_| CryptoError::Authentication)?;
            if key.verify_with_context(message, &[], &signature) {
                Ok(())
            } else {
                Err(CryptoError::Authentication)
            }
        }
    }

    /// SLH-DSA-SHA2-128s (FIPS 205) provider backed by RustCrypto's `slh-dsa` crate.
    ///
    /// Signs with the hedged variant (a fresh 16-byte `opt_rand` from the OS RNG) and
    /// an empty context string. Signing is slow (hash-based); verification is fast.
    /// `slh-dsa` has not been independently audited.
    pub struct SlhDsaSha2_128sProvider {
        sk: slh_dsa::SigningKey<slh_dsa::Sha2_128s>,
    }

    impl std::fmt::Debug for SlhDsaSha2_128sProvider {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("SlhDsaSha2_128sProvider([REDACTED])")
        }
    }

    impl SlhDsaSha2_128sProvider {
        /// Size in bytes of an encoded public key.
        pub const PUBLIC_KEY_LEN: usize = 32;
        /// Size in bytes of a signature.
        pub const SIGNATURE_LEN: usize = 7856;

        /// Generates a signing key from the operating-system CSPRNG.
        ///
        /// Panics if the OS RNG fails (the `slh-dsa` key-generation API is infallible).
        pub fn generate() -> Self {
            Self {
                sk: slh_dsa::SigningKey::new(&mut UnwrapErr(SysRng)),
            }
        }
    }

    impl PqSignature for SlhDsaSha2_128sProvider {
        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::SlhDsaSha2_128s
        }

        fn public_key(&self) -> Vec<u8> {
            self.sk.as_ref().to_vec()
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            let opt_rand = random::<16>()?;
            self.sk
                .try_sign_with_context(message, &[], Some(opt_rand.as_slice()))
                .map(|signature| signature.to_vec())
                .map_err(|_| CryptoError::Provider("SLH-DSA-SHA2-128s signing failed".into()))
        }

        fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
            let key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(public_key)
                .map_err(|_| CryptoError::InvalidKey("SLH-DSA-SHA2-128s public key"))?;
            let signature = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(signature)
                .map_err(|_| CryptoError::Authentication)?;
            key.try_verify_with_context(message, &[], &signature)
                .map_err(|_| CryptoError::Authentication)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ml_kem::B32;
        use shake::{ExtendableOutput, Shake128, Update, XofReader};

        fn hex(text: &str) -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
                .collect()
        }

        #[test]
        fn ml_kem_768_roundtrip() {
            let receiver = MlKem768Provider::generate().expect("keygen");
            let sender = MlKem768Provider::generate().expect("keygen");
            let public_key = receiver.public_key();
            assert_eq!(public_key.len(), MlKem768Provider::PUBLIC_KEY_LEN);
            let (ciphertext, sent) = sender.encapsulate(&public_key).expect("encapsulate");
            assert_eq!(ciphertext.len(), MlKem768Provider::CIPHERTEXT_LEN);
            let received = receiver.decapsulate(&ciphertext).expect("decapsulate");
            assert_eq!(sent.len(), 32);
            assert_eq!(*sent, *received);
        }

        #[test]
        fn ml_kem_768_rejects_bad_lengths_and_implicitly_rejects_tampering() {
            let receiver = MlKem768Provider::generate().expect("keygen");
            assert!(matches!(
                receiver.encapsulate(&[0u8; 10]),
                Err(CryptoError::InvalidKey(_))
            ));
            assert!(matches!(
                receiver.decapsulate(&[0u8; 10]),
                Err(CryptoError::InvalidKey(_))
            ));
            let (mut ciphertext, sent) = receiver
                .encapsulate(&receiver.public_key())
                .expect("encapsulate");
            ciphertext[0] ^= 1;
            let received = receiver.decapsulate(&ciphertext).expect("decapsulate");
            assert_ne!(*sent, *received);
        }

        /// C2SP/CCTV accumulated vector for ML-KEM-768 (100 iterations), as used by the
        /// `ml-kem` crate's own test suite. Key generation and decapsulation go through
        /// this provider; deterministic encapsulation uses the crate's test-only API.
        #[test]
        #[allow(deprecated)]
        fn ml_kem_768_matches_the_cctv_accumulated_vector() {
            use ml_kem::ExpandedKeyEncoding;
            let expected = hex("8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7");
            let mut rng = Shake128::default().finalize_xof();
            let mut accumulator = Shake128::default();
            for _ in 0..100 {
                let mut seed = [0u8; 64];
                rng.read(&mut seed);
                let provider = MlKem768Provider::from_seed(&seed);
                let ek = provider.dk.encapsulation_key();
                accumulator.update(&provider.public_key());
                accumulator.update(&provider.dk.to_expanded_bytes());

                let mut m = B32::default();
                rng.read(&mut m);
                let (ciphertext, shared) = ek.encapsulate_deterministic(&m);
                assert_eq!(
                    provider
                        .decapsulate(&ciphertext)
                        .expect("decapsulate")
                        .as_slice(),
                    shared.as_slice()
                );
                accumulator.update(&ciphertext);
                accumulator.update(&shared);

                let mut random_ct = [0u8; MlKem768Provider::CIPHERTEXT_LEN];
                rng.read(&mut random_ct);
                accumulator.update(&provider.decapsulate(&random_ct).expect("decapsulate"));
            }
            let mut digest = [0u8; 32];
            accumulator.finalize_xof().read(&mut digest);
            assert_eq!(digest.to_vec(), expected);
        }

        #[test]
        fn ml_dsa_65_sign_verify_roundtrip_and_rejections() {
            let signer = MlDsa65Provider::generate().expect("keygen");
            let other = MlDsa65Provider::generate().expect("keygen");
            let public_key = signer.public_key();
            let signature = signer.sign(b"tool manifest v1").expect("sign");
            signer
                .verify(&public_key, b"tool manifest v1", &signature)
                .expect("valid signature");
            assert!(matches!(
                signer.verify(&public_key, b"tool manifest v2", &signature),
                Err(CryptoError::Authentication)
            ));
            assert!(matches!(
                signer.verify(&other.public_key(), b"tool manifest v1", &signature),
                Err(CryptoError::Authentication)
            ));
            let mut tampered = signature.clone();
            tampered[10] ^= 1;
            assert!(signer
                .verify(&public_key, b"tool manifest v1", &tampered)
                .is_err());
            assert!(matches!(
                signer.verify(&[0u8; 3], b"tool manifest v1", &signature),
                Err(CryptoError::InvalidKey(_))
            ));
        }

        #[test]
        fn ml_dsa_65_key_from_seed_is_deterministic() {
            let seed = [42u8; 32];
            assert_eq!(
                MlDsa65Provider::from_seed(&seed).public_key(),
                MlDsa65Provider::from_seed(&seed).public_key()
            );
        }

        #[test]
        fn slh_dsa_sha2_128s_sign_verify_roundtrip_and_rejections() {
            let signer = SlhDsaSha2_128sProvider::generate();
            let other = SlhDsaSha2_128sProvider::generate();
            let public_key = signer.public_key();
            assert_eq!(public_key.len(), SlhDsaSha2_128sProvider::PUBLIC_KEY_LEN);
            let signature = signer.sign(b"tool manifest v1").expect("sign");
            assert_eq!(signature.len(), SlhDsaSha2_128sProvider::SIGNATURE_LEN);
            signer
                .verify(&public_key, b"tool manifest v1", &signature)
                .expect("valid signature");
            // Verification needs only the public key, so any provider instance works.
            other
                .verify(&public_key, b"tool manifest v1", &signature)
                .expect("valid with the signer's public key");
            assert!(matches!(
                signer.verify(&public_key, b"tool manifest v2", &signature),
                Err(CryptoError::Authentication)
            ));
            assert!(matches!(
                signer.verify(&other.public_key(), b"tool manifest v1", &signature),
                Err(CryptoError::Authentication)
            ));
            let mut tampered = signature.clone();
            tampered[100] ^= 1;
            assert!(signer
                .verify(&public_key, b"tool manifest v1", &tampered)
                .is_err());
            assert!(matches!(
                signer.verify(&public_key, b"tool manifest v1", &signature[..100]),
                Err(CryptoError::Authentication)
            ));
            assert!(matches!(
                signer.verify(&[0u8; 3], b"tool manifest v1", &signature),
                Err(CryptoError::InvalidKey(_))
            ));
        }

        #[test]
        fn slh_dsa_hedged_signatures_differ_but_both_verify() {
            let signer = SlhDsaSha2_128sProvider::generate();
            let first = signer.sign(b"same message").expect("sign");
            let second = signer.sign(b"same message").expect("sign");
            assert_ne!(first, second, "fresh opt_rand per signature");
            for signature in [&first, &second] {
                signer
                    .verify(&signer.public_key(), b"same message", signature)
                    .expect("valid");
            }
        }
    }
}
