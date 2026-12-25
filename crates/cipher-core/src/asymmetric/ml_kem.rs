use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding as _;
use ml_kem::array::Array;
use ml_kem::kem::{Ciphertext, Decapsulate as _, Encapsulate as _, Generate as _, KeyExport as _};
use ml_kem::pkcs8::{
    AssociatedAlgorithmIdentifier, DecodePrivateKey as _, DecodePublicKey as _,
    EncodePrivateKey as _, EncodePublicKey as _,
};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024, Seed};
use pkcs8::der::Document;
use pkcs8::{LineEnding, PrivateKeyInfoRef, SecretDocument};
use spki::SubjectPublicKeyInfoRef;
use zeroize::{Zeroize as _, Zeroizing};

use crate::asymmetric::keypair::{KemEncapsulation, KeyPair, StandardKeyFormat};
use crate::asymmetric::pqc_types::MlKemParam;
use crate::error::CipherError;
use crate::format::SecretBytes;

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn is_even_hex(s: &str) -> bool {
    s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_raw_bytes(cleaned: &str, expected_lens: &[usize]) -> Result<Vec<u8>, CipherError> {
    if cleaned.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if is_even_hex(cleaned)
        && let Ok(hex_bytes) = hex::decode(cleaned)
    {
        if expected_lens.contains(&hex_bytes.len()) {
            return Ok(hex_bytes);
        }
        if let Ok(b64_bytes) = STANDARD.decode(cleaned)
            && expected_lens.contains(&b64_bytes.len())
        {
            return Ok(b64_bytes);
        }
        return Ok(hex_bytes);
    }

    STANDARD
        .decode(cleaned)
        .map_err(|_| CipherError::InvalidKeyFormat)
}

fn decode_secret_raw_bytes(
    cleaned: &str,
    expected_lens: &[usize],
) -> Result<Zeroizing<Vec<u8>>, CipherError> {
    if cleaned.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if is_even_hex(cleaned) {
        let hex_res = hex::decode(cleaned).map(Zeroizing::new);
        if let Ok(hex_bytes) = hex_res {
            if expected_lens.contains(&hex_bytes.len()) {
                return Ok(hex_bytes);
            }
            let b64_res = STANDARD.decode(cleaned).map(Zeroizing::new);
            if let Ok(b64_bytes) = b64_res
                && expected_lens.contains(&b64_bytes.len())
            {
                return Ok(b64_bytes);
            }
            return Ok(hex_bytes);
        }
    }

    STANDARD
        .decode(cleaned)
        .map(Zeroizing::new)
        .map_err(|_| CipherError::InvalidKeyFormat)
}

macro_rules! impl_ml_kem_variant {
    ($mod_name:ident, $variant:ty) => {
        mod $mod_name {
            use super::*;

            pub fn generate_keypair(
                param: MlKemParam,
                format: StandardKeyFormat,
            ) -> Result<KeyPair, CipherError> {
                let mut rng = rand::rng();
                let dk = DecapsulationKey::<$variant>::generate_from_rng(&mut rng);
                let ek = dk.encapsulation_key();

                match format {
                    StandardKeyFormat::Pem => {
                        let pub_pem = ek
                            .to_public_key_pem(LineEnding::LF)
                            .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
                        let priv_pem = dk
                            .to_pkcs8_pem(LineEnding::LF)
                            .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
                        Ok(KeyPair::new(
                            pub_pem,
                            SecretBytes::new(priv_pem.as_bytes().to_vec()),
                        ))
                    }
                    StandardKeyFormat::Base64 => {
                        let pub_b64 = STANDARD.encode(ek.to_bytes().as_slice());
                        let mut seed = dk.to_seed().ok_or_else(|| {
                            CipherError::AlgorithmError(format!(
                                "failed to export {} private key seed",
                                param.display_name()
                            ))
                        })?;
                        let priv_b64 = Zeroizing::new(STANDARD.encode(seed.as_slice()));
                        seed.as_mut_slice().zeroize();
                        Ok(KeyPair::new(
                            pub_b64,
                            SecretBytes::new(priv_b64.as_bytes().to_vec()),
                        ))
                    }
                    StandardKeyFormat::Hex => {
                        let pub_hex = hex::encode(ek.to_bytes().as_slice());
                        let mut seed = dk.to_seed().ok_or_else(|| {
                            CipherError::AlgorithmError(format!(
                                "failed to export {} private key seed",
                                param.display_name()
                            ))
                        })?;
                        let priv_hex = Zeroizing::new(hex::encode(seed.as_slice()));
                        seed.as_mut_slice().zeroize();
                        Ok(KeyPair::new(
                            pub_hex,
                            SecretBytes::new(priv_hex.as_bytes().to_vec()),
                        ))
                    }
                }
            }

            fn parse_public_key(
                param: MlKemParam,
                input: &str,
            ) -> Result<EncapsulationKey<$variant>, CipherError> {
                let trimmed = input.trim();
                if trimmed.is_empty() {
                    return Err(CipherError::InvalidKeyFormat);
                }

                if trimmed.contains("-----BEGIN") {
                    let (label, doc) =
                        Document::from_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat)?;
                    if label != "PUBLIC KEY" {
                        return Err(CipherError::InvalidKeyFormat);
                    }
                    let spki = doc
                        .decode_msg::<SubjectPublicKeyInfoRef<'_>>()
                        .map_err(|_| CipherError::InvalidKeyFormat)?;
                    if spki.algorithm.oid != <$variant>::ALGORITHM_IDENTIFIER.oid {
                        return Err(CipherError::AlgorithmError(format!(
                            "ML-KEM public key OID mismatch: expected {}, got {}",
                            param.display_name(),
                            spki.algorithm.oid
                        )));
                    }
                    return EncapsulationKey::<$variant>::from_public_key_pem(trimmed)
                        .map_err(|_| CipherError::InvalidKeyFormat);
                }

                let cleaned = strip_ascii_whitespace(trimmed);
                let raw = decode_raw_bytes(&cleaned, &[param.public_key_len()])?;
                if raw.len() != param.public_key_len() {
                    return Err(CipherError::InvalidKeyLength {
                        expected: param.public_key_len(),
                        actual: raw.len(),
                    });
                }

                let arr =
                    Array::try_from(raw.as_slice()).map_err(|_| CipherError::InvalidKeyFormat)?;
                EncapsulationKey::<$variant>::new(&arr).map_err(|_| CipherError::InvalidKeyFormat)
            }

            fn parse_private_key(
                param: MlKemParam,
                input: &str,
            ) -> Result<DecapsulationKey<$variant>, CipherError> {
                let trimmed = input.trim();
                if trimmed.is_empty() {
                    return Err(CipherError::InvalidKeyFormat);
                }

                if trimmed.contains("-----BEGIN") {
                    let (label, doc) = SecretDocument::from_pem(trimmed)
                        .map_err(|_| CipherError::InvalidKeyFormat)?;
                    if label != "PRIVATE KEY" {
                        return Err(CipherError::InvalidKeyFormat);
                    }
                    let pki = doc
                        .decode_msg::<PrivateKeyInfoRef<'_>>()
                        .map_err(|_| CipherError::InvalidKeyFormat)?;
                    if pki.algorithm.oid != <$variant>::ALGORITHM_IDENTIFIER.oid {
                        return Err(CipherError::AlgorithmError(format!(
                            "ML-KEM private key OID mismatch: expected {}, got {}",
                            param.display_name(),
                            pki.algorithm.oid
                        )));
                    }
                    return DecapsulationKey::<$variant>::from_pkcs8_pem(trimmed)
                        .map_err(|_| CipherError::InvalidKeyFormat);
                }

                let cleaned = Zeroizing::new(strip_ascii_whitespace(trimmed));
                let raw = decode_secret_raw_bytes(
                    cleaned.as_str(),
                    &[param.seed_len(), param.private_key_len()],
                )?;

                if raw.len() == param.seed_len() {
                    let mut seed =
                        Seed::try_from(raw.as_slice()).map_err(|_| CipherError::InvalidKeyFormat)?;
                    let dk = DecapsulationKey::<$variant>::from_seed(seed);
                    seed.as_mut_slice().zeroize();
                    return Ok(dk);
                }

                if raw.len() == param.private_key_len() {
                    let mut expanded = Array::try_from(raw.as_slice())
                        .map_err(|_| CipherError::InvalidKeyFormat)?;
                    #[allow(deprecated)]
                    let dk_res = DecapsulationKey::<$variant>::from_expanded_bytes(&expanded);
                    expanded.as_mut_slice().zeroize();
                    return dk_res.map_err(|_| CipherError::InvalidKeyFormat);
                }

                Err(CipherError::AlgorithmError(format!(
                    "invalid {} private key length: expected {} bytes (seed) or {} bytes (expanded), got {} bytes",
                    param.display_name(),
                    param.seed_len(),
                    param.private_key_len(),
                    raw.len()
                )))
            }

            pub fn encapsulate(
                param: MlKemParam,
                public_key: &str,
            ) -> Result<KemEncapsulation, CipherError> {
                let ek = parse_public_key(param, public_key)?;
                let mut rng = rand::rng();
                let (ct, mut ss) = ek.encapsulate_with_rng(&mut rng);
                let shared_secret = SecretBytes::from_slice(ss.as_slice());
                ss.as_mut_slice().zeroize();
                Ok(KemEncapsulation {
                    ciphertext: ct.as_slice().to_vec(),
                    shared_secret,
                })
            }

            pub fn decapsulate(
                param: MlKemParam,
                private_key: &str,
                ciphertext: &[u8],
            ) -> Result<SecretBytes, CipherError> {
                let expected_len = param.ciphertext_len();
                if ciphertext.len() != expected_len {
                    return Err(CipherError::InvalidCiphertextLength {
                        expected: expected_len,
                        actual: ciphertext.len(),
                    });
                }

                let dk = parse_private_key(param, private_key)?;
                let ct = Ciphertext::<$variant>::try_from(ciphertext).map_err(|_| {
                    CipherError::InvalidCiphertextLength {
                        expected: expected_len,
                        actual: ciphertext.len(),
                    }
                })?;
                let mut ss = dk.decapsulate(&ct);
                let shared_secret = SecretBytes::from_slice(ss.as_slice());
                ss.as_mut_slice().zeroize();
                Ok(shared_secret)
            }
        }
    };
}

impl_ml_kem_variant!(kem512, MlKem512);
impl_ml_kem_variant!(kem768, MlKem768);
impl_ml_kem_variant!(kem1024, MlKem1024);

pub fn ml_kem_generate_keypair(
    param: MlKemParam,
    format: StandardKeyFormat,
) -> Result<KeyPair, CipherError> {
    match param {
        MlKemParam::MlKem512 => kem512::generate_keypair(param, format),
        MlKemParam::MlKem768 => kem768::generate_keypair(param, format),
        MlKemParam::MlKem1024 => kem1024::generate_keypair(param, format),
    }
}

pub fn ml_kem_encapsulate(
    param: MlKemParam,
    public_key: &str,
) -> Result<KemEncapsulation, CipherError> {
    match param {
        MlKemParam::MlKem512 => kem512::encapsulate(param, public_key),
        MlKemParam::MlKem768 => kem768::encapsulate(param, public_key),
        MlKemParam::MlKem1024 => kem1024::encapsulate(param, public_key),
    }
}

pub fn ml_kem_decapsulate(
    param: MlKemParam,
    private_key: &str,
    ciphertext: &[u8],
) -> Result<SecretBytes, CipherError> {
    match param {
        MlKemParam::MlKem512 => kem512::decapsulate(param, private_key, ciphertext),
        MlKemParam::MlKem768 => kem768::decapsulate(param, private_key, ciphertext),
        MlKemParam::MlKem1024 => kem1024::decapsulate(param, private_key, ciphertext),
    }
}
