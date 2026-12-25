use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, SigningKey, VerifyingKey};
use pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use signature::{Signer as _, Verifier as _};
use spki::{DecodePublicKey as _, EncodePublicKey as _};
use zeroize::Zeroizing;

use crate::asymmetric::keypair::{KeyPair, StandardKeyFormat};
use crate::error::CipherError;
use crate::format::SecretBytes;

const KEY_BYTE_LEN: usize = 32;

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn decode_raw_key_bytes(cleaned: &str) -> Result<Zeroizing<Vec<u8>>, CipherError> {
    if let Ok(bytes) = hex::decode(cleaned) {
        return Ok(Zeroizing::new(bytes));
    }
    if let Ok(bytes) = STANDARD.decode(cleaned) {
        return Ok(Zeroizing::new(bytes));
    }
    Err(CipherError::InvalidKeyFormat)
}

fn parse_raw_key_array(input: &str) -> Result<Zeroizing<[u8; KEY_BYTE_LEN]>, CipherError> {
    let cleaned = Zeroizing::new(strip_ascii_whitespace(input));
    let raw = decode_raw_key_bytes(cleaned.as_str())?;
    let actual = raw.len();
    let arr: [u8; KEY_BYTE_LEN] =
        raw.as_slice()
            .try_into()
            .map_err(|_| CipherError::InvalidKeyLength {
                expected: KEY_BYTE_LEN,
                actual,
            })?;
    Ok(Zeroizing::new(arr))
}

fn parse_ed25519_private_key(input: &str) -> Result<SigningKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("-----BEGIN") {
        return SigningKey::from_pkcs8_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }

    let seed = parse_raw_key_array(trimmed)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_ed25519_public_key(input: &str) -> Result<VerifyingKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("-----BEGIN") {
        return VerifyingKey::from_public_key_pem(trimmed)
            .map_err(|_| CipherError::InvalidKeyFormat);
    }

    let raw = parse_raw_key_array(trimmed)?;
    VerifyingKey::from_bytes(&raw).map_err(|_| CipherError::InvalidKeyFormat)
}

/// Generates an Ed25519 key pair in the requested format.
pub fn ed25519_generate_keypair(format: StandardKeyFormat) -> Result<KeyPair, CipherError> {
    let mut rng = rand::rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();

    match format {
        StandardKeyFormat::Pem => {
            let pub_pem = verifying_key
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            let priv_pem = signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            Ok(KeyPair::new(
                pub_pem,
                SecretBytes::new(priv_pem.as_bytes().to_vec()),
            ))
        }
        StandardKeyFormat::Base64 => {
            let pub_b64 = STANDARD.encode(verifying_key.as_bytes());
            let priv_bytes = Zeroizing::new(signing_key.to_bytes());
            let priv_b64 = Zeroizing::new(STANDARD.encode(*priv_bytes));
            Ok(KeyPair::new(
                pub_b64,
                SecretBytes::new(priv_b64.as_bytes().to_vec()),
            ))
        }
        StandardKeyFormat::Hex => {
            let pub_hex = hex::encode(verifying_key.as_bytes());
            let priv_bytes = Zeroizing::new(signing_key.to_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*priv_bytes));
            Ok(KeyPair::new(
                pub_hex,
                SecretBytes::new(priv_hex.as_bytes().to_vec()),
            ))
        }
    }
}

/// Signs `message` using pure deterministic Ed25519 (RFC 8032).
///
/// Returns a fixed 64-byte signature.
pub fn ed25519_sign(private_key: &str, message: &[u8]) -> Result<Vec<u8>, CipherError> {
    let signing_key = parse_ed25519_private_key(private_key)?;
    let signature: Signature = signing_key.sign(message);
    Ok(signature.to_bytes().to_vec())
}

/// Verifies a pure Ed25519 signature (64 bytes).
///
/// Returns `Err` for malformed keys, and `Ok(false)` on wrong signature length or mismatch.
pub fn ed25519_verify(
    public_key: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CipherError> {
    let verifying_key = parse_ed25519_public_key(public_key)?;
    let Ok(sig_bytes) = <[u8; SIGNATURE_LENGTH]>::try_from(signature) else {
        return Ok(false);
    };
    let sig = Signature::from_bytes(&sig_bytes);
    Ok(verifying_key.verify(message, &sig).is_ok())
}
