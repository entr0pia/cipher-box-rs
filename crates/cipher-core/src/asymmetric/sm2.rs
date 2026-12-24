use elliptic_curve::Generate as _;
use pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use signature::{Signer as _, Verifier as _};
use sm2::dsa::{Signature, SigningKey, VerifyingKey};
use sm2::pke::{DecryptingKey, EncryptingKey, Mode};
use sm2::{PublicKey, SecretKey};
use spki::{DecodePublicKey as _, EncodePublicKey as _};
use zeroize::Zeroizing;

use crate::asymmetric::keypair::{KeyPair, Sm2CipherOrder, Sm2KeyFormat};
use crate::error::CipherError;
use crate::format::SecretBytes;

fn to_sm2_mode(order: Sm2CipherOrder) -> Mode {
    match order {
        Sm2CipherOrder::C1C3C2 => Mode::C1C3C2,
        Sm2CipherOrder::C1C2C3 => Mode::C1C2C3,
    }
}

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn parse_sm2_public_key(input: &str) -> Result<PublicKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("-----BEGIN") {
        return PublicKey::from_public_key_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }

    let cleaned = strip_ascii_whitespace(trimmed);
    let raw = hex::decode(cleaned).map_err(|_| CipherError::InvalidKeyFormat)?;
    match raw.len() {
        64 => {
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&raw);
            PublicKey::from_sec1_bytes(&uncompressed).map_err(|_| CipherError::InvalidKeyFormat)
        }
        65 | 33 => PublicKey::from_sec1_bytes(&raw).map_err(|_| CipherError::InvalidKeyFormat),
        _ => Err(CipherError::InvalidKeyFormat),
    }
}

fn parse_sm2_private_key(input: &str) -> Result<SecretKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("-----BEGIN") {
        return SecretKey::from_pkcs8_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }

    let cleaned = Zeroizing::new(strip_ascii_whitespace(trimmed));
    let raw =
        Zeroizing::new(hex::decode(cleaned.as_str()).map_err(|_| CipherError::InvalidKeyFormat)?);
    if raw.len() != 32 {
        return Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: raw.len(),
        });
    }
    SecretKey::from_slice(&raw).map_err(|_| CipherError::InvalidKeyFormat)
}

fn parse_sm2_signature(signature: &[u8]) -> Result<Signature, CipherError> {
    if signature.len() == Signature::BYTE_SIZE {
        return Signature::from_slice(signature).map_err(|_| CipherError::InvalidEncoding);
    }
    Signature::from_der(signature).map_err(|_| CipherError::InvalidEncoding)
}

pub fn sm2_generate_keypair(format: Sm2KeyFormat) -> Result<KeyPair, CipherError> {
    let secret_key = SecretKey::generate();
    let public_key = secret_key.public_key();

    match format {
        Sm2KeyFormat::Hex => {
            let pub_hex = hex::encode(public_key.to_sec1_bytes());
            let sk_bytes = Zeroizing::new(secret_key.to_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*sk_bytes));
            Ok(KeyPair::new(
                pub_hex,
                SecretBytes::new(priv_hex.as_bytes().to_vec()),
            ))
        }
        Sm2KeyFormat::Pem => {
            let pub_pem = public_key
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            let priv_pem = secret_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            Ok(KeyPair::new(
                pub_pem,
                SecretBytes::new(priv_pem.as_bytes().to_vec()),
            ))
        }
    }
}

/// Encrypts `plaintext` with SM2 public key (PEM or Hex, with or without `04` prefix).
///
/// Output uses uncompressed SEC1 format:
/// - `Sm2CipherOrder::C1C3C2`: `04 || X(32) || Y(32) || C3(32) || C2` (GB/T 32918 default)
/// - `Sm2CipherOrder::C1C2C3`: `04 || X(32) || Y(32) || C2 || C3(32)` (legacy order)
pub fn sm2_encrypt(
    public_key: &str,
    plaintext: &[u8],
    order: Sm2CipherOrder,
) -> Result<Vec<u8>, CipherError> {
    if plaintext.is_empty() {
        return Err(CipherError::AlgorithmError(
            "SM2 plaintext must not be empty".to_string(),
        ));
    }

    let pk = parse_sm2_public_key(public_key)?;
    let encrypting_key = EncryptingKey::new_with_mode(pk, to_sm2_mode(order));
    let mut rng = rand::rng();
    encrypting_key
        .encrypt(&mut rng, plaintext)
        .map_err(|_| CipherError::AlgorithmError("SM2 encryption failed".to_string()))
}

/// Decrypts SM2 ciphertext (uncompressed `04 || ...`) with private key (PEM or Hex).
pub fn sm2_decrypt(
    private_key: &str,
    ciphertext: &[u8],
    order: Sm2CipherOrder,
) -> Result<Vec<u8>, CipherError> {
    if ciphertext.len() <= 65 + 32 {
        return Err(CipherError::AlgorithmError(
            "SM2 ciphertext is too short".to_string(),
        ));
    }

    let sk = parse_sm2_private_key(private_key)?;
    let decrypting_key = DecryptingKey::new_with_mode(sk.to_nonzero_scalar(), to_sm2_mode(order));
    decrypting_key
        .decrypt(ciphertext)
        .map_err(|_| CipherError::AuthenticationFailed)
}

/// Signs `message` using SM2DSA with the given `user_id` (default `DEFAULT_SM2_USER_ID`).
///
/// Returns raw 64-byte `r || s` signature.
pub fn sm2_sign(private_key: &str, user_id: &str, message: &[u8]) -> Result<Vec<u8>, CipherError> {
    let sk = parse_sm2_private_key(private_key)?;
    let signing_key = SigningKey::new(user_id, &sk).map_err(|_| {
        CipherError::AlgorithmError("failed to initialize SM2 signing key".to_string())
    })?;
    let signature: Signature = signing_key
        .try_sign(message)
        .map_err(|_| CipherError::AlgorithmError("SM2 signing failed".to_string()))?;
    Ok(signature.to_vec())
}

/// Verifies an SM2DSA signature (64-byte raw `r || s` or ASN.1 DER).
///
/// Returns `Err` for malformed key or signature encoding, and `Ok(false)` on mismatch.
pub fn sm2_verify(
    public_key: &str,
    user_id: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CipherError> {
    let pk = parse_sm2_public_key(public_key)?;
    let sig = parse_sm2_signature(signature)?;
    let verifying_key = VerifyingKey::new(user_id, pk).map_err(|_| {
        CipherError::AlgorithmError("failed to initialize SM2 verifying key".to_string())
    })?;
    Ok(verifying_key.verify(message, &sig).is_ok())
}
