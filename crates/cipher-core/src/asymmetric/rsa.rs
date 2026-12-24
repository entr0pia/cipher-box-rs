use pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use rsa::pkcs1::{
    DecodeRsaPrivateKey as _, DecodeRsaPublicKey as _, EncodeRsaPrivateKey as _,
    EncodeRsaPublicKey as _,
};
use rsa::{PrivateKey, PublicKey};
use sha2::Sha256;
use spki::{DecodePublicKey as _, EncodePublicKey as _};

use crate::asymmetric::keypair::{KeyPair, RsaKeyBits, RsaKeyFormat, RsaPadding, RsaSignScheme};
use crate::error::CipherError;
use crate::format::SecretBytes;

fn parse_rsa_public_key(input: &str) -> Result<PublicKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("BEGIN RSA PUBLIC KEY") {
        return PublicKey::from_pkcs1_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }
    if trimmed.contains("BEGIN PUBLIC KEY") {
        return PublicKey::from_public_key_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }

    PublicKey::from_public_key_pem(trimmed)
        .or_else(|_| PublicKey::from_pkcs1_pem(trimmed))
        .map_err(|_| CipherError::InvalidKeyFormat)
}

fn parse_rsa_private_key(input: &str) -> Result<PrivateKey, CipherError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CipherError::InvalidKeyFormat);
    }

    if trimmed.contains("BEGIN RSA PRIVATE KEY") {
        return PrivateKey::from_pkcs1_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }
    if trimmed.contains("BEGIN PRIVATE KEY") {
        return PrivateKey::from_pkcs8_pem(trimmed).map_err(|_| CipherError::InvalidKeyFormat);
    }

    PrivateKey::from_pkcs8_pem(trimmed)
        .or_else(|_| PrivateKey::from_pkcs1_pem(trimmed))
        .map_err(|_| CipherError::InvalidKeyFormat)
}

pub fn rsa_generate_keypair(
    bits: RsaKeyBits,
    format: RsaKeyFormat,
) -> Result<KeyPair, CipherError> {
    let mut rng = rand::rng();
    let private_key = PrivateKey::new(&mut rng, bits.bits())
        .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
    let public_key = private_key.to_public_key();

    match format {
        RsaKeyFormat::Pkcs8Pem => {
            let pub_pem = public_key
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            let priv_pem = private_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            Ok(KeyPair::new(
                pub_pem,
                SecretBytes::new(priv_pem.as_bytes().to_vec()),
            ))
        }
        RsaKeyFormat::Pkcs1Pem => {
            let pub_pem = public_key
                .to_pkcs1_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            let priv_pem = private_key
                .to_pkcs1_pem(LineEnding::LF)
                .map_err(|e| CipherError::AlgorithmError(e.to_string()))?;
            Ok(KeyPair::new(
                pub_pem,
                SecretBytes::new(priv_pem.as_bytes().to_vec()),
            ))
        }
    }
}

pub fn rsa_encrypt(
    public_key_pem: &str,
    plaintext: &[u8],
    padding: RsaPadding,
) -> Result<Vec<u8>, CipherError> {
    let pk = parse_rsa_public_key(public_key_pem)?;
    let mut rng = rand::rng();
    match padding {
        RsaPadding::OaepSha256 => pk
            .oaep_encrypt_with_rng::<Sha256, _>(&mut rng, plaintext)
            .map_err(|e| CipherError::AlgorithmError(e.to_string())),
        RsaPadding::Pkcs1v15 => pk
            .pkcs1v15_encrypt_with_rng(&mut rng, plaintext)
            .map_err(|e| CipherError::AlgorithmError(e.to_string())),
    }
}

pub fn rsa_decrypt(
    private_key_pem: &str,
    ciphertext: &[u8],
    padding: RsaPadding,
) -> Result<Vec<u8>, CipherError> {
    let sk = parse_rsa_private_key(private_key_pem)?;
    let mut rng = rand::rng();
    match padding {
        RsaPadding::OaepSha256 => sk
            .oaep_decrypt_with_rng::<Sha256, _>(&mut rng, ciphertext)
            .map_err(|_| CipherError::AuthenticationFailed),
        RsaPadding::Pkcs1v15 => sk
            .pkcs1v15_decrypt_with_rng(&mut rng, ciphertext)
            .map_err(|_| CipherError::AuthenticationFailed),
    }
}

pub fn rsa_sign(
    private_key_pem: &str,
    message: &[u8],
    scheme: RsaSignScheme,
) -> Result<Vec<u8>, CipherError> {
    let sk = parse_rsa_private_key(private_key_pem)?;
    let mut rng = rand::rng();
    match scheme {
        RsaSignScheme::PssSha256 => sk
            .pss_sign_with_rng::<Sha256, _>(&mut rng, message)
            .map_err(|e| CipherError::AlgorithmError(e.to_string())),
        RsaSignScheme::Pkcs1v15Sha256 => sk
            .pkcs1v15_sign::<Sha256>(message)
            .map_err(|e| CipherError::AlgorithmError(e.to_string())),
    }
}

pub fn rsa_verify(
    public_key_pem: &str,
    message: &[u8],
    signature: &[u8],
    scheme: RsaSignScheme,
) -> Result<bool, CipherError> {
    let pk = parse_rsa_public_key(public_key_pem)?;
    let result = match scheme {
        RsaSignScheme::PssSha256 => pk.pss_verify::<Sha256>(message, signature),
        RsaSignScheme::Pkcs1v15Sha256 => pk.pkcs1v15_verify::<Sha256>(message, signature),
    };
    Ok(result.is_ok())
}
