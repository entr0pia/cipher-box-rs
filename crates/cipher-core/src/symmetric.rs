mod aead;
mod block;
mod types;

use crate::error::CipherError;
use crate::format::SecretBytes;

pub use types::{CipherMode, PaddingMode, SymmetricAlgorithm, SymmetricParams};

pub fn encrypt(params: &SymmetricParams, plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
    params.validate_key_len()?;
    params.validate_iv_len()?;

    if params.algorithm.is_aead_only() || params.mode.is_aead() {
        aead::encrypt(params, plaintext)
    } else {
        block::encrypt(params, plaintext)
    }
}

pub fn decrypt(params: &SymmetricParams, ciphertext: &[u8]) -> Result<Vec<u8>, CipherError> {
    params.validate_key_len()?;
    params.validate_iv_len()?;

    if params.algorithm.is_aead_only() || params.mode.is_aead() {
        aead::decrypt(params, ciphertext)
    } else {
        block::decrypt(params, ciphertext)
    }
}

pub fn random_key(algorithm: SymmetricAlgorithm) -> SecretBytes {
    let mut buf = vec![0u8; algorithm.key_len()];
    rand::fill(buf.as_mut_slice());
    SecretBytes::new(buf)
}

pub fn random_iv(algorithm: SymmetricAlgorithm, mode: CipherMode) -> Vec<u8> {
    let len = algorithm.default_iv_len(mode);
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; len];
    rand::fill(buf.as_mut_slice());
    buf
}
