use aead::array::Array;
use aead::consts::U12;
use aead::{Aead, KeyInit, Payload};
use aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use chacha20poly1305::ChaCha20Poly1305;
use sm4::Sm4;

use crate::error::CipherError;
use crate::symmetric::types::{AEAD_NONCE_LEN, SymmetricAlgorithm, SymmetricParams};

type Aes192Gcm = AesGcm<Aes192, U12>;
type Sm4Gcm = AesGcm<Sm4, U12>;

pub(crate) fn encrypt(params: &SymmetricParams, plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
    let key = params.key.as_bytes();
    let nonce = parse_nonce(params.iv.as_deref())?;
    let aad = params.aad.as_deref().unwrap_or(&[]);
    let payload = Payload {
        msg: plaintext,
        aad,
    };

    match params.algorithm {
        SymmetricAlgorithm::Aes128 => encrypt_aead::<Aes128Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Aes192 => encrypt_aead::<Aes192Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Aes256 => encrypt_aead::<Aes256Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Sm4 => encrypt_aead::<Sm4Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::ChaCha20Poly1305 => {
            encrypt_aead::<ChaCha20Poly1305>(key, &nonce, payload)
        }
    }
}

pub(crate) fn decrypt(params: &SymmetricParams, ciphertext: &[u8]) -> Result<Vec<u8>, CipherError> {
    let key = params.key.as_bytes();
    let nonce = parse_nonce(params.iv.as_deref())?;
    let aad = params.aad.as_deref().unwrap_or(&[]);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };

    match params.algorithm {
        SymmetricAlgorithm::Aes128 => decrypt_aead::<Aes128Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Aes192 => decrypt_aead::<Aes192Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Aes256 => decrypt_aead::<Aes256Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::Sm4 => decrypt_aead::<Sm4Gcm>(key, &nonce, payload),
        SymmetricAlgorithm::ChaCha20Poly1305 => {
            decrypt_aead::<ChaCha20Poly1305>(key, &nonce, payload)
        }
    }
}

fn parse_nonce(iv: Option<&[u8]>) -> Result<Array<u8, U12>, CipherError> {
    let bytes = iv.unwrap_or(&[]);
    Array::<u8, U12>::try_from(bytes).map_err(|_| CipherError::InvalidIvLength {
        expected: AEAD_NONCE_LEN,
        actual: bytes.len(),
    })
}

fn encrypt_aead<C>(
    key: &[u8],
    nonce: &Array<u8, U12>,
    payload: Payload<'_, '_>,
) -> Result<Vec<u8>, CipherError>
where
    C: Aead<NonceSize = U12> + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| CipherError::InvalidKeyLength {
        expected: C::key_size(),
        actual: key.len(),
    })?;
    cipher
        .encrypt(nonce, payload)
        .map_err(|_| CipherError::AuthenticationFailed)
}

fn decrypt_aead<C>(
    key: &[u8],
    nonce: &Array<u8, U12>,
    payload: Payload<'_, '_>,
) -> Result<Vec<u8>, CipherError>
where
    C: Aead<NonceSize = U12> + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| CipherError::InvalidKeyLength {
        expected: C::key_size(),
        actual: key.len(),
    })?;
    cipher
        .decrypt(nonce, payload)
        .map_err(|_| CipherError::AuthenticationFailed)
}
