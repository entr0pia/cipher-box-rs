use aes::{Aes128, Aes192, Aes256};
use cipher::block_padding::Pkcs7;
use cipher::consts::U16;
use cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser,
    InOutBuf, KeyInit, KeyIvInit, StreamCipher,
};
use sm4::Sm4;

use crate::error::CipherError;
use crate::symmetric::types::{
    BLOCK_SIZE, CipherMode, PaddingMode, SymmetricAlgorithm, SymmetricParams,
};

pub(crate) fn encrypt(params: &SymmetricParams, plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
    let key = params.key.as_bytes();
    let iv = params.iv.as_deref().unwrap_or(&[]);

    match params.algorithm {
        SymmetricAlgorithm::Aes128 => {
            encrypt_with::<Aes128>(params.mode, params.padding, key, iv, plaintext)
        }
        SymmetricAlgorithm::Aes192 => {
            encrypt_with::<Aes192>(params.mode, params.padding, key, iv, plaintext)
        }
        SymmetricAlgorithm::Aes256 => {
            encrypt_with::<Aes256>(params.mode, params.padding, key, iv, plaintext)
        }
        SymmetricAlgorithm::Sm4 => {
            encrypt_with::<Sm4>(params.mode, params.padding, key, iv, plaintext)
        }
        SymmetricAlgorithm::ChaCha20Poly1305 => Err(CipherError::AlgorithmError(
            "ChaCha20-Poly1305 is AEAD-only".into(),
        )),
    }
}

pub(crate) fn decrypt(params: &SymmetricParams, ciphertext: &[u8]) -> Result<Vec<u8>, CipherError> {
    let key = params.key.as_bytes();
    let iv = params.iv.as_deref().unwrap_or(&[]);

    match params.algorithm {
        SymmetricAlgorithm::Aes128 => {
            decrypt_with::<Aes128>(params.mode, params.padding, key, iv, ciphertext)
        }
        SymmetricAlgorithm::Aes192 => {
            decrypt_with::<Aes192>(params.mode, params.padding, key, iv, ciphertext)
        }
        SymmetricAlgorithm::Aes256 => {
            decrypt_with::<Aes256>(params.mode, params.padding, key, iv, ciphertext)
        }
        SymmetricAlgorithm::Sm4 => {
            decrypt_with::<Sm4>(params.mode, params.padding, key, iv, ciphertext)
        }
        SymmetricAlgorithm::ChaCha20Poly1305 => Err(CipherError::AlgorithmError(
            "ChaCha20-Poly1305 is AEAD-only".into(),
        )),
    }
}

fn encrypt_with<C>(
    mode: CipherMode,
    padding: PaddingMode,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    match mode {
        CipherMode::Ecb => encrypt_ecb::<C>(padding, key, plaintext),
        CipherMode::Cbc => encrypt_cbc::<C>(padding, key, iv, plaintext),
        CipherMode::Ctr => apply_ctr::<C>(key, iv, plaintext),
        CipherMode::Gcm => Err(CipherError::AlgorithmError(
            "GCM must use AEAD module".into(),
        )),
    }
}

fn decrypt_with<C>(
    mode: CipherMode,
    padding: PaddingMode,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    match mode {
        CipherMode::Ecb => decrypt_ecb::<C>(padding, key, ciphertext),
        CipherMode::Cbc => decrypt_cbc::<C>(padding, key, iv, ciphertext),
        CipherMode::Ctr => apply_ctr::<C>(key, iv, ciphertext),
        CipherMode::Gcm => Err(CipherError::AlgorithmError(
            "GCM must use AEAD module".into(),
        )),
    }
}

fn encrypt_ecb<C>(
    padding: PaddingMode,
    key: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let mut enc =
        ecb::Encryptor::<C>::new_from_slice(key).map_err(|_| CipherError::InvalidKeyLength {
            expected: C::key_size(),
            actual: key.len(),
        })?;
    match padding {
        PaddingMode::Pkcs7 => Ok(enc.encrypt_padded_vec::<Pkcs7>(plaintext)),
        PaddingMode::NoPadding => {
            ensure_aligned(plaintext)?;
            let mut buf = plaintext.to_vec();
            let (blocks, _) = InOutBuf::from(buf.as_mut_slice()).into_chunks::<U16>();
            enc.encrypt_blocks_inout(blocks);
            Ok(buf)
        }
    }
}

fn decrypt_ecb<C>(
    padding: PaddingMode,
    key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let mut dec =
        ecb::Decryptor::<C>::new_from_slice(key).map_err(|_| CipherError::InvalidKeyLength {
            expected: C::key_size(),
            actual: key.len(),
        })?;
    match padding {
        PaddingMode::Pkcs7 => {
            if ciphertext.is_empty() {
                return Err(CipherError::InvalidPadding);
            }
            ensure_aligned(ciphertext)?;
            dec.decrypt_padded_vec::<Pkcs7>(ciphertext)
                .map_err(|_| CipherError::InvalidPadding)
        }
        PaddingMode::NoPadding => {
            ensure_aligned(ciphertext)?;
            let mut buf = ciphertext.to_vec();
            let (blocks, _) = InOutBuf::from(buf.as_mut_slice()).into_chunks::<U16>();
            dec.decrypt_blocks_inout(blocks);
            Ok(buf)
        }
    }
}

fn encrypt_cbc<C>(
    padding: PaddingMode,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let mut enc = cbc::Encryptor::<C>::new_from_slices(key, iv).map_err(|_| {
        CipherError::InvalidIvLength {
            expected: BLOCK_SIZE,
            actual: iv.len(),
        }
    })?;
    match padding {
        PaddingMode::Pkcs7 => Ok(enc.encrypt_padded_vec::<Pkcs7>(plaintext)),
        PaddingMode::NoPadding => {
            ensure_aligned(plaintext)?;
            let mut buf = plaintext.to_vec();
            let (blocks, _) = InOutBuf::from(buf.as_mut_slice()).into_chunks::<U16>();
            enc.encrypt_blocks_inout(blocks);
            Ok(buf)
        }
    }
}

fn decrypt_cbc<C>(
    padding: PaddingMode,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let mut dec = cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| {
        CipherError::InvalidIvLength {
            expected: BLOCK_SIZE,
            actual: iv.len(),
        }
    })?;
    match padding {
        PaddingMode::Pkcs7 => {
            if ciphertext.is_empty() {
                return Err(CipherError::InvalidPadding);
            }
            ensure_aligned(ciphertext)?;
            dec.decrypt_padded_vec::<Pkcs7>(ciphertext)
                .map_err(|_| CipherError::InvalidPadding)
        }
        PaddingMode::NoPadding => {
            ensure_aligned(ciphertext)?;
            let mut buf = ciphertext.to_vec();
            let (blocks, _) = InOutBuf::from(buf.as_mut_slice()).into_chunks::<U16>();
            dec.decrypt_blocks_inout(blocks);
            Ok(buf)
        }
    }
}

fn apply_ctr<C>(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, CipherError>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let mut cipher =
        ctr::Ctr128BE::<C>::new_from_slices(key, iv).map_err(|_| CipherError::InvalidIvLength {
            expected: BLOCK_SIZE,
            actual: iv.len(),
        })?;
    let mut buf = input.to_vec();
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

fn ensure_aligned(data: &[u8]) -> Result<(), CipherError> {
    if !data.len().is_multiple_of(BLOCK_SIZE) {
        return Err(CipherError::InvalidPadding);
    }
    Ok(())
}
