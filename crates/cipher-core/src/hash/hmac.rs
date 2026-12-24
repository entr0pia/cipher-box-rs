use std::fs::File;
use std::io::Read;
use std::path::Path;

use ::hmac::{Hmac, KeyInit, Mac, SimpleHmac};

use crate::error::CipherError;

use super::{HashAlgorithm, read_chunks};

fn stream_hmac<M: Mac + KeyInit, R: Read>(
    key: &[u8],
    reader: &mut R,
) -> Result<Vec<u8>, CipherError> {
    let mut mac = M::new_from_slice(key)
        .map_err(|_| CipherError::AlgorithmError("invalid HMAC key".to_owned()))?;
    read_chunks(reader, |chunk| mac.update(chunk))?;
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn hmac_reader<R: Read>(
    algorithm: HashAlgorithm,
    key: &[u8],
    reader: &mut R,
) -> Result<Vec<u8>, CipherError> {
    match algorithm {
        HashAlgorithm::Md5 => stream_hmac::<Hmac<md5::Md5>, _>(key, reader),
        HashAlgorithm::Sha1 => stream_hmac::<Hmac<sha1::Sha1>, _>(key, reader),
        HashAlgorithm::Sha256 => stream_hmac::<Hmac<sha2::Sha256>, _>(key, reader),
        HashAlgorithm::Sha384 => stream_hmac::<Hmac<sha2::Sha384>, _>(key, reader),
        HashAlgorithm::Sha512 => stream_hmac::<Hmac<sha2::Sha512>, _>(key, reader),
        HashAlgorithm::Sha3_256 => stream_hmac::<SimpleHmac<sha3::Sha3_256>, _>(key, reader),
        HashAlgorithm::Sm3 => stream_hmac::<Hmac<sm3::Sm3>, _>(key, reader),
        HashAlgorithm::Blake3 => Err(CipherError::AlgorithmError(
            "BLAKE3 does not support HMAC".to_owned(),
        )),
    }
}

pub fn hmac_bytes(
    algorithm: HashAlgorithm,
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CipherError> {
    let mut cursor = data;
    hmac_reader(algorithm, key, &mut cursor)
}

pub fn hmac_file(
    algorithm: HashAlgorithm,
    key: &[u8],
    path: &Path,
) -> Result<Vec<u8>, CipherError> {
    let mut file = File::open(path)?;
    hmac_reader(algorithm, key, &mut file)
}
