use std::fs::File;
use std::io::Read;
use std::path::Path;

use ::digest::Digest;

use crate::error::CipherError;

use super::{HashAlgorithm, read_chunks};

fn stream_digest<D: Digest, R: Read>(reader: &mut R) -> Result<Vec<u8>, CipherError> {
    let mut hasher = D::new();
    read_chunks(reader, |chunk| hasher.update(chunk))?;
    Ok(hasher.finalize().to_vec())
}

fn stream_blake3<R: Read>(reader: &mut R) -> Result<Vec<u8>, CipherError> {
    let mut hasher = blake3::Hasher::new();
    read_chunks(reader, |chunk| {
        hasher.update(chunk);
    })?;
    Ok(hasher.finalize().as_bytes().to_vec())
}

pub fn digest_reader<R: Read>(
    algorithm: HashAlgorithm,
    reader: &mut R,
) -> Result<Vec<u8>, CipherError> {
    match algorithm {
        HashAlgorithm::Md5 => stream_digest::<md5::Md5, _>(reader),
        HashAlgorithm::Sha1 => stream_digest::<sha1::Sha1, _>(reader),
        HashAlgorithm::Sha256 => stream_digest::<sha2::Sha256, _>(reader),
        HashAlgorithm::Sha384 => stream_digest::<sha2::Sha384, _>(reader),
        HashAlgorithm::Sha512 => stream_digest::<sha2::Sha512, _>(reader),
        HashAlgorithm::Sha3_256 => stream_digest::<sha3::Sha3_256, _>(reader),
        HashAlgorithm::Blake3 => stream_blake3(reader),
        HashAlgorithm::Sm3 => stream_digest::<sm3::Sm3, _>(reader),
    }
}

pub fn digest_bytes(algorithm: HashAlgorithm, data: &[u8]) -> Result<Vec<u8>, CipherError> {
    let mut cursor = data;
    digest_reader(algorithm, &mut cursor)
}

pub fn digest_file(algorithm: HashAlgorithm, path: &Path) -> Result<Vec<u8>, CipherError> {
    let mut file = File::open(path)?;
    digest_reader(algorithm, &mut file)
}
