mod digest;
mod hmac;

use std::io::{ErrorKind, Read};

use crate::error::CipherError;

pub use self::digest::{digest_bytes, digest_file, digest_reader};
pub use self::hmac::{hmac_bytes, hmac_file, hmac_reader};

pub(super) const STREAM_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    #[default]
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Blake3,
    Sm3,
}

impl HashAlgorithm {
    pub const ALL: [Self; 8] = [
        Self::Md5,
        Self::Sha1,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Blake3,
        Self::Sm3,
    ];

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Blake3 => "BLAKE3",
            Self::Sm3 => "SM3",
        }
    }

    pub const fn bit_len(self) -> usize {
        match self {
            Self::Md5 => 128,
            Self::Sha1 => 160,
            Self::Sha256 => 256,
            Self::Sha384 => 384,
            Self::Sha512 => 512,
            Self::Sha3_256 => 256,
            Self::Blake3 => 256,
            Self::Sm3 => 256,
        }
    }

    pub const fn supports_hmac(self) -> bool {
        !matches!(self, Self::Blake3)
    }
}

pub(super) fn read_chunks<R: Read>(
    reader: &mut R,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<(), CipherError> {
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => on_chunk(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
}
