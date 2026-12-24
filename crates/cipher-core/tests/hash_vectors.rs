use std::fs;
use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use cipher_core::hash::{
    HashAlgorithm, digest_bytes, digest_file, digest_reader, hmac_bytes, hmac_file,
};
use cipher_core::{BytesFormat, CipherError, encode_bytes};

struct SmallChunkReader<'a> {
    data: &'a [u8],
    chunk_size: usize,
}

impl Read for SmallChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() {
            return Ok(0);
        }
        let n = self.data.len().min(buf.len()).min(self.chunk_size);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn rfc2104_hmac(alg: HashAlgorithm, block_size: usize, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut padded_key = vec![0u8; block_size];
    if key.len() > block_size {
        let hashed = digest_bytes(alg, key).unwrap();
        padded_key[..hashed.len()].copy_from_slice(&hashed);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = padded_key.iter().map(|b| b ^ 0x36).collect::<Vec<_>>();
    inner.extend_from_slice(message);
    let inner_hash = digest_bytes(alg, &inner).unwrap();

    let mut outer = padded_key.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>();
    outer.extend_from_slice(&inner_hash);
    digest_bytes(alg, &outer).unwrap()
}

fn hex_digest(alg: HashAlgorithm, data: &[u8]) -> String {
    let out = digest_bytes(alg, data).unwrap();
    assert_eq!(out.len() * 8, alg.bit_len());
    encode_bytes(&out, BytesFormat::Hex)
}

#[test]
fn algorithm_metadata_and_blake3_hmac_rejection() {
    assert_eq!(HashAlgorithm::ALL.len(), 8);
    for alg in HashAlgorithm::ALL {
        assert!(!alg.display_name().is_empty());
        assert_eq!(alg.supports_hmac(), alg != HashAlgorithm::Blake3);
    }
    assert!(matches!(
        hmac_bytes(HashAlgorithm::Blake3, b"key", b"data"),
        Err(CipherError::AlgorithmError(_))
    ));
}

#[test]
fn official_digest_vectors() {
    let cases = [
        (
            HashAlgorithm::Md5,
            b"abc".as_slice(),
            "900150983cd24fb0d6963f7d28e17f72",
        ),
        (
            HashAlgorithm::Sha1,
            b"abc".as_slice(),
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            HashAlgorithm::Sha256,
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            HashAlgorithm::Sha384,
            b"abc".as_slice(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            HashAlgorithm::Sha512,
            b"abc".as_slice(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            HashAlgorithm::Sha3_256,
            b"abc".as_slice(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            HashAlgorithm::Blake3,
            b"".as_slice(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            HashAlgorithm::Blake3,
            b"abc".as_slice(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        ),
        // GB/T 32905-2016 SM3 vectors
        (
            HashAlgorithm::Sm3,
            b"abc".as_slice(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        ),
        (
            HashAlgorithm::Sm3,
            b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd".as_slice(),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        ),
    ];

    for (alg, input, expected) in cases {
        assert_eq!(hex_digest(alg, input), expected, "mismatch for {alg:?}");
    }
}

#[test]
fn rfc4231_rfc2202_hmac_vectors() {
    let key = b"Jefe";
    let data = b"what do ya want for nothing?";

    let cases = [
        (HashAlgorithm::Md5, "750c783e6ab0b503eaa86e310a5db738"),
        (
            HashAlgorithm::Sha1,
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            HashAlgorithm::Sha256,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            HashAlgorithm::Sha384,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        ),
        (
            HashAlgorithm::Sha512,
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
    ];

    for (alg, expected) in cases {
        let mac = hmac_bytes(alg, key, data).unwrap();
        assert_eq!(encode_bytes(&mac, BytesFormat::Hex), expected, "{alg:?}");
    }
}

#[test]
fn hmac_sm3_and_sha3_256_match_rfc2104_definition() {
    let data = b"cipher-box-rs SM3 & SHA3-256 HMAC message";
    for key in [b"short".as_slice(), &[0x42u8; 64], &[0xaa; 100]] {
        let expected_sm3 = rfc2104_hmac(HashAlgorithm::Sm3, 64, key, data);
        assert_eq!(
            hmac_bytes(HashAlgorithm::Sm3, key, data).unwrap(),
            expected_sm3
        );
    }
    for key in [b"short".as_slice(), &[0x42u8; 136], &[0xbb; 160]] {
        let expected_sha3 = rfc2104_hmac(HashAlgorithm::Sha3_256, 136, key, data);
        assert_eq!(
            hmac_bytes(HashAlgorithm::Sha3_256, key, data).unwrap(),
            expected_sha3
        );
    }
}

#[test]
fn large_file_streaming_matches_bytes_for_all_algorithms() {
    // > 200 KB and intentionally not aligned to the 64 KB buffer size.
    let size = 210_123usize;
    let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let key = b"streaming-hmac-test-key";

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "cipher-box-rs-hash-test-{}-{stamp}.bin",
        std::process::id()
    ));
    fs::write(&path, &payload).unwrap();

    for alg in HashAlgorithm::ALL {
        let from_bytes = digest_bytes(alg, &payload).unwrap();
        let from_file = digest_file(alg, &path).unwrap();
        let mut small_reader = SmallChunkReader {
            data: &payload,
            chunk_size: 17,
        };
        let from_small = digest_reader(alg, &mut small_reader).unwrap();
        assert_eq!(from_file, from_bytes, "digest_file mismatch for {alg:?}");
        assert_eq!(from_small, from_bytes, "digest_reader mismatch for {alg:?}");

        if alg.supports_hmac() {
            let mac_bytes = hmac_bytes(alg, key, &payload).unwrap();
            let mac_file = hmac_file(alg, key, &path).unwrap();
            assert_eq!(mac_file, mac_bytes, "hmac_file mismatch for {alg:?}");
        }
    }

    let _ = fs::remove_file(&path);
}
