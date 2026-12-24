use cipher_core::symmetric::{
    CipherMode, PaddingMode, SymmetricAlgorithm, SymmetricParams, decrypt, encrypt, random_iv,
    random_key,
};
use cipher_core::{CipherError, SecretBytes};

fn from_hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex test vector")
}

#[test]
fn sm4_ecb_gbt_32907_vector() {
    let key = from_hex("0123456789abcdeffedcba9876543210");
    let plaintext = from_hex("0123456789abcdeffedcba9876543210");
    let expected = from_hex("681edf34d206965e86b3e94f536e4246");

    let params = SymmetricParams {
        algorithm: SymmetricAlgorithm::Sm4,
        mode: CipherMode::Ecb,
        padding: PaddingMode::NoPadding,
        key: SecretBytes::new(key),
        iv: None,
        aad: None,
    };

    let ct = encrypt(&params, &plaintext).unwrap();
    assert_eq!(ct, expected);

    let pt = decrypt(&params, &ct).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn aes128_ecb_fips197_vector() {
    let key = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let plaintext = from_hex("3243f6a8885a308d313198a2e0370734");
    let expected = from_hex("3925841d02dc09fbdc118597196a0b32");

    let params = SymmetricParams {
        algorithm: SymmetricAlgorithm::Aes128,
        mode: CipherMode::Ecb,
        padding: PaddingMode::NoPadding,
        key: SecretBytes::new(key),
        iv: None,
        aad: None,
    };

    let ct = encrypt(&params, &plaintext).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(decrypt(&params, &ct).unwrap(), plaintext);
}

#[test]
fn aes128_cbc_nist_sp800_38a_vector() {
    let key = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = from_hex("000102030405060708090a0b0c0d0e0f");
    let plaintext = from_hex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );
    let expected = from_hex(
        "7649abac8119b246cee98e9b12e9197d\
         5086cb9b507219ee95db113a917678b2\
         73bed6b8e3c1743b7116e69e22229516\
         3ff1caa1681fac09120eca307586e1a7",
    );

    let params = SymmetricParams {
        algorithm: SymmetricAlgorithm::Aes128,
        mode: CipherMode::Cbc,
        padding: PaddingMode::NoPadding,
        key: SecretBytes::new(key),
        iv: Some(iv),
        aad: None,
    };

    let ct = encrypt(&params, &plaintext).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(decrypt(&params, &ct).unwrap(), plaintext);
}

#[test]
fn aes128_ctr_nist_sp800_38a_vector() {
    let key = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let plaintext = from_hex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );
    let expected = from_hex(
        "874d6191b620e3261bef6864990db6ce\
         9806f66b7970fdff8617187bb9fffdff\
         5ae4df3edbd5d35e5b4f09020db03eab\
         1e031dda2fbe03d1792170a0f3009cee",
    );

    let params = SymmetricParams {
        algorithm: SymmetricAlgorithm::Aes128,
        mode: CipherMode::Ctr,
        padding: PaddingMode::Pkcs7,
        key: SecretBytes::new(key),
        iv: Some(iv),
        aad: None,
    };

    let ct = encrypt(&params, &plaintext).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(decrypt(&params, &ct).unwrap(), plaintext);
}

#[test]
fn aead_roundtrip_empty_tamper_and_wrong_aad() {
    for algorithm in [
        SymmetricAlgorithm::Aes128,
        SymmetricAlgorithm::Aes192,
        SymmetricAlgorithm::Aes256,
        SymmetricAlgorithm::Sm4,
        SymmetricAlgorithm::ChaCha20Poly1305,
    ] {
        let key = random_key(algorithm);
        let nonce = random_iv(algorithm, CipherMode::Gcm);
        let params = SymmetricParams {
            algorithm,
            mode: CipherMode::Gcm,
            padding: PaddingMode::NoPadding,
            key,
            iv: Some(nonce),
            aad: Some(b"cipher-box-aad".to_vec()),
        };

        let msg = b"Authenticated encryption payload for cipher-box-rs";
        let ct = encrypt(&params, msg).unwrap();
        assert_eq!(ct.len(), msg.len() + 16);
        assert_eq!(decrypt(&params, &ct).unwrap(), msg);

        // Empty plaintext
        let empty_ct = encrypt(&params, b"").unwrap();
        assert_eq!(empty_ct.len(), 16);
        assert_eq!(decrypt(&params, &empty_ct).unwrap(), b"");

        // Single-bit flip in ciphertext body
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(matches!(
            decrypt(&params, &tampered),
            Err(CipherError::AuthenticationFailed)
        ));

        // Single-bit flip in authentication tag
        let mut tampered_tag = ct.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert!(matches!(
            decrypt(&params, &tampered_tag),
            Err(CipherError::AuthenticationFailed)
        ));

        // Wrong AAD
        let mut wrong_aad = params.clone();
        wrong_aad.aad = Some(b"tampered-aad".to_vec());
        assert!(matches!(
            decrypt(&wrong_aad, &ct),
            Err(CipherError::AuthenticationFailed)
        ));

        // Truncated ciphertext
        assert!(matches!(
            decrypt(&params, &ct[..8]),
            Err(CipherError::AuthenticationFailed)
        ));
    }
}

#[test]
fn block_and_stream_roundtrip_all_algorithms() {
    let msg = b"hello symmetric block cipher!";
    for algorithm in [
        SymmetricAlgorithm::Aes128,
        SymmetricAlgorithm::Aes192,
        SymmetricAlgorithm::Aes256,
        SymmetricAlgorithm::Sm4,
    ] {
        let key = random_key(algorithm);
        for mode in [CipherMode::Ecb, CipherMode::Cbc, CipherMode::Ctr] {
            let iv = mode.uses_iv().then(|| random_iv(algorithm, mode));
            let params = SymmetricParams {
                algorithm,
                mode,
                padding: PaddingMode::Pkcs7,
                key: key.clone(),
                iv,
                aad: None,
            };

            let ct = encrypt(&params, msg).unwrap();
            assert_eq!(decrypt(&params, &ct).unwrap(), msg);

            let empty_ct = encrypt(&params, b"").unwrap();
            if mode == CipherMode::Ctr {
                assert!(empty_ct.is_empty());
            } else {
                assert_eq!(empty_ct.len(), 16);
            }
            assert_eq!(decrypt(&params, &empty_ct).unwrap(), b"");
        }
    }
}

#[test]
fn ctr_ignores_padding_mode() {
    let params = SymmetricParams {
        algorithm: SymmetricAlgorithm::Sm4,
        mode: CipherMode::Ctr,
        padding: PaddingMode::NoPadding,
        key: random_key(SymmetricAlgorithm::Sm4),
        iv: Some(random_iv(SymmetricAlgorithm::Sm4, CipherMode::Ctr)),
        aad: None,
    };
    let msg = b"unaligned-len";
    let ct = encrypt(&params, msg).unwrap();
    assert_eq!(ct.len(), msg.len());
    assert_eq!(decrypt(&params, &ct).unwrap(), msg);
}

#[test]
fn invalid_key_and_iv_lengths_return_exact_errors() {
    let bad_key = SymmetricParams {
        algorithm: SymmetricAlgorithm::Aes256,
        mode: CipherMode::Gcm,
        padding: PaddingMode::NoPadding,
        key: SecretBytes::from_slice(&[1u8; 16]),
        iv: Some(vec![0u8; 12]),
        aad: None,
    };
    assert!(matches!(
        encrypt(&bad_key, b"hi"),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 16
        })
    ));

    let bad_nonce = SymmetricParams {
        algorithm: SymmetricAlgorithm::ChaCha20Poly1305,
        mode: CipherMode::Gcm,
        padding: PaddingMode::NoPadding,
        key: random_key(SymmetricAlgorithm::ChaCha20Poly1305),
        iv: Some(vec![0u8; 16]),
        aad: None,
    };
    assert!(matches!(
        encrypt(&bad_nonce, b"hi"),
        Err(CipherError::InvalidIvLength {
            expected: 12,
            actual: 16
        })
    ));

    let missing_iv = SymmetricParams {
        algorithm: SymmetricAlgorithm::Sm4,
        mode: CipherMode::Cbc,
        padding: PaddingMode::Pkcs7,
        key: random_key(SymmetricAlgorithm::Sm4),
        iv: None,
        aad: None,
    };
    assert!(matches!(
        decrypt(&missing_iv, &[0u8; 16]),
        Err(CipherError::InvalidIvLength {
            expected: 16,
            actual: 0
        })
    ));
}

#[test]
fn nopadding_unaligned_and_bad_pkcs7_return_invalid_padding() {
    for mode in [CipherMode::Ecb, CipherMode::Cbc] {
        let iv = mode
            .uses_iv()
            .then(|| random_iv(SymmetricAlgorithm::Aes128, mode));
        let params = SymmetricParams {
            algorithm: SymmetricAlgorithm::Aes128,
            mode,
            padding: PaddingMode::NoPadding,
            key: random_key(SymmetricAlgorithm::Aes128),
            iv: iv.clone(),
            aad: None,
        };
        assert!(matches!(
            encrypt(&params, b"not-16-bytes"),
            Err(CipherError::InvalidPadding)
        ));
        assert!(matches!(
            decrypt(&params, b"not-16-bytes"),
            Err(CipherError::InvalidPadding)
        ));

        // Encrypt deterministically invalid PKCS#7 blocks with NoPadding so decryption
        // always fails unpadding instead of risking a random 0x01 tail byte.
        let zero_pad_ct = encrypt(&params, &[0u8; 16]).unwrap();
        let mismatch_pad_ct = encrypt(&params, b"bad-padding-000\x02").unwrap();
        let pkcs7_params = SymmetricParams {
            padding: PaddingMode::Pkcs7,
            ..params
        };
        assert!(matches!(
            decrypt(&pkcs7_params, &zero_pad_ct),
            Err(CipherError::InvalidPadding)
        ));
        assert!(matches!(
            decrypt(&pkcs7_params, &mismatch_pad_ct),
            Err(CipherError::InvalidPadding)
        ));
        assert!(matches!(
            decrypt(&pkcs7_params, b""),
            Err(CipherError::InvalidPadding)
        ));
    }
}

#[test]
fn random_generators_produce_expected_lengths_and_entropy() {
    for algorithm in SymmetricAlgorithm::ALL {
        let k1 = random_key(algorithm);
        let k2 = random_key(algorithm);
        assert_eq!(k1.len(), algorithm.key_len());
        assert_eq!(k2.len(), algorithm.key_len());
        assert_ne!(k1.as_bytes(), k2.as_bytes());

        for &mode in algorithm.supported_modes() {
            let iv1 = random_iv(algorithm, mode);
            let iv2 = random_iv(algorithm, mode);
            assert_eq!(iv1.len(), algorithm.default_iv_len(mode));
            if !iv1.is_empty() {
                assert_ne!(iv1, iv2);
            }
        }
    }
}
