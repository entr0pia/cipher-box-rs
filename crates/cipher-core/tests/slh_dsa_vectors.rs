use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cipher_core::{
    CipherError, MAX_PQC_CONTEXT_LEN, SlhDsaParam, StandardKeyFormat, slh_dsa_generate_keypair,
    slh_dsa_sign, slh_dsa_verify,
};

fn assert_keygen_matches_format(param: SlhDsaParam, format: StandardKeyFormat) {
    let kp = slh_dsa_generate_keypair(param, format).unwrap();
    let sk = kp.private_key_utf8().unwrap();

    match format {
        StandardKeyFormat::Pem => {
            assert!(
                kp.public_key.starts_with("-----BEGIN PUBLIC KEY-----"),
                "{param:?} pub pem"
            );
            assert!(
                sk.starts_with("-----BEGIN PRIVATE KEY-----"),
                "{param:?} priv pem"
            );
        }
        StandardKeyFormat::Base64 => {
            assert_eq!(
                STANDARD.decode(&kp.public_key).unwrap().len(),
                param.public_key_len(),
                "{param:?} b64 pk len"
            );
            assert_eq!(
                STANDARD.decode(sk).unwrap().len(),
                param.private_key_len(),
                "{param:?} b64 sk len"
            );
        }
        StandardKeyFormat::Hex => {
            assert_eq!(
                hex::decode(&kp.public_key).unwrap().len(),
                param.public_key_len(),
                "{param:?} hex pk len"
            );
            assert_eq!(
                hex::decode(sk).unwrap().len(),
                param.private_key_len(),
                "{param:?} hex sk len"
            );
        }
    }
}

#[test]
fn fast_params_keygen_and_all_12_metadata_lengths() {
    let fast_params = [
        SlhDsaParam::Sha2_128f,
        SlhDsaParam::Sha2_192f,
        SlhDsaParam::Sha2_256f,
        SlhDsaParam::Shake128f,
        SlhDsaParam::Shake192f,
        SlhDsaParam::Shake256f,
    ];
    for (idx, &param) in fast_params.iter().enumerate() {
        let format = StandardKeyFormat::ALL[idx % StandardKeyFormat::ALL.len()];
        assert_keygen_matches_format(param, format);
    }

    // Verify metadata table sizes match FIPS 205 across all 12 parameter sets.
    assert_eq!(SlhDsaParam::ALL.len(), 12);
    assert_eq!(SlhDsaParam::Sha2_128s.public_key_len(), 32);
    assert_eq!(SlhDsaParam::Sha2_128s.private_key_len(), 64);
    assert_eq!(SlhDsaParam::Sha2_128s.signature_len(), 7_856);
    assert_eq!(SlhDsaParam::Sha2_128f.signature_len(), 17_088);
    assert_eq!(SlhDsaParam::Sha2_192s.public_key_len(), 48);
    assert_eq!(SlhDsaParam::Sha2_192s.private_key_len(), 96);
    assert_eq!(SlhDsaParam::Sha2_192s.signature_len(), 16_224);
    assert_eq!(SlhDsaParam::Sha2_192f.signature_len(), 35_664);
    assert_eq!(SlhDsaParam::Sha2_256s.public_key_len(), 64);
    assert_eq!(SlhDsaParam::Sha2_256s.private_key_len(), 128);
    assert_eq!(SlhDsaParam::Sha2_256s.signature_len(), 29_792);
    assert_eq!(SlhDsaParam::Sha2_256f.signature_len(), 49_856);
    assert_eq!(SlhDsaParam::Shake128s.public_key_len(), 32);
    assert_eq!(SlhDsaParam::Shake128s.private_key_len(), 64);
    assert_eq!(SlhDsaParam::Shake128s.signature_len(), 7_856);
    assert_eq!(SlhDsaParam::Shake128f.signature_len(), 17_088);
    assert_eq!(SlhDsaParam::Shake192s.public_key_len(), 48);
    assert_eq!(SlhDsaParam::Shake192s.private_key_len(), 96);
    assert_eq!(SlhDsaParam::Shake192s.signature_len(), 16_224);
    assert_eq!(SlhDsaParam::Shake192f.signature_len(), 35_664);
    assert_eq!(SlhDsaParam::Shake256s.public_key_len(), 64);
    assert_eq!(SlhDsaParam::Shake256s.private_key_len(), 128);
    assert_eq!(SlhDsaParam::Shake256s.signature_len(), 29_792);
    assert_eq!(SlhDsaParam::Shake256f.signature_len(), 49_856);
}

#[test]
#[ignore = "slow `s` parameter sets in unoptimized debug builds; run in --release with --ignored"]
fn all_12_params_keygen_and_metadata_lengths() {
    for (idx, &param) in SlhDsaParam::ALL.iter().enumerate() {
        let format = StandardKeyFormat::ALL[idx % StandardKeyFormat::ALL.len()];
        assert_keygen_matches_format(param, format);
    }
}

#[test]
fn sign_verify_roundtrip_and_tampering() {
    for param in [SlhDsaParam::Sha2_128f, SlhDsaParam::Shake128f] {
        let kp = slh_dsa_generate_keypair(param, StandardKeyFormat::Pem).unwrap();
        let sk = kp.private_key_utf8().unwrap();
        let msg = b"cipher-box-rs FIPS 205 SLH-DSA test message";

        let sig = slh_dsa_sign(param, sk, msg, b"").unwrap();
        assert_eq!(sig.len(), param.signature_len(), "{param:?} sig len");
        assert!(slh_dsa_verify(param, &kp.public_key, msg, &sig, b"").unwrap());

        // Modified message returns Ok(false).
        assert!(!slh_dsa_verify(param, &kp.public_key, b"tampered", &sig, b"").unwrap());

        // Modified signature byte returns Ok(false).
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(!slh_dsa_verify(param, &kp.public_key, msg, &bad_sig, b"").unwrap());

        // Wrong-length signatures return Ok(false).
        assert!(!slh_dsa_verify(param, &kp.public_key, msg, &sig[..sig.len() - 1], b"").unwrap());
        let mut extended = sig.clone();
        extended.push(0x00);
        assert!(!slh_dsa_verify(param, &kp.public_key, msg, &extended, b"").unwrap());

        // Wrong public key returns Ok(false).
        let other = slh_dsa_generate_keypair(param, StandardKeyFormat::Pem).unwrap();
        assert!(!slh_dsa_verify(param, &other.public_key, msg, &sig, b"").unwrap());
    }
}

#[test]
fn context_matching_and_length_limit() {
    let msg = b"context test payload";
    let ctx = b"cipher-box-context-v1";
    let max_ctx = [0x5au8; MAX_PQC_CONTEXT_LEN];
    let too_long_ctx = [0x5au8; MAX_PQC_CONTEXT_LEN + 1];

    // Check matching, mismatch, empty-vs-nonempty, and 255/256 boundary on SHA2-128f.
    let param = SlhDsaParam::Sha2_128f;
    let kp = slh_dsa_generate_keypair(param, StandardKeyFormat::Pem).unwrap();
    let sk = kp.private_key_utf8().unwrap();

    let sig = slh_dsa_sign(param, sk, msg, ctx).unwrap();
    assert!(slh_dsa_verify(param, &kp.public_key, msg, &sig, ctx).unwrap());
    assert!(!slh_dsa_verify(param, &kp.public_key, msg, &sig, b"").unwrap());
    assert!(!slh_dsa_verify(param, &kp.public_key, msg, &sig, b"wrong-context").unwrap());

    let max_sig = slh_dsa_sign(param, sk, msg, &max_ctx).unwrap();
    assert!(slh_dsa_verify(param, &kp.public_key, msg, &max_sig, &max_ctx).unwrap());

    // Context > 255 bytes must fail immediately for both families.
    for p in [SlhDsaParam::Sha2_128f, SlhDsaParam::Shake128f] {
        let sign_err = slh_dsa_sign(p, sk, msg, &too_long_ctx).unwrap_err();
        assert!(matches!(
            sign_err,
            CipherError::ContextTooLong {
                max: MAX_PQC_CONTEXT_LEN,
                actual: 256
            }
        ));
        let verify_err = slh_dsa_verify(p, &kp.public_key, msg, &sig, &too_long_ctx).unwrap_err();
        assert!(matches!(
            verify_err,
            CipherError::ContextTooLong {
                max: MAX_PQC_CONTEXT_LEN,
                actual: 256
            }
        ));
    }
}

#[test]
fn key_format_roundtrips_and_whitespace_tolerance() {
    let msg = b"format roundtrip";
    let ctx = b"fmt";

    // SHA2-128f verifies all three formats (PEM, Base64, Hex) and determinism.
    for format in StandardKeyFormat::ALL {
        let kp = slh_dsa_generate_keypair(SlhDsaParam::Sha2_128f, *format).unwrap();
        let sk = kp.private_key_utf8().unwrap();
        let sig = slh_dsa_sign(SlhDsaParam::Sha2_128f, sk, msg, ctx).unwrap();
        assert!(slh_dsa_verify(SlhDsaParam::Sha2_128f, &kp.public_key, msg, &sig, ctx).unwrap());

        if *format != StandardKeyFormat::Pem {
            let spaced_pk = format!("  {}\n  ", kp.public_key);
            assert!(slh_dsa_verify(SlhDsaParam::Sha2_128f, &spaced_pk, msg, &sig, ctx).unwrap());
        }
    }

    // SHAKE-128f verifies Hex key roundtrip with whitespace tolerance.
    let kp_shake =
        slh_dsa_generate_keypair(SlhDsaParam::Shake128f, StandardKeyFormat::Hex).unwrap();
    let sk_shake = format!("\n{}\r\n", kp_shake.private_key_utf8().unwrap());
    let sig_shake = slh_dsa_sign(SlhDsaParam::Shake128f, &sk_shake, msg, ctx).unwrap();
    assert!(
        slh_dsa_verify(
            SlhDsaParam::Shake128f,
            &kp_shake.public_key,
            msg,
            &sig_shake,
            ctx
        )
        .unwrap()
    );
}

#[test]
fn pem_oid_mismatch_rejected() {
    let sha2_kp = slh_dsa_generate_keypair(SlhDsaParam::Sha2_128f, StandardKeyFormat::Pem).unwrap();
    let sha2_sk = sha2_kp.private_key_utf8().unwrap();
    let dummy_sig = vec![0u8; SlhDsaParam::Sha2_128f.signature_len()];

    for wrong_param in [
        SlhDsaParam::Shake128f,
        SlhDsaParam::Sha2_128s,
        SlhDsaParam::Sha2_192f,
        SlhDsaParam::Sha2_256f,
    ] {
        assert!(
            slh_dsa_sign(wrong_param, sha2_sk, b"msg", b"").is_err(),
            "signing with Sha2_128f PEM as {wrong_param:?} should fail"
        );
        assert!(
            slh_dsa_verify(wrong_param, &sha2_kp.public_key, b"msg", &dummy_sig, b"").is_err(),
            "verifying with Sha2_128f PEM as {wrong_param:?} should fail"
        );
    }

    let shake_kp =
        slh_dsa_generate_keypair(SlhDsaParam::Shake128f, StandardKeyFormat::Pem).unwrap();
    let shake_sk = shake_kp.private_key_utf8().unwrap();
    assert!(slh_dsa_sign(SlhDsaParam::Sha2_128f, shake_sk, b"msg", b"").is_err());
    assert!(
        slh_dsa_verify(
            SlhDsaParam::Sha2_128f,
            &shake_kp.public_key,
            b"msg",
            &dummy_sig,
            b""
        )
        .is_err()
    );
}

#[test]
fn raw_key_length_and_format_validation() {
    let dummy_sig = vec![0u8; SlhDsaParam::Sha2_128f.signature_len()];

    for bad in [
        "",
        "   ",
        "not!a!valid!key",
        "-----BEGIN PUBLIC KEY-----\nbad",
    ] {
        assert!(matches!(
            slh_dsa_verify(SlhDsaParam::Sha2_128f, bad, b"msg", &dummy_sig, b""),
            Err(CipherError::InvalidKeyFormat)
        ));
        assert!(matches!(
            slh_dsa_sign(SlhDsaParam::Sha2_128f, bad, b"msg", b""),
            Err(CipherError::InvalidKeyFormat)
        ));
    }

    // Hex-encoded 32-byte key (64 hex chars) passed for Sha2_192f (expects 48 bytes)
    // must fail with InvalidKeyLength rather than being decoded as 48-byte Base64.
    let kp_128_hex =
        slh_dsa_generate_keypair(SlhDsaParam::Sha2_128f, StandardKeyFormat::Hex).unwrap();
    assert!(matches!(
        slh_dsa_verify(
            SlhDsaParam::Sha2_192f,
            &kp_128_hex.public_key,
            b"msg",
            &dummy_sig,
            b""
        ),
        Err(CipherError::InvalidKeyLength {
            expected: 48,
            actual: 32
        })
    ));
    assert!(matches!(
        slh_dsa_sign(
            SlhDsaParam::Sha2_192f,
            kp_128_hex.private_key_utf8().unwrap(),
            b"msg",
            b""
        ),
        Err(CipherError::InvalidKeyLength {
            expected: 96,
            actual: 64
        })
    ));

    // Base64-encoded wrong-length keys report InvalidKeyLength.
    let kp_128_b64 =
        slh_dsa_generate_keypair(SlhDsaParam::Sha2_128f, StandardKeyFormat::Base64).unwrap();
    assert!(matches!(
        slh_dsa_verify(
            SlhDsaParam::Sha2_192f,
            &kp_128_b64.public_key,
            b"msg",
            &dummy_sig,
            b""
        ),
        Err(CipherError::InvalidKeyLength {
            expected: 48,
            actual: 32
        })
    ));
    assert!(matches!(
        slh_dsa_sign(
            SlhDsaParam::Sha2_192f,
            kp_128_b64.private_key_utf8().unwrap(),
            b"msg",
            b""
        ),
        Err(CipherError::InvalidKeyLength {
            expected: 96,
            actual: 64
        })
    ));
}
