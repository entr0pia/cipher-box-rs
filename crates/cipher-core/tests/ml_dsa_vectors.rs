use cipher_core::{
    BytesFormat, CipherError, MAX_PQC_CONTEXT_LEN, MlDsaParam, StandardKeyFormat, decode_bytes,
    encode_bytes, ml_dsa_generate_keypair, ml_dsa_sign, ml_dsa_verify,
};
use ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey};

fn sign_and_verify_roundtrip(param: MlDsaParam, format: StandardKeyFormat, context: &[u8]) {
    let kp = ml_dsa_generate_keypair(param, format).expect("keygen");
    let priv_key = kp.private_key_utf8().expect("utf8 private key");

    match format {
        StandardKeyFormat::Pem => {
            assert!(kp.public_key.starts_with("-----BEGIN PUBLIC KEY-----"));
            assert!(priv_key.starts_with("-----BEGIN PRIVATE KEY-----"));
        }
        StandardKeyFormat::Base64 => {
            assert_eq!(
                decode_bytes(&kp.public_key, BytesFormat::Base64)
                    .unwrap()
                    .len(),
                param.public_key_len()
            );
            assert_eq!(
                decode_bytes(priv_key, BytesFormat::Base64).unwrap().len(),
                param.seed_len()
            );
        }
        StandardKeyFormat::Hex => {
            assert_eq!(
                decode_bytes(&kp.public_key, BytesFormat::Hex)
                    .unwrap()
                    .len(),
                param.public_key_len()
            );
            assert_eq!(
                decode_bytes(priv_key, BytesFormat::Hex).unwrap().len(),
                param.seed_len()
            );
        }
    }

    let message = b"FIPS 204 ML-DSA roundtrip test message";
    let sig = ml_dsa_sign(param, priv_key, message, context).expect("sign");
    assert_eq!(sig.len(), param.signature_len());

    assert!(ml_dsa_verify(param, &kp.public_key, message, &sig, context).expect("verify"));

    // 篡改消息返回 Ok(false)
    let mut bad_msg = message.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(!ml_dsa_verify(param, &kp.public_key, &bad_msg, &sig, context).expect("verify"));

    // 篡改签名返回 Ok(false)
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x80;
    assert!(!ml_dsa_verify(param, &kp.public_key, message, &bad_sig, context).expect("verify"));

    // 签名长度不符返回 Ok(false)
    assert!(!ml_dsa_verify(param, &kp.public_key, message, &[], context).expect("verify"));
    assert!(
        !ml_dsa_verify(
            param,
            &kp.public_key,
            message,
            &sig[..sig.len() - 1],
            context
        )
        .expect("verify")
    );
    let mut extended_sig = sig.clone();
    extended_sig.push(0);
    assert!(
        !ml_dsa_verify(param, &kp.public_key, message, &extended_sig, context).expect("verify")
    );
}

#[test]
fn roundtrip_all_params_and_key_formats() {
    for &param in MlDsaParam::ALL {
        for &format in StandardKeyFormat::ALL {
            sign_and_verify_roundtrip(param, format, b"");
        }
    }
}

#[test]
fn context_matching_mismatch_and_bounds() {
    for &param in MlDsaParam::ALL {
        let kp = ml_dsa_generate_keypair(param, StandardKeyFormat::Pem).expect("keygen");
        let priv_key = kp.private_key_utf8().expect("utf8");
        let msg = b"message with context";

        let ctx = b"cipher-box-rs/ml-dsa/context";
        let sig = ml_dsa_sign(param, priv_key, msg, ctx).expect("sign with context");
        assert!(ml_dsa_verify(param, &kp.public_key, msg, &sig, ctx).expect("verify"));
        assert!(!ml_dsa_verify(param, &kp.public_key, msg, &sig, b"").expect("verify"));
        assert!(
            !ml_dsa_verify(param, &kp.public_key, msg, &sig, b"other-context").expect("verify")
        );

        let max_ctx = vec![0xA5u8; MAX_PQC_CONTEXT_LEN];
        let max_sig = ml_dsa_sign(param, priv_key, msg, &max_ctx).expect("sign max context");
        assert!(ml_dsa_verify(param, &kp.public_key, msg, &max_sig, &max_ctx).expect("verify"));

        let too_long_ctx = vec![0xA5u8; MAX_PQC_CONTEXT_LEN + 1];
        assert!(matches!(
            ml_dsa_sign(param, priv_key, msg, &too_long_ctx),
            Err(CipherError::ContextTooLong {
                max: 255,
                actual: 256
            })
        ));
        assert!(matches!(
            ml_dsa_verify(param, &kp.public_key, msg, &max_sig, &too_long_ctx),
            Err(CipherError::ContextTooLong {
                max: 255,
                actual: 256
            })
        ));
    }
}

fn check_expanded_and_seed_interop<P: MlDsaParams>(param: MlDsaParam, seed_byte: u8) {
    let seed = Seed::from([seed_byte; 32]);
    let sk = SigningKey::<P>::from_seed(&seed);
    let vk_bytes = sk.verifying_key().encode();
    #[allow(deprecated)]
    let expanded_bytes = sk.expanded_key().to_expanded();
    assert_eq!(expanded_bytes.len(), param.private_key_len());
    assert_eq!(vk_bytes.len(), param.public_key_len());

    let msg = b"seed and expanded key interop";
    let ctx = b"ctx-v1";

    let det_sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .expect("deterministic sign")
        .encode();

    for fmt in [BytesFormat::Hex, BytesFormat::Base64] {
        let pub_str = encode_bytes(&vk_bytes, fmt);
        let seed_str = encode_bytes(seed.as_slice(), fmt);
        let expanded_str = encode_bytes(&expanded_bytes, fmt);

        // 外部确定性签名可被验签
        assert!(ml_dsa_verify(param, &pub_str, msg, &det_sig, ctx).expect("verify det"));

        // 种子私钥签验签往返
        let sig_from_seed = ml_dsa_sign(param, &seed_str, msg, ctx).expect("sign seed");
        assert!(ml_dsa_verify(param, &pub_str, msg, &sig_from_seed, ctx).expect("verify seed"));

        // 展开私钥签验签往返
        let sig_from_expanded = ml_dsa_sign(param, &expanded_str, msg, ctx).expect("sign expanded");
        assert!(
            ml_dsa_verify(param, &pub_str, msg, &sig_from_expanded, ctx).expect("verify expanded")
        );
    }

    // 带空白字符的密钥格式也可正常解析
    let padded_seed = format!("  {}\n", encode_bytes(seed.as_slice(), BytesFormat::Base64));
    let padded_pub = format!("\n{}\t", encode_bytes(&vk_bytes, BytesFormat::Hex));
    assert!(ml_dsa_verify(param, &padded_pub, msg, &det_sig, ctx).expect("verify padded"));
    let sig = ml_dsa_sign(param, &padded_seed, msg, ctx).expect("sign padded");
    assert!(ml_dsa_verify(param, &padded_pub, msg, &sig, ctx).expect("verify padded sig"));
}

#[test]
fn seed_and_expanded_private_key_roundtrip() {
    check_expanded_and_seed_interop::<MlDsa44>(MlDsaParam::MlDsa44, 0x11);
    check_expanded_and_seed_interop::<MlDsa65>(MlDsaParam::MlDsa65, 0x22);
    check_expanded_and_seed_interop::<MlDsa87>(MlDsaParam::MlDsa87, 0x33);
}

#[test]
fn malformed_expanded_private_key_is_rejected_without_panic() {
    for &param in MlDsaParam::ALL {
        let bad_expanded = vec![0xFFu8; param.private_key_len()];
        let bad_hex = encode_bytes(&bad_expanded, BytesFormat::Hex);
        assert!(matches!(
            ml_dsa_sign(param, &bad_hex, b"msg", b""),
            Err(CipherError::InvalidKeyFormat)
        ));
    }
}

#[test]
fn pem_oid_parameter_mismatch_is_rejected() {
    let keypairs: Vec<(MlDsaParam, String, String)> = MlDsaParam::ALL
        .iter()
        .map(|&param| {
            let kp = ml_dsa_generate_keypair(param, StandardKeyFormat::Pem).expect("keygen");
            let priv_pem = kp.private_key_utf8().expect("utf8").to_owned();
            (param, kp.public_key, priv_pem)
        })
        .collect();

    for (owner, pub_pem, priv_pem) in &keypairs {
        for &other in MlDsaParam::ALL {
            if *owner == other {
                continue;
            }
            assert!(
                matches!(
                    ml_dsa_sign(other, priv_pem, b"msg", b""),
                    Err(CipherError::InvalidKeyFormat)
                ),
                "expected sign OID mismatch: owner={owner:?}, other={other:?}"
            );
            assert!(
                matches!(
                    ml_dsa_verify(
                        other,
                        pub_pem,
                        b"msg",
                        &vec![0u8; other.signature_len()],
                        b""
                    ),
                    Err(CipherError::InvalidKeyFormat)
                ),
                "expected verify OID mismatch: owner={owner:?}, other={other:?}"
            );
        }
    }
}

#[test]
fn invalid_raw_key_length_and_format_errors() {
    let short_hex = encode_bytes(&[0u8; 31], BytesFormat::Hex);
    assert!(matches!(
        ml_dsa_sign(MlDsaParam::MlDsa65, &short_hex, b"msg", b""),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 31
        })
    ));
    assert!(matches!(
        ml_dsa_verify(MlDsaParam::MlDsa65, &short_hex, b"msg", &[], b""),
        Err(CipherError::InvalidKeyLength {
            expected: 1952,
            actual: 31
        })
    ));
    assert!(matches!(
        ml_dsa_sign(MlDsaParam::MlDsa44, "not-valid-key!!!", b"msg", b""),
        Err(CipherError::InvalidKeyFormat)
    ));
    assert!(matches!(
        ml_dsa_sign(MlDsaParam::MlDsa44, "   ", b"msg", b""),
        Err(CipherError::InvalidKeyFormat)
    ));
}
