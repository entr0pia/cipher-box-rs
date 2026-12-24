use cipher_core::CipherError;
use cipher_core::asymmetric::{
    DEFAULT_SM2_USER_ID, RsaKeyBits, RsaKeyFormat, RsaPadding, RsaSignScheme, Sm2CipherOrder,
    Sm2KeyFormat, rsa_decrypt, rsa_encrypt, rsa_generate_keypair, rsa_sign, rsa_verify,
    sm2_decrypt, sm2_encrypt, sm2_generate_keypair, sm2_sign, sm2_verify,
};

#[test]
fn sm2_keypair_hex_and_pem_roundtrip() {
    let hex_kp = sm2_generate_keypair(Sm2KeyFormat::Hex).unwrap();
    let pem_kp = sm2_generate_keypair(Sm2KeyFormat::Pem).unwrap();

    assert!(hex_kp.public_key.starts_with("04"));
    assert_eq!(hex_kp.public_key.len(), 130);
    assert_eq!(hex_kp.private_key_utf8().unwrap().len(), 64);

    assert!(pem_kp.public_key.contains("BEGIN PUBLIC KEY"));
    assert!(
        pem_kp
            .private_key_utf8()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );

    let msg = b"sm2 cross-format test";
    let priv_hex = hex_kp.private_key_utf8().unwrap();
    let priv_pem = pem_kp.private_key_utf8().unwrap();

    // Hex public key with and without leading "04"
    let ct_with_04 = sm2_encrypt(&hex_kp.public_key, msg, Sm2CipherOrder::C1C3C2).unwrap();
    let ct_without_04 = sm2_encrypt(&hex_kp.public_key[2..], msg, Sm2CipherOrder::C1C3C2).unwrap();
    assert_eq!(
        sm2_decrypt(priv_hex, &ct_with_04, Sm2CipherOrder::C1C3C2).unwrap(),
        msg
    );
    assert_eq!(
        sm2_decrypt(priv_hex, &ct_without_04, Sm2CipherOrder::C1C3C2).unwrap(),
        msg
    );

    let ct_pem = sm2_encrypt(&pem_kp.public_key, msg, Sm2CipherOrder::C1C3C2).unwrap();
    assert_eq!(
        sm2_decrypt(priv_pem, &ct_pem, Sm2CipherOrder::C1C3C2).unwrap(),
        msg
    );

    // Cross-key decryption fails
    assert!(sm2_decrypt(priv_pem, &ct_with_04, Sm2CipherOrder::C1C3C2).is_err());
    assert!(sm2_decrypt(priv_hex, &ct_pem, Sm2CipherOrder::C1C3C2).is_err());
}

#[test]
fn sm2_cipher_order_and_tamper() {
    let kp = sm2_generate_keypair(Sm2KeyFormat::Hex).unwrap();
    let priv_key = kp.private_key_utf8().unwrap();
    let msg = "国密 SM2 密文顺序测试".as_bytes();

    for order in Sm2CipherOrder::ALL {
        let ct = sm2_encrypt(&kp.public_key, msg, *order).unwrap();
        assert_eq!(ct[0], 0x04);
        assert_eq!(ct.len(), 65 + 32 + msg.len());

        let pt = sm2_decrypt(priv_key, &ct, *order).unwrap();
        assert_eq!(pt, msg);

        // Wrong order must fail
        let other = match order {
            Sm2CipherOrder::C1C3C2 => Sm2CipherOrder::C1C2C3,
            Sm2CipherOrder::C1C2C3 => Sm2CipherOrder::C1C3C2,
        };
        assert!(sm2_decrypt(priv_key, &ct, other).is_err());

        // Tamper C2 byte (last byte)
        let mut tampered_tail = ct.clone();
        *tampered_tail.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            sm2_decrypt(priv_key, &tampered_tail, *order),
            Err(CipherError::AuthenticationFailed)
        ));

        // Tamper C3 byte
        let mut tampered_mid = ct.clone();
        tampered_mid[65] ^= 0x01;
        assert!(matches!(
            sm2_decrypt(priv_key, &tampered_mid, *order),
            Err(CipherError::AuthenticationFailed)
        ));
    }
}

#[test]
fn sm2_sign_and_verify() {
    let kp1 = sm2_generate_keypair(Sm2KeyFormat::Pem).unwrap();
    let kp2 = sm2_generate_keypair(Sm2KeyFormat::Hex).unwrap();
    let msg = b"message to sign with SM2";

    let priv1 = kp1.private_key_utf8().unwrap();
    let sig_default = sm2_sign(priv1, DEFAULT_SM2_USER_ID, msg).unwrap();
    assert_eq!(sig_default.len(), 64);
    assert!(sm2_verify(&kp1.public_key, DEFAULT_SM2_USER_ID, msg, &sig_default).unwrap());

    // Wrong user ID, tampered message, wrong public key => Ok(false)
    assert!(!sm2_verify(&kp1.public_key, "other-id", msg, &sig_default).unwrap());
    assert!(
        !sm2_verify(
            &kp1.public_key,
            DEFAULT_SM2_USER_ID,
            b"tampered",
            &sig_default
        )
        .unwrap()
    );
    assert!(!sm2_verify(&kp2.public_key, DEFAULT_SM2_USER_ID, msg, &sig_default).unwrap());

    // Custom user ID
    let custom_id = "alice@example.com";
    let priv2 = kp2.private_key_utf8().unwrap();
    let sig_custom = sm2_sign(priv2, custom_id, msg).unwrap();
    assert!(sm2_verify(&kp2.public_key, custom_id, msg, &sig_custom).unwrap());
    assert!(!sm2_verify(&kp2.public_key, DEFAULT_SM2_USER_ID, msg, &sig_custom).unwrap());

    // Malformed signature / public key => Err
    assert!(matches!(
        sm2_verify(&kp1.public_key, DEFAULT_SM2_USER_ID, msg, &[1, 2, 3]),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        sm2_verify("not-a-key", DEFAULT_SM2_USER_ID, msg, &sig_default),
        Err(CipherError::InvalidKeyFormat)
    ));
}

#[test]
fn sm2_rejects_empty_plaintext_and_bad_keys() {
    let kp = sm2_generate_keypair(Sm2KeyFormat::Hex).unwrap();
    assert!(sm2_encrypt(&kp.public_key, b"", Sm2CipherOrder::C1C3C2).is_err());
    assert!(matches!(
        sm2_encrypt("zz", b"hi", Sm2CipherOrder::C1C3C2),
        Err(CipherError::InvalidKeyFormat)
    ));
    assert!(matches!(
        sm2_decrypt("0102", &[0u8; 100], Sm2CipherOrder::C1C3C2),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 2
        })
    ));
}

#[test]
fn rsa_2048_pkcs8_and_pkcs1_roundtrip() {
    let pkcs8_kp = rsa_generate_keypair(RsaKeyBits::Bits2048, RsaKeyFormat::Pkcs8Pem).unwrap();
    let pkcs1_kp = rsa_generate_keypair(RsaKeyBits::Bits2048, RsaKeyFormat::Pkcs1Pem).unwrap();

    assert!(pkcs8_kp.public_key.contains("BEGIN PUBLIC KEY"));
    assert!(
        pkcs8_kp
            .private_key_utf8()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
    assert!(pkcs1_kp.public_key.contains("BEGIN RSA PUBLIC KEY"));
    assert!(
        pkcs1_kp
            .private_key_utf8()
            .unwrap()
            .contains("BEGIN RSA PRIVATE KEY")
    );

    let msg = b"cipher-box RSA payload";

    for kp in [&pkcs8_kp, &pkcs1_kp] {
        let priv_pem = kp.private_key_utf8().unwrap();

        for padding in RsaPadding::ALL {
            let ct = rsa_encrypt(&kp.public_key, msg, *padding).unwrap();
            assert_eq!(ct.len(), 256);
            let pt = rsa_decrypt(priv_pem, &ct, *padding).unwrap();
            assert_eq!(pt, msg);

            let mut tampered = ct.clone();
            tampered[0] ^= 0x01;
            match padding {
                RsaPadding::OaepSha256 => {
                    assert!(matches!(
                        rsa_decrypt(priv_pem, &tampered, *padding),
                        Err(CipherError::AuthenticationFailed)
                    ));
                }
                RsaPadding::Pkcs1v15 => {
                    // rsa 0.10 uses implicit rejection for PKCS1v15: either Err or synthetic bytes != msg
                    if let Ok(out) = rsa_decrypt(priv_pem, &tampered, *padding) {
                        assert_ne!(out, msg);
                    }
                }
            }
        }

        for scheme in RsaSignScheme::ALL {
            let sig = rsa_sign(priv_pem, msg, *scheme).unwrap();
            assert_eq!(sig.len(), 256);
            assert!(rsa_verify(&kp.public_key, msg, &sig, *scheme).unwrap());
            assert!(!rsa_verify(&kp.public_key, b"tampered", &sig, *scheme).unwrap());

            let other_pub = if std::ptr::eq(kp, &pkcs8_kp) {
                &pkcs1_kp.public_key
            } else {
                &pkcs8_kp.public_key
            };
            assert!(!rsa_verify(other_pub, msg, &sig, *scheme).unwrap());
        }
    }

    assert!(matches!(
        rsa_verify("invalid-pem", msg, &[0u8; 256], RsaSignScheme::PssSha256),
        Err(CipherError::InvalidKeyFormat)
    ));
}
