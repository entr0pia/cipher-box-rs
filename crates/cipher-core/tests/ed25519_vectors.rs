use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cipher_core::CipherError;
use cipher_core::asymmetric::{
    Sm2KeyFormat, StandardKeyFormat, ed25519_generate_keypair, ed25519_sign, ed25519_verify,
    sm2_generate_keypair,
};

#[test]
fn rfc8032_section_7_1_test_vectors() {
    struct Vector {
        name: &'static str,
        seed_hex: &'static str,
        pub_hex: &'static str,
        msg_hex: &'static str,
        sig_hex: &'static str,
    }

    let vectors = [
        Vector {
            name: "RFC 8032 TEST 1 (empty message)",
            seed_hex: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            pub_hex: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            msg_hex: "",
            sig_hex: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        },
        Vector {
            name: "RFC 8032 TEST 2 (1-byte message)",
            seed_hex: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            pub_hex: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            msg_hex: "72",
            sig_hex: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        },
        Vector {
            name: "RFC 8032 TEST 3 (2-byte message)",
            seed_hex: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            pub_hex: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            msg_hex: "af82",
            sig_hex: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        },
    ];

    for v in vectors {
        let msg = hex::decode(v.msg_hex).unwrap();
        let expected_sig = hex::decode(v.sig_hex).unwrap();

        let sig_hex = ed25519_sign(v.seed_hex, &msg).unwrap();
        assert_eq!(sig_hex, expected_sig, "{} hex sign mismatch", v.name);
        assert_eq!(sig_hex.len(), 64);

        // Deterministic signing: second call produces identical signature
        let sig_repeat = ed25519_sign(v.seed_hex, &msg).unwrap();
        assert_eq!(sig_repeat, sig_hex, "{} not deterministic", v.name);

        assert!(
            ed25519_verify(v.pub_hex, &msg, &sig_hex).unwrap(),
            "{} hex verify failed",
            v.name
        );

        // Base64 encoding of the same 32-byte seed and public key
        let seed_b64 = STANDARD.encode(hex::decode(v.seed_hex).unwrap());
        let pub_b64 = STANDARD.encode(hex::decode(v.pub_hex).unwrap());
        let sig_b64 = ed25519_sign(&seed_b64, &msg).unwrap();
        assert_eq!(sig_b64, expected_sig, "{} base64 sign mismatch", v.name);
        assert!(
            ed25519_verify(&pub_b64, &msg, &sig_b64).unwrap(),
            "{} base64 verify failed",
            v.name
        );
    }
}

#[test]
fn ed25519_keypair_formats_and_roundtrip() {
    let msg = b"cipher-box ed25519 cross-format payload";
    let mut keys = Vec::new();

    for fmt in StandardKeyFormat::ALL {
        let kp = ed25519_generate_keypair(*fmt).unwrap();
        let priv_str = kp.private_key_utf8().unwrap();

        match fmt {
            StandardKeyFormat::Pem => {
                assert!(kp.public_key.contains("BEGIN PUBLIC KEY"));
                assert!(priv_str.contains("BEGIN PRIVATE KEY"));
            }
            StandardKeyFormat::Base64 => {
                assert_eq!(STANDARD.decode(&kp.public_key).unwrap().len(), 32);
                assert_eq!(STANDARD.decode(priv_str).unwrap().len(), 32);
            }
            StandardKeyFormat::Hex => {
                assert_eq!(kp.public_key.len(), 64);
                assert_eq!(priv_str.len(), 64);
            }
        }

        let sig = ed25519_sign(priv_str, msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(ed25519_verify(&kp.public_key, msg, &sig).unwrap());

        if matches!(fmt, StandardKeyFormat::Hex | StandardKeyFormat::Base64) {
            let spaced_pub = format!("  {}\n{}\t", &kp.public_key[..16], &kp.public_key[16..]);
            let spaced_priv = format!("\n{}\r\n{}\n", &priv_str[..16], &priv_str[16..]);
            let sig2 = ed25519_sign(&spaced_priv, msg).unwrap();
            assert_eq!(sig2, sig);
            assert!(ed25519_verify(&spaced_pub, msg, &sig2).unwrap());
        }

        keys.push((kp, sig));
    }

    // Cross-key verification must return Ok(false)
    assert!(!ed25519_verify(&keys[1].0.public_key, msg, &keys[0].1).unwrap());
    assert!(!ed25519_verify(&keys[2].0.public_key, msg, &keys[1].1).unwrap());
    assert!(!ed25519_verify(&keys[0].0.public_key, msg, &keys[2].1).unwrap());
}

#[test]
fn ed25519_rfc8410_spki_pem_interop() {
    let seed_hex = "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";
    let pub_pem = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
-----END PUBLIC KEY-----";
    let msg = b"rfc8410 spki interop";

    let sig = ed25519_sign(seed_hex, msg).unwrap();
    assert!(ed25519_verify(pub_pem, msg, &sig).unwrap());
}

#[test]
fn ed25519_tampered_and_wrong_length_signatures_return_false() {
    let kp = ed25519_generate_keypair(StandardKeyFormat::Pem).unwrap();
    let msg = b"authentic message";
    let sig = ed25519_sign(kp.private_key_utf8().unwrap(), msg).unwrap();

    // Tampered message
    assert!(!ed25519_verify(&kp.public_key, b"authentic messag!", &sig).unwrap());

    // Tampered signature (flip first byte and last byte)
    let mut bad_first = sig.clone();
    bad_first[0] ^= 0x01;
    assert!(!ed25519_verify(&kp.public_key, msg, &bad_first).unwrap());

    let mut bad_last = sig.clone();
    *bad_last.last_mut().unwrap() ^= 0x80;
    assert!(!ed25519_verify(&kp.public_key, msg, &bad_last).unwrap());

    // Wrong signature lengths
    assert!(!ed25519_verify(&kp.public_key, msg, &[]).unwrap());
    assert!(!ed25519_verify(&kp.public_key, msg, &sig[..63]).unwrap());
    let mut too_long = sig;
    too_long.push(0x00);
    assert!(!ed25519_verify(&kp.public_key, msg, &too_long).unwrap());
}

#[test]
fn ed25519_rejects_invalid_keys() {
    let msg = b"hello";
    let sig = [0u8; 64];

    // Empty / whitespace / malformed
    for bad in [
        "",
        "   \n\t ",
        "not-a-key!",
        "-----BEGIN PUBLIC KEY-----\nbad",
    ] {
        assert!(
            matches!(ed25519_sign(bad, msg), Err(CipherError::InvalidKeyFormat)),
            "expected InvalidKeyFormat for sign({bad:?})"
        );
        assert!(
            matches!(
                ed25519_verify(bad, msg, &sig),
                Err(CipherError::InvalidKeyFormat)
            ),
            "expected InvalidKeyFormat for verify({bad:?})"
        );
    }

    // Wrong raw key length (Hex)
    assert!(matches!(
        ed25519_sign("0102", msg),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 2
        })
    ));
    assert!(matches!(
        ed25519_verify("01020304", msg, &sig),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 4
        })
    ));

    // Wrong raw key length (Base64)
    let short_b64 = STANDARD.encode([0x42u8; 16]);
    assert!(matches!(
        ed25519_sign(&short_b64, msg),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 16
        })
    ));
    let long_b64 = STANDARD.encode([0x42u8; 33]);
    assert!(matches!(
        ed25519_verify(&long_b64, msg, &sig),
        Err(CipherError::InvalidKeyLength {
            expected: 32,
            actual: 33
        })
    ));

    // Wrong algorithm PEM (SM2 key passed to Ed25519)
    let sm2_kp = sm2_generate_keypair(Sm2KeyFormat::Pem).unwrap();
    assert!(matches!(
        ed25519_sign(sm2_kp.private_key_utf8().unwrap(), msg),
        Err(CipherError::InvalidKeyFormat)
    ));
    assert!(matches!(
        ed25519_verify(&sm2_kp.public_key, msg, &sig),
        Err(CipherError::InvalidKeyFormat)
    ));
}
