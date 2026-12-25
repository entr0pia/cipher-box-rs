use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cipher_core::CipherError;
use cipher_core::asymmetric::{
    MlKemParam, StandardKeyFormat, ml_kem_decapsulate, ml_kem_encapsulate, ml_kem_generate_keypair,
};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding as _;
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use ml_kem::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
use ml_kem::{B32, DecapsulationKey, MlKem512, MlKem768, MlKem1024, Seed};
use pkcs8::LineEnding;

// Reference vectors from https://github.com/lamps-wg/kyber-certificates
// generated from deterministic 64-byte seed 0x00..=0x3f.
const REF_PEM_512_PRIV: &str = "\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
";

const REF_PEM_768_PRIV: &str = "\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQCBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
";

const REF_PEM_1024_PRIV: &str = "\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQDBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
";

const REF_PEM_512_PUB: &str = "\
-----BEGIN PUBLIC KEY-----
MIIDMjALBglghkgBZQMEBAEDggMhADmVgV5ZfRBDVc8pqlMzyTJRhp1bzb5IcST2
Ari2pmwWxHYWSK12XPXYAGtRXpBafwrAdrDGLvoygVPnylcBaZ8TBfHmvG+QsOSb
aTUSts6ZKouAFt38GmYsfj+WGcvYad13GvMIlszVkYrGy3dGbF53mZbWf/mqvJdQ
Pyx7fi0ADYZFD7GAfKTKvaRlgloxx4mht6SRqzhydl0yDQtxkg+iE8lAk0Frg7gS
Tmn2XmLLUADcw3qpoP/3OXDEdy81fSQYnKb1MFVowOI3ajdipoxgXlY8XSCVcuD8
dTLKKUcpU1VntfxBPF6HktJGRTbMgI+YrddGZPFBVm+QFqkKVBgpqYoEZM5BqLtE
wtT6PCwglGByjvFKGnxMm5jRIgO0zDUpFgqasteDj3/2tTrgWqMafWRrevpsRZMl
JqPDdVYZvplMIRwqMcBbNEeDbLIVC+GCna5rBMVTXP9Ubjkrp5dBFyD5JPSQpaxU
lfITVtVQt4KmTBaItrZVvMeEIZekNML2Vjtbfwmni8xIgjJ4NWHRb0y6tnVUAAUH
gVcMZmBLgXrRJSKUc26LAYYaS1p0UZuLb+UUiaUHI5Llh2JscTd2V10zgGocjicy
r5fCaA9RZmMxxOuLvAQxxPloMtrxs8RVKPuhU/bHixwZhwKUfM0zdyekb7U7oR3l
y0GRNGhZUWy2rXJADzzyCbI2rvNaWArIfrPjD6/WaXPKin3SZ1r0H3oXthQzzRr4
D3cIhp9mVIhJeYCxrBCgzctjagDthoGzXkKRJMqANQcluF+DperDpKPMFgCQPmUp
NWC5szblrw1SnawaBIEZMCy3qbzBELlIUb8CEX8ZncSFqFK3Rz8JuDGmgx1bVMC3
kNIlz2u5LZRiomzbM92lEjx6rw4moLg2Ve6ii/OoB0clAY/WuuS2Ac9huqtxp6PT
UZejQ+dLSicsEl1UCJZCbYW3lY07OKa6mH7DciXHtEzbEt3kU5tKsII2NoPwS/eg
nMXEHf6DChsWLgsyQzQ2LwhKFEZ3IzRLrdAA+NjFN8SPmY8FMHzr0e3guBw7xZoG
WhttY7Js
-----END PUBLIC KEY-----
";

const REF_PEM_768_PUB: &str = "\
-----BEGIN PUBLIC KEY-----
MIIEsjALBglghkgBZQMEBAIDggShACmKoQ1CPI3aBp0CvFnmzfA6CWuLPaTKubgM
pKFJB2cszvHsT68jSgvFt+nUc/KzEzs7JqHRdctnp4BZGWmcAvdlMbmcX4kYBwS7
TKRTXFuJcmecZgoHxeUUuHAJyGLrj1FXaV77P8QKne9rgcHMAqJJrk8JStDZvTSF
wcHGgIBSCnyMYyAyzuc4FU5cUXbAfaVgJHdqQw/nbqz2ZaP3uDIQIhW8gvEJOcg1
VwQzao+sHYHkuwSFql18dNa1m75cXpcqDYusQRtVtdVVfNaAoaj3G064a8SMmgUJ
cxpUvZ1ykLJ5Y+Q3Lcmxmc/crAsBrNKKYjlREuTENkjWIsSMgjTQFEDozDdskn8j
pa/JrAR0xmInTkJFJchVLs47P+JlFt6QG8fVFb3olVjmJslcgLkzQvgBAATznmxs
lIccXjRMqzlmyDX5qWpZr9McQChrOLHBp4RwurlHUYk0RTzoZzapGfH1ptUQqG9U
VPw5gMtcdlvSvV97NrFBDWY1yM60fE3aDXaijqyTnHHDAkgEhmxxYmZYRCFjwsIh
F+UKzvzmN4qYVlIwKk7wws4Mxxa3eW4ray43d9+hrD2iWaMbWptTD4y2OKgaYqww
GEmrr5WnMBvaMAaJCb/bfmfbzLs4pVUaJbGjoPaFdIrVdT2IgPABbGJ0hhZjhMVX
H+I2WQA2TQODEeLYdds2ZoaTK17GAkMKNp6Hpu9cM4eGZXglvUwFes65I+sJNeaQ
XmO0ztf4CFenc91ksVDSZhLqmsEgUtsgF78YQ8y0sygbaQ3HKK36hcACgbjjwJKH
M1+Fa0/CiS9povV5Ia2gGRTECYhmLVd2lmKnhjUbm2ZJPat5WU2YbeIQDWW6D/Tq
WLgVONJKRDWiWPrCVASqf0H2WLE4UGXhWNy2ARVzJyD0BFmqrBXkBpU6kKxSmX0c
zQcAYO/GXbnmUzVEZ/rVbscTyG51QMQjrPJmn1L6b0rGiI2HHvPoR8ApqKr7uS4X
skqgebH0GbphdbRCr7EZCdSla3CgM1soc5IYqnyTSOLDwvPrPRWkHmQXwN2Uv+sh
QZsxGnuxOhgLvoMyGKmmsXRHzIXyJYWVh6cwdwSay8/UTQ8CVDjhXRU4Jw1Ybhv4
MZKpRZz2PA6XL4UpdnmDHs8SFQmFHLg0D28Qew+hoO/Rs2qBibwIXE9ct4TlU/Qb
kY+AOXzhlW94W+43fKmqi+aZitowwmt8PYxrVSVMyWIDsgxCruCsTh67QI5JqeP4
edCrB4XrcCVCXRMFoimcAV4SDRY7DhlJTOVyU9AkbRgnRcuBl6t0OLPBu3lyvsWj
BuujVnhVwBRpn+9lrlTHcKDYXBhADPZCrtxmB3e6SxOFAr1aeBL2IfhKSClrmN1D
IrbxWCi4qPDgCoukSlPDqLFDVxsHQKvVZ9rxzenHnCBLbV4lnRdmoxu7y05qBc9F
AhdrMBwcL0Ekd1AVe87IXoCbMKTWDXdHzdD1uZqoyCaYdRd5OqqAgKCxJKhVjfcr
vje3X07btr6CFtbGM/srIoDiURPYaV5DSBw+6zl+sZJQUim2eiAeqJPD4ssy2ovD
QvpN6gV4
-----END PUBLIC KEY-----
";

const REF_PEM_1024_PUB: &str = "\
-----BEGIN PUBLIC KEY-----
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
uYOILhF1
-----END PUBLIC KEY-----
";

fn static_seed() -> [u8; 64] {
    std::array::from_fn(|i| u8::try_from(i).unwrap())
}

#[test]
fn keypair_roundtrip_all_params_and_formats() {
    for &param in MlKemParam::ALL {
        for &format in StandardKeyFormat::ALL {
            let kp = ml_kem_generate_keypair(param, format).unwrap();
            let priv_str = kp.private_key_utf8().unwrap();

            match format {
                StandardKeyFormat::Pem => {
                    assert!(kp.public_key.contains("BEGIN PUBLIC KEY"));
                    assert!(priv_str.contains("BEGIN PRIVATE KEY"));
                }
                StandardKeyFormat::Base64 => {
                    let pub_bytes = STANDARD.decode(&kp.public_key).unwrap();
                    let priv_bytes = STANDARD.decode(priv_str).unwrap();
                    assert_eq!(pub_bytes.len(), param.public_key_len());
                    assert_eq!(priv_bytes.len(), param.seed_len());
                }
                StandardKeyFormat::Hex => {
                    let pub_bytes = hex::decode(&kp.public_key).unwrap();
                    let priv_bytes = hex::decode(priv_str).unwrap();
                    assert_eq!(pub_bytes.len(), param.public_key_len());
                    assert_eq!(priv_bytes.len(), param.seed_len());
                }
            }

            let encap = ml_kem_encapsulate(param, &kp.public_key).unwrap();
            assert_eq!(encap.ciphertext.len(), param.ciphertext_len());
            assert_eq!(encap.shared_secret.len(), param.shared_secret_len());

            let decapped = ml_kem_decapsulate(param, priv_str, &encap.ciphertext).unwrap();
            assert_eq!(decapped.len(), param.shared_secret_len());
            assert_eq!(decapped.as_bytes(), encap.shared_secret.as_bytes());
        }
    }
}

#[test]
fn tampered_ciphertext_implicit_rejection() {
    for &param in MlKemParam::ALL {
        let kp = ml_kem_generate_keypair(param, StandardKeyFormat::Pem).unwrap();
        let priv_str = kp.private_key_utf8().unwrap();

        let encap = ml_kem_encapsulate(param, &kp.public_key).unwrap();
        let mut tampered = encap.ciphertext.clone();
        tampered[0] ^= 0x01;

        let decapped = ml_kem_decapsulate(param, priv_str, &tampered).unwrap();
        assert_eq!(decapped.len(), param.shared_secret_len());
        assert_ne!(decapped.as_bytes(), encap.shared_secret.as_bytes());

        // Implicit rejection is deterministic for the same (dk, tampered_ct)
        let decapped_again = ml_kem_decapsulate(param, priv_str, &tampered).unwrap();
        assert_eq!(decapped.as_bytes(), decapped_again.as_bytes());
    }
}

#[test]
fn invalid_ciphertext_length_errors() {
    for &param in MlKemParam::ALL {
        let kp = ml_kem_generate_keypair(param, StandardKeyFormat::Hex).unwrap();
        let priv_str = kp.private_key_utf8().unwrap();
        let expected = param.ciphertext_len();

        for actual in [0, 32, expected - 1, expected + 1] {
            let ct = vec![0u8; actual];
            let err = ml_kem_decapsulate(param, priv_str, &ct).unwrap_err();
            assert!(
                matches!(
                    err,
                    CipherError::InvalidCiphertextLength {
                        expected: e,
                        actual: a
                    } if e == expected && a == actual
                ),
                "unexpected error for {param:?} len {actual}: {err:?}"
            );
        }
    }
}

#[test]
fn pem_oid_mismatch_rejected() {
    let cases = [
        (MlKemParam::MlKem512, REF_PEM_512_PUB, REF_PEM_512_PRIV),
        (MlKemParam::MlKem768, REF_PEM_768_PUB, REF_PEM_768_PRIV),
        (MlKemParam::MlKem1024, REF_PEM_1024_PUB, REF_PEM_1024_PRIV),
    ];

    for (expected_param, pub_pem, priv_pem) in cases {
        for &wrong_param in MlKemParam::ALL {
            if wrong_param == expected_param {
                continue;
            }
            let err = ml_kem_encapsulate(wrong_param, pub_pem).unwrap_err();
            assert!(
                matches!(err, CipherError::AlgorithmError(ref msg) if msg.contains("OID mismatch")),
                "expected OID mismatch for pubkey, got: {err:?}"
            );
            let dummy_ct = vec![0u8; wrong_param.ciphertext_len()];
            let err = ml_kem_decapsulate(wrong_param, priv_pem, &dummy_ct).unwrap_err();
            assert!(
                matches!(err, CipherError::AlgorithmError(ref msg) if msg.contains("OID mismatch")),
                "expected OID mismatch for privkey, got: {err:?}"
            );
        }
    }
}

#[test]
fn reference_lamps_vectors_and_cross_format_interop() {
    let seed = static_seed();
    let seed_hex = hex::encode(seed);
    let seed_b64 = STANDARD.encode(seed);

    let cases = [
        (MlKemParam::MlKem512, REF_PEM_512_PUB, REF_PEM_512_PRIV),
        (MlKemParam::MlKem768, REF_PEM_768_PUB, REF_PEM_768_PRIV),
        (MlKemParam::MlKem1024, REF_PEM_1024_PUB, REF_PEM_1024_PRIV),
    ];

    for (param, ref_pub_pem, ref_priv_pem) in cases {
        let encap = ml_kem_encapsulate(param, ref_pub_pem).unwrap();

        let ss_pem = ml_kem_decapsulate(param, ref_priv_pem, &encap.ciphertext).unwrap();
        let ss_hex_seed = ml_kem_decapsulate(param, &seed_hex, &encap.ciphertext).unwrap();
        let ss_b64_seed = ml_kem_decapsulate(param, &seed_b64, &encap.ciphertext).unwrap();

        assert_eq!(ss_pem.as_bytes(), encap.shared_secret.as_bytes());
        assert_eq!(ss_hex_seed.as_bytes(), encap.shared_secret.as_bytes());
        assert_eq!(ss_b64_seed.as_bytes(), encap.shared_secret.as_bytes());
    }
}

#[test]
#[allow(deprecated)]
fn expanded_private_key_hex_and_base64_accepted() {
    let seed = Seed::from(static_seed());

    macro_rules! check_expanded {
        ($param:expr, $variant:ty) => {{
            let dk = DecapsulationKey::<$variant>::from_seed(seed.clone());
            let ek = dk.encapsulation_key();
            let pub_pem = ek.to_public_key_pem(LineEnding::LF).unwrap();
            let priv_pem = dk.to_pkcs8_pem(LineEnding::LF).unwrap();
            let expanded = dk.to_expanded_bytes();
            assert_eq!(expanded.len(), $param.private_key_len());

            let expanded_hex = hex::encode(expanded.as_slice());
            let expanded_b64 = STANDARD.encode(expanded.as_slice());

            let encap = ml_kem_encapsulate($param, &pub_pem).unwrap();
            let ss_pem = ml_kem_decapsulate($param, priv_pem.as_str(), &encap.ciphertext).unwrap();
            let ss_exp_hex = ml_kem_decapsulate($param, &expanded_hex, &encap.ciphertext).unwrap();
            let ss_exp_b64 = ml_kem_decapsulate($param, &expanded_b64, &encap.ciphertext).unwrap();

            assert_eq!(ss_pem.as_bytes(), encap.shared_secret.as_bytes());
            assert_eq!(ss_exp_hex.as_bytes(), encap.shared_secret.as_bytes());
            assert_eq!(ss_exp_b64.as_bytes(), encap.shared_secret.as_bytes());

            // Corrupt the embedded H(ek) hash inside expanded key -> rejected
            let mut bad_expanded = expanded.as_slice().to_vec();
            let h_offset = bad_expanded.len() - 64;
            bad_expanded[h_offset] ^= 0xFF;
            let bad_hex = hex::encode(&bad_expanded);
            assert!(ml_kem_decapsulate($param, &bad_hex, &encap.ciphertext).is_err());
        }};
    }

    check_expanded!(MlKemParam::MlKem512, MlKem512);
    check_expanded!(MlKemParam::MlKem768, MlKem768);
    check_expanded!(MlKemParam::MlKem1024, MlKem1024);
}

#[test]
fn bad_raw_keys_return_errors() {
    let param = MlKemParam::MlKem768;
    let dummy_ct = vec![0u8; param.ciphertext_len()];

    assert!(ml_kem_encapsulate(param, "").is_err());
    assert!(ml_kem_encapsulate(param, "not-a-valid-key!").is_err());
    assert!(matches!(
        ml_kem_encapsulate(param, &hex::encode(vec![0u8; 32])),
        Err(CipherError::InvalidKeyLength {
            expected: 1184,
            actual: 32
        })
    ));

    assert!(ml_kem_decapsulate(param, "", &dummy_ct).is_err());
    assert!(ml_kem_decapsulate(param, &hex::encode(vec![0u8; 32]), &dummy_ct).is_err());
    assert!(
        ml_kem_decapsulate(
            param,
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            &dummy_ct
        )
        .is_err()
    );
}

#[test]
fn deterministic_keygen_and_encapsulation_vectors() {
    let seed = Seed::from(static_seed());
    let seed_hex = hex::encode(seed.as_slice());
    let seed_b64 = STANDARD.encode(seed.as_slice());
    let m = B32::from(std::array::from_fn::<u8, 32, _>(|i| {
        u8::try_from(i).unwrap()
    }));

    macro_rules! check_deterministic {
        ($param:expr, $variant:ty, $ref_pub:expr, $ref_priv:expr) => {{
            let dk = DecapsulationKey::<$variant>::from_seed(seed.clone());
            let ek = dk.encapsulation_key();

            assert_eq!(ek.to_public_key_pem(LineEnding::LF).unwrap(), $ref_pub);
            assert_eq!(dk.to_pkcs8_pem(LineEnding::LF).unwrap().as_str(), $ref_priv);
            assert_eq!(ek.to_bytes().len(), $param.public_key_len());
            assert_eq!(dk.to_seed().unwrap().len(), $param.seed_len());

            let (ct, k) = ek.encapsulate_deterministic(&m);
            assert_eq!(ct.len(), $param.ciphertext_len());
            assert_eq!(k.len(), $param.shared_secret_len());
            assert_eq!(dk.decapsulate(&ct), k);

            // Whitespace-wrapped hex/base64 seeds must also decapsulate cleanly
            let spaced_hex = format!("  {}\n  {}\n", &seed_hex[..64], &seed_hex[64..]);
            let spaced_b64 = format!("\n{}\n", seed_b64);

            for priv_key in [
                $ref_priv,
                seed_hex.as_str(),
                seed_b64.as_str(),
                spaced_hex.as_str(),
                spaced_b64.as_str(),
            ] {
                let recovered = ml_kem_decapsulate($param, priv_key, ct.as_slice()).unwrap();
                assert_eq!(recovered.as_bytes(), k.as_slice());
            }

            // Re-encapsulating with the same randomness is bit-for-bit identical
            let (ct2, k2) = ek.encapsulate_deterministic(&m);
            assert_eq!(ct.as_slice(), ct2.as_slice());
            assert_eq!(k.as_slice(), k2.as_slice());

            // Implicit rejection on a corrupted ciphertext produces a stable synthetic secret != k
            let mut bad_ct = ct.as_slice().to_vec();
            *bad_ct.last_mut().unwrap() ^= 0x80;
            let rej1 = ml_kem_decapsulate($param, $ref_priv, &bad_ct).unwrap();
            let rej2 = ml_kem_decapsulate($param, &seed_hex, &bad_ct).unwrap();
            assert_eq!(rej1.len(), $param.shared_secret_len());
            assert_ne!(rej1.as_bytes(), k.as_slice());
            assert_eq!(rej1.as_bytes(), rej2.as_bytes());
        }};
    }

    check_deterministic!(
        MlKemParam::MlKem512,
        MlKem512,
        REF_PEM_512_PUB,
        REF_PEM_512_PRIV
    );
    check_deterministic!(
        MlKemParam::MlKem768,
        MlKem768,
        REF_PEM_768_PUB,
        REF_PEM_768_PRIV
    );
    check_deterministic!(
        MlKemParam::MlKem1024,
        MlKem1024,
        REF_PEM_1024_PUB,
        REF_PEM_1024_PRIV
    );
}
