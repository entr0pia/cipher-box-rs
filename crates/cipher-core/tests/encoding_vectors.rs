use cipher_core::CipherError;
use cipher_core::encoding::{EncodingAlgorithm, decode, encode};

#[test]
fn algorithm_metadata_is_complete() {
    assert_eq!(EncodingAlgorithm::ALL.len(), 6);
    for alg in EncodingAlgorithm::ALL {
        assert!(!alg.display_name().is_empty());
    }
}

#[test]
fn rfc4648_base64_vectors() {
    let cases = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (plain, encoded) in cases {
        assert_eq!(encode(EncodingAlgorithm::Base64, plain), encoded);
        assert_eq!(decode(EncodingAlgorithm::Base64, encoded).unwrap(), plain);
    }
    assert_eq!(
        decode(EncodingAlgorithm::Base64, "Zm9v\r\n YmFy\t").unwrap(),
        "foobar"
    );
}

#[test]
fn rfc4648_base64url_vectors_and_padding_compat() {
    let cases = [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
        ("<<??>>", "PDw_Pz4-"),
    ];
    for (plain, encoded) in cases {
        assert_eq!(encode(EncodingAlgorithm::Base64Url, plain), encoded);
        assert_eq!(
            decode(EncodingAlgorithm::Base64Url, encoded).unwrap(),
            plain
        );
    }
    assert_eq!(decode(EncodingAlgorithm::Base64Url, "Zg==").unwrap(), "f");
    assert_eq!(decode(EncodingAlgorithm::Base64Url, "Zm8=").unwrap(), "fo");
    assert_eq!(
        decode(EncodingAlgorithm::Base64Url, "PDw_ Pz4-\n").unwrap(),
        "<<??>>"
    );
}

#[test]
fn rfc4648_hex_and_base32_vectors() {
    let hex_cases = [
        ("", ""),
        ("f", "66"),
        ("fo", "666f"),
        ("foo", "666f6f"),
        ("foob", "666f6f62"),
        ("fooba", "666f6f6261"),
        ("foobar", "666f6f626172"),
    ];
    for (plain, encoded) in hex_cases {
        assert_eq!(encode(EncodingAlgorithm::Hex, plain), encoded);
        assert_eq!(decode(EncodingAlgorithm::Hex, encoded).unwrap(), plain);
    }
    assert_eq!(decode(EncodingAlgorithm::Hex, "66 6F\n6F").unwrap(), "foo");

    let base32_cases = [
        ("", ""),
        ("f", "MY======"),
        ("fo", "MZXQ===="),
        ("foo", "MZXW6==="),
        ("foob", "MZXW6YQ="),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI======"),
    ];
    for (plain, encoded) in base32_cases {
        assert_eq!(encode(EncodingAlgorithm::Base32, plain), encoded);
        assert_eq!(decode(EncodingAlgorithm::Base32, encoded).unwrap(), plain);
    }
    assert_eq!(
        decode(EncodingAlgorithm::Base32, "MZXW 6===\r\n").unwrap(),
        "foo"
    );
}

#[test]
fn url_encoding_roundtrip_and_invalid_sequences() {
    let unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    assert_eq!(encode(EncodingAlgorithm::Url, unreserved), unreserved);
    assert_eq!(
        decode(EncodingAlgorithm::Url, unreserved).unwrap(),
        unreserved
    );

    let sample = "hello world/中文?a=1&b=😀";
    let encoded = encode(EncodingAlgorithm::Url, sample);
    assert!(encoded.contains("%20"));
    assert!(encoded.contains("%E4%B8%AD%E6%96%87"));
    assert_eq!(decode(EncodingAlgorithm::Url, &encoded).unwrap(), sample);

    for invalid in ["%", "%2", "%ZZ", "%2G", "%FF", "ok%1"] {
        assert!(
            matches!(
                decode(EncodingAlgorithm::Url, invalid),
                Err(CipherError::InvalidEncoding)
            ),
            "expected InvalidEncoding for {invalid:?}"
        );
    }
}

#[test]
fn unicode_escape_roundtrip_and_surrogate_pairs() {
    let chinese = "你好世界";
    let chinese_escaped = encode(EncodingAlgorithm::Unicode, chinese);
    assert_eq!(chinese_escaped, r"\u4f60\u597d\u4e16\u754c");
    assert_eq!(
        decode(EncodingAlgorithm::Unicode, &chinese_escaped).unwrap(),
        chinese
    );

    let emoji = "😀";
    let emoji_escaped = encode(EncodingAlgorithm::Unicode, emoji);
    assert_eq!(emoji_escaped, r"\ud83d\ude00");
    assert_eq!(
        decode(EncodingAlgorithm::Unicode, &emoji_escaped).unwrap(),
        emoji
    );

    let mixed = "Hi 中文 🚀!";
    let mixed_escaped = encode(EncodingAlgorithm::Unicode, mixed);
    assert_eq!(
        decode(EncodingAlgorithm::Unicode, &mixed_escaped).unwrap(),
        mixed
    );
    assert_eq!(
        decode(EncodingAlgorithm::Unicode, r"A \u4F60 \uD83D\uDE00").unwrap(),
        "A 你 😀"
    );

    for invalid in [
        r"\u",
        r"\u12",
        r"\uZZZZ",
        r"\ud83d",
        r"\ud83d\u0041",
        r"\ud83dx",
        r"\ude00",
    ] {
        assert!(
            matches!(
                decode(EncodingAlgorithm::Unicode, invalid),
                Err(CipherError::InvalidEncoding)
            ),
            "expected InvalidEncoding for {invalid:?}"
        );
    }
}

#[test]
fn invalid_inputs_and_non_utf8_bytes_fail() {
    assert!(matches!(
        decode(EncodingAlgorithm::Base64, "not!valid"),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Base64, "Zg="),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Base64Url, "not!valid"),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Hex, "abc"),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Hex, "zz"),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Base32, "0189"),
        Err(CipherError::InvalidEncoding)
    ));
    // Valid encodings of invalid UTF-8 byte sequence 0xFF 0xFE
    assert!(matches!(
        decode(EncodingAlgorithm::Hex, "fffe"),
        Err(CipherError::InvalidEncoding)
    ));
    assert!(matches!(
        decode(EncodingAlgorithm::Base64, "//4="),
        Err(CipherError::InvalidEncoding)
    ));
}
