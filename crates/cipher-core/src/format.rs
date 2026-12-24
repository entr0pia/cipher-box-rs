use std::fmt;

use base64::Engine as _;
use base64::alphabet::URL_SAFE as URL_SAFE_ALPHABET;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CipherError;

const URL_SAFE_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BytesFormat {
    #[default]
    Utf8,
    Hex,
    HexUpper,
    Base64,
    Base64Url,
}

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

pub fn decode_bytes(text: &str, format: BytesFormat) -> Result<Vec<u8>, CipherError> {
    match format {
        BytesFormat::Utf8 => Ok(text.as_bytes().to_vec()),
        BytesFormat::Hex | BytesFormat::HexUpper => {
            let cleaned = strip_ascii_whitespace(text);
            hex::decode(cleaned).map_err(|_| CipherError::InvalidEncoding)
        }
        BytesFormat::Base64 => {
            let cleaned = strip_ascii_whitespace(text);
            STANDARD
                .decode(cleaned)
                .map_err(|_| CipherError::InvalidEncoding)
        }
        BytesFormat::Base64Url => {
            let cleaned = strip_ascii_whitespace(text);
            URL_SAFE_INDIFFERENT
                .decode(cleaned)
                .map_err(|_| CipherError::InvalidEncoding)
        }
    }
}

pub fn encode_bytes(data: &[u8], format: BytesFormat) -> String {
    match format {
        BytesFormat::Utf8 => String::from_utf8_lossy(data).into_owned(),
        BytesFormat::Hex => hex::encode(data),
        BytesFormat::HexUpper => hex::encode_upper(data),
        BytesFormat::Base64 => STANDARD.encode(data),
        BytesFormat::Base64Url => URL_SAFE_NO_PAD.encode(data),
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted; {} bytes>)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret_bytes() {
        let secret = SecretBytes::from_slice(b"super-secret-key");
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("super-secret-key"));
        assert!(rendered.contains("redacted"));
        assert!(rendered.contains("16 bytes"));
    }

    #[test]
    fn roundtrip_formats() {
        let sample = b"hello?\xff>";
        for fmt in [
            BytesFormat::Hex,
            BytesFormat::HexUpper,
            BytesFormat::Base64,
            BytesFormat::Base64Url,
        ] {
            let encoded = encode_bytes(sample, fmt);
            let decoded = decode_bytes(&encoded, fmt).unwrap();
            assert_eq!(decoded, sample);
        }
        assert_eq!(
            decode_bytes("hello", BytesFormat::Utf8).unwrap(),
            b"hello".to_vec()
        );
        assert_eq!(encode_bytes(b"hello", BytesFormat::Utf8), "hello");
    }

    #[test]
    fn base64url_accepts_padded_and_unpadded() {
        let expected = vec![0xfb, 0xff, 0xfe, 0x01];
        assert_eq!(
            decode_bytes("-__-AQ", BytesFormat::Base64Url).unwrap(),
            expected
        );
        assert_eq!(
            decode_bytes("-__-AQ==", BytesFormat::Base64Url).unwrap(),
            expected
        );
    }

    #[test]
    fn invalid_encodings_return_error() {
        assert!(matches!(
            decode_bytes("zz", BytesFormat::Hex),
            Err(CipherError::InvalidEncoding)
        ));
        assert!(matches!(
            decode_bytes("not!base64", BytesFormat::Base64),
            Err(CipherError::InvalidEncoding)
        ));
    }
}
