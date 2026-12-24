mod base;
mod text;

use crate::error::CipherError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EncodingAlgorithm {
    #[default]
    Base64,
    Base64Url,
    Hex,
    Base32,
    Url,
    Unicode,
}

impl EncodingAlgorithm {
    pub const ALL: [Self; 6] = [
        Self::Base64,
        Self::Base64Url,
        Self::Hex,
        Self::Base32,
        Self::Url,
        Self::Unicode,
    ];

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Base64 => "Base64",
            Self::Base64Url => "Base64URL",
            Self::Hex => "Hex",
            Self::Base32 => "Base32",
            Self::Url => "URL",
            Self::Unicode => "Unicode",
        }
    }
}

pub fn encode(algorithm: EncodingAlgorithm, input: &str) -> String {
    match algorithm {
        EncodingAlgorithm::Base64 => base::encode_base64(input),
        EncodingAlgorithm::Base64Url => base::encode_base64url(input),
        EncodingAlgorithm::Hex => base::encode_hex(input),
        EncodingAlgorithm::Base32 => base::encode_base32(input),
        EncodingAlgorithm::Url => text::encode_url(input),
        EncodingAlgorithm::Unicode => text::encode_unicode(input),
    }
}

pub fn decode(algorithm: EncodingAlgorithm, input: &str) -> Result<String, CipherError> {
    match algorithm {
        EncodingAlgorithm::Base64 => base::decode_base64(input),
        EncodingAlgorithm::Base64Url => base::decode_base64url(input),
        EncodingAlgorithm::Hex => base::decode_hex(input),
        EncodingAlgorithm::Base32 => base::decode_base32(input),
        EncodingAlgorithm::Url => text::decode_url(input),
        EncodingAlgorithm::Unicode => text::decode_unicode(input),
    }
}
