use crate::error::CipherError;
use crate::format::SecretBytes;

pub const DEFAULT_SM2_USER_ID: &str = "1234567812345678";

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub public_key: String,
    pub private_key: SecretBytes,
}

impl KeyPair {
    pub fn new(public_key: String, private_key: SecretBytes) -> Self {
        Self {
            public_key,
            private_key,
        }
    }

    pub fn private_key_utf8(&self) -> Result<&str, CipherError> {
        std::str::from_utf8(self.private_key.as_bytes()).map_err(|_| CipherError::InvalidEncoding)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StandardKeyFormat {
    #[default]
    Pem,
    Base64,
    Hex,
}

impl StandardKeyFormat {
    pub const ALL: &'static [Self] = &[Self::Pem, Self::Base64, Self::Hex];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Pem => "PEM",
            Self::Base64 => "Base64",
            Self::Hex => "Hex",
        }
    }
}

#[derive(Debug, Clone)]
pub struct KemEncapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: SecretBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Sm2KeyFormat {
    #[default]
    Pem,
    Hex,
}

impl Sm2KeyFormat {
    pub const ALL: &'static [Self] = &[Self::Pem, Self::Hex];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Pem => "PEM",
            Self::Hex => "Hex",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Sm2CipherOrder {
    #[default]
    C1C3C2,
    C1C2C3,
}

impl Sm2CipherOrder {
    pub const ALL: &'static [Self] = &[Self::C1C3C2, Self::C1C2C3];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::C1C3C2 => "C1C3C2",
            Self::C1C2C3 => "C1C2C3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RsaKeyBits {
    #[default]
    Bits2048,
    Bits3072,
    Bits4096,
}

impl RsaKeyBits {
    pub const ALL: &'static [Self] = &[Self::Bits2048, Self::Bits3072, Self::Bits4096];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Bits2048 => "2048",
            Self::Bits3072 => "3072",
            Self::Bits4096 => "4096",
        }
    }

    pub fn bits(self) -> usize {
        match self {
            Self::Bits2048 => 2048,
            Self::Bits3072 => 3072,
            Self::Bits4096 => 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RsaKeyFormat {
    #[default]
    Pkcs8Pem,
    Pkcs1Pem,
}

impl RsaKeyFormat {
    pub const ALL: &'static [Self] = &[Self::Pkcs8Pem, Self::Pkcs1Pem];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Pkcs8Pem => "PKCS#8 PEM",
            Self::Pkcs1Pem => "PKCS#1 PEM",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RsaPadding {
    #[default]
    OaepSha256,
    Pkcs1v15,
}

impl RsaPadding {
    pub const ALL: &'static [Self] = &[Self::OaepSha256, Self::Pkcs1v15];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::OaepSha256 => "OAEP-SHA256",
            Self::Pkcs1v15 => "PKCS1v15",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RsaSignScheme {
    #[default]
    PssSha256,
    Pkcs1v15Sha256,
}

impl RsaSignScheme {
    pub const ALL: &'static [Self] = &[Self::PssSha256, Self::Pkcs1v15Sha256];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::PssSha256 => "PSS-SHA256",
            Self::Pkcs1v15Sha256 => "PKCS1v15-SHA256",
        }
    }
}
