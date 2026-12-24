use crate::error::CipherError;
use crate::format::SecretBytes;

pub const BLOCK_SIZE: usize = 16;
pub const AEAD_NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SymmetricAlgorithm {
    Aes128,
    Aes192,
    #[default]
    Aes256,
    Sm4,
    ChaCha20Poly1305,
}

impl SymmetricAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::Aes128,
        Self::Aes192,
        Self::Aes256,
        Self::Sm4,
        Self::ChaCha20Poly1305,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Aes128 => "AES-128",
            Self::Aes192 => "AES-192",
            Self::Aes256 => "AES-256",
            Self::Sm4 => "SM4-128",
            Self::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Sm4 => 16,
            Self::Aes192 => 24,
            Self::Aes256 | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn is_aead_only(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }

    pub fn supported_modes(self) -> &'static [CipherMode] {
        if self.is_aead_only() {
            &[CipherMode::Gcm]
        } else {
            &CipherMode::ALL
        }
    }

    pub fn default_iv_len(self, mode: CipherMode) -> usize {
        if self.is_aead_only() {
            return AEAD_NONCE_LEN;
        }
        match mode {
            CipherMode::Gcm => AEAD_NONCE_LEN,
            CipherMode::Cbc | CipherMode::Ctr => BLOCK_SIZE,
            CipherMode::Ecb => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CipherMode {
    #[default]
    Gcm,
    Cbc,
    Ctr,
    Ecb,
}

impl CipherMode {
    pub const ALL: [Self; 4] = [Self::Gcm, Self::Cbc, Self::Ctr, Self::Ecb];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Gcm => "GCM",
            Self::Cbc => "CBC",
            Self::Ctr => "CTR",
            Self::Ecb => "ECB",
        }
    }

    pub fn uses_iv(self) -> bool {
        !matches!(self, Self::Ecb)
    }

    pub fn uses_padding(self) -> bool {
        matches!(self, Self::Cbc | Self::Ecb)
    }

    pub fn is_aead(self) -> bool {
        matches!(self, Self::Gcm)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PaddingMode {
    #[default]
    Pkcs7,
    NoPadding,
}

impl PaddingMode {
    pub const ALL: [Self; 2] = [Self::Pkcs7, Self::NoPadding];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Pkcs7 => "PKCS7",
            Self::NoPadding => "NoPadding",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SymmetricParams {
    pub algorithm: SymmetricAlgorithm,
    pub mode: CipherMode,
    pub padding: PaddingMode,
    pub key: SecretBytes,
    pub iv: Option<Vec<u8>>,
    pub aad: Option<Vec<u8>>,
}

impl SymmetricParams {
    pub fn validate_key_len(&self) -> Result<(), CipherError> {
        let expected = self.algorithm.key_len();
        let actual = self.key.len();
        if actual != expected {
            return Err(CipherError::InvalidKeyLength { expected, actual });
        }
        Ok(())
    }

    pub fn validate_iv_len(&self) -> Result<(), CipherError> {
        let expected = self.algorithm.default_iv_len(self.mode);
        if expected == 0 {
            return Ok(());
        }
        let actual = self.iv.as_deref().map_or(0, <[u8]>::len);
        if actual != expected {
            return Err(CipherError::InvalidIvLength { expected, actual });
        }
        Ok(())
    }
}
