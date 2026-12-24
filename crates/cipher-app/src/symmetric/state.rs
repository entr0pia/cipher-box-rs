use cipher_core::{
    BytesFormat, CipherError, SecretBytes, decode_bytes, encode_bytes,
    symmetric::{
        CipherMode, PaddingMode, SymmetricAlgorithm, SymmetricParams, decrypt, encrypt, random_iv,
        random_key,
    },
};

use crate::{
    i18n::{self, Locale},
    shared::format_label_localized,
};

pub const DEFAULT_PLAINTEXT: &str = "Hello SM4 & AES-GCM";

pub const KEY_IV_FORMATS: [BytesFormat; 3] =
    [BytesFormat::Hex, BytesFormat::Utf8, BytesFormat::Base64];

pub const INPUT_FORMATS: [BytesFormat; 3] =
    [BytesFormat::Utf8, BytesFormat::Hex, BytesFormat::Base64];

pub const OUTPUT_FORMATS: [BytesFormat; 3] =
    [BytesFormat::Base64, BytesFormat::Hex, BytesFormat::Utf8];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymmetricError {
    KeyParseFailed(BytesFormat),
    IvParseFailed(BytesFormat),
    InputParseFailed(BytesFormat),
    InvalidEncoding,
    InvalidKeyLength { expected: usize, actual: usize },
    InvalidIvLength { expected: usize, actual: usize },
    InvalidPadding,
    AuthenticationFailed,
    Other(String),
}

impl SymmetricError {
    fn from_cipher_error(err: CipherError) -> Self {
        match err {
            CipherError::InvalidEncoding => Self::InvalidEncoding,
            CipherError::InvalidKeyLength { expected, actual } => {
                Self::InvalidKeyLength { expected, actual }
            }
            CipherError::InvalidIvLength { expected, actual } => {
                Self::InvalidIvLength { expected, actual }
            }
            CipherError::InvalidPadding => Self::InvalidPadding,
            CipherError::AuthenticationFailed => Self::AuthenticationFailed,
            CipherError::AlgorithmError(msg) => Self::Other(msg),
            other => Self::Other(other.to_string()),
        }
    }

    pub fn format(
        &self,
        locale: Locale,
        algorithm: SymmetricAlgorithm,
        mode_label: &str,
        iv_label: &str,
    ) -> String {
        let s = i18n::strings(locale);
        match self {
            Self::KeyParseFailed(fmt) => {
                i18n::sym_key_parse_failed(locale, format_label_localized(*fmt, locale))
            }
            Self::IvParseFailed(fmt) => {
                i18n::sym_iv_parse_failed(locale, iv_label, format_label_localized(*fmt, locale))
            }
            Self::InputParseFailed(fmt) => {
                i18n::sym_input_parse_failed(locale, format_label_localized(*fmt, locale))
            }
            Self::InvalidEncoding => s.errors.invalid_encoding_symmetric.to_string(),
            Self::InvalidKeyLength { expected, actual } => {
                i18n::invalid_key_length(locale, algorithm.display_name(), *expected, *actual)
            }
            Self::InvalidIvLength { expected, actual } => {
                i18n::invalid_iv_length(locale, mode_label, iv_label, *expected, *actual)
            }
            Self::InvalidPadding => s.errors.invalid_padding.to_string(),
            Self::AuthenticationFailed => s.errors.auth_failed_symmetric.to_string(),
            Self::Other(msg) => i18n::error_detail(locale, msg),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymmetricAction {
    #[default]
    Encrypt,
    Decrypt,
}

#[derive(Debug, Clone)]
pub struct SymmetricState {
    pub algorithm: SymmetricAlgorithm,
    pub mode: CipherMode,
    pub padding: PaddingMode,
    pub operation: SymmetricAction,
    pub key_format: BytesFormat,
    pub iv_format: BytesFormat,
    pub input_format: BytesFormat,
    pub output_format: BytesFormat,
    pub error: Option<SymmetricError>,
}

impl Default for SymmetricState {
    fn default() -> Self {
        Self {
            algorithm: SymmetricAlgorithm::Aes256,
            mode: CipherMode::Gcm,
            padding: PaddingMode::Pkcs7,
            operation: SymmetricAction::Encrypt,
            key_format: BytesFormat::Hex,
            iv_format: BytesFormat::Hex,
            input_format: BytesFormat::Utf8,
            output_format: BytesFormat::Base64,
            error: None,
        }
    }
}

impl SymmetricState {
    pub fn set_operation(&mut self, operation: SymmetricAction) {
        self.operation = operation;
        self.error = None;
    }

    pub fn effective_mode(&self) -> CipherMode {
        if self.algorithm.is_aead_only() {
            CipherMode::Gcm
        } else {
            self.mode
        }
    }

    pub fn mode_label(&self, locale: Locale) -> &'static str {
        if self.algorithm.is_aead_only() {
            i18n::strings(locale).symmetric.aead_mode
        } else {
            self.mode.display_name()
        }
    }

    pub fn is_mode_disabled(&self) -> bool {
        self.algorithm.is_aead_only()
    }

    pub fn is_aead(&self) -> bool {
        self.algorithm.is_aead_only() || self.mode.is_aead()
    }

    pub fn uses_iv(&self) -> bool {
        self.algorithm.is_aead_only() || self.mode.uses_iv()
    }

    pub fn uses_padding(&self) -> bool {
        !self.algorithm.is_aead_only() && self.mode.uses_padding()
    }

    pub fn iv_label(&self, locale: Locale) -> &'static str {
        let s = i18n::strings(locale);
        if self.is_aead() {
            s.symmetric.nonce_label
        } else {
            s.symmetric.iv_label
        }
    }

    pub fn key_placeholder(&self, locale: Locale) -> String {
        i18n::key_placeholder(locale, self.algorithm.key_len())
    }

    pub fn iv_placeholder(&self, locale: Locale) -> String {
        let len = self.algorithm.default_iv_len(self.effective_mode());
        i18n::iv_placeholder(locale, len, self.iv_label(locale))
    }

    pub fn error_message(&self, locale: Locale) -> Option<String> {
        self.error.as_ref().map(|err| {
            err.format(
                locale,
                self.algorithm,
                self.mode_label(locale),
                self.iv_label(locale),
            )
        })
    }

    pub fn status_text(&self, locale: Locale) -> (String, String) {
        let s = i18n::strings(locale);
        let left = i18n::status_symmetric(
            locale,
            self.algorithm.display_name(),
            self.mode_label(locale),
        );
        let right = if self.error.is_some() {
            s.common.error
        } else {
            s.common.ready
        };
        (left, right.to_string())
    }

    pub fn generate_random_key(&mut self) -> String {
        if self.key_format == BytesFormat::Utf8 {
            self.key_format = BytesFormat::Hex;
        }
        let key = random_key(self.algorithm);
        encode_bytes(key.as_bytes(), self.key_format)
    }

    pub fn generate_random_iv(&mut self) -> String {
        if self.iv_format == BytesFormat::Utf8 {
            self.iv_format = BytesFormat::Hex;
        }
        let iv = random_iv(self.algorithm, self.effective_mode());
        encode_bytes(&iv, self.iv_format)
    }

    pub fn execute(
        &self,
        is_encrypt: bool,
        key_text: &str,
        iv_text: &str,
        aad_text: &str,
        input_text: &str,
    ) -> Result<String, SymmetricError> {
        let key_bytes = decode_bytes(key_text, self.key_format)
            .map_err(|_| SymmetricError::KeyParseFailed(self.key_format))?;

        let iv = if self.uses_iv() {
            let decoded = decode_bytes(iv_text, self.iv_format)
                .map_err(|_| SymmetricError::IvParseFailed(self.iv_format))?;
            Some(decoded)
        } else {
            None
        };

        let aad = if self.is_aead() && !aad_text.is_empty() {
            Some(aad_text.as_bytes().to_vec())
        } else {
            None
        };

        let input_bytes = decode_bytes(input_text, self.input_format)
            .map_err(|_| SymmetricError::InputParseFailed(self.input_format))?;

        let params = SymmetricParams {
            algorithm: self.algorithm,
            mode: self.effective_mode(),
            padding: self.padding,
            key: SecretBytes::new(key_bytes),
            iv,
            aad,
        };

        let output_bytes = if is_encrypt {
            encrypt(&params, &input_bytes)
        } else {
            decrypt(&params, &input_bytes)
        }
        .map_err(SymmetricError::from_cipher_error)?;

        Ok(encode_bytes(&output_bytes, self.output_format))
    }
}

pub fn algorithm_items() -> Vec<&'static str> {
    SymmetricAlgorithm::ALL
        .iter()
        .map(|algo| algo.display_name())
        .collect()
}

pub fn mode_items(algorithm: SymmetricAlgorithm, locale: Locale) -> Vec<&'static str> {
    if algorithm.is_aead_only() {
        vec![i18n::strings(locale).symmetric.aead_mode]
    } else {
        CipherMode::ALL
            .iter()
            .map(|mode| mode.display_name())
            .collect()
    }
}

pub fn padding_items() -> Vec<&'static str> {
    PaddingMode::ALL
        .iter()
        .map(|pad| pad.display_name())
        .collect()
}

pub fn format_items(formats: &[BytesFormat], locale: Locale) -> Vec<&'static str> {
    formats
        .iter()
        .map(|fmt| format_label_localized(*fmt, locale))
        .collect()
}

pub fn index_of_format(formats: &[BytesFormat], target: BytesFormat) -> usize {
    formats.iter().position(|fmt| *fmt == target).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_encrypt_decrypt_roundtrip() {
        let mut state = SymmetricState::default();
        let key = state.generate_random_key();
        let iv = state.generate_random_iv();
        let ciphertext = state
            .execute(true, &key, &iv, "header", DEFAULT_PLAINTEXT)
            .expect("encrypt should succeed");

        state.input_format = BytesFormat::Base64;
        state.output_format = BytesFormat::Utf8;
        let plaintext = state
            .execute(false, &key, &iv, "header", &ciphertext)
            .expect("decrypt should succeed");
        assert_eq!(plaintext, DEFAULT_PLAINTEXT);
    }

    #[test]
    fn chacha20_locks_mode_and_padding() {
        let state = SymmetricState {
            algorithm: SymmetricAlgorithm::ChaCha20Poly1305,
            mode: CipherMode::Ecb,
            ..SymmetricState::default()
        };
        assert!(state.is_mode_disabled());
        assert!(state.is_aead());
        assert!(state.uses_iv());
        assert!(!state.uses_padding());
        assert_eq!(state.mode_label(Locale::ZhCn), "AEAD");
        assert_eq!(state.iv_label(Locale::ZhCn), "Nonce");
        assert_eq!(
            state.status_text(Locale::ZhCn),
            (
                "对称密码 · ChaCha20-Poly1305 / AEAD".to_string(),
                "就绪".to_string()
            )
        );
        assert_eq!(
            state.status_text(Locale::En),
            (
                "Symmetric · ChaCha20-Poly1305 / AEAD".to_string(),
                "Ready".to_string()
            )
        );
    }

    #[test]
    fn random_key_switches_utf8_to_hex() {
        let mut state = SymmetricState {
            key_format: BytesFormat::Utf8,
            iv_format: BytesFormat::Utf8,
            ..SymmetricState::default()
        };
        let key = state.generate_random_key();
        let iv = state.generate_random_iv();
        assert_eq!(state.key_format, BytesFormat::Hex);
        assert_eq!(state.iv_format, BytesFormat::Hex);
        assert_eq!(key.len(), state.algorithm.key_len() * 2);
        assert_eq!(iv.len(), 24);
    }

    #[test]
    fn invalid_key_length_reports_localized_message() {
        let state = SymmetricState::default();
        let err = state
            .execute(true, "0011", "00112233445566778899aabb", "", "hi")
            .expect_err("short key should fail");
        let zh = err.format(
            Locale::ZhCn,
            state.algorithm,
            state.mode_label(Locale::ZhCn),
            state.iv_label(Locale::ZhCn),
        );
        assert!(zh.contains("AES-256"));
        assert!(zh.contains("32"));
        assert!(zh.contains("2"));

        let en = err.format(
            Locale::En,
            state.algorithm,
            state.mode_label(Locale::En),
            state.iv_label(Locale::En),
        );
        assert_eq!(en, "AES-256 requires a 32-byte key, got 2");
    }

    #[test]
    fn ecb_hides_iv_and_enables_padding() {
        let state = SymmetricState {
            algorithm: SymmetricAlgorithm::Sm4,
            mode: CipherMode::Ecb,
            ..SymmetricState::default()
        };
        assert!(!state.uses_iv());
        assert!(state.uses_padding());
        assert!(!state.is_aead());
    }

    #[test]
    fn set_operation_updates_mode_and_clears_error() {
        let mut state = SymmetricState {
            error: Some(SymmetricError::InvalidPadding),
            ..SymmetricState::default()
        };
        assert_eq!(state.operation, SymmetricAction::Encrypt);
        state.set_operation(SymmetricAction::Decrypt);
        assert_eq!(state.operation, SymmetricAction::Decrypt);
        assert!(state.error.is_none());
    }
}
