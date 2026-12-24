use cipher_core::{
    BytesFormat, CipherError,
    asymmetric::{
        DEFAULT_SM2_USER_ID, RsaKeyBits, RsaKeyFormat, RsaPadding, RsaSignScheme, Sm2CipherOrder,
        Sm2KeyFormat,
    },
};
use gpui_kit::{
    Entity, Window,
    component::{
        IndexPath,
        input::{InputState, TextareaState},
        select::{SearchableVec, SelectState},
    },
};

use crate::{
    i18n::{self, Locale},
    shared::TaskStatus,
};

pub(super) const SM2_KEY_FORMAT_ITEMS: [&str; 2] = ["Hex", "PEM"];
pub(super) const SM2_CIPHER_ORDER_ITEMS: [&str; 2] = ["C1C3C2", "C1C2C3"];
pub(super) const RSA_KEY_BITS_ITEMS: [&str; 3] = ["2048", "3072", "4096"];
pub(super) const RSA_KEY_FORMAT_ITEMS: [&str; 2] = ["PKCS#8 PEM", "PKCS#1 PEM"];
pub(super) const RSA_PADDING_ITEMS: [&str; 2] = ["OAEP-SHA256", "PKCS1v15"];
pub(super) const RSA_SIGN_SCHEME_ITEMS: [&str; 2] = ["PSS-SHA256", "PKCS1v15-SHA256"];
pub(super) const ENCODING_FORMAT_ITEMS: [&str; 2] = ["Hex", "Base64"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricAlgo {
    #[default]
    Sm2,
    Rsa,
}

impl AsymmetricAlgo {
    pub(super) fn display_name(self) -> &'static str {
        match self {
            Self::Sm2 => "SM2",
            Self::Rsa => "RSA",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricTab {
    #[default]
    Keys,
    Crypto,
    Sign,
}

impl AsymmetricTab {
    pub(super) fn index(self) -> usize {
        match self {
            Self::Keys => 0,
            Self::Crypto => 1,
            Self::Sign => 2,
        }
    }

    pub(super) fn from_index(index: usize) -> Self {
        match index {
            1 => Self::Crypto,
            2 => Self::Sign,
            _ => Self::Keys,
        }
    }

    pub(super) fn display_name(self, locale: Locale) -> &'static str {
        let s = i18n::strings(locale);
        match self {
            Self::Keys => s.asymmetric.tab_keys,
            Self::Crypto => s.asymmetric.tab_crypto,
            Self::Sign => s.asymmetric.tab_sign,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AsymmetricError {
    NeedPublicKey,
    NeedPrivateKey,
    InvalidEncoding,
    InvalidKeyFormat,
    AuthenticationFailed,
    SignatureInvalid,
    Algorithm(String),
    Other(String),
}

impl AsymmetricError {
    pub(super) fn from_cipher_error(err: &CipherError) -> Self {
        match err {
            CipherError::InvalidEncoding => Self::InvalidEncoding,
            CipherError::InvalidKeyFormat => Self::InvalidKeyFormat,
            CipherError::AuthenticationFailed => Self::AuthenticationFailed,
            CipherError::SignatureInvalid => Self::SignatureInvalid,
            CipherError::AlgorithmError(msg) => Self::Algorithm(msg.clone()),
            other => Self::Other(other.to_string()),
        }
    }

    pub(super) fn message(&self, locale: Locale) -> String {
        let s = i18n::strings(locale);
        match self {
            Self::NeedPublicKey => s.errors.need_public_key.to_string(),
            Self::NeedPrivateKey => s.errors.need_private_key.to_string(),
            Self::InvalidEncoding => s.errors.invalid_encoding_asymmetric.to_string(),
            Self::InvalidKeyFormat => s.errors.invalid_key_format.to_string(),
            Self::AuthenticationFailed => s.errors.auth_failed_asymmetric.to_string(),
            Self::SignatureInvalid => s.errors.signature_invalid.to_string(),
            Self::Algorithm(msg) => i18n::error_detail(locale, msg),
            Self::Other(msg) => msg.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricCryptoOp {
    #[default]
    Encrypt,
    Decrypt,
}

impl AsymmetricCryptoOp {
    pub(super) fn index(self) -> usize {
        match self {
            Self::Encrypt => 0,
            Self::Decrypt => 1,
        }
    }

    pub(super) fn from_index(index: usize) -> Self {
        match index {
            1 => Self::Decrypt,
            _ => Self::Encrypt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricSignOp {
    #[default]
    Sign,
    Verify,
}

impl AsymmetricSignOp {
    pub(super) fn index(self) -> usize {
        match self {
            Self::Sign => 0,
            Self::Verify => 1,
        }
    }

    pub(super) fn from_index(index: usize) -> Self {
        match index {
            1 => Self::Verify,
            _ => Self::Sign,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifyResult {
    Passed,
    Failed,
}

pub(super) struct AlgoBuffers {
    pub(super) pub_key: Entity<TextareaState>,
    pub(super) priv_key: Entity<TextareaState>,
    pub(super) crypto_in: Entity<TextareaState>,
    pub(super) crypto_out: Entity<TextareaState>,
    pub(super) sign_msg: Entity<TextareaState>,
    pub(super) sig_out: Entity<TextareaState>,
    pub(super) cipher_format: BytesFormat,
    pub(super) sig_format: BytesFormat,
    pub(super) cipher_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) sig_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) crypto_op: AsymmetricCryptoOp,
    pub(super) sign_op: AsymmetricSignOp,
    pub(super) verify_result: Option<VerifyResult>,
    pub(super) error: Option<AsymmetricError>,
    pub(super) keygen_status: TaskStatus,
    pub(super) keygen_revision: u64,
}

impl AlgoBuffers {
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut impl AppContextCompat) -> Self {
        let s = i18n::strings(locale);
        let pub_key = cx.new_entity(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.asymmetric.public_key_placeholder)
        });
        let priv_key = cx.new_entity(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.asymmetric.private_key_placeholder)
        });
        let crypto_in = cx.new_entity(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.asymmetric.crypto_input_placeholder)
        });
        let crypto_out = cx.new_entity(|cx| TextareaState::new(window, cx).rows(10));
        let sign_msg = cx.new_entity(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.asymmetric.sign_message_placeholder)
        });
        let sig_out = cx.new_entity(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.asymmetric.signature_placeholder)
        });
        let cipher_fmt_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(ENCODING_FORMAT_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });
        let sig_fmt_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(ENCODING_FORMAT_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });

        Self {
            pub_key,
            priv_key,
            crypto_in,
            crypto_out,
            sign_msg,
            sig_out,
            cipher_format: BytesFormat::Hex,
            sig_format: BytesFormat::Hex,
            cipher_fmt_select,
            sig_fmt_select,
            crypto_op: AsymmetricCryptoOp::Encrypt,
            sign_op: AsymmetricSignOp::Sign,
            verify_result: None,
            error: None,
            keygen_status: TaskStatus::Idle,
            keygen_revision: 0,
        }
    }

    pub(super) fn sync_locale(
        &self,
        locale: Locale,
        window: &mut Window,
        cx: &mut impl AppContextCompat,
    ) {
        let s = i18n::strings(locale);
        cx.update_entity(&self.pub_key, |state, cx| {
            state.set_placeholder(s.asymmetric.public_key_placeholder, window, cx);
        });
        cx.update_entity(&self.priv_key, |state, cx| {
            state.set_placeholder(s.asymmetric.private_key_placeholder, window, cx);
        });
        cx.update_entity(&self.crypto_in, |state, cx| {
            state.set_placeholder(s.asymmetric.crypto_input_placeholder, window, cx);
        });
        cx.update_entity(&self.sign_msg, |state, cx| {
            state.set_placeholder(s.asymmetric.sign_message_placeholder, window, cx);
        });
        cx.update_entity(&self.sig_out, |state, cx| {
            state.set_placeholder(s.asymmetric.signature_placeholder, window, cx);
        });
    }

    pub(super) fn begin_keygen(&mut self) -> u64 {
        self.keygen_revision = self.keygen_revision.wrapping_add(1);
        self.keygen_status = TaskStatus::Running;
        self.error = None;
        self.keygen_revision
    }

    pub(super) fn is_current_keygen(&self, revision: u64) -> bool {
        self.keygen_revision == revision
    }
}

pub(super) struct Sm2State {
    pub(super) common: AlgoBuffers,
    pub(super) key_format: Sm2KeyFormat,
    pub(super) cipher_order: Sm2CipherOrder,
    pub(super) user_id_input: Entity<InputState>,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) cipher_order_select: Entity<SelectState<SearchableVec<&'static str>>>,
}

impl Sm2State {
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut impl AppContextCompat) -> Self {
        let s = i18n::strings(locale);
        let common = AlgoBuffers::new(window, locale, cx);
        let user_id_input = cx.new_entity(|cx| {
            InputState::new(window, cx)
                .placeholder(s.asymmetric.user_id_placeholder)
                .default_value(DEFAULT_SM2_USER_ID)
        });
        let key_fmt_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(SM2_KEY_FORMAT_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });
        let cipher_order_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(SM2_CIPHER_ORDER_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });

        Self {
            common,
            key_format: Sm2KeyFormat::Hex,
            cipher_order: Sm2CipherOrder::C1C3C2,
            user_id_input,
            key_fmt_select,
            cipher_order_select,
        }
    }
}

pub(super) struct RsaState {
    pub(super) common: AlgoBuffers,
    pub(super) key_bits: RsaKeyBits,
    pub(super) key_format: RsaKeyFormat,
    pub(super) padding: RsaPadding,
    pub(super) sign_scheme: RsaSignScheme,
    pub(super) bits_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) padding_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) sign_scheme_select: Entity<SelectState<SearchableVec<&'static str>>>,
}

impl RsaState {
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut impl AppContextCompat) -> Self {
        let common = AlgoBuffers::new(window, locale, cx);
        let bits_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(RSA_KEY_BITS_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });
        let key_fmt_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(RSA_KEY_FORMAT_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });
        let padding_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(RSA_PADDING_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });
        let sign_scheme_select = cx.new_entity(|cx| {
            SelectState::new(
                SearchableVec::new(RSA_SIGN_SCHEME_ITEMS.to_vec()),
                Some(IndexPath::default()),
                window,
                cx,
            )
        });

        Self {
            common,
            key_bits: RsaKeyBits::Bits2048,
            key_format: RsaKeyFormat::Pkcs8Pem,
            padding: RsaPadding::OaepSha256,
            sign_scheme: RsaSignScheme::PssSha256,
            bits_select,
            key_fmt_select,
            padding_select,
            sign_scheme_select,
        }
    }
}

pub(super) trait AppContextCompat {
    fn new_entity<T: 'static>(
        &mut self,
        build: impl FnOnce(&mut gpui_kit::Context<T>) -> T,
    ) -> Entity<T>;

    fn update_entity<T: 'static>(
        &mut self,
        entity: &Entity<T>,
        update: impl FnOnce(&mut T, &mut gpui_kit::Context<T>),
    );
}

impl<C: gpui_kit::AppContext> AppContextCompat for C {
    fn new_entity<T: 'static>(
        &mut self,
        build: impl FnOnce(&mut gpui_kit::Context<T>) -> T,
    ) -> Entity<T> {
        self.new(build)
    }

    fn update_entity<T: 'static>(
        &mut self,
        entity: &Entity<T>,
        update: impl FnOnce(&mut T, &mut gpui_kit::Context<T>),
    ) {
        entity.update(self, update);
    }
}

pub(super) fn parse_sm2_key_format(label: &str) -> Option<Sm2KeyFormat> {
    match label {
        "Hex" => Some(Sm2KeyFormat::Hex),
        "PEM" => Some(Sm2KeyFormat::Pem),
        _ => None,
    }
}

pub(super) fn parse_sm2_cipher_order(label: &str) -> Option<Sm2CipherOrder> {
    match label {
        "C1C3C2" => Some(Sm2CipherOrder::C1C3C2),
        "C1C2C3" => Some(Sm2CipherOrder::C1C2C3),
        _ => None,
    }
}

pub(super) fn parse_rsa_key_bits(label: &str) -> Option<RsaKeyBits> {
    match label {
        "2048" => Some(RsaKeyBits::Bits2048),
        "3072" => Some(RsaKeyBits::Bits3072),
        "4096" => Some(RsaKeyBits::Bits4096),
        _ => None,
    }
}

pub(super) fn parse_rsa_key_format(label: &str) -> Option<RsaKeyFormat> {
    match label {
        "PKCS#8 PEM" => Some(RsaKeyFormat::Pkcs8Pem),
        "PKCS#1 PEM" => Some(RsaKeyFormat::Pkcs1Pem),
        _ => None,
    }
}

pub(super) fn parse_rsa_padding(label: &str) -> Option<RsaPadding> {
    match label {
        "OAEP-SHA256" => Some(RsaPadding::OaepSha256),
        "PKCS1v15" => Some(RsaPadding::Pkcs1v15),
        _ => None,
    }
}

pub(super) fn parse_rsa_sign_scheme(label: &str) -> Option<RsaSignScheme> {
    match label {
        "PSS-SHA256" => Some(RsaSignScheme::PssSha256),
        "PKCS1v15-SHA256" => Some(RsaSignScheme::Pkcs1v15Sha256),
        _ => None,
    }
}

pub(super) fn parse_binary_format(label: &str) -> Option<BytesFormat> {
    match label {
        "Hex" => Some(BytesFormat::Hex),
        "Base64" => Some(BytesFormat::Base64),
        _ => None,
    }
}
