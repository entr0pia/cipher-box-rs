use cipher_core::{
    BytesFormat, CipherError,
    asymmetric::{
        DEFAULT_SM2_USER_ID, MlDsaParam, MlKemParam, RsaKeyBits, RsaKeyFormat, RsaPadding,
        RsaSignScheme, SlhDsaParam, Sm2CipherOrder, Sm2KeyFormat, StandardKeyFormat,
    },
    decode_bytes, encode_bytes,
};
use gpui_kit::{
    App, AppContext as _, Entity, SharedString, Window,
    component::{
        IndexPath,
        input::{InputState, TextareaState},
        select::{SearchableVec, SelectGroup, SelectItem, SelectState},
    },
};

use crate::{
    i18n::{self, Locale},
    shared::TaskStatus,
};

pub(super) const STANDARD_KEY_FORMAT_ITEMS: [&str; 3] = ["PEM", "Base64", "Hex"];
pub(super) const ENCODING_FORMAT_ITEMS: [&str; 2] = ["Hex", "Base64"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricAlgo {
    #[default]
    Sm2,
    Rsa,
    Ed25519,
    MlKem,
    MlDsa,
    SlhDsa,
}

impl AsymmetricAlgo {
    pub(super) const ALL: [Self; 6] = [
        Self::Sm2,
        Self::Rsa,
        Self::Ed25519,
        Self::MlKem,
        Self::MlDsa,
        Self::SlhDsa,
    ];

    pub(super) const fn display_name(self) -> &'static str {
        match self {
            Self::Sm2 => "SM2",
            Self::Rsa => "RSA",
            Self::Ed25519 => "Ed25519",
            Self::MlKem => "ML-KEM",
            Self::MlDsa => "ML-DSA",
            Self::SlhDsa => "SLH-DSA",
        }
    }

    pub(super) const fn tabs(self) -> &'static [AsymmetricTab] {
        match self {
            Self::Sm2 | Self::Rsa => &[
                AsymmetricTab::Keys,
                AsymmetricTab::Crypto,
                AsymmetricTab::Sign,
            ],
            Self::Ed25519 | Self::MlDsa | Self::SlhDsa => {
                &[AsymmetricTab::Keys, AsymmetricTab::Sign]
            }
            Self::MlKem => &[AsymmetricTab::Keys, AsymmetricTab::Kem],
        }
    }

    pub(super) const fn is_pqc(self) -> bool {
        matches!(self, Self::MlKem | Self::MlDsa | Self::SlhDsa)
    }

    pub(super) const fn has_params(self) -> bool {
        self.is_pqc()
    }

    pub(super) const fn default_sig_format(self) -> BytesFormat {
        if self.is_pqc() {
            BytesFormat::Base64
        } else {
            BytesFormat::Hex
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AlgoSelectItem {
    pub(super) algo: AsymmetricAlgo,
}

impl SelectItem for AlgoSelectItem {
    type Value = AsymmetricAlgo;
    fn title(&self) -> SharedString {
        self.algo.display_name().into()
    }
    fn value(&self) -> &Self::Value {
        &self.algo
    }
}

pub(super) fn build_algo_select_items(
    locale: Locale,
) -> SearchableVec<SelectGroup<AlgoSelectItem>> {
    let s = i18n::strings(locale);
    let classic = [
        AsymmetricAlgo::Sm2,
        AsymmetricAlgo::Rsa,
        AsymmetricAlgo::Ed25519,
    ]
    .map(|algo| AlgoSelectItem { algo });
    let pqc = [
        AsymmetricAlgo::MlKem,
        AsymmetricAlgo::MlDsa,
        AsymmetricAlgo::SlhDsa,
    ]
    .map(|algo| AlgoSelectItem { algo });
    SearchableVec::new(vec![
        SelectGroup::new(s.asymmetric.group_classic).items(classic),
        SelectGroup::new(s.asymmetric.group_pqc).items(pqc),
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParamSelectItem<T: Copy + PartialEq + 'static> {
    pub(super) value: T,
    pub(super) label: &'static str,
}

impl<T: Copy + PartialEq + 'static> SelectItem for ParamSelectItem<T> {
    type Value = T;
    fn title(&self) -> SharedString {
        self.label.into()
    }
    fn value(&self) -> &Self::Value {
        &self.value
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricTab {
    #[default]
    Keys,
    Crypto,
    Sign,
    Kem,
}

impl AsymmetricTab {
    pub(super) fn index_in(self, algo: AsymmetricAlgo) -> usize {
        algo.tabs().iter().position(|&t| t == self).unwrap_or(0)
    }

    pub(super) fn from_index_in(algo: AsymmetricAlgo, index: usize) -> Self {
        algo.tabs().get(index).copied().unwrap_or(Self::Keys)
    }

    pub(super) fn display_name(self, locale: Locale) -> &'static str {
        let s = i18n::strings(locale);
        match self {
            Self::Keys => s.asymmetric.tab_keys,
            Self::Crypto => s.asymmetric.tab_crypto,
            Self::Sign => s.asymmetric.tab_sign,
            Self::Kem => s.asymmetric.tab_kem,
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
    ContextTooLong,
    InvalidCiphertextLength,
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
            CipherError::ContextTooLong { .. } => Self::ContextTooLong,
            CipherError::InvalidCiphertextLength { .. } => Self::InvalidCiphertextLength,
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
            Self::ContextTooLong => s.errors.err_context_too_long.to_string(),
            Self::InvalidCiphertextLength => s.errors.err_ciphertext_length.to_string(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricSignOp {
    #[default]
    Sign,
    Verify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AsymmetricKemOp {
    #[default]
    Encapsulate,
    Decapsulate,
}

macro_rules! impl_binary_op {
    ($($ty:ty => ($a:ident, $b:ident)),+ $(,)?) => {$(
        impl $ty {
            pub(super) fn index(self) -> usize { usize::from(matches!(self, Self::$b)) }
            pub(super) fn from_index(ix: usize) -> Self { if ix == 1 { Self::$b } else { Self::$a } }
        }
    )+};
}

impl_binary_op!(
    AsymmetricCryptoOp => (Encrypt, Decrypt),
    AsymmetricSignOp => (Sign, Verify),
    AsymmetricKemOp => (Encapsulate, Decapsulate),
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifyResult {
    Passed,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ByteDisplayMode {
    Utf8,
    Encoded(BytesFormat),
    Key(Option<BytesFormat>),
}

/// Zero-allocation byte-length estimator for pane headers (safe for large SLH-DSA signatures).
pub(super) fn estimate_display_bytes(text: &str, mode: ByteDisplayMode) -> usize {
    match mode {
        ByteDisplayMode::Utf8 => text.len(),
        ByteDisplayMode::Encoded(fmt) => estimate_encoded_bytes(text, fmt),
        ByteDisplayMode::Key(hint) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return 0;
            }
            if trimmed.contains("-----BEGIN") {
                let body = trimmed
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("-----"))
                    .flat_map(str::bytes);
                return estimate_base64_iter(body);
            }
            if let Some(fmt) = hint {
                return estimate_encoded_bytes(trimmed, fmt);
            }
            let (mut n, mut hex) = (0usize, true);
            for b in trimmed.bytes().filter(|b| !b.is_ascii_whitespace()) {
                n += 1;
                hex &= b.is_ascii_hexdigit();
            }
            if hex && n.is_multiple_of(2) {
                n / 2
            } else {
                estimate_base64_iter(trimmed.bytes())
            }
        }
    }
}

fn estimate_encoded_bytes(text: &str, fmt: BytesFormat) -> usize {
    match fmt {
        BytesFormat::Hex | BytesFormat::HexUpper => {
            text.bytes().filter(|b| !b.is_ascii_whitespace()).count() / 2
        }
        BytesFormat::Base64 | BytesFormat::Base64Url => estimate_base64_iter(text.bytes()),
        BytesFormat::Utf8 => text.len(),
    }
}

fn estimate_base64_iter(bytes: impl Iterator<Item = u8>) -> usize {
    let (mut len, mut pad) = (0usize, 0usize);
    for b in bytes.filter(|b| !b.is_ascii_whitespace()) {
        len += 1;
        pad = if b == b'=' { (pad + 1).min(2) } else { 0 };
    }
    ((len * 3) / 4).saturating_sub(pad)
}

pub(super) fn reencode_in_place(text: &str, from: BytesFormat, to: BytesFormat) -> Option<String> {
    if from == to || text.trim().is_empty() {
        return None;
    }
    Some(encode_bytes(&decode_bytes(text, from).ok()?, to))
}

fn format_index(fmt: BytesFormat) -> IndexPath {
    IndexPath::default().row(usize::from(matches!(fmt, BytesFormat::Base64)))
}

pub(super) struct AlgoBuffers {
    pub(super) active_tab: AsymmetricTab,
    pub(super) pub_key: Entity<TextareaState>,
    pub(super) priv_key: Entity<TextareaState>,
    pub(super) crypto_in: Entity<TextareaState>,
    pub(super) crypto_out: Entity<TextareaState>,
    pub(super) sign_msg: Entity<TextareaState>,
    pub(super) sig_out: Entity<TextareaState>,
    pub(super) kem_ct: Entity<TextareaState>,
    pub(super) kem_ss: Entity<TextareaState>,
    pub(super) cipher_format: BytesFormat,
    pub(super) sig_format: BytesFormat,
    pub(super) kem_format: BytesFormat,
    pub(super) cipher_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) sig_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) kem_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) crypto_op: AsymmetricCryptoOp,
    pub(super) sign_op: AsymmetricSignOp,
    pub(super) kem_op: AsymmetricKemOp,
    pub(super) verify_result: Option<VerifyResult>,
    pub(super) error: Option<AsymmetricError>,
    pub(super) keygen_status: TaskStatus,
    pub(super) keygen_revision: u64,
    pub(super) op_status: TaskStatus,
    pub(super) op_revision: u64,
}

impl AlgoBuffers {
    pub(super) fn new(
        algo: AsymmetricAlgo,
        window: &mut Window,
        loc: Locale,
        cx: &mut App,
    ) -> Self {
        let a = i18n::strings(loc).asymmetric;
        let sig_fmt = algo.default_sig_format();
        let kem_fmt = BytesFormat::Base64;
        let enc = &ENCODING_FORMAT_ITEMS;
        Self {
            active_tab: AsymmetricTab::Keys,
            pub_key: new_textarea(window, a.public_key_placeholder, cx),
            priv_key: new_textarea(window, a.private_key_placeholder, cx),
            crypto_in: new_textarea(window, a.crypto_input_placeholder, cx),
            crypto_out: new_textarea(window, "", cx),
            sign_msg: new_textarea(window, a.sign_message_placeholder, cx),
            sig_out: new_textarea(window, a.signature_placeholder, cx),
            kem_ct: new_textarea(window, a.ciphertext_placeholder, cx),
            kem_ss: new_textarea(window, a.shared_secret_placeholder, cx),
            cipher_format: BytesFormat::Hex,
            sig_format: sig_fmt,
            kem_format: kem_fmt,
            cipher_fmt_select: new_str_select(enc, IndexPath::default(), window, cx),
            sig_fmt_select: new_str_select(enc, format_index(sig_fmt), window, cx),
            kem_fmt_select: new_str_select(enc, format_index(kem_fmt), window, cx),
            crypto_op: AsymmetricCryptoOp::Encrypt,
            sign_op: AsymmetricSignOp::Sign,
            kem_op: AsymmetricKemOp::Encapsulate,
            verify_result: None,
            error: None,
            keygen_status: TaskStatus::Idle,
            keygen_revision: 0,
            op_status: TaskStatus::Idle,
            op_revision: 0,
        }
    }

    pub(super) fn sync_locale(&self, locale: Locale, window: &mut Window, cx: &mut App) {
        let a = i18n::strings(locale).asymmetric;
        for (entity, ph) in [
            (&self.pub_key, a.public_key_placeholder),
            (&self.priv_key, a.private_key_placeholder),
            (&self.crypto_in, a.crypto_input_placeholder),
            (&self.sign_msg, a.sign_message_placeholder),
            (&self.sig_out, a.signature_placeholder),
            (&self.kem_ct, a.ciphertext_placeholder),
            (&self.kem_ss, a.shared_secret_placeholder),
        ] {
            entity.update(cx, |s, cx| s.set_placeholder(ph, window, cx));
        }
    }

    pub(super) fn begin_keygen(&mut self) -> u64 {
        self.keygen_revision = self.keygen_revision.wrapping_add(1);
        self.keygen_status = TaskStatus::Running;
        self.error = None;
        self.keygen_revision
    }

    pub(super) fn begin_op(&mut self) -> u64 {
        self.op_revision = self.op_revision.wrapping_add(1);
        self.op_status = TaskStatus::Running;
        self.error = None;
        self.op_revision
    }

    pub(super) fn invalidate_op(&mut self) {
        self.op_revision = self.op_revision.wrapping_add(1);
        self.op_status = TaskStatus::Idle;
    }

    pub(super) fn fail_op(&mut self, err: &CipherError, locale: Locale) {
        let err = AsymmetricError::from_cipher_error(err);
        self.op_status = TaskStatus::Failed(err.message(locale));
        self.error = Some(err);
    }

    pub(super) fn fail_keygen(&mut self, err: &CipherError, locale: Locale) {
        let err = AsymmetricError::from_cipher_error(err);
        self.keygen_status = TaskStatus::Failed(err.message(locale));
        self.error = Some(err);
    }

    pub(super) fn has_failed_status(&self) -> bool {
        matches!(
            (&self.keygen_status, &self.op_status),
            (TaskStatus::Failed(_), _) | (_, TaskStatus::Failed(_))
        )
    }

    pub(super) fn clear_error(&mut self) {
        self.error = None;
        self.clear_failed_statuses();
    }

    pub(super) fn clear_failed_statuses(&mut self) {
        if matches!(self.keygen_status, TaskStatus::Failed(_)) {
            self.keygen_status = TaskStatus::Idle;
        }
        if matches!(self.op_status, TaskStatus::Failed(_)) {
            self.op_status = TaskStatus::Idle;
        }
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
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut App) -> Self {
        let ph = i18n::strings(locale).asymmetric.user_id_placeholder;
        Self {
            common: AlgoBuffers::new(AsymmetricAlgo::Sm2, window, locale, cx),
            key_format: Sm2KeyFormat::Hex,
            cipher_order: Sm2CipherOrder::C1C3C2,
            user_id_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(ph)
                    .default_value(DEFAULT_SM2_USER_ID)
            }),
            key_fmt_select: new_str_select(&["Hex", "PEM"], IndexPath::default(), window, cx),
            cipher_order_select: new_str_select(
                &["C1C3C2", "C1C2C3"],
                IndexPath::default(),
                window,
                cx,
            ),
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
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut App) -> Self {
        let ix = IndexPath::default();
        Self {
            common: AlgoBuffers::new(AsymmetricAlgo::Rsa, window, locale, cx),
            key_bits: RsaKeyBits::Bits2048,
            key_format: RsaKeyFormat::Pkcs8Pem,
            padding: RsaPadding::OaepSha256,
            sign_scheme: RsaSignScheme::PssSha256,
            bits_select: new_str_select(&["2048", "3072", "4096"], ix, window, cx),
            key_fmt_select: new_str_select(&["PKCS#8 PEM", "PKCS#1 PEM"], ix, window, cx),
            padding_select: new_str_select(&["OAEP-SHA256", "PKCS1v15"], ix, window, cx),
            sign_scheme_select: new_str_select(&["PSS-SHA256", "PKCS1v15-SHA256"], ix, window, cx),
        }
    }
}

pub(super) struct Ed25519State {
    pub(super) common: AlgoBuffers,
    pub(super) key_format: StandardKeyFormat,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
}

impl Ed25519State {
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut App) -> Self {
        Self {
            common: AlgoBuffers::new(AsymmetricAlgo::Ed25519, window, locale, cx),
            key_format: StandardKeyFormat::Pem,
            key_fmt_select: new_str_select(
                &STANDARD_KEY_FORMAT_ITEMS,
                IndexPath::default(),
                window,
                cx,
            ),
        }
    }
}

pub(super) struct MlKemState {
    pub(super) common: AlgoBuffers,
    pub(super) param: MlKemParam,
    pub(super) key_format: StandardKeyFormat,
    pub(super) param_select: Entity<SelectState<SearchableVec<ParamSelectItem<MlKemParam>>>>,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
}

impl MlKemState {
    pub(super) fn new(window: &mut Window, locale: Locale, cx: &mut App) -> Self {
        let param = MlKemParam::default();
        Self {
            common: AlgoBuffers::new(AsymmetricAlgo::MlKem, window, locale, cx),
            param,
            key_format: StandardKeyFormat::Pem,
            param_select: new_param_select(
                MlKemParam::ALL,
                param,
                MlKemParam::display_name,
                window,
                cx,
            ),
            key_fmt_select: new_str_select(
                &STANDARD_KEY_FORMAT_ITEMS,
                IndexPath::default(),
                window,
                cx,
            ),
        }
    }
}

pub(super) struct PqcSignState<P: Copy + PartialEq + 'static> {
    pub(super) common: AlgoBuffers,
    pub(super) param: P,
    pub(super) key_format: StandardKeyFormat,
    pub(super) context_input: Entity<InputState>,
    pub(super) param_select: Entity<SelectState<SearchableVec<ParamSelectItem<P>>>>,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
}

pub(super) type MlDsaState = PqcSignState<MlDsaParam>;
pub(super) type SlhDsaState = PqcSignState<SlhDsaParam>;

impl<P: Copy + PartialEq + 'static> PqcSignState<P> {
    pub(super) fn new(
        algo: AsymmetricAlgo,
        all: &[P],
        param: P,
        label_fn: fn(P) -> &'static str,
        window: &mut Window,
        locale: Locale,
        cx: &mut App,
    ) -> Self {
        let ph = i18n::strings(locale).asymmetric.context_placeholder;
        Self {
            common: AlgoBuffers::new(algo, window, locale, cx),
            param,
            key_format: StandardKeyFormat::Pem,
            context_input: cx.new(|cx| InputState::new(window, cx).placeholder(ph)),
            param_select: new_param_select(all, param, label_fn, window, cx),
            key_fmt_select: new_str_select(
                &STANDARD_KEY_FORMAT_ITEMS,
                IndexPath::default(),
                window,
                cx,
            ),
        }
    }
}

pub(super) fn slh_dsa_short_label(param: SlhDsaParam) -> &'static str {
    let name = param.display_name();
    name.strip_prefix("SLH-DSA-").unwrap_or(name)
}

fn new_textarea(window: &mut Window, ph: &'static str, cx: &mut App) -> Entity<TextareaState> {
    cx.new(|cx| TextareaState::new(window, cx).rows(10).placeholder(ph))
}

fn new_str_select(
    items: &[&'static str],
    selected: IndexPath,
    window: &mut Window,
    cx: &mut App,
) -> Entity<SelectState<SearchableVec<&'static str>>> {
    cx.new(|cx| {
        SelectState::new(
            SearchableVec::new(items.to_vec()),
            Some(selected),
            window,
            cx,
        )
    })
}

fn new_param_select<T: Copy + PartialEq + 'static>(
    all: &[T],
    default: T,
    label_fn: fn(T) -> &'static str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<SelectState<SearchableVec<ParamSelectItem<T>>>> {
    let items = all
        .iter()
        .copied()
        .map(|v| ParamSelectItem {
            value: v,
            label: label_fn(v),
        })
        .collect::<Vec<_>>();
    let row = all.iter().position(|&v| v == default).unwrap_or(0);
    cx.new(|cx| {
        SelectState::new(
            SearchableVec::new(items),
            Some(IndexPath::default().row(row)),
            window,
            cx,
        )
    })
}

pub(super) fn parse_by_display<T: Copy>(
    all: &[T],
    label: &str,
    name: fn(T) -> &'static str,
) -> Option<T> {
    all.iter().copied().find(|&item| name(item) == label)
}

pub(super) fn parse_binary_format(label: &str) -> Option<BytesFormat> {
    match label {
        "Hex" => Some(BytesFormat::Hex),
        "Base64" => Some(BytesFormat::Base64),
        _ => None,
    }
}
