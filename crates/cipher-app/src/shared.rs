pub mod io_pane;
pub mod key_field;

use cipher_core::BytesFormat;

use crate::i18n::{self, Locale};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TaskStatus {
    #[default]
    Idle,
    Running,
    Failed(String),
}

pub fn format_label_localized(format: BytesFormat, locale: Locale) -> &'static str {
    let common = &i18n::strings(locale).common;
    match format {
        BytesFormat::Utf8 => common.format_utf8,
        BytesFormat::Hex => common.format_hex,
        BytesFormat::HexUpper => common.hex_upper,
        BytesFormat::Base64 => common.format_base64,
        BytesFormat::Base64Url => common.format_base64url,
    }
}
