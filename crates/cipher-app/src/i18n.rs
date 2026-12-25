mod en;
mod zh_cn;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    ZhCn,
    En,
}

impl Locale {
    #[cfg(test)]
    pub const ALL: [Self; 2] = [Self::ZhCn, Self::En];

    pub const fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "zh-cn" | "zh_cn" | "zh-hans" | "zh" => Some(Self::ZhCn),
            "en" | "en-us" | "en-gb" | "en_us" | "en_gb" => Some(Self::En),
            _ => None,
        }
    }

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::En => "English",
        }
    }
}

pub const fn strings(locale: Locale) -> &'static Strings {
    match locale {
        Locale::ZhCn => &zh_cn::ZH_CN,
        Locale::En => &en::EN,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub nav: NavStrings,
    pub common: CommonStrings,
    pub encoding: EncodingStrings,
    pub hash: HashStrings,
    pub symmetric: SymmetricStrings,
    pub asymmetric: AsymmetricStrings,
    pub settings: SettingsStrings,
    pub errors: ErrorStrings,
}

#[derive(Debug, Clone, Copy)]
pub struct NavStrings {
    pub tools_group: &'static str,
    pub encoding: &'static str,
    pub hash: &'static str,
    pub symmetric: &'static str,
    pub asymmetric: &'static str,
    pub settings: &'static str,
    pub collapse_sidebar: &'static str,
    pub expand_sidebar: &'static str,
    pub switch_to_light: &'static str,
    pub switch_to_dark: &'static str,
    pub toggle_theme: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct CommonStrings {
    pub input: &'static str,
    pub output: &'static str,
    pub copy: &'static str,
    pub swap: &'static str,
    pub clear: &'static str,
    pub random: &'static str,
    pub key: &'static str,
    pub ready: &'static str,
    pub error: &'static str,
    pub computing: &'static str,
    pub generating: &'static str,
    pub hex_upper: &'static str,
    pub format_utf8: &'static str,
    pub format_hex: &'static str,
    pub format_base64: &'static str,
    pub format_base64url: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct EncodingStrings {
    pub status_prefix: &'static str,
    pub algo_aria: &'static str,
    pub encode: &'static str,
    pub decode: &'static str,
    pub default_input: &'static str,
    pub input_placeholder: &'static str,
    pub input_aria: &'static str,
    pub output_aria: &'static str,
    pub decode_failed: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct HashStrings {
    pub status_prefix: &'static str,
    pub hmac_label: &'static str,
    pub hmac_key_placeholder: &'static str,
    pub input_placeholder: &'static str,
    pub input_aria: &'static str,
    pub input_source: &'static str,
    pub digest: &'static str,
    pub digest_aria: &'static str,
    pub compute: &'static str,
    pub pick_file: &'static str,
    pub pick_file_prompt: &'static str,
    pub source_file: &'static str,
    pub source_text: &'static str,
    pub mode_file: &'static str,
    pub mode_text: &'static str,
    pub switch_to_text: &'static str,
    pub remove: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct SymmetricStrings {
    pub status_prefix: &'static str,
    pub encrypt: &'static str,
    pub decrypt: &'static str,
    pub aad_label: &'static str,
    pub aad_placeholder: &'static str,
    pub nonce_label: &'static str,
    pub iv_label: &'static str,
    pub aead_mode: &'static str,
    pub input_placeholder: &'static str,
    pub output_placeholder: &'static str,
    pub input_aria: &'static str,
    pub output_aria: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct AsymmetricStrings {
    pub status_prefix: &'static str,
    pub group_classic: &'static str,
    pub group_pqc: &'static str,
    pub param_label: &'static str,
    pub tab_keys: &'static str,
    pub tab_crypto: &'static str,
    pub tab_sign: &'static str,
    pub tab_kem: &'static str,
    pub format_label: &'static str,
    pub bits_label: &'static str,
    pub user_id_label: &'static str,
    pub user_id_placeholder: &'static str,
    pub context_label: &'static str,
    pub context_placeholder: &'static str,
    pub generate_keypair: &'static str,
    pub public_key: &'static str,
    pub private_key: &'static str,
    pub public_key_placeholder: &'static str,
    pub private_key_placeholder: &'static str,
    pub encrypt: &'static str,
    pub decrypt: &'static str,
    pub sign: &'static str,
    pub verify: &'static str,
    pub encapsulate: &'static str,
    pub decapsulate: &'static str,
    pub crypto_input_placeholder: &'static str,
    pub sign_message: &'static str,
    pub sign_message_placeholder: &'static str,
    pub signature: &'static str,
    pub signature_placeholder: &'static str,
    pub ciphertext: &'static str,
    pub ciphertext_placeholder: &'static str,
    pub shared_secret: &'static str,
    pub shared_secret_placeholder: &'static str,
    pub verify_passed: &'static str,
    pub verify_failed: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct SettingsStrings {
    pub title: &'static str,
    pub appearance: &'static str,
    pub theme_system: &'static str,
    pub theme_light: &'static str,
    pub theme_dark: &'static str,
    pub language: &'static str,
    pub shortcuts: &'static str,
    pub shortcut_execute: &'static str,
    pub shortcut_swap: &'static str,
    pub shortcut_copy: &'static str,
    pub shortcut_clear: &'static str,
    pub about: &'static str,
    pub version_label: &'static str,
    pub repo_label: &'static str,
    pub app_name: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct ErrorStrings {
    pub invalid_encoding_symmetric: &'static str,
    pub invalid_padding: &'static str,
    pub auth_failed_symmetric: &'static str,
    pub invalid_encoding_asymmetric: &'static str,
    pub invalid_key_format: &'static str,
    pub auth_failed_asymmetric: &'static str,
    pub signature_invalid: &'static str,
    pub need_public_key: &'static str,
    pub need_private_key: &'static str,
    pub err_context_too_long: &'static str,
    pub err_ciphertext_length: &'static str,
}

pub fn status_encoding(locale: Locale, algo: &str) -> String {
    format!("{} · {algo}", strings(locale).encoding.status_prefix)
}

pub fn status_hash(locale: Locale, hmac_prefix: &str, algo: &str, source: &str) -> String {
    format!(
        "{} · {hmac_prefix}{algo} · {source}",
        strings(locale).hash.status_prefix
    )
}

pub fn status_symmetric(locale: Locale, algo: &str, mode: &str) -> String {
    format!(
        "{} · {algo} / {mode}",
        strings(locale).symmetric.status_prefix
    )
}

pub fn status_asymmetric(locale: Locale, algo: &str, tab: &str) -> String {
    format!(
        "{} · {algo} · {tab}",
        strings(locale).asymmetric.status_prefix
    )
}

pub fn key_placeholder(locale: Locale, key_len: usize) -> String {
    match locale {
        Locale::ZhCn => format!("{key_len} 字节密钥"),
        Locale::En => format!("{key_len}-byte key"),
    }
}

pub fn iv_placeholder(locale: Locale, iv_len: usize, iv_label: &str) -> String {
    match locale {
        Locale::ZhCn => format!("{iv_len} 字节 {iv_label}"),
        Locale::En => format!("{iv_len}-byte {iv_label}"),
    }
}

pub fn hash_hmac_unsupported(locale: Locale, algo: &str) -> String {
    match locale {
        Locale::ZhCn => format!("{algo} 不支持 HMAC"),
        Locale::En => format!("{algo} does not support HMAC"),
    }
}

pub fn hash_hmac_key_parse_failed(locale: Locale, format: &str) -> String {
    match locale {
        Locale::ZhCn => format!("HMAC 密钥{format}解析失败"),
        Locale::En => format!("Failed to parse HMAC key as {format}"),
    }
}

pub fn hash_input_parse_failed(locale: Locale, format: &str) -> String {
    match locale {
        Locale::ZhCn => format!("输入{format}解析失败"),
        Locale::En => format!("Failed to parse input as {format}"),
    }
}

pub fn file_read_failed(locale: Locale, detail: &str) -> String {
    match locale {
        Locale::ZhCn => format!("读取文件失败：{detail}"),
        Locale::En => format!("Failed to read file: {detail}"),
    }
}

pub fn sym_key_parse_failed(locale: Locale, format: &str) -> String {
    match locale {
        Locale::ZhCn => format!("密钥格式无效（无法按 {format} 解析）"),
        Locale::En => format!("Invalid key format (cannot parse as {format})"),
    }
}

pub fn sym_iv_parse_failed(locale: Locale, iv_label: &str, format: &str) -> String {
    match locale {
        Locale::ZhCn => format!("{iv_label} 格式无效（无法按 {format} 解析）"),
        Locale::En => format!("Invalid {iv_label} format (cannot parse as {format})"),
    }
}

pub fn sym_input_parse_failed(locale: Locale, format: &str) -> String {
    match locale {
        Locale::ZhCn => format!("输入格式无效（无法按 {format} 解析）"),
        Locale::En => format!("Invalid input format (cannot parse as {format})"),
    }
}

pub fn invalid_key_length(locale: Locale, algo: &str, expected: usize, actual: usize) -> String {
    match locale {
        Locale::ZhCn => format!("{algo} 需要 {expected} 字节密钥，当前为 {actual} 字节"),
        Locale::En => format!("{algo} requires a {expected}-byte key, got {actual}"),
    }
}

pub fn invalid_iv_length(
    locale: Locale,
    mode_label: &str,
    iv_label: &str,
    expected: usize,
    actual: usize,
) -> String {
    match locale {
        Locale::ZhCn => {
            format!("{mode_label} 模式需要 {expected} 字节 {iv_label}，当前为 {actual} 字节")
        }
        Locale::En => {
            format!("{mode_label} requires a {expected}-byte {iv_label}, got {actual}")
        }
    }
}

pub fn error_detail(locale: Locale, msg: &str) -> String {
    match locale {
        Locale::ZhCn => format!("算法错误：{msg}"),
        Locale::En => format!("Algorithm error: {msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_code_roundtrip_and_aliases() {
        for locale in Locale::ALL {
            assert_eq!(Locale::from_code(locale.code()), Some(locale));
        }
        assert_eq!(Locale::from_code("zh-cn"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("en-US"), Some(Locale::En));
        assert_eq!(Locale::from_code("fr"), None);
        assert_eq!(Locale::default(), Locale::ZhCn);
        assert_eq!(Locale::ZhCn.native_name(), "简体中文");
        assert_eq!(Locale::En.native_name(), "English");
    }

    #[test]
    fn formatted_messages_match_locale() {
        assert_eq!(status_encoding(Locale::ZhCn, "Base64"), "编码 · Base64");
        assert_eq!(status_encoding(Locale::En, "Base64"), "Encoding · Base64");
        assert_eq!(
            status_hash(Locale::ZhCn, "HMAC-", "SHA-256", "文件态"),
            "哈希 · HMAC-SHA-256 · 文件态"
        );
        assert_eq!(
            status_hash(Locale::En, "HMAC-", "SHA-256", "File"),
            "Hash · HMAC-SHA-256 · File"
        );
        assert_eq!(
            status_symmetric(Locale::En, "AES-256", "GCM"),
            "Symmetric · AES-256 / GCM"
        );
        assert_eq!(
            status_asymmetric(Locale::En, "SM2", "Keys"),
            "Asymmetric · SM2 · Keys"
        );
        assert_eq!(
            invalid_key_length(Locale::ZhCn, "AES-256", 32, 2),
            "AES-256 需要 32 字节密钥，当前为 2 字节"
        );
        assert_eq!(
            invalid_key_length(Locale::En, "AES-256", 32, 2),
            "AES-256 requires a 32-byte key, got 2"
        );
        assert_eq!(
            invalid_iv_length(Locale::ZhCn, "GCM", "Nonce", 12, 8),
            "GCM 模式需要 12 字节 Nonce，当前为 8 字节"
        );
        assert_eq!(
            invalid_iv_length(Locale::En, "GCM", "Nonce", 12, 8),
            "GCM requires a 12-byte Nonce, got 8"
        );
        assert_eq!(error_detail(Locale::ZhCn, "boom"), "算法错误：boom");
        assert_eq!(error_detail(Locale::En, "boom"), "Algorithm error: boom");
    }
}
