#[cfg(not(test))]
use std::path::PathBuf;

use gpui_kit::{
    App, Global, Window,
    component::{Theme, ThemeMode},
};

use crate::i18n::{self, Locale, Strings};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalePreference {
    #[default]
    System,
    ZhCn,
    En,
}

impl LocalePreference {
    pub const ALL: [Self; 3] = [Self::System, Self::ZhCn, Self::En];

    pub const fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::ZhCn => Locale::ZhCn.code(),
            Self::En => Locale::En.code(),
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        let normalized = code.trim().to_ascii_lowercase();
        if normalized == "system" {
            return Some(Self::System);
        }
        match Locale::from_code(&normalized) {
            Some(Locale::ZhCn) => Some(Self::ZhCn),
            Some(Locale::En) => Some(Self::En),
            None => None,
        }
    }

    pub const fn label(self, active_locale: Locale) -> &'static str {
        match self {
            Self::System => i18n::strings(active_locale).settings.theme_system,
            Self::ZhCn => Locale::ZhCn.native_name(),
            Self::En => Locale::En.native_name(),
        }
    }

    pub fn resolve(self) -> Locale {
        match self {
            Self::System => detect_system_locale(),
            Self::ZhCn => Locale::ZhCn,
            Self::En => Locale::En,
        }
    }
}

pub fn resolve_locale_tag(tag: &str) -> Option<Locale> {
    let normalized = tag.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
        Some(Locale::ZhCn)
    } else {
        Some(Locale::En)
    }
}

#[cfg(test)]
pub fn detect_system_locale() -> Locale {
    Locale::ZhCn
}

#[cfg(not(test))]
pub fn detect_system_locale() -> Locale {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key)
            && let Some(locale) = resolve_locale_tag(&val)
        {
            return locale;
        }
    }
    #[cfg(windows)]
    if let Some(locale) = detect_windows_locale() {
        return locale;
    }
    Locale::ZhCn
}

#[cfg(all(windows, not(test)))]
fn detect_windows_locale() -> Option<Locale> {
    const LOCALE_NAME_MAX_LENGTH: usize = 85;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
    }

    let mut buf = [0u16; LOCALE_NAME_MAX_LENGTH];
    let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 1 {
        return None;
    }
    let slice = &buf[..(len as usize - 1)];
    let tag = String::from_utf16_lossy(slice);
    resolve_locale_tag(&tag)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    #[cfg(test)]
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub const fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "system" => Some(Self::System),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }

    pub const fn label(self, locale: Locale) -> &'static str {
        let settings = &i18n::strings(locale).settings;
        match self {
            Self::System => settings.theme_system,
            Self::Light => settings.theme_light,
            Self::Dark => settings.theme_dark,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppPreferences {
    pub locale_pref: LocalePreference,
    pub locale: Locale,
    pub theme: ThemePreference,
}

impl Default for AppPreferences {
    fn default() -> Self {
        let locale_pref = LocalePreference::default();
        Self {
            locale_pref,
            locale: locale_pref.resolve(),
            theme: ThemePreference::default(),
        }
    }
}

impl Global for AppPreferences {}

pub fn current_preferences(cx: &App) -> AppPreferences {
    cx.try_global::<AppPreferences>()
        .copied()
        .unwrap_or_default()
}

pub fn current_locale_pref(cx: &App) -> LocalePreference {
    current_preferences(cx).locale_pref
}

pub fn current_locale(cx: &App) -> Locale {
    current_preferences(cx).locale
}

pub fn current_strings(cx: &App) -> &'static Strings {
    i18n::strings(current_locale(cx))
}

pub fn apply_theme(pref: ThemePreference, window: Option<&mut Window>, cx: &mut App) {
    match pref {
        ThemePreference::System => Theme::sync_system_appearance(window, cx),
        ThemePreference::Light => Theme::change(ThemeMode::Light, window, cx),
        ThemePreference::Dark => Theme::change(ThemeMode::Dark, window, cx),
    }
}

pub fn set_locale_pref(pref: LocalePreference, _window: Option<&mut Window>, cx: &mut App) {
    let mut prefs = current_preferences(cx);
    let resolved = pref.resolve();
    if prefs.locale_pref == pref && prefs.locale == resolved && cx.has_global::<AppPreferences>() {
        return;
    }
    prefs.locale_pref = pref;
    prefs.locale = resolved;
    cx.set_global(prefs);
    save_preferences(&prefs);
    cx.refresh_windows();
}

pub fn set_theme(theme: ThemePreference, window: Option<&mut Window>, cx: &mut App) {
    let mut prefs = current_preferences(cx);
    prefs.theme = theme;
    cx.set_global(prefs);
    save_preferences(&prefs);
    apply_theme(theme, window, cx);
    cx.refresh_windows();
}

pub fn parse_preferences(content: &str) -> AppPreferences {
    let mut prefs = AppPreferences::default();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "locale" => {
                if let Some(pref) = LocalePreference::from_code(value) {
                    prefs.locale_pref = pref;
                    prefs.locale = pref.resolve();
                }
            }
            "theme" => {
                if let Some(theme) = ThemePreference::from_code(value) {
                    prefs.theme = theme;
                }
            }
            _ => {}
        }
    }
    prefs
}

pub fn format_preferences(prefs: &AppPreferences) -> String {
    format!(
        "locale={}\ntheme={}\n",
        prefs.locale_pref.code(),
        prefs.theme.code()
    )
}

#[cfg(not(test))]
fn config_path() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA")
    } else {
        std::env::var_os("XDG_CONFIG_HOME").or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".config").into_os_string())
        })
    }?;
    Some(
        PathBuf::from(base)
            .join("cipher-box-rs")
            .join("settings.ini"),
    )
}

#[cfg(test)]
pub fn load_preferences() -> AppPreferences {
    AppPreferences::default()
}

#[cfg(not(test))]
pub fn load_preferences() -> AppPreferences {
    let Some(path) = config_path() else {
        return AppPreferences::default();
    };
    std::fs::read_to_string(path)
        .map(|content| parse_preferences(&content))
        .unwrap_or_default()
}

#[cfg(test)]
fn save_preferences(_prefs: &AppPreferences) {}

#[cfg(not(test))]
fn save_preferences(prefs: &AppPreferences) {
    let Some(path) = config_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format_preferences(prefs));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_preference_default_and_resolve_tag() {
        assert_eq!(LocalePreference::default(), LocalePreference::System);
        assert_eq!(
            AppPreferences::default().locale_pref,
            LocalePreference::System
        );
        assert_eq!(AppPreferences::default().locale, Locale::ZhCn);

        for pref in LocalePreference::ALL {
            assert_eq!(LocalePreference::from_code(pref.code()), Some(pref));
        }
        assert_eq!(
            LocalePreference::from_code("SYSTEM"),
            Some(LocalePreference::System)
        );
        assert_eq!(
            LocalePreference::from_code("en-US"),
            Some(LocalePreference::En)
        );
        assert_eq!(
            LocalePreference::from_code("zh_CN"),
            Some(LocalePreference::ZhCn)
        );
        assert_eq!(LocalePreference::from_code("invalid"), None);

        assert_eq!(resolve_locale_tag("zh-CN"), Some(Locale::ZhCn));
        assert_eq!(resolve_locale_tag("zh_CN.UTF-8"), Some(Locale::ZhCn));
        assert_eq!(resolve_locale_tag("zh-Hans"), Some(Locale::ZhCn));
        assert_eq!(resolve_locale_tag("ZH"), Some(Locale::ZhCn));
        assert_eq!(resolve_locale_tag("en-US"), Some(Locale::En));
        assert_eq!(resolve_locale_tag("ja-JP"), Some(Locale::En));
        assert_eq!(resolve_locale_tag("  "), None);
        assert_eq!(resolve_locale_tag(""), None);
    }

    #[test]
    fn parse_and_format_preferences_roundtrip() {
        for pref in LocalePreference::ALL {
            let prefs = AppPreferences {
                locale_pref: pref,
                locale: pref.resolve(),
                theme: ThemePreference::Dark,
            };
            let encoded = format_preferences(&prefs);
            assert_eq!(encoded, format!("locale={}\ntheme=dark\n", pref.code()));
            assert_eq!(parse_preferences(&encoded), prefs);
        }

        let default_prefs = AppPreferences::default();
        assert_eq!(
            format_preferences(&default_prefs),
            "locale=system\ntheme=system\n"
        );
        assert_eq!(
            parse_preferences(&format_preferences(&default_prefs)),
            default_prefs
        );
    }

    #[test]
    fn parse_preferences_handles_invalid_and_whitespace() {
        let raw = "\n# comment\n locale = en-US \n theme = INVALID \nunknown=1\nbroken_line\n";
        let parsed = parse_preferences(raw);
        assert_eq!(parsed.locale_pref, LocalePreference::En);
        assert_eq!(parsed.locale, Locale::En);
        assert_eq!(parsed.theme, ThemePreference::System);

        let fallback = parse_preferences("locale=unknown\ntheme=dark\n");
        assert_eq!(fallback.locale_pref, LocalePreference::System);
        assert_eq!(fallback.locale, detect_system_locale());
        assert_eq!(fallback.theme, ThemePreference::Dark);
    }

    #[test]
    fn theme_preference_code_and_label() {
        for pref in ThemePreference::ALL {
            assert_eq!(ThemePreference::from_code(pref.code()), Some(pref));
        }
        assert_eq!(
            ThemePreference::from_code("DARK"),
            Some(ThemePreference::Dark)
        );
        assert_eq!(ThemePreference::from_code("sepia"), None);
        assert_eq!(ThemePreference::System.label(Locale::ZhCn), "跟随系统");
        assert_eq!(ThemePreference::System.label(Locale::En), "Follow system");
        assert_eq!(ThemePreference::Light.label(Locale::En), "Light");
        assert_eq!(ThemePreference::Dark.label(Locale::ZhCn), "深色");
    }
}
