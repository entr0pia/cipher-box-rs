mod state;
mod view;

pub use state::{
    AppPreferences, ThemePreference, apply_theme, current_locale, current_preferences,
    current_strings, load_preferences, set_theme,
};
#[cfg(test)]
pub use state::{LocalePreference, current_locale_pref};
pub use view::SettingsView;
