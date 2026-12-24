use gpui_kit::{
    App, AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Styled as _,
    Subscription, Window,
    component::{
        ActiveTheme as _, IndexPath, Sizable as _, StyledExt as _,
        button::{Button, ButtonGroup, ButtonVariants as _},
        group_box::{GroupBox, GroupBoxVariants as _},
        h_flex,
        link::Link,
        scroll::ScrollableElement as _,
        select::{SearchableVec, Select, SelectEvent, SelectState},
        v_flex,
    },
    div, img,
    prelude::FluentBuilder as _,
    px,
};

use crate::{app_assets::LOGO_ASSET_PATH, i18n::Locale};

use super::state::{
    AppPreferences, LocalePreference, ThemePreference, current_locale_pref, current_preferences,
    current_strings, set_locale_pref, set_theme,
};

const REPO_URL: &str = "https://github.com/entr0pia/cipher-box-rs";

fn locale_pref_index(pref: LocalePreference) -> usize {
    LocalePreference::ALL
        .iter()
        .position(|&item| item == pref)
        .unwrap_or(0)
}

fn locale_items(active_locale: Locale) -> Vec<&'static str> {
    LocalePreference::ALL
        .into_iter()
        .map(|pref| pref.label(active_locale))
        .collect()
}

pub struct SettingsView {
    locale_select: Entity<SelectState<SearchableVec<&'static str>>>,
    last_locale: Locale,
    _subscriptions: Vec<Subscription>,
}

impl SettingsView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let prefs = current_preferences(cx);
        let initial_row = locale_pref_index(prefs.locale_pref);
        let locale_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(locale_items(prefs.locale)),
                Some(IndexPath::default().row(initial_row)),
                window,
                cx,
            )
        });

        let select_sub = cx.subscribe_in(
            &locale_select,
            window,
            |_, state, event: &SelectEvent<SearchableVec<&'static str>>, window, cx| {
                if let SelectEvent::Confirm(_) = event
                    && let Some(row) = state.read(cx).selected_index(cx).map(|ix| ix.row)
                    && let Some(&pref) = LocalePreference::ALL.get(row)
                    && pref != current_locale_pref(cx)
                {
                    set_locale_pref(pref, Some(window), cx);
                }
            },
        );
        let prefs_sub = cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
            this.sync_locale(window, cx);
        });

        Self {
            locale_select,
            last_locale: prefs.locale,
            _subscriptions: vec![select_sub, prefs_sub],
        }
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prefs = current_preferences(cx);
        let saved_row = locale_pref_index(prefs.locale_pref);
        if prefs.locale != self.last_locale {
            self.last_locale = prefs.locale;
            self.locale_select.update(cx, |st, cx| {
                st.set_items(SearchableVec::new(locale_items(prefs.locale)), window, cx);
                st.set_selected_index(Some(IndexPath::default().row(saved_row)), window, cx);
            });
        } else if self
            .locale_select
            .read(cx)
            .selected_index(cx)
            .map(|ix| ix.row)
            != Some(saved_row)
        {
            self.locale_select.update(cx, |st, cx| {
                st.set_selected_index(Some(IndexPath::default().row(saved_row)), window, cx);
            });
        }
        cx.notify();
    }

    pub fn execute_primary(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}

    pub fn swap_io(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}

    pub fn copy_output(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}

    pub fn clear_all(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}

    pub fn status_text(&self, cx: &App) -> (String, String) {
        let s = current_strings(cx);
        (s.settings.title.to_string(), s.common.ready.to_string())
    }

    fn render_appearance_section(
        &self,
        prefs_locale: Locale,
        active_theme: ThemePreference,
        cx: &mut Context<Self>,
    ) -> GroupBox {
        let s = current_strings(cx);
        let group = ButtonGroup::new("settings-theme")
            .outline()
            .child(theme_button(
                "settings-theme-system",
                ThemePreference::System,
                prefs_locale,
                active_theme == ThemePreference::System,
                cx,
            ))
            .child(theme_button(
                "settings-theme-light",
                ThemePreference::Light,
                prefs_locale,
                active_theme == ThemePreference::Light,
                cx,
            ))
            .child(theme_button(
                "settings-theme-dark",
                ThemePreference::Dark,
                prefs_locale,
                active_theme == ThemePreference::Dark,
                cx,
            ));

        GroupBox::new()
            .outline()
            .title(s.settings.appearance)
            .child(h_flex().items_center().child(group))
    }

    fn render_language_section(&self, cx: &App) -> GroupBox {
        let s = current_strings(cx);
        let select = div().w(px(160.)).flex_shrink_0().child(
            Select::new(&self.locale_select)
                .id("settings-locale")
                .small()
                .accessibility_id("settings-locale")
                .accessibility_label(s.settings.language),
        );

        GroupBox::new()
            .outline()
            .title(s.settings.language)
            .child(h_flex().items_center().child(select))
    }

    fn render_shortcuts_section(&self, cx: &App) -> GroupBox {
        let s = current_strings(cx);
        let execute_key = if cfg!(target_os = "macos") {
            "Cmd+Enter"
        } else {
            "Ctrl+Enter"
        };
        let rows = [
            (s.settings.shortcut_execute, execute_key),
            (s.settings.shortcut_swap, "Ctrl+Shift+S"),
            (s.settings.shortcut_copy, "Ctrl+Shift+C"),
            (s.settings.shortcut_clear, "Ctrl+Shift+L"),
        ];

        let mut list = v_flex().w_full();
        for (idx, (label, shortcut)) in rows.into_iter().enumerate() {
            let is_last = idx + 1 == 4;
            let row = h_flex()
                .w_full()
                .py_2()
                .items_center()
                .justify_between()
                .gap_4()
                .when(!is_last, |this| {
                    this.border_b_1().border_color(cx.theme().border)
                })
                .child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().foreground)
                        .child(label),
                )
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().group_box)
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(shortcut),
                );
            list = list.child(row);
        }

        GroupBox::new()
            .outline()
            .title(s.settings.shortcuts)
            .child(list)
    }

    fn render_about_section(&self, cx: &App) -> GroupBox {
        let s = current_strings(cx);
        let content = v_flex()
            .w_full()
            .child(
                h_flex()
                    .w_full()
                    .py_2()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(img(LOGO_ASSET_PATH).size_10().flex_shrink_0())
                            .child(
                                v_flex()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(cx.theme().foreground)
                                            .child(s.settings.app_name),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("Rust · GPUI Kit"),
                                    ),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .py_2()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        div()
                            .text_sm()
                            .text_color(cx.theme().foreground)
                            .child(s.settings.version_label),
                    )
                    .child(
                        div()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(env!("CARGO_PKG_VERSION")),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .py_2()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .text_sm()
                            .text_color(cx.theme().foreground)
                            .child(s.settings.repo_label),
                    )
                    .child(
                        Link::new("settings-repo-link")
                            .href(REPO_URL)
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .child(REPO_URL),
                    ),
            );

        GroupBox::new()
            .outline()
            .title(s.settings.about)
            .child(content)
    }
}

fn theme_button(
    id: &'static str,
    pref: ThemePreference,
    locale: Locale,
    selected: bool,
    cx: &mut Context<SettingsView>,
) -> Button {
    let btn = Button::new(id)
        .label(pref.label(locale))
        .small()
        .on_click(cx.listener(move |_, _, window, cx| {
            set_theme(pref, Some(window), cx);
        }));
    if selected {
        btn.primary()
    } else {
        btn.outline()
    }
}

impl Render for SettingsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let prefs = current_preferences(cx);
        let s = current_strings(cx);

        let form = v_flex()
            .w_full()
            .max_w(px(640.))
            .p_6()
            .gap_5()
            .child(
                div()
                    .text_lg()
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .child(s.settings.title),
            )
            .child(self.render_appearance_section(prefs.locale, prefs.theme, cx))
            .child(self.render_language_section(cx))
            .child(self.render_shortcuts_section(cx))
            .child(self.render_about_section(cx));

        div()
            .size_full()
            .overflow_y_scrollbar()
            .bg(cx.theme().background)
            .child(form)
    }
}
