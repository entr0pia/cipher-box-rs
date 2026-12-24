use gpui_kit::{
    App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement, MouseButton,
    ParentElement as _, Render, Styled as _, Subscription, Window,
    assets::IconName,
    component::{
        ActiveTheme as _, Icon, StyledExt as _, Theme, TitleBar,
        button::{Button, ButtonVariants as _},
        h_flex,
        sidebar::{
            Sidebar, SidebarCollapsible, SidebarGroup, SidebarHeader, SidebarItem as _,
            SidebarMenu, SidebarMenuItem, SidebarToggleButton,
        },
        status_bar::StatusBar,
        v_flex,
    },
    div, px,
};

use crate::{
    actions::{APP_KEY_CONTEXT, ClearAll, CopyOutput, Execute, SwapIo},
    asymmetric::AsymmetricView,
    encoding::EncodingView,
    hash::HashView,
    i18n::Strings,
    settings::{
        AppPreferences, SettingsView, ThemePreference, current_preferences, current_strings,
        set_theme,
    },
    symmetric::SymmetricView,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavItem {
    #[default]
    Encoding,
    Hash,
    Symmetric,
    Asymmetric,
    Settings,
}

impl NavItem {
    const TOOLS: [Self; 4] = [
        Self::Encoding,
        Self::Hash,
        Self::Symmetric,
        Self::Asymmetric,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::Encoding => "nav-encoding",
            Self::Hash => "nav-hash",
            Self::Symmetric => "nav-symmetric",
            Self::Asymmetric => "nav-asymmetric",
            Self::Settings => "nav-settings",
        }
    }

    fn label(self, s: &Strings) -> &'static str {
        match self {
            Self::Encoding => s.nav.encoding,
            Self::Hash => s.nav.hash,
            Self::Symmetric => s.nav.symmetric,
            Self::Asymmetric => s.nav.asymmetric,
            Self::Settings => s.nav.settings,
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::Encoding => IconName::Code,
            Self::Hash => IconName::Hash,
            Self::Symmetric => IconName::KeyRound,
            Self::Asymmetric => IconName::ShieldCheck,
            Self::Settings => IconName::Settings,
        }
    }
}

pub struct AppShell {
    active_nav: NavItem,
    sidebar_collapsed: bool,
    encoding: Entity<EncodingView>,
    hash: Entity<HashView>,
    symmetric: Entity<SymmetricView>,
    asymmetric: Entity<AsymmetricView>,
    settings: Entity<SettingsView>,
    _subscriptions: Vec<Subscription>,
}

impl AppShell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let encoding = cx.new(|cx| EncodingView::new(window, cx));
        let hash = cx.new(|cx| HashView::new(window, cx));
        let symmetric = cx.new(|cx| SymmetricView::new(window, cx));
        let asymmetric = cx.new(|cx| AsymmetricView::new(window, cx));
        let settings = cx.new(|cx| SettingsView::new(window, cx));

        let appearance_sub = cx.observe_window_appearance(window, |_, window, cx| {
            if current_preferences(cx).theme == ThemePreference::System {
                Theme::sync_system_appearance(Some(window), cx);
                cx.notify();
            }
        });
        let prefs_sub = cx.observe_global::<AppPreferences>(|_, cx| {
            cx.notify();
        });

        Self {
            active_nav: NavItem::Encoding,
            sidebar_collapsed: false,
            encoding,
            hash,
            symmetric,
            asymmetric,
            settings,
            _subscriptions: vec![appearance_sub, prefs_sub],
        }
    }

    #[cfg(test)]
    pub fn active_nav(&self) -> NavItem {
        self.active_nav
    }

    pub fn set_nav(&mut self, nav: NavItem, cx: &mut Context<Self>) {
        if self.active_nav != nav {
            self.active_nav = nav;
            cx.notify();
        }
    }

    fn on_execute(&mut self, _: &Execute, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_nav {
            NavItem::Encoding => {
                self.encoding
                    .update(cx, |view, cx| view.execute_primary(window, cx));
            }
            NavItem::Hash => {
                self.hash
                    .update(cx, |view, cx| view.execute_primary(window, cx));
            }
            NavItem::Symmetric => {
                self.symmetric
                    .update(cx, |view, cx| view.execute_primary(window, cx));
            }
            NavItem::Asymmetric => {
                self.asymmetric
                    .update(cx, |view, cx| view.execute_primary(window, cx));
            }
            NavItem::Settings => {
                self.settings
                    .update(cx, |view, cx| view.execute_primary(window, cx));
            }
        }
    }

    fn on_swap_io(&mut self, _: &SwapIo, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_nav {
            NavItem::Encoding => {
                self.encoding
                    .update(cx, |view, cx| view.swap_io(window, cx));
            }
            NavItem::Hash => {
                self.hash.update(cx, |view, cx| view.swap_io(window, cx));
            }
            NavItem::Symmetric => {
                self.symmetric
                    .update(cx, |view, cx| view.swap_io(window, cx));
            }
            NavItem::Asymmetric => {
                self.asymmetric
                    .update(cx, |view, cx| view.swap_io(window, cx));
            }
            NavItem::Settings => {
                self.settings
                    .update(cx, |view, cx| view.swap_io(window, cx));
            }
        }
    }

    fn on_copy_output(&mut self, _: &CopyOutput, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_nav {
            NavItem::Encoding => {
                self.encoding
                    .update(cx, |view, cx| view.copy_output(window, cx));
            }
            NavItem::Hash => {
                self.hash
                    .update(cx, |view, cx| view.copy_output(window, cx));
            }
            NavItem::Symmetric => {
                self.symmetric
                    .update(cx, |view, cx| view.copy_output(window, cx));
            }
            NavItem::Asymmetric => {
                self.asymmetric
                    .update(cx, |view, cx| view.copy_output(window, cx));
            }
            NavItem::Settings => {
                self.settings
                    .update(cx, |view, cx| view.copy_output(window, cx));
            }
        }
    }

    fn on_clear_all(&mut self, _: &ClearAll, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_nav {
            NavItem::Encoding => {
                self.encoding
                    .update(cx, |view, cx| view.clear_all(window, cx));
            }
            NavItem::Hash => {
                self.hash.update(cx, |view, cx| view.clear_all(window, cx));
            }
            NavItem::Symmetric => {
                self.symmetric
                    .update(cx, |view, cx| view.clear_all(window, cx));
            }
            NavItem::Asymmetric => {
                self.asymmetric
                    .update(cx, |view, cx| view.clear_all(window, cx));
            }
            NavItem::Settings => {
                self.settings
                    .update(cx, |view, cx| view.clear_all(window, cx));
            }
        }
    }

    fn active_status(&self, cx: &App) -> (String, String) {
        match self.active_nav {
            NavItem::Encoding => self.encoding.read(cx).status_text(cx),
            NavItem::Hash => self.hash.read(cx).status_text(cx),
            NavItem::Symmetric => self.symmetric.read(cx).status_text(cx),
            NavItem::Asymmetric => self.asymmetric.read(cx).status_text(cx),
            NavItem::Settings => self.settings.read(cx).status_text(cx),
        }
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> TitleBar {
        let s = current_strings(cx);
        let is_dark = cx.theme().is_dark();
        let theme_icon = if is_dark {
            IconName::Sun
        } else {
            IconName::Moon
        };
        let execute_key = if cfg!(target_os = "macos") {
            "Cmd+Enter"
        } else {
            "Ctrl+Enter"
        };

        let left = h_flex()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                Icon::new(IconName::Lock)
                    .size_4()
                    .text_color(cx.theme().primary),
            )
            .child(
                div()
                    .text_xs()
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .truncate()
                    .child(s.settings.app_name),
            );

        let right = h_flex()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .pr_2()
            .child(
                div()
                    .px_1p5()
                    .py_0p5()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(execute_key),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        Button::new("theme-toggle")
                            .ghost()
                            .compact()
                            .icon(Icon::new(theme_icon).size_4())
                            .tooltip(if is_dark {
                                s.nav.switch_to_light
                            } else {
                                s.nav.switch_to_dark
                            })
                            .accessibility_label(s.nav.toggle_theme)
                            .on_click(cx.listener(|_, _, window, cx| {
                                let next = if cx.theme().is_dark() {
                                    ThemePreference::Light
                                } else {
                                    ThemePreference::Dark
                                };
                                set_theme(next, Some(window), cx);
                            })),
                    ),
            );

        TitleBar::new().child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .gap_2()
                .child(left)
                .child(right),
        )
    }

    fn render_sidebar(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Sidebar<SidebarGroup<SidebarMenu>> {
        let s = current_strings(cx);
        let collapsed = self.sidebar_collapsed;

        let menu = NavItem::TOOLS
            .into_iter()
            .fold(SidebarMenu::new(), |menu, item| {
                menu.child(
                    SidebarMenuItem::new(item.label(s))
                        .id(item.id())
                        .icon(item.icon())
                        .active(self.active_nav == item)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_nav(item, cx);
                        })),
                )
            });

        let header = SidebarHeader::new().child(
            SidebarToggleButton::new()
                .collapsed(collapsed)
                .accessibility_label(if collapsed {
                    s.nav.expand_sidebar
                } else {
                    s.nav.collapse_sidebar
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sidebar_collapsed = !this.sidebar_collapsed;
                    cx.notify();
                })),
        );

        let on_settings_click = cx.listener(|this, _, _, cx| {
            this.set_nav(NavItem::Settings, cx);
        });
        let settings_item = SidebarMenuItem::new(NavItem::Settings.label(s))
            .id(NavItem::Settings.id())
            .icon(NavItem::Settings.icon())
            .active(self.active_nav == NavItem::Settings)
            .collapsed(collapsed)
            .on_click(on_settings_click);
        let footer =
            div()
                .w_full()
                .min_w_0()
                .child(settings_item.render("nav-settings-slot", window, cx));

        Sidebar::new("nav")
            .w(px(192.))
            .collapsible(SidebarCollapsible::Icon)
            .collapsed(collapsed)
            .header(header)
            .footer(footer)
            .child(SidebarGroup::new(s.nav.tools_group).child(menu))
    }

    fn render_workspace(&self, cx: &App) -> gpui_kit::Div {
        let content = match self.active_nav {
            NavItem::Encoding => self.encoding.clone().into_any_element(),
            NavItem::Hash => self.hash.clone().into_any_element(),
            NavItem::Symmetric => self.symmetric.clone().into_any_element(),
            NavItem::Asymmetric => self.asymmetric.clone().into_any_element(),
            NavItem::Settings => self.settings.clone().into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .bg(cx.theme().background)
            .child(content)
    }
}

impl Render for AppShell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (status_left, status_right) = self.active_status(cx);

        let body = h_flex()
            .items_stretch()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(self.render_sidebar(window, cx))
            .child(self.render_workspace(cx));

        let status_bar = StatusBar::new()
            .left(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .truncate()
                    .child(status_left),
            )
            .right(
                div()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .whitespace_nowrap()
                    .child(status_right),
            );

        v_flex()
            .size_full()
            .key_context(APP_KEY_CONTEXT)
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .on_action(cx.listener(Self::on_execute))
            .on_action(cx.listener(Self::on_swap_io))
            .on_action(cx.listener(Self::on_copy_output))
            .on_action(cx.listener(Self::on_clear_all))
            .child(self.render_title_bar(cx))
            .child(body)
            .child(status_bar)
    }
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod app_tests;
