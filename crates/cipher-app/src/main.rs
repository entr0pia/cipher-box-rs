#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod app;
mod app_assets;
mod asymmetric;
mod encoding;
mod hash;
mod i18n;
mod settings;
mod shared;
mod symmetric;

use gpui_kit::{
    AppContext as _, Bounds, TaskExt as _, WindowBounds, WindowOptions, application,
    component::TitleBar, init, open_window, px, size,
};

use crate::{app::AppShell, app_assets::AppAssets};

fn main() {
    application().with_assets(AppAssets).run(|cx| {
        init(cx);
        let prefs = settings::load_preferences();
        cx.set_global(prefs);
        actions::bind_app_keys(cx);

        let min_size = size(px(900.), px(540.));
        let default_size = size(px(1200.), px(760.));
        let bounds = Bounds::centered(None, default_size, cx);

        open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(min_size),
                ..TitleBar::window_options()
            },
            cx,
            move |window, cx| {
                settings::apply_theme(prefs.theme, Some(window), cx);
                cx.new(|cx| AppShell::new(window, cx))
            },
        )
        .detach_and_log_err(cx);
    });
}
