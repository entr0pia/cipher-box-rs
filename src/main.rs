use gpui_kit::component::ActiveTheme;
use gpui_kit::*;

struct AppView;

impl Render for AppView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
    }
}

fn main() {
    application().with_assets(assets::Assets).run(|cx| {
        init(cx);

        let min_size = size(px(900.), px(540.));
        let window_size = cx
            .primary_display()
            .map(|display| {
                let visible = display.visible_bounds().size;
                size(visible.width * 0.75, visible.height * 0.80).max(&min_size)
            })
            .unwrap_or(min_size);
        let bounds = Bounds::centered(None, window_size, cx);
        open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(min_size),
                ..Default::default()
            },
            cx,
            |_, cx| cx.new(|_| AppView),
        )
        .detach_and_log_err(cx);
    });
}
