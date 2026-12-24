use gpui_kit::{
    AnyElement, App, Div, ElementId, Entity, ParentElement as _, SharedString, Styled as _,
    component::{
        ActiveTheme as _, Sizable as _, h_flex,
        input::{Input, InputState},
    },
    div,
};

/// 渲染带固定标签宽与等宽 `Input` 的密钥/IV 行。
///
/// 因 `gpui-component` 1.1.0 的 `Select::render` 在外层硬编码了 `.size_full()`，
/// 传入 `format_select` 时应由调用方包裹在定宽 `div().w(px(...)).flex_shrink_0()` 容器内。
pub fn render_key_field(
    label: impl Into<SharedString>,
    input: &Entity<InputState>,
    input_id: impl Into<ElementId>,
    format_select: Option<AnyElement>,
    random_button: Option<AnyElement>,
    cx: &App,
) -> Div {
    let mut row = h_flex()
        .items_center()
        .gap_2()
        .min_w_0()
        .child(
            div()
                .w_12()
                .flex_shrink_0()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .whitespace_nowrap()
                .child(label.into()),
        )
        .child(
            Input::new(input)
                .id(input_id)
                .flex_1()
                .min_w_0()
                .small()
                .font_family(cx.theme().mono_font_family.clone())
                .text_size(cx.theme().mono_font_size),
        );

    if let Some(select) = format_select {
        row = row.child(div().flex_shrink_0().child(select));
    }
    if let Some(button) = random_button {
        row = row.child(button);
    }

    row
}
