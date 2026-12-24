use gpui_kit::{
    AnyElement, App, Div, ElementId, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, Stateful, Styled as _, Window,
    component::{ActiveTheme as _, Sizable as _, StyledExt as _, clipboard::Clipboard, h_flex},
    div,
};

pub fn format_byte_size(len: usize) -> String {
    if len < 1024 {
        format!("{len} B")
    } else if len < 1024 * 1024 {
        format!("{:.1} KB", len as f64 / 1024.0)
    } else {
        format!("{:.2} MB", len as f64 / (1024.0 * 1024.0))
    }
}

pub fn pane_copy_button_localized(
    id: impl Into<ElementId>,
    value_fn: impl Fn(&mut Window, &mut App) -> SharedString + 'static,
    label: impl Into<SharedString>,
) -> Clipboard {
    Clipboard::new(id).value_fn(value_fn).label(label).xsmall()
}

pub fn render_pane_card(
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    left_extra: Option<AnyElement>,
    right_extra: Option<AnyElement>,
    body: impl IntoElement,
    cx: &App,
) -> Stateful<Div> {
    let mut header_left = h_flex().items_center().gap_2().min_w_0().child(
        div()
            .text_xs()
            .font_medium()
            .text_color(cx.theme().foreground)
            .whitespace_nowrap()
            .child(title.into()),
    );
    if let Some(extra) = left_extra {
        header_left = header_left.child(extra);
    }

    let mut header_right = h_flex().items_center().gap_2().flex_shrink_0();
    if let Some(extra) = right_extra {
        header_right = header_right.child(extra);
    }

    let header = h_flex()
        .h_9()
        .flex_shrink_0()
        .px_3()
        .items_center()
        .justify_between()
        .gap_2()
        .border_b_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().background)
        .child(header_left)
        .child(header_right);

    div()
        .id(id)
        .size_full()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .rounded(cx.theme().radius_lg)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
        .overflow_hidden()
        .child(header)
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .child(body),
        )
}
