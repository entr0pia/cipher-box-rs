use gpui_kit::{
    Context, IntoElement, ParentElement as _, Pixels, Render, Styled as _, Window,
    assets::IconName,
    component::{
        ActiveTheme as _, Icon, Sizable as _,
        alert::Alert,
        button::{Button, ButtonVariants as _},
        h_flex, h_resizable,
        input::Textarea,
        resizable_panel,
        select::Select,
        tab::{Tab, TabBar},
        v_flex,
    },
    div, px,
};

use crate::{
    settings,
    shared::io_pane::{format_byte_size, pane_copy_button_localized, render_pane_card},
};

use super::{EncodingView, state::EncodingMode};

impl Render for EncodingView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let toolbar = self.render_toolbar(cx);
        let alert = self.render_error_alert(cx);
        let split = self.render_split_panes(cx);

        let mut root = v_flex().size_full().min_w_0().min_h_0().child(toolbar);
        if let Some(alert) = alert {
            root = root.child(alert);
        }
        root.child(split)
    }
}

impl EncodingView {
    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let strings = settings::current_strings(cx);

        let run_label = match self.mode {
            EncodingMode::Encode => strings.encoding.encode,
            EncodingMode::Decode => strings.encoding.decode,
        };

        let left = h_flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                div().w(px(136.)).flex_shrink_0().child(
                    Select::new(&self.algo_select)
                        .id("enc-algo")
                        .small()
                        .accessibility_id("enc-algo")
                        .accessibility_label(strings.encoding.algo_aria),
                ),
            )
            .child(
                TabBar::new("enc-mode")
                    .segmented()
                    .small()
                    .selected_index(self.mode.index())
                    .on_click(cx.listener(|this, ix: &usize, _, cx| {
                        this.set_mode(EncodingMode::from_index(*ix), cx);
                    }))
                    .child(Tab::new().label(strings.encoding.encode))
                    .child(Tab::new().label(strings.encoding.decode)),
            )
            .child(
                Button::new("enc-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(run_label)
                    .on_click(cx.listener(|this, _, window, cx| this.execute_primary(window, cx))),
            );

        let right = h_flex()
            .items_center()
            .gap_1p5()
            .flex_shrink_0()
            .child(
                Button::new("enc-swap")
                    .label(strings.common.swap)
                    .small()
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| this.swap_io(window, cx))),
            )
            .child(
                Button::new("enc-clear")
                    .label(strings.common.clear)
                    .small()
                    .ghost()
                    .on_click(cx.listener(|this, _, window, cx| this.clear_all(window, cx))),
            );

        h_flex()
            .flex_shrink_0()
            .flex_wrap()
            .px_4()
            .py_2p5()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .items_center()
            .justify_between()
            .gap_2()
            .child(left)
            .child(right)
    }

    fn render_error_alert(&self, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let locale = settings::current_locale(cx);
        let message = self.error.as_ref()?.message(locale);
        Some(
            div().flex_shrink_0().px_4().pt_3().child(
                Alert::error("enc-alert", message)
                    .small()
                    .on_close(cx.listener(|this, _, _, cx| this.dismiss_error(cx))),
            ),
        )
    }

    fn render_split_panes(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let strings = settings::current_strings(cx);
        let mono_font = cx.theme().mono_font_family.clone();
        let mono_size = cx.theme().mono_font_size;
        let muted_fg = cx.theme().muted_foreground;

        let in_meta = div()
            .font_family(mono_font.clone())
            .text_xs()
            .text_color(muted_fg)
            .whitespace_nowrap()
            .child(format_byte_size(self.input_bytes));

        let input_body = Textarea::new(&self.input_state)
            .accessibility_id("enc-input")
            .aria_label(strings.encoding.input_aria)
            .appearance(false)
            .bordered(false)
            .flex_1()
            .w_full()
            .h(gpui_kit::relative(1.))
            .min_h_0()
            .font_family(mono_font.clone())
            .text_size(mono_size);

        let input_pane = render_pane_card(
            "enc-input-pane",
            strings.common.input,
            None,
            Some(in_meta.into_any_element()),
            input_body,
            cx,
        );

        let output_state = self.output_state.clone();
        let out_right = h_flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .font_family(mono_font.clone())
                    .text_xs()
                    .text_color(muted_fg)
                    .whitespace_nowrap()
                    .child(format_byte_size(self.output_bytes)),
            )
            .child(pane_copy_button_localized(
                "enc-copy",
                move |_, cx| output_state.read(cx).value(),
                strings.common.copy,
            ));

        let output_body = Textarea::new(&self.output_state)
            .accessibility_id("enc-output")
            .aria_label(strings.encoding.output_aria)
            .appearance(false)
            .bordered(false)
            .readonly(true)
            .flex_1()
            .w_full()
            .h(gpui_kit::relative(1.))
            .min_h_0()
            .font_family(mono_font)
            .text_size(mono_size);

        let output_pane = render_pane_card(
            "enc-output-pane",
            strings.common.output,
            None,
            Some(out_right.into_any_element()),
            output_body,
            cx,
        );

        div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .min_w_0()
            .min_h_0()
            .p_4()
            .child(
                h_resizable("encoding-split")
                    .child(
                        resizable_panel()
                            .h_full()
                            .size_range(px(220.)..Pixels::MAX)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .size_full()
                                    .min_w_0()
                                    .min_h_0()
                                    .pr_1p5()
                                    .child(input_pane),
                            ),
                    )
                    .child(
                        resizable_panel()
                            .h_full()
                            .size_range(px(220.)..Pixels::MAX)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .size_full()
                                    .min_w_0()
                                    .min_h_0()
                                    .pl_1p5()
                                    .child(output_pane),
                            ),
                    ),
            )
    }
}
