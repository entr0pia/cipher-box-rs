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
    div, px, relative,
};

use crate::{
    i18n::{self, Locale},
    settings::current_locale,
    shared::{
        io_pane::{pane_copy_button_localized, render_pane_card},
        key_field::render_key_field,
    },
};

use super::{SymmetricView, state::SymmetricAction};

impl SymmetricView {
    fn render_toolbar(&self, locale: Locale, cx: &mut Context<Self>) -> impl IntoElement {
        let s = i18n::strings(locale);
        let mode_disabled = self.state.is_mode_disabled();
        let padding_disabled = !self.state.uses_padding();

        let op_ix = match self.state.operation {
            SymmetricAction::Encrypt => 0,
            SymmetricAction::Decrypt => 1,
        };
        let run_label = match self.state.operation {
            SymmetricAction::Encrypt => s.symmetric.encrypt,
            SymmetricAction::Decrypt => s.symmetric.decrypt,
        };

        let left_controls = h_flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .min_w_0()
            .child(
                div()
                    .w(px(168.))
                    .flex_shrink_0()
                    .child(Select::new(&self.algo_select).id("sym-algo").small()),
            )
            .child(
                div().w(px(88.)).flex_shrink_0().child(
                    Select::new(&self.mode_select)
                        .id("sym-mode")
                        .small()
                        .disabled(mode_disabled),
                ),
            )
            .child(
                div().w(px(116.)).flex_shrink_0().child(
                    Select::new(&self.padding_select)
                        .id("sym-padding")
                        .small()
                        .disabled(padding_disabled),
                ),
            )
            .child(
                TabBar::new("sym-op-tab")
                    .segmented()
                    .small()
                    .selected_index(op_ix)
                    .on_click(cx.listener(|this, ix: &usize, _, cx| {
                        let next = if *ix == 0 {
                            SymmetricAction::Encrypt
                        } else {
                            SymmetricAction::Decrypt
                        };
                        this.set_operation(next, cx);
                    }))
                    .child(Tab::new().label(s.symmetric.encrypt))
                    .child(Tab::new().label(s.symmetric.decrypt)),
            )
            .child(
                Button::new("sym-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(run_label)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let right_controls = h_flex()
            .items_center()
            .gap_1p5()
            .flex_shrink_0()
            .child(
                Button::new("sym-swap")
                    .small()
                    .outline()
                    .label(s.common.swap)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_io(window, cx);
                    })),
            )
            .child(
                Button::new("sym-clear")
                    .small()
                    .ghost()
                    .label(s.common.clear)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.clear_all(window, cx);
                    })),
            );

        h_flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(left_controls)
            .child(right_controls)
    }

    fn render_params(&self, locale: Locale, cx: &mut Context<Self>) -> impl IntoElement {
        let s = i18n::strings(locale);

        let key_fmt = div()
            .w(px(88.))
            .flex_shrink_0()
            .child(Select::new(&self.key_fmt_select).id("sym-key-fmt").small())
            .into_any_element();
        let rand_key = Button::new("sym-rand-key")
            .small()
            .outline()
            .label(s.common.random)
            .on_click(cx.listener(|this, _, window, cx| {
                this.fill_random_key(window, cx);
            }))
            .into_any_element();

        let key_row = div().flex_1().min_w(px(300.)).child(render_key_field(
            s.common.key,
            &self.key_input,
            "sym-key",
            Some(key_fmt),
            Some(rand_key),
            cx,
        ));

        let mut key_iv_line = h_flex().flex_wrap().items_center().gap_2().child(key_row);

        if self.state.uses_iv() {
            let iv_fmt = div()
                .w(px(88.))
                .flex_shrink_0()
                .child(Select::new(&self.iv_fmt_select).id("sym-iv-fmt").small())
                .into_any_element();
            let rand_iv = Button::new("sym-rand-iv")
                .small()
                .outline()
                .label(s.common.random)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.fill_random_iv(window, cx);
                }))
                .into_any_element();

            let iv_row = div().flex_1().min_w(px(300.)).child(render_key_field(
                self.state.iv_label(locale),
                &self.iv_input,
                "sym-iv",
                Some(iv_fmt),
                Some(rand_iv),
                cx,
            ));
            key_iv_line = key_iv_line.child(iv_row);
        }

        let mut container = v_flex().gap_2().child(key_iv_line);

        if self.state.is_aead() {
            container = container.child(render_key_field(
                s.symmetric.aad_label,
                &self.aad_input,
                "sym-aad",
                None,
                None,
                cx,
            ));
        }

        container
    }

    fn render_io_split(&self, locale: Locale, cx: &mut Context<Self>) -> impl IntoElement {
        let s = i18n::strings(locale);

        let in_fmt = div()
            .w(px(88.))
            .flex_shrink_0()
            .child(Select::new(&self.in_fmt_select).id("sym-in-fmt").xsmall())
            .into_any_element();

        let input_area = Textarea::new(&self.input)
            .accessibility_id("sym-input")
            .aria_label(s.symmetric.input_aria)
            .appearance(false)
            .bordered(false)
            .h(relative(1.))
            .p_3()
            .font_family(cx.theme().mono_font_family.clone())
            .text_size(cx.theme().mono_font_size);

        let input_pane = render_pane_card(
            "sym-input-pane",
            s.common.input,
            None,
            Some(in_fmt),
            input_area,
            cx,
        );

        let output_entity = self.output.clone();
        let out_header_right = h_flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .w(px(88.))
                    .flex_shrink_0()
                    .child(Select::new(&self.out_fmt_select).id("sym-out-fmt").xsmall()),
            )
            .child(pane_copy_button_localized(
                "sym-copy",
                move |_, cx| output_entity.read(cx).value(),
                s.common.copy,
            ))
            .into_any_element();

        let output_area = Textarea::new(&self.output)
            .accessibility_id("sym-output")
            .aria_label(s.symmetric.output_aria)
            .appearance(false)
            .bordered(false)
            .readonly(true)
            .h(relative(1.))
            .p_3()
            .font_family(cx.theme().mono_font_family.clone())
            .text_size(cx.theme().mono_font_size);

        let output_pane = render_pane_card(
            "sym-output-pane",
            s.common.output,
            None,
            Some(out_header_right),
            output_area,
            cx,
        );

        h_resizable("sym-split")
            .child(
                resizable_panel()
                    .size_range(px(220.)..Pixels::MAX)
                    .h_full()
                    .min_h_0()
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
                    .size_range(px(220.)..Pixels::MAX)
                    .h_full()
                    .min_h_0()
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
            )
    }
}

impl Render for SymmetricView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locale = current_locale(cx);

        let header = v_flex()
            .flex_shrink_0()
            .px_4()
            .py_3()
            .gap_2p5()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(self.render_toolbar(locale, cx))
            .child(self.render_params(locale, cx));

        let mut root = v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .bg(cx.theme().background)
            .child(header);

        if let Some(error) = self.state.error_message(locale) {
            root = root.child(
                div().flex_shrink_0().px_4().pt_3().child(
                    Alert::error("sym-alert", error)
                        .visible(true)
                        .on_close(cx.listener(|this, _, _, cx| {
                            this.dismiss_error(cx);
                        })),
                ),
            );
        }

        root.child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .size_full()
                .min_w_0()
                .min_h_0()
                .p_4()
                .child(self.render_io_split(locale, cx)),
        )
    }
}
