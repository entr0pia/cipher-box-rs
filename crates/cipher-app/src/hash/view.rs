use gpui_kit::{
    Context, ExternalPaths, InteractiveElement as _, IntoElement, ParentElement as _, Render,
    SharedString, Styled as _, Window,
    assets::IconName,
    component::{
        ActiveTheme as _, Disableable as _, Icon, Sizable as _, StyledExt as _,
        alert::Alert,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::Textarea,
        select::Select,
        switch::Switch,
        tag::Tag,
        v_flex,
    },
    div, px, relative,
};

use crate::{
    i18n,
    settings::current_locale,
    shared::{
        TaskStatus,
        io_pane::{format_byte_size, pane_copy_button_localized, render_pane_card},
        key_field::render_key_field,
    },
};

use super::state::{HashSource, HashView};

impl HashView {
    fn render_toolbar(&self, cx: &mut Context<Self>) -> gpui_kit::Div {
        let s = i18n::strings(current_locale(cx));
        let running = self.is_running();

        let left = h_flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                div()
                    .w(px(120.))
                    .h_6()
                    .flex_shrink_0()
                    .child(Select::new(&self.algo_select).id("hash-algo").small()),
            )
            .child(
                div().w(px(136.)).h_6().flex_shrink_0().child(
                    Select::new(&self.output_format_select)
                        .id("hash-out-fmt")
                        .small(),
                ),
            )
            .child(
                div()
                    .h_6()
                    .px_2()
                    .flex()
                    .items_center()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .child(
                        Switch::new("hash-hmac-toggle")
                            .small()
                            .checked(self.hmac_enabled)
                            .label(s.hash.hmac_label)
                            .on_change(cx.listener(|this, checked: &bool, window, cx| {
                                this.set_hmac_enabled(*checked, window, cx);
                            })),
                    ),
            )
            .child(
                Button::new("hash-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(s.hash.compute)
                    .loading(running)
                    .disabled(running)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let right = h_flex()
            .items_center()
            .gap_1p5()
            .flex_shrink_0()
            .child(
                Button::new("hash-pick-file")
                    .small()
                    .outline()
                    .label(s.hash.pick_file)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.pick_file(window, cx);
                    })),
            )
            .child(
                Button::new("hash-clear")
                    .small()
                    .ghost()
                    .label(s.common.clear)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.clear_all(window, cx);
                    })),
            );

        h_flex()
            .flex_shrink_0()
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

    fn render_hmac_bar(&self, cx: &mut Context<Self>) -> gpui_kit::Div {
        let s = i18n::strings(current_locale(cx));
        let format_select = div()
            .w(px(96.))
            .h_6()
            .flex_shrink_0()
            .child(
                Select::new(&self.hmac_key_format_select)
                    .id("hash-hmac-fmt")
                    .small(),
            )
            .into_any_element();

        div()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(render_key_field(
                s.common.key,
                &self.hmac_key_input,
                "hash-hmac-key",
                Some(format_select),
                None,
                cx,
            ))
    }

    fn render_alert_if_needed(&self, _cx: &Context<Self>) -> Option<gpui_kit::AnyElement> {
        if let TaskStatus::Failed(ref msg) = self.status {
            let id = if self.is_hmac_unsupported_error() {
                "hash-hmac-alert"
            } else {
                "hash-error-alert"
            };
            return Some(
                div()
                    .flex_shrink_0()
                    .px_4()
                    .pt_3()
                    .child(Alert::error(id, msg.clone()))
                    .into_any_element(),
            );
        }

        None
    }

    fn render_input_zone(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let s = i18n::strings(current_locale(cx));
        let is_file = self.is_file_mode();
        let source_tag = Tag::secondary().small().outline().child(if is_file {
            s.hash.source_file
        } else {
            s.hash.source_text
        });

        let tag_wrap = div().id("hash-source-tag").child(source_tag);

        let right_extra = if is_file {
            Button::new("hash-clear-file")
                .xsmall()
                .outline()
                .label(s.hash.switch_to_text)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.clear_file_source(window, cx);
                }))
                .into_any_element()
        } else {
            div()
                .w(px(96.))
                .h_5()
                .flex_shrink_0()
                .child(
                    Select::new(&self.input_format_select)
                        .id("hash-in-fmt")
                        .xsmall(),
                )
                .into_any_element()
        };

        let body = match &self.source {
            HashSource::Bytes => div()
                .id("hash-input")
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .w_full()
                .p_2()
                .child(
                    Textarea::new(&self.input_textarea)
                        .accessibility_id("hash-input")
                        .aria_label(s.hash.input_aria)
                        .h(relative(1.))
                        .w_full()
                        .appearance(false)
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_size(cx.theme().mono_font_size),
                )
                .into_any_element(),
            HashSource::File { name, size, .. } => {
                let file_size = format_byte_size(usize::try_from(*size).unwrap_or(usize::MAX));
                div()
                    .id("hash-file-card")
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .items_center()
                    .justify_center()
                    .p_6()
                    .child(
                        h_flex()
                            .w_full()
                            .max_w_96()
                            .p_4()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .rounded(cx.theme().radius_lg)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().background)
                            .child(
                                h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        Icon::new(IconName::File)
                                            .size_5()
                                            .flex_shrink_0()
                                            .text_color(cx.theme().primary),
                                    )
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap_0p5()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_medium()
                                                    .text_color(cx.theme().foreground)
                                                    .truncate()
                                                    .child(name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .font_family(
                                                        cx.theme().mono_font_family.clone(),
                                                    )
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(file_size),
                                            ),
                                    ),
                            )
                            .child(
                                Button::new("hash-remove-file")
                                    .xsmall()
                                    .outline()
                                    .label(s.hash.remove)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.clear_file_source(window, cx);
                                    })),
                            ),
                    )
                    .into_any_element()
            }
        };

        let drag_border = cx.theme().drag_border;
        let drop_target = cx.theme().drop_target;

        render_pane_card(
            "hash-drop-zone",
            s.hash.input_source,
            Some(tag_wrap.into_any_element()),
            Some(right_extra),
            body,
            cx,
        )
        .drag_over::<ExternalPaths>(move |style, _, _, _| {
            style.border_color(drag_border).bg(drop_target)
        })
        .on_drop::<ExternalPaths>(cx.listener(|this, paths: &ExternalPaths, window, cx| {
            this.on_drop_files(paths, window, cx);
        }))
        .into_any_element()
    }

    fn render_output_pane(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let s = i18n::strings(current_locale(cx));
        let bit_meta = format!("{} bit", self.algorithm.bit_len());
        let output_entity = self.output_textarea.clone();
        let copy_btn = pane_copy_button_localized(
            "hash-copy",
            move |_window, cx| SharedString::from(output_entity.read(cx).value().to_string()),
            s.common.copy,
        );

        let right_extra = h_flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .whitespace_nowrap()
                    .child(bit_meta),
            )
            .child(copy_btn)
            .into_any_element();

        let body = div()
            .id("hash-output")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .w_full()
            .p_2()
            .child(
                Textarea::new(&self.output_textarea)
                    .accessibility_id("hash-output")
                    .aria_label(s.hash.digest_aria)
                    .h(relative(1.))
                    .w_full()
                    .readonly(true)
                    .appearance(false)
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_size(cx.theme().mono_font_size),
            );

        let mut card = render_pane_card(
            "hash-output-card",
            s.hash.digest,
            None,
            Some(right_extra),
            body,
            cx,
        );
        card = card.flex_none().flex_shrink_0().h_40();
        card.into_any_element()
    }
}

impl Render for HashView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .child(self.render_toolbar(cx));

        if self.hmac_enabled {
            root = root.child(self.render_hmac_bar(cx));
        }

        if let Some(alert) = self.render_alert_if_needed(cx) {
            root = root.child(alert);
        }

        root.child(
            v_flex()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .p_4()
                .gap_3()
                .child(self.render_input_zone(cx))
                .child(self.render_output_pane(cx)),
        )
    }
}
