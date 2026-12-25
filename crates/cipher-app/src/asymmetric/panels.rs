use cipher_core::{
    BytesFormat,
    asymmetric::{RsaKeyFormat, Sm2KeyFormat, StandardKeyFormat},
};
use gpui_kit::{
    AnyElement, App, Context, ElementId, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Pixels, Role, StatefulInteractiveElement as _, Styled as _,
    assets::IconName,
    base::TestSupportExt as _,
    component::{
        ActiveTheme as _, Disableable as _, Icon, Sizable as _,
        button::{Button, ButtonVariants as _},
        h_flex, h_resizable,
        input::{Input, InputState, Textarea, TextareaState},
        resizable_panel,
        select::{SearchableVec, Select, SelectState},
        tab::{Tab, TabBar},
        tag::Tag,
        v_flex,
    },
    div,
    prelude::FluentBuilder as _,
    px, relative,
};

use crate::{
    settings::current_strings,
    shared::{
        TaskStatus,
        io_pane::{format_byte_size, pane_copy_button_localized, render_pane_card},
    },
};

use super::{
    state::{
        AsymmetricAlgo, AsymmetricCryptoOp, AsymmetricKemOp, AsymmetricSignOp, ByteDisplayMode,
        VerifyResult, estimate_display_bytes,
    },
    view::AsymmetricView,
};

impl AsymmetricView {
    pub(super) fn render_select(
        id: impl Into<ElementId>,
        width: Pixels,
        state: &Entity<SelectState<SearchableVec<&'static str>>>,
    ) -> impl IntoElement {
        div()
            .w(width)
            .flex_shrink_0()
            .child(Select::new(state).id(id).small())
    }

    pub(super) fn render_labeled_select(
        label: &'static str,
        id: impl Into<ElementId>,
        width: Pixels,
        state: &Entity<SelectState<SearchableVec<&'static str>>>,
        cx: &App,
    ) -> impl IntoElement {
        h_flex()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .whitespace_nowrap()
                    .child(label),
            )
            .child(Self::render_select(id, width, state))
    }

    fn render_labeled_mono_input(
        label: &'static str,
        id: impl Into<ElementId>,
        aria_label: &'static str,
        state: &Entity<InputState>,
        cx: &App,
    ) -> impl IntoElement {
        h_flex()
            .items_center()
            .gap_1p5()
            .flex_shrink_0()
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .whitespace_nowrap()
                    .child(label),
            )
            .child(
                Input::new(state)
                    .id(id)
                    .aria_label(aria_label)
                    .w_40()
                    .small()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_size(cx.theme().mono_font_size),
            )
    }

    fn render_mono_textarea(
        id: impl Into<ElementId>,
        accessibility_id: &'static str,
        aria_label: &'static str,
        state: &Entity<TextareaState>,
        readonly: bool,
        cx: &App,
    ) -> impl IntoElement {
        div()
            .id(id)
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .size_full()
            .child(
                Textarea::new(state)
                    .accessibility_id(accessibility_id)
                    .aria_label(aria_label)
                    .appearance(false)
                    .bordered(false)
                    .readonly(readonly)
                    .h(relative(1.))
                    .w_full()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_size(cx.theme().mono_font_size),
            )
    }

    fn render_pane_meta(bytes: usize, copy_button: Option<AnyElement>, cx: &App) -> AnyElement {
        h_flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .whitespace_nowrap()
                    .child(format_byte_size(bytes)),
            )
            .when_some(copy_button, |this, btn| this.child(btn))
            .into_any_element()
    }

    fn active_key_byte_hint(&self) -> Option<BytesFormat> {
        match self.active_algo {
            AsymmetricAlgo::Sm2 => match self.sm2.key_format {
                Sm2KeyFormat::Hex => Some(BytesFormat::Hex),
                Sm2KeyFormat::Pem => None,
            },
            AsymmetricAlgo::Rsa => match self.rsa.key_format {
                RsaKeyFormat::Pkcs8Pem | RsaKeyFormat::Pkcs1Pem => None,
            },
            AsymmetricAlgo::Ed25519 => standard_key_hint(self.ed25519.key_format),
            AsymmetricAlgo::MlKem => standard_key_hint(self.ml_kem.key_format),
            AsymmetricAlgo::MlDsa => standard_key_hint(self.ml_dsa.key_format),
            AsymmetricAlgo::SlhDsa => standard_key_hint(self.slh_dsa.key_format),
        }
    }

    pub(super) fn render_keys_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let common = self.active_buffers();
        let is_running = common.keygen_status == TaskStatus::Running;

        let mut toolbar = h_flex()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .items_center()
            .gap_2()
            .flex_wrap()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background);

        match self.active_algo {
            AsymmetricAlgo::Sm2 => {
                toolbar = toolbar.child(Self::render_labeled_select(
                    s.asymmetric.format_label,
                    "asym-sm2-key-fmt",
                    px(96.),
                    &self.sm2.key_fmt_select,
                    cx,
                ));
            }
            AsymmetricAlgo::Rsa => {
                toolbar = toolbar
                    .child(Self::render_labeled_select(
                        s.asymmetric.bits_label,
                        "asym-rsa-bits",
                        px(96.),
                        &self.rsa.bits_select,
                        cx,
                    ))
                    .child(Self::render_labeled_select(
                        s.asymmetric.format_label,
                        "asym-rsa-key-fmt",
                        px(136.),
                        &self.rsa.key_fmt_select,
                        cx,
                    ));
            }
            AsymmetricAlgo::Ed25519 => {
                toolbar = toolbar.child(Self::render_labeled_select(
                    s.asymmetric.format_label,
                    "asym-ed25519-key-fmt",
                    px(104.),
                    &self.ed25519.key_fmt_select,
                    cx,
                ));
            }
            AsymmetricAlgo::MlKem => {
                toolbar = toolbar.child(Self::render_labeled_select(
                    s.asymmetric.format_label,
                    "asym-ml-kem-key-fmt",
                    px(104.),
                    &self.ml_kem.key_fmt_select,
                    cx,
                ));
            }
            AsymmetricAlgo::MlDsa => {
                toolbar = toolbar.child(Self::render_labeled_select(
                    s.asymmetric.format_label,
                    "asym-ml-dsa-key-fmt",
                    px(104.),
                    &self.ml_dsa.key_fmt_select,
                    cx,
                ));
            }
            AsymmetricAlgo::SlhDsa => {
                toolbar = toolbar.child(Self::render_labeled_select(
                    s.asymmetric.format_label,
                    "asym-slh-dsa-key-fmt",
                    px(104.),
                    &self.slh_dsa.key_fmt_select,
                    cx,
                ));
            }
        }

        toolbar = toolbar.child(
            Button::new("asym-gen-key")
                .icon(Icon::new(IconName::Play).size_3p5())
                .label(s.asymmetric.generate_keypair)
                .primary()
                .small()
                .loading(is_running)
                .disabled(is_running)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.generate_keypair(window, cx);
                })),
        );

        let key_mode = ByteDisplayMode::Key(self.active_key_byte_hint());
        let pub_bytes = estimate_display_bytes(common.pub_key.read(cx).value().as_ref(), key_mode);
        let priv_bytes =
            estimate_display_bytes(common.priv_key.read(cx).value().as_ref(), key_mode);
        let pub_entity = common.pub_key.clone();
        let priv_entity = common.priv_key.clone();

        let pub_copy = pane_copy_button_localized(
            "asym-pub-copy",
            move |_, cx| pub_entity.read(cx).value(),
            s.common.copy,
        );
        let priv_copy = pane_copy_button_localized(
            "asym-priv-copy",
            move |_, cx| priv_entity.read(cx).value(),
            s.common.copy,
        );

        let split = h_resizable("asym-keys-split")
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pr_1p5()
                            .child(render_pane_card(
                                "asym-pub-key-pane",
                                s.asymmetric.public_key,
                                None,
                                Some(Self::render_pane_meta(
                                    pub_bytes,
                                    Some(pub_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-pub-key",
                                    "asym-pub-key",
                                    s.asymmetric.public_key,
                                    &common.pub_key,
                                    false,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            )
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pl_1p5()
                            .child(render_pane_card(
                                "asym-priv-key-pane",
                                s.asymmetric.private_key,
                                None,
                                Some(Self::render_pane_meta(
                                    priv_bytes,
                                    Some(priv_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-priv-key",
                                    "asym-priv-key",
                                    s.asymmetric.private_key,
                                    &common.priv_key,
                                    false,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            );

        self.wrap_panel(toolbar, split, cx)
    }

    pub(super) fn render_crypto_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let common = self.active_buffers();

        let mut left_controls = h_flex().items_center().gap_2().flex_wrap();
        match self.active_algo {
            AsymmetricAlgo::Sm2 => {
                left_controls = left_controls.child(Self::render_select(
                    "asym-sm2-order",
                    px(116.),
                    &self.sm2.cipher_order_select,
                ));
            }
            AsymmetricAlgo::Rsa => {
                left_controls = left_controls.child(Self::render_select(
                    "asym-rsa-pad",
                    px(144.),
                    &self.rsa.padding_select,
                ));
            }
            _ => {}
        }

        let crypto_op = common.crypto_op;
        let crypto_run_label = match crypto_op {
            AsymmetricCryptoOp::Encrypt => s.asymmetric.encrypt,
            AsymmetricCryptoOp::Decrypt => s.asymmetric.decrypt,
        };

        left_controls = left_controls
            .child(Self::render_select(
                "asym-cipher-fmt",
                px(100.),
                &common.cipher_fmt_select,
            ))
            .child(
                TabBar::new("asym-crypto-mode")
                    .segmented()
                    .small()
                    .selected_index(crypto_op.index())
                    .on_click(cx.listener(|this, ix: &usize, _, cx| {
                        let next = AsymmetricCryptoOp::from_index(*ix);
                        let common = this.active_buffers_mut();
                        if common.crypto_op != next || common.error.is_some() {
                            common.crypto_op = next;
                            common.clear_error();
                            cx.notify();
                        }
                    }))
                    .child(Tab::new().label(s.asymmetric.encrypt))
                    .child(Tab::new().label(s.asymmetric.decrypt)),
            )
            .child(
                Button::new("asym-crypto-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(crypto_run_label)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let toolbar = h_flex()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .items_center()
            .justify_between()
            .gap_2()
            .flex_wrap()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(left_controls)
            .child(
                Button::new("asym-crypto-swap")
                    .label(s.common.swap)
                    .outline()
                    .small()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_io(window, cx);
                    })),
            );

        let (in_mode, out_mode) = match crypto_op {
            AsymmetricCryptoOp::Encrypt => (
                ByteDisplayMode::Utf8,
                ByteDisplayMode::Encoded(common.cipher_format),
            ),
            AsymmetricCryptoOp::Decrypt => (
                ByteDisplayMode::Encoded(common.cipher_format),
                ByteDisplayMode::Utf8,
            ),
        };
        let in_bytes = estimate_display_bytes(common.crypto_in.read(cx).value().as_ref(), in_mode);
        let out_bytes =
            estimate_display_bytes(common.crypto_out.read(cx).value().as_ref(), out_mode);
        let out_entity = common.crypto_out.clone();
        let out_copy = pane_copy_button_localized(
            "asym-crypto-out-copy",
            move |_, cx| out_entity.read(cx).value(),
            s.common.copy,
        );

        let split = h_resizable("asym-crypto-split")
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pr_1p5()
                            .child(render_pane_card(
                                "asym-crypto-in-pane",
                                s.common.input,
                                None,
                                Some(Self::render_pane_meta(in_bytes, None, cx)),
                                Self::render_mono_textarea(
                                    "asym-crypto-in",
                                    "asym-crypto-in",
                                    s.common.input,
                                    &common.crypto_in,
                                    false,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            )
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pl_1p5()
                            .child(render_pane_card(
                                "asym-crypto-out-pane",
                                s.common.output,
                                None,
                                Some(Self::render_pane_meta(
                                    out_bytes,
                                    Some(out_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-crypto-out",
                                    "asym-crypto-out",
                                    s.common.output,
                                    &common.crypto_out,
                                    true,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            );

        self.wrap_panel(toolbar, split, cx)
    }

    pub(super) fn render_sign_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let common = self.active_buffers();
        let is_running = common.op_status == TaskStatus::Running;

        let mut left_controls = h_flex().items_center().gap_2().flex_wrap();
        match self.active_algo {
            AsymmetricAlgo::Sm2 => {
                left_controls = left_controls.child(Self::render_labeled_mono_input(
                    s.asymmetric.user_id_label,
                    "asym-sm2-uid",
                    s.asymmetric.user_id_label,
                    &self.sm2.user_id_input,
                    cx,
                ));
            }
            AsymmetricAlgo::Rsa => {
                left_controls = left_controls.child(Self::render_select(
                    "asym-rsa-sign-scheme",
                    px(164.),
                    &self.rsa.sign_scheme_select,
                ));
            }
            AsymmetricAlgo::MlDsa => {
                left_controls = left_controls.child(Self::render_labeled_mono_input(
                    s.asymmetric.context_label,
                    "asym-ml-dsa-context",
                    s.asymmetric.context_label,
                    &self.ml_dsa.context_input,
                    cx,
                ));
            }
            AsymmetricAlgo::SlhDsa => {
                left_controls = left_controls.child(Self::render_labeled_mono_input(
                    s.asymmetric.context_label,
                    "asym-slh-dsa-context",
                    s.asymmetric.context_label,
                    &self.slh_dsa.context_input,
                    cx,
                ));
            }
            AsymmetricAlgo::Ed25519 | AsymmetricAlgo::MlKem => {}
        }

        let sign_op = common.sign_op;
        let sign_run_label = match sign_op {
            AsymmetricSignOp::Sign => s.asymmetric.sign,
            AsymmetricSignOp::Verify => s.asymmetric.verify,
        };

        left_controls = left_controls
            .child(Self::render_select(
                "asym-sig-fmt",
                px(100.),
                &common.sig_fmt_select,
            ))
            .child(
                TabBar::new("asym-sign-mode")
                    .segmented()
                    .small()
                    .selected_index(sign_op.index())
                    .on_click(cx.listener(|this, ix: &usize, _, cx| {
                        let next = AsymmetricSignOp::from_index(*ix);
                        let common = this.active_buffers_mut();
                        if common.sign_op != next
                            || common.error.is_some()
                            || common.verify_result.is_some()
                        {
                            common.sign_op = next;
                            common.clear_error();
                            common.verify_result = None;
                            cx.notify();
                        }
                    }))
                    .child(Tab::new().label(s.asymmetric.sign))
                    .child(Tab::new().label(s.asymmetric.verify)),
            )
            .child(
                Button::new("asym-sign-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(sign_run_label)
                    .loading(is_running)
                    .disabled(is_running)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let verify_tag = common.verify_result.map(|result| {
            let (label, tag) = match result {
                VerifyResult::Passed => (
                    s.asymmetric.verify_passed,
                    Tag::success()
                        .small()
                        .outline()
                        .child(s.asymmetric.verify_passed),
                ),
                VerifyResult::Failed => (
                    s.asymmetric.verify_failed,
                    Tag::danger()
                        .small()
                        .outline()
                        .child(s.asymmetric.verify_failed),
                ),
            };
            div()
                .id("asym-verify-tag")
                .role(Role::Status)
                .accessibility_id("asym-verify-tag")
                .aria_label(label)
                .flex_shrink_0()
                .child(tag)
                .test_support()
        });

        let toolbar = h_flex()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .items_center()
            .justify_between()
            .gap_2()
            .flex_wrap()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(left_controls)
            .when_some(verify_tag, |this, tag| this.child(tag));

        let msg_bytes = common.sign_msg.read(cx).value().len();
        let sig_bytes = estimate_display_bytes(
            common.sig_out.read(cx).value().as_ref(),
            ByteDisplayMode::Encoded(common.sig_format),
        );
        let sig_entity = common.sig_out.clone();
        let sig_copy = pane_copy_button_localized(
            "asym-sig-out-copy",
            move |_, cx| sig_entity.read(cx).value(),
            s.common.copy,
        );

        let split = h_resizable("asym-sign-split")
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pr_1p5()
                            .child(render_pane_card(
                                "asym-sign-msg-pane",
                                s.asymmetric.sign_message,
                                None,
                                Some(Self::render_pane_meta(msg_bytes, None, cx)),
                                Self::render_mono_textarea(
                                    "asym-sign-msg",
                                    "asym-sign-msg",
                                    s.asymmetric.sign_message,
                                    &common.sign_msg,
                                    false,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            )
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pl_1p5()
                            .child(render_pane_card(
                                "asym-sig-out-pane",
                                s.asymmetric.signature,
                                None,
                                Some(Self::render_pane_meta(
                                    sig_bytes,
                                    Some(sig_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-sig-out",
                                    "asym-sig-out",
                                    s.asymmetric.signature,
                                    &common.sig_out,
                                    false,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            );

        self.wrap_panel(toolbar, split, cx)
    }

    pub(super) fn render_kem_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let common = &self.ml_kem.common;
        let is_running = common.op_status == TaskStatus::Running;
        let kem_op = common.kem_op;
        let run_label = match kem_op {
            AsymmetricKemOp::Encapsulate => s.asymmetric.encapsulate,
            AsymmetricKemOp::Decapsulate => s.asymmetric.decapsulate,
        };

        let toolbar = h_flex()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .items_center()
            .gap_2()
            .flex_wrap()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(Self::render_select(
                "asym-kem-fmt",
                px(100.),
                &common.kem_fmt_select,
            ))
            .child(
                TabBar::new("asym-kem-mode")
                    .segmented()
                    .small()
                    .selected_index(kem_op.index())
                    .on_click(cx.listener(|this, ix: &usize, _, cx| {
                        let next = AsymmetricKemOp::from_index(*ix);
                        let common = &mut this.ml_kem.common;
                        if common.kem_op != next || common.error.is_some() {
                            common.kem_op = next;
                            common.clear_error();
                            cx.notify();
                        }
                    }))
                    .child(Tab::new().label(s.asymmetric.encapsulate))
                    .child(Tab::new().label(s.asymmetric.decapsulate)),
            )
            .child(
                Button::new("asym-kem-run")
                    .small()
                    .primary()
                    .icon(Icon::new(IconName::Play).size_3p5())
                    .label(run_label)
                    .loading(is_running)
                    .disabled(is_running)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let ct_bytes = estimate_display_bytes(
            common.kem_ct.read(cx).value().as_ref(),
            ByteDisplayMode::Encoded(common.kem_format),
        );
        let ss_bytes = estimate_display_bytes(
            common.kem_ss.read(cx).value().as_ref(),
            ByteDisplayMode::Encoded(common.kem_format),
        );
        let ct_entity = common.kem_ct.clone();
        let ss_entity = common.kem_ss.clone();
        let ct_copy = pane_copy_button_localized(
            "asym-kem-ct-copy",
            move |_, cx| ct_entity.read(cx).value(),
            s.common.copy,
        );
        let ss_copy = pane_copy_button_localized(
            "asym-kem-ss-copy",
            move |_, cx| ss_entity.read(cx).value(),
            s.common.copy,
        );

        let ct_readonly = kem_op == AsymmetricKemOp::Encapsulate;
        let split = h_resizable("asym-kem-split")
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pr_1p5()
                            .child(render_pane_card(
                                "asym-kem-ct-pane",
                                s.asymmetric.ciphertext,
                                None,
                                Some(Self::render_pane_meta(
                                    ct_bytes,
                                    Some(ct_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-kem-ct",
                                    "asym-kem-ct",
                                    s.asymmetric.ciphertext,
                                    &common.kem_ct,
                                    ct_readonly,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            )
            .child(
                resizable_panel()
                    .h_full()
                    .size_range(px(200.)..Pixels::MAX)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .min_w_0()
                            .min_h_0()
                            .pl_1p5()
                            .child(render_pane_card(
                                "asym-kem-ss-pane",
                                s.asymmetric.shared_secret,
                                None,
                                Some(Self::render_pane_meta(
                                    ss_bytes,
                                    Some(ss_copy.into_any_element()),
                                    cx,
                                )),
                                Self::render_mono_textarea(
                                    "asym-kem-ss",
                                    "asym-kem-ss",
                                    s.asymmetric.shared_secret,
                                    &common.kem_ss,
                                    true,
                                    cx,
                                ),
                                cx,
                            )),
                    ),
            );

        self.wrap_panel(toolbar, split, cx)
    }

    fn wrap_panel(
        &self,
        toolbar: impl IntoElement,
        split: impl IntoElement,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        v_flex()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(toolbar)
            .when_some(self.render_error_alert(cx), |this, alert| this.child(alert))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .size_full()
                    .min_w_0()
                    .min_h_0()
                    .p_4()
                    .child(split),
            )
    }
}

fn standard_key_hint(format: StandardKeyFormat) -> Option<BytesFormat> {
    match format {
        StandardKeyFormat::Pem => None,
        StandardKeyFormat::Base64 => Some(BytesFormat::Base64),
        StandardKeyFormat::Hex => Some(BytesFormat::Hex),
    }
}
