use cipher_core::{
    asymmetric::{
        rsa_decrypt, rsa_encrypt, rsa_generate_keypair, rsa_sign, rsa_verify, sm2_decrypt,
        sm2_encrypt, sm2_generate_keypair, sm2_sign, sm2_verify,
    },
    decode_bytes, encode_bytes,
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, ElementId, Entity, InteractiveElement as _,
    IntoElement, ParentElement as _, Pixels, Render, Styled as _, Subscription, Window,
    assets::IconName,
    component::{
        ActiveTheme as _, Disableable as _, Icon, Selectable as _, Sizable as _,
        alert::Alert,
        button::{Button, ButtonGroup, ButtonVariants as _},
        h_flex, h_resizable,
        input::{Input, InputEvent, Textarea, TextareaState},
        resizable_panel,
        select::{SearchableVec, Select, SelectEvent, SelectState},
        tab::{Tab, TabBar},
        tag::Tag,
        v_flex,
    },
    div,
    prelude::FluentBuilder as _,
    px, relative,
};

use crate::{
    i18n,
    settings::{AppPreferences, current_locale, current_strings},
    shared::{
        TaskStatus,
        io_pane::{pane_copy_button_localized, render_pane_card},
    },
};

use super::state::{
    AlgoBuffers, AsymmetricAlgo, AsymmetricCryptoOp, AsymmetricError, AsymmetricSignOp,
    AsymmetricTab, RsaState, Sm2State, VerifyResult, parse_binary_format, parse_rsa_key_bits,
    parse_rsa_key_format, parse_rsa_padding, parse_rsa_sign_scheme, parse_sm2_cipher_order,
    parse_sm2_key_format,
};

pub struct AsymmetricView {
    active_algo: AsymmetricAlgo,
    active_tab: AsymmetricTab,
    sm2: Sm2State,
    rsa: RsaState,
    _subscriptions: Vec<Subscription>,
}

impl AsymmetricView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let locale = current_locale(cx);
        let sm2 = Sm2State::new(window, locale, cx);
        let rsa = RsaState::new(window, locale, cx);
        let mut subscriptions = Vec::new();

        subscriptions.push(
            cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
                this.sync_locale(window, cx);
            }),
        );

        // SM2 parameter selectors
        subscriptions.push(cx.subscribe_in(
            &sm2.key_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_sm2_key_format(label)
                {
                    this.sm2.key_format = fmt;
                    this.sm2.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sm2.cipher_order_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(order) = parse_sm2_cipher_order(label)
                {
                    this.sm2.cipher_order = order;
                    this.sm2.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sm2.common.cipher_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_binary_format(label)
                {
                    this.sm2.common.cipher_format = fmt;
                    this.sm2.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sm2.common.sig_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_binary_format(label)
                {
                    this.sm2.common.sig_format = fmt;
                    this.sm2.common.verify_result = None;
                    this.sm2.common.error = None;
                    cx.notify();
                }
            },
        ));

        // RSA parameter selectors
        subscriptions.push(cx.subscribe_in(
            &rsa.bits_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(bits) = parse_rsa_key_bits(label)
                {
                    this.rsa.key_bits = bits;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &rsa.key_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_rsa_key_format(label)
                {
                    this.rsa.key_format = fmt;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &rsa.padding_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(pad) = parse_rsa_padding(label)
                {
                    this.rsa.padding = pad;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &rsa.sign_scheme_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(scheme) = parse_rsa_sign_scheme(label)
                {
                    this.rsa.sign_scheme = scheme;
                    this.rsa.common.verify_result = None;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &rsa.common.cipher_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_binary_format(label)
                {
                    this.rsa.common.cipher_format = fmt;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &rsa.common.sig_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) = parse_binary_format(label)
                {
                    this.rsa.common.sig_format = fmt;
                    this.rsa.common.verify_result = None;
                    this.rsa.common.error = None;
                    cx.notify();
                }
            },
        ));

        // Clear stale verify badge when message, signature, or SM2 User ID changes.
        subscriptions.push(cx.subscribe_in(
            &sm2.user_id_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::Change) && this.sm2.common.verify_result.is_some() {
                    this.sm2.common.verify_result = None;
                    cx.notify();
                }
            },
        ));
        for (algo, buffers) in [
            (AsymmetricAlgo::Sm2, &sm2.common),
            (AsymmetricAlgo::Rsa, &rsa.common),
        ] {
            for entity in [&buffers.sign_msg, &buffers.sig_out] {
                subscriptions.push(cx.subscribe_in(
                    entity,
                    window,
                    move |this, _, ev: &InputEvent, _, cx| {
                        if matches!(ev, InputEvent::Change) {
                            let common = this.buffers_mut_for(algo);
                            if common.verify_result.is_some() {
                                common.verify_result = None;
                                cx.notify();
                            }
                        }
                    },
                ));
            }
        }

        Self {
            active_algo: AsymmetricAlgo::Sm2,
            active_tab: AsymmetricTab::Keys,
            sm2,
            rsa,
            _subscriptions: subscriptions,
        }
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        self.sm2.common.sync_locale(locale, window, cx);
        self.rsa.common.sync_locale(locale, window, cx);
        self.sm2.user_id_input.update(cx, |state, cx| {
            state.set_placeholder(s.asymmetric.user_id_placeholder, window, cx);
        });
        cx.notify();
    }

    pub fn execute_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_tab {
            AsymmetricTab::Keys => self.generate_keypair(window, cx),
            AsymmetricTab::Crypto => match self.active_buffers().crypto_op {
                AsymmetricCryptoOp::Encrypt => self.encrypt(window, cx),
                AsymmetricCryptoOp::Decrypt => self.decrypt(window, cx),
            },
            AsymmetricTab::Sign => match self.active_buffers().sign_op {
                AsymmetricSignOp::Sign => self.sign(window, cx),
                AsymmetricSignOp::Verify => self.verify(window, cx),
            },
        }
    }

    pub fn swap_io(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_tab != AsymmetricTab::Crypto {
            return;
        }
        let common = self.active_buffers_mut();
        let output = common.crypto_out.read(cx).value();
        common
            .crypto_in
            .update(cx, |state, cx| state.set_value(output, window, cx));
        common
            .crypto_out
            .update(cx, |state, cx| state.set_value("", window, cx));
        common.error = None;
        cx.notify();
    }

    pub fn copy_output(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let common = self.active_buffers();
        let value = match self.active_tab {
            AsymmetricTab::Keys => common.pub_key.read(cx).value(),
            AsymmetricTab::Crypto => common.crypto_out.read(cx).value(),
            AsymmetricTab::Sign => common.sig_out.read(cx).value(),
        };
        if !value.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
        }
    }

    pub fn clear_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.active_tab;
        let common = self.active_buffers_mut();
        match tab {
            AsymmetricTab::Keys => {
                common
                    .pub_key
                    .update(cx, |state, cx| state.set_value("", window, cx));
                common
                    .priv_key
                    .update(cx, |state, cx| state.set_value("", window, cx));
            }
            AsymmetricTab::Crypto => {
                common
                    .crypto_in
                    .update(cx, |state, cx| state.set_value("", window, cx));
                common
                    .crypto_out
                    .update(cx, |state, cx| state.set_value("", window, cx));
            }
            AsymmetricTab::Sign => {
                common
                    .sign_msg
                    .update(cx, |state, cx| state.set_value("", window, cx));
                common
                    .sig_out
                    .update(cx, |state, cx| state.set_value("", window, cx));
                common.verify_result = None;
            }
        }
        common.error = None;
        if matches!(common.keygen_status, TaskStatus::Failed(_)) {
            common.keygen_status = TaskStatus::Idle;
        }
        cx.notify();
    }

    pub fn status_text(&self, cx: &App) -> (String, String) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        let left = i18n::status_asymmetric(
            locale,
            self.active_algo.display_name(),
            self.active_tab.display_name(locale),
        );
        let common = self.active_buffers();
        let right =
            if common.error.is_some() || matches!(common.keygen_status, TaskStatus::Failed(_)) {
                s.common.error
            } else if self.active_tab == AsymmetricTab::Sign
                && let Some(result) = common.verify_result
            {
                match result {
                    VerifyResult::Passed => s.asymmetric.verify_passed,
                    VerifyResult::Failed => s.asymmetric.verify_failed,
                }
            } else if common.keygen_status == TaskStatus::Running {
                s.common.generating
            } else {
                s.common.ready
            };
        (left, right.to_string())
    }

    fn active_buffers(&self) -> &AlgoBuffers {
        match self.active_algo {
            AsymmetricAlgo::Sm2 => &self.sm2.common,
            AsymmetricAlgo::Rsa => &self.rsa.common,
        }
    }

    fn active_buffers_mut(&mut self) -> &mut AlgoBuffers {
        match self.active_algo {
            AsymmetricAlgo::Sm2 => &mut self.sm2.common,
            AsymmetricAlgo::Rsa => &mut self.rsa.common,
        }
    }

    fn buffers_mut_for(&mut self, algo: AsymmetricAlgo) -> &mut AlgoBuffers {
        match algo {
            AsymmetricAlgo::Sm2 => &mut self.sm2.common,
            AsymmetricAlgo::Rsa => &mut self.rsa.common,
        }
    }

    fn generate_keypair(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        if self.buffers_mut_for(algo).keygen_status == TaskStatus::Running {
            return;
        }

        let revision = self.buffers_mut_for(algo).begin_keygen();
        cx.notify();

        let task = match algo {
            AsymmetricAlgo::Sm2 => {
                let format = self.sm2.key_format;
                cx.background_spawn(async move { sm2_generate_keypair(format) })
            }
            AsymmetricAlgo::Rsa => {
                let bits = self.rsa.key_bits;
                let format = self.rsa.key_format;
                cx.background_spawn(async move { rsa_generate_keypair(bits, format) })
            }
        };

        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let locale = current_locale(cx);
                let common = this.buffers_mut_for(algo);
                if !common.is_current_keygen(revision) {
                    return;
                }

                match result {
                    Ok(keypair) => match keypair.private_key_utf8() {
                        Ok(priv_text) => {
                            let pub_text = keypair.public_key.clone();
                            let priv_owned = priv_text.to_string();
                            common
                                .pub_key
                                .update(cx, |state, cx| state.set_value(pub_text, window, cx));
                            common
                                .priv_key
                                .update(cx, |state, cx| state.set_value(priv_owned, window, cx));
                            common.keygen_status = TaskStatus::Idle;
                            common.error = None;
                        }
                        Err(err) => {
                            let err = AsymmetricError::from_cipher_error(&err);
                            common.keygen_status = TaskStatus::Failed(err.message(locale));
                            common.error = Some(err);
                        }
                    },
                    Err(err) => {
                        let err = AsymmetricError::from_cipher_error(&err);
                        common.keygen_status = TaskStatus::Failed(err.message(locale));
                        common.error = Some(err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn encrypt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        let pub_key = self
            .active_buffers()
            .pub_key
            .read(cx)
            .value()
            .trim()
            .to_string();
        if pub_key.is_empty() {
            self.active_buffers_mut().error = Some(AsymmetricError::NeedPublicKey);
            cx.notify();
            return;
        }

        let plaintext = self.active_buffers().crypto_in.read(cx).value().to_string();
        let cipher_format = self.active_buffers().cipher_format;

        let result = match algo {
            AsymmetricAlgo::Sm2 => {
                sm2_encrypt(&pub_key, plaintext.as_bytes(), self.sm2.cipher_order)
            }
            AsymmetricAlgo::Rsa => rsa_encrypt(&pub_key, plaintext.as_bytes(), self.rsa.padding),
        };

        let common = self.active_buffers_mut();
        match result {
            Ok(bytes) => {
                let encoded = encode_bytes(&bytes, cipher_format);
                common
                    .crypto_out
                    .update(cx, |state, cx| state.set_value(encoded, window, cx));
                common.error = None;
            }
            Err(err) => {
                common.error = Some(AsymmetricError::from_cipher_error(&err));
            }
        }
        cx.notify();
    }

    fn decrypt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        let priv_key = self
            .active_buffers()
            .priv_key
            .read(cx)
            .value()
            .trim()
            .to_string();
        if priv_key.is_empty() {
            self.active_buffers_mut().error = Some(AsymmetricError::NeedPrivateKey);
            cx.notify();
            return;
        }

        let cipher_text = self.active_buffers().crypto_in.read(cx).value().to_string();
        let cipher_format = self.active_buffers().cipher_format;

        let ciphertext = match decode_bytes(&cipher_text, cipher_format) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.active_buffers_mut().error = Some(AsymmetricError::from_cipher_error(&err));
                cx.notify();
                return;
            }
        };

        let result = match algo {
            AsymmetricAlgo::Sm2 => sm2_decrypt(&priv_key, &ciphertext, self.sm2.cipher_order),
            AsymmetricAlgo::Rsa => rsa_decrypt(&priv_key, &ciphertext, self.rsa.padding),
        };

        let common = self.active_buffers_mut();
        match result {
            Ok(bytes) => {
                let text = String::from_utf8(bytes)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                common
                    .crypto_out
                    .update(cx, |state, cx| state.set_value(text, window, cx));
                common.error = None;
            }
            Err(err) => {
                common.error = Some(AsymmetricError::from_cipher_error(&err));
            }
        }
        cx.notify();
    }

    fn sign(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        let priv_key = self
            .active_buffers()
            .priv_key
            .read(cx)
            .value()
            .trim()
            .to_string();
        if priv_key.is_empty() {
            let common = self.active_buffers_mut();
            common.verify_result = None;
            common.error = Some(AsymmetricError::NeedPrivateKey);
            cx.notify();
            return;
        }

        let message = self.active_buffers().sign_msg.read(cx).value().to_string();
        let sig_format = self.active_buffers().sig_format;

        let result = match algo {
            AsymmetricAlgo::Sm2 => {
                let user_id = self.sm2.user_id_input.read(cx).value().to_string();
                sm2_sign(&priv_key, &user_id, message.as_bytes())
            }
            AsymmetricAlgo::Rsa => rsa_sign(&priv_key, message.as_bytes(), self.rsa.sign_scheme),
        };

        let common = self.active_buffers_mut();
        common.verify_result = None;
        match result {
            Ok(bytes) => {
                let encoded = encode_bytes(&bytes, sig_format);
                common
                    .sig_out
                    .update(cx, |state, cx| state.set_value(encoded, window, cx));
                common.error = None;
            }
            Err(err) => {
                common.error = Some(AsymmetricError::from_cipher_error(&err));
            }
        }
        cx.notify();
    }

    fn verify(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        let pub_key = self
            .active_buffers()
            .pub_key
            .read(cx)
            .value()
            .trim()
            .to_string();
        if pub_key.is_empty() {
            let common = self.active_buffers_mut();
            common.verify_result = None;
            common.error = Some(AsymmetricError::NeedPublicKey);
            cx.notify();
            return;
        }

        let message = self.active_buffers().sign_msg.read(cx).value().to_string();
        let sig_text = self.active_buffers().sig_out.read(cx).value().to_string();
        let sig_format = self.active_buffers().sig_format;

        let sig_bytes = match decode_bytes(&sig_text, sig_format) {
            Ok(bytes) => bytes,
            Err(err) => {
                let common = self.active_buffers_mut();
                common.verify_result = None;
                common.error = Some(AsymmetricError::from_cipher_error(&err));
                cx.notify();
                return;
            }
        };

        let result = match algo {
            AsymmetricAlgo::Sm2 => {
                let user_id = self.sm2.user_id_input.read(cx).value().to_string();
                sm2_verify(&pub_key, &user_id, message.as_bytes(), &sig_bytes)
            }
            AsymmetricAlgo::Rsa => rsa_verify(
                &pub_key,
                message.as_bytes(),
                &sig_bytes,
                self.rsa.sign_scheme,
            ),
        };

        let common = self.active_buffers_mut();
        match result {
            Ok(true) => {
                common.verify_result = Some(VerifyResult::Passed);
                common.error = None;
            }
            Ok(false) => {
                common.verify_result = Some(VerifyResult::Failed);
                common.error = None;
            }
            Err(err) => {
                common.verify_result = None;
                common.error = Some(AsymmetricError::from_cipher_error(&err));
            }
        }
        cx.notify();
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let algo_group = ButtonGroup::new("asym-algo-group")
            .outline()
            .small()
            .child(
                Button::new("asym-algo-sm2")
                    .label("SM2")
                    .selected(self.active_algo == AsymmetricAlgo::Sm2),
            )
            .child(
                Button::new("asym-algo-rsa")
                    .label("RSA")
                    .selected(self.active_algo == AsymmetricAlgo::Rsa),
            )
            .on_click(cx.listener(|this, idxs: &Vec<usize>, _, cx| {
                if idxs.contains(&0) {
                    this.active_algo = AsymmetricAlgo::Sm2;
                } else if idxs.contains(&1) {
                    this.active_algo = AsymmetricAlgo::Rsa;
                }
                cx.notify();
            }));

        let tabs = TabBar::new("asym-tabs")
            .segmented()
            .small()
            .selected_index(self.active_tab.index())
            .on_click(cx.listener(|this, ix: &usize, _, cx| {
                let next = AsymmetricTab::from_index(*ix);
                if this.active_tab != next {
                    this.active_tab = next;
                    cx.notify();
                }
            }))
            .child(Tab::new().label(s.asymmetric.tab_keys))
            .child(Tab::new().label(s.asymmetric.tab_crypto))
            .child(Tab::new().label(s.asymmetric.tab_sign));

        h_flex()
            .flex_shrink_0()
            .px_4()
            .py_2p5()
            .items_center()
            .justify_between()
            .gap_3()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .flex_wrap()
                    .child(algo_group)
                    .child(tabs),
            )
    }

    fn render_error_alert(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let locale = current_locale(cx);
        let message = self.active_buffers().error.as_ref()?.message(locale);
        Some(
            div().px_4().pt_3().flex_shrink_0().child(
                Alert::error("asym-error-alert", message)
                    .visible(true)
                    .on_close(cx.listener(|this, _, _, cx| {
                        let common = this.active_buffers_mut();
                        common.error = None;
                        if matches!(common.keygen_status, TaskStatus::Failed(_)) {
                            common.keygen_status = TaskStatus::Idle;
                        }
                        cx.notify();
                    })),
            ),
        )
    }

    fn render_select(
        id: impl Into<ElementId>,
        width: Pixels,
        state: &Entity<SelectState<SearchableVec<&'static str>>>,
    ) -> impl IntoElement {
        div()
            .w(width)
            .flex_shrink_0()
            .child(Select::new(state).id(id).small())
    }

    fn render_labeled_select(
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

    fn render_keys_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
                                Some(pub_copy.into_any_element()),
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
                                Some(priv_copy.into_any_element()),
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

    fn render_crypto_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
                            common.error = None;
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
                                None,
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
                                Some(out_copy.into_any_element()),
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

    fn render_sign_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let s = current_strings(cx);
        let common = self.active_buffers();

        let mut left_controls = h_flex().items_center().gap_2().flex_wrap();
        match self.active_algo {
            AsymmetricAlgo::Sm2 => {
                left_controls = left_controls.child(
                    h_flex()
                        .items_center()
                        .gap_1p5()
                        .flex_shrink_0()
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .whitespace_nowrap()
                                .child(s.asymmetric.user_id_label),
                        )
                        .child(
                            Input::new(&self.sm2.user_id_input)
                                .id("asym-sm2-uid")
                                .w_40()
                                .small()
                                .font_family(cx.theme().mono_font_family.clone())
                                .text_size(cx.theme().mono_font_size),
                        ),
                );
            }
            AsymmetricAlgo::Rsa => {
                left_controls = left_controls.child(Self::render_select(
                    "asym-rsa-sign-scheme",
                    px(164.),
                    &self.rsa.sign_scheme_select,
                ));
            }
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
                            common.error = None;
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
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.execute_primary(window, cx);
                    })),
            );

        let verify_tag = common.verify_result.map(|result| {
            let tag = match result {
                VerifyResult::Passed => Tag::success()
                    .small()
                    .outline()
                    .child(s.asymmetric.verify_passed),
                VerifyResult::Failed => Tag::danger()
                    .small()
                    .outline()
                    .child(s.asymmetric.verify_failed),
            };
            div().id("asym-verify-tag").flex_shrink_0().child(tag)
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
                                None,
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
                                Some(sig_copy.into_any_element()),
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

impl Render for AsymmetricView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let panel = match self.active_tab {
            AsymmetricTab::Keys => self.render_keys_panel(cx).into_any_element(),
            AsymmetricTab::Crypto => self.render_crypto_panel(cx).into_any_element(),
            AsymmetricTab::Sign => self.render_sign_panel(cx).into_any_element(),
        };

        v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .child(self.render_top_bar(cx))
            .child(panel)
    }
}
