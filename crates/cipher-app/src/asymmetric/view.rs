use cipher_core::asymmetric::{
    MlDsaParam, MlKemParam, RsaKeyBits, RsaKeyFormat, RsaPadding, RsaSignScheme, SlhDsaParam,
    Sm2CipherOrder, Sm2KeyFormat, StandardKeyFormat,
};
use gpui_kit::{
    App, AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Styled as _,
    Subscription, Window,
    component::{
        ActiveTheme as _, Sizable as _,
        alert::Alert,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::InputEvent,
        select::{SearchableVec, Select, SelectEvent, SelectGroup, SelectState},
        tab::{Tab, TabBar},
        v_flex,
    },
    div, px,
};

use crate::{
    i18n,
    settings::{AppPreferences, current_locale, current_strings},
};

use super::state::{
    AlgoBuffers, AlgoSelectItem, AsymmetricAlgo, AsymmetricTab, Ed25519State, MlDsaState,
    MlKemState, ParamSelectItem, RsaState, SlhDsaState, Sm2State, build_algo_select_items,
    parse_binary_format, parse_by_display, slh_dsa_short_label,
};

pub struct AsymmetricView {
    pub(super) active_algo: AsymmetricAlgo,
    pub(super) algo_select: Entity<SelectState<SearchableVec<SelectGroup<AlgoSelectItem>>>>,
    pub(super) sm2: Sm2State,
    pub(super) rsa: RsaState,
    pub(super) ed25519: Ed25519State,
    pub(super) ml_kem: MlKemState,
    pub(super) ml_dsa: MlDsaState,
    pub(super) slh_dsa: SlhDsaState,
    _subscriptions: Vec<Subscription>,
}

impl AsymmetricView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let locale = current_locale(cx);
        let algo_select = cx.new(|cx| {
            SelectState::new(
                build_algo_select_items(locale),
                Some(gpui_kit::component::IndexPath::default()),
                window,
                cx,
            )
        });
        let sm2 = Sm2State::new(window, locale, cx);
        let rsa = RsaState::new(window, locale, cx);
        let ed25519 = Ed25519State::new(window, locale, cx);
        let ml_kem = MlKemState::new(window, locale, cx);
        let ml_dsa = MlDsaState::new(
            AsymmetricAlgo::MlDsa,
            MlDsaParam::ALL,
            MlDsaParam::default(),
            MlDsaParam::display_name,
            window,
            locale,
            cx,
        );
        let slh_dsa = SlhDsaState::new(
            AsymmetricAlgo::SlhDsa,
            SlhDsaParam::ALL,
            SlhDsaParam::default(),
            slh_dsa_short_label,
            window,
            locale,
            cx,
        );

        let mut subs = Vec::new();
        subs.push(
            cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
                this.sync_locale(window, cx);
            }),
        );
        subs.push(cx.subscribe_in(
            &algo_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<SelectGroup<AlgoSelectItem>>>, _, cx| {
                if let SelectEvent::Confirm(Some(next)) = ev
                    && this.active_algo != *next
                {
                    this.active_algo = *next;
                    let common = this.buffers_mut_for(*next);
                    common.clear_error();
                    common.verify_result = None;
                    cx.notify();
                }
            },
        ));

        Self::subscribe_sm2_and_rsa(&sm2, &rsa, window, cx, &mut subs);
        Self::subscribe_ed_and_pqc(&ed25519, &ml_kem, &ml_dsa, &slh_dsa, window, cx, &mut subs);

        for algo in AsymmetricAlgo::ALL {
            let common = match algo {
                AsymmetricAlgo::Sm2 => &sm2.common,
                AsymmetricAlgo::Rsa => &rsa.common,
                AsymmetricAlgo::Ed25519 => &ed25519.common,
                AsymmetricAlgo::MlKem => &ml_kem.common,
                AsymmetricAlgo::MlDsa => &ml_dsa.common,
                AsymmetricAlgo::SlhDsa => &slh_dsa.common,
            };
            subs.push(cx.subscribe_in(
                &common.cipher_fmt_select,
                window,
                move |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, window, cx| {
                    if let SelectEvent::Confirm(Some(label)) = ev
                        && let Some(fmt) = parse_binary_format(label)
                    {
                        this.on_cipher_format_change(algo, fmt, window, cx);
                    }
                },
            ));
            subs.push(cx.subscribe_in(
                &common.sig_fmt_select,
                window,
                move |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, window, cx| {
                    if let SelectEvent::Confirm(Some(label)) = ev
                        && let Some(fmt) = parse_binary_format(label)
                    {
                        this.on_sig_format_change(algo, fmt, window, cx);
                    }
                },
            ));
            subs.push(cx.subscribe_in(
                &common.kem_fmt_select,
                window,
                move |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, window, cx| {
                    if let SelectEvent::Confirm(Some(label)) = ev
                        && let Some(fmt) = parse_binary_format(label)
                    {
                        this.on_kem_format_change(algo, fmt, window, cx);
                    }
                },
            ));
            for entity in [&common.sign_msg, &common.sig_out] {
                subs.push(cx.subscribe_in(
                    entity,
                    window,
                    move |this, _, ev: &InputEvent, _, cx| {
                        if matches!(ev, InputEvent::Change) {
                            let common = this.buffers_mut_for(algo);
                            if common.verify_result.is_some() {
                                common.verify_result = None;
                            }
                            cx.notify();
                        }
                    },
                ));
            }
            for entity in [
                &common.pub_key,
                &common.priv_key,
                &common.crypto_in,
                &common.kem_ct,
            ] {
                subs.push(
                    cx.subscribe_in(entity, window, |_, _, ev: &InputEvent, _, cx| {
                        if matches!(ev, InputEvent::Change) {
                            cx.notify();
                        }
                    }),
                );
            }
        }

        Self {
            active_algo: AsymmetricAlgo::Sm2,
            algo_select,
            sm2,
            rsa,
            ed25519,
            ml_kem,
            ml_dsa,
            slh_dsa,
            _subscriptions: subs,
        }
    }

    fn subscribe_sm2_and_rsa(
        sm2: &Sm2State,
        rsa: &RsaState,
        window: &mut Window,
        cx: &mut Context<Self>,
        subs: &mut Vec<Subscription>,
    ) {
        subs.push(cx.subscribe_in(
            &sm2.key_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) =
                        parse_by_display(Sm2KeyFormat::ALL, label, Sm2KeyFormat::display_name)
                {
                    this.sm2.key_format = fmt;
                    this.sm2.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &sm2.cipher_order_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(order) =
                        parse_by_display(Sm2CipherOrder::ALL, label, Sm2CipherOrder::display_name)
                {
                    this.sm2.cipher_order = order;
                    this.sm2.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &sm2.user_id_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::Change) && this.sm2.common.verify_result.is_some() {
                    this.sm2.common.verify_result = None;
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &rsa.bits_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(bits) =
                        parse_by_display(RsaKeyBits::ALL, label, RsaKeyBits::display_name)
                {
                    this.rsa.key_bits = bits;
                    this.rsa.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &rsa.key_fmt_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(fmt) =
                        parse_by_display(RsaKeyFormat::ALL, label, RsaKeyFormat::display_name)
                {
                    this.rsa.key_format = fmt;
                    this.rsa.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &rsa.padding_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(pad) =
                        parse_by_display(RsaPadding::ALL, label, RsaPadding::display_name)
                {
                    this.rsa.padding = pad;
                    this.rsa.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &rsa.sign_scheme_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = ev
                    && let Some(scheme) =
                        parse_by_display(RsaSignScheme::ALL, label, RsaSignScheme::display_name)
                {
                    this.rsa.sign_scheme = scheme;
                    this.rsa.common.verify_result = None;
                    this.rsa.common.clear_error();
                    cx.notify();
                }
            },
        ));
    }

    fn subscribe_ed_and_pqc(
        ed25519: &Ed25519State,
        ml_kem: &MlKemState,
        ml_dsa: &MlDsaState,
        slh_dsa: &SlhDsaState,
        window: &mut Window,
        cx: &mut Context<Self>,
        subs: &mut Vec<Subscription>,
    ) {
        for (algo, key_fmt_select) in [
            (AsymmetricAlgo::Ed25519, &ed25519.key_fmt_select),
            (AsymmetricAlgo::MlKem, &ml_kem.key_fmt_select),
            (AsymmetricAlgo::MlDsa, &ml_dsa.key_fmt_select),
            (AsymmetricAlgo::SlhDsa, &slh_dsa.key_fmt_select),
        ] {
            subs.push(cx.subscribe_in(
                key_fmt_select,
                window,
                move |this, _, ev: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                    if let SelectEvent::Confirm(Some(label)) = ev
                        && let Some(fmt) = parse_by_display(
                            StandardKeyFormat::ALL,
                            label,
                            StandardKeyFormat::display_name,
                        )
                    {
                        match algo {
                            AsymmetricAlgo::Ed25519 => this.ed25519.key_format = fmt,
                            AsymmetricAlgo::MlKem => this.ml_kem.key_format = fmt,
                            AsymmetricAlgo::MlDsa => this.ml_dsa.key_format = fmt,
                            AsymmetricAlgo::SlhDsa => this.slh_dsa.key_format = fmt,
                            _ => {}
                        }
                        this.buffers_mut_for(algo).clear_error();
                        cx.notify();
                    }
                },
            ));
        }

        subs.push(cx.subscribe_in(
            &ml_kem.param_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<ParamSelectItem<MlKemParam>>>, _, cx| {
                if let SelectEvent::Confirm(Some(param)) = ev {
                    this.ml_kem.param = *param;
                    this.ml_kem.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &ml_dsa.param_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<ParamSelectItem<MlDsaParam>>>, _, cx| {
                if let SelectEvent::Confirm(Some(param)) = ev {
                    this.ml_dsa.param = *param;
                    this.ml_dsa.common.verify_result = None;
                    this.ml_dsa.common.clear_error();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &slh_dsa.param_select,
            window,
            |this, _, ev: &SelectEvent<SearchableVec<ParamSelectItem<SlhDsaParam>>>, _, cx| {
                if let SelectEvent::Confirm(Some(param)) = ev {
                    this.slh_dsa.param = *param;
                    this.slh_dsa.common.verify_result = None;
                    this.slh_dsa.common.clear_error();
                    cx.notify();
                }
            },
        ));

        for (algo, context_input) in [
            (AsymmetricAlgo::MlDsa, &ml_dsa.context_input),
            (AsymmetricAlgo::SlhDsa, &slh_dsa.context_input),
        ] {
            subs.push(cx.subscribe_in(
                context_input,
                window,
                move |this, _, ev: &InputEvent, _, cx| {
                    if matches!(ev, InputEvent::Change) {
                        let common = this.buffers_mut_for(algo);
                        common.verify_result = None;
                        common.clear_error();
                        cx.notify();
                    }
                },
            ));
        }
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        let selected_algo = self.active_algo;
        self.algo_select.update(cx, |state, cx| {
            state.set_items(build_algo_select_items(locale), window, cx);
            state.set_selected_value(&selected_algo, window, cx);
        });
        self.sm2.common.sync_locale(locale, window, cx);
        self.rsa.common.sync_locale(locale, window, cx);
        self.ed25519.common.sync_locale(locale, window, cx);
        self.ml_kem.common.sync_locale(locale, window, cx);
        self.ml_dsa.common.sync_locale(locale, window, cx);
        self.slh_dsa.common.sync_locale(locale, window, cx);
        self.sm2.user_id_input.update(cx, |state, cx| {
            state.set_placeholder(s.asymmetric.user_id_placeholder, window, cx);
        });
        self.ml_dsa.context_input.update(cx, |state, cx| {
            state.set_placeholder(s.asymmetric.context_placeholder, window, cx);
        });
        self.slh_dsa.context_input.update(cx, |state, cx| {
            state.set_placeholder(s.asymmetric.context_placeholder, window, cx);
        });
        cx.notify();
    }

    pub(super) fn active_tab(&self) -> AsymmetricTab {
        self.active_buffers().active_tab
    }

    pub(super) fn active_algo_display_name(&self) -> &'static str {
        match self.active_algo {
            AsymmetricAlgo::Sm2 => "SM2",
            AsymmetricAlgo::Rsa => "RSA",
            AsymmetricAlgo::Ed25519 => "Ed25519",
            AsymmetricAlgo::MlKem => self.ml_kem.param.display_name(),
            AsymmetricAlgo::MlDsa => self.ml_dsa.param.display_name(),
            AsymmetricAlgo::SlhDsa => self.slh_dsa.param.display_name(),
        }
    }

    pub(super) fn active_buffers(&self) -> &AlgoBuffers {
        self.buffers_for(self.active_algo)
    }

    pub(super) fn buffers_for(&self, algo: AsymmetricAlgo) -> &AlgoBuffers {
        match algo {
            AsymmetricAlgo::Sm2 => &self.sm2.common,
            AsymmetricAlgo::Rsa => &self.rsa.common,
            AsymmetricAlgo::Ed25519 => &self.ed25519.common,
            AsymmetricAlgo::MlKem => &self.ml_kem.common,
            AsymmetricAlgo::MlDsa => &self.ml_dsa.common,
            AsymmetricAlgo::SlhDsa => &self.slh_dsa.common,
        }
    }

    pub(super) fn active_buffers_mut(&mut self) -> &mut AlgoBuffers {
        self.buffers_mut_for(self.active_algo)
    }

    pub(super) fn buffers_mut_for(&mut self, algo: AsymmetricAlgo) -> &mut AlgoBuffers {
        match algo {
            AsymmetricAlgo::Sm2 => &mut self.sm2.common,
            AsymmetricAlgo::Rsa => &mut self.rsa.common,
            AsymmetricAlgo::Ed25519 => &mut self.ed25519.common,
            AsymmetricAlgo::MlKem => &mut self.ml_kem.common,
            AsymmetricAlgo::MlDsa => &mut self.ml_dsa.common,
            AsymmetricAlgo::SlhDsa => &mut self.slh_dsa.common,
        }
    }

    fn render_param_select(&self, cx: &App) -> Option<gpui_kit::AnyElement> {
        use gpui_kit::IntoElement as _;
        let label = current_strings(cx).asymmetric.param_label;
        fn wrap<T: Copy + PartialEq + 'static>(
            width: f32,
            state: &Entity<SelectState<SearchableVec<ParamSelectItem<T>>>>,
            label: &'static str,
            max_h: Option<gpui_kit::Rems>,
        ) -> gpui_kit::AnyElement {
            let mut select = Select::new(state)
                .id("asym-param-select")
                .accessibility_id("asym-param-select")
                .accessibility_label(label)
                .small();
            if let Some(h) = max_h {
                select = select.menu_max_h(h);
            }
            div()
                .w(px(width))
                .flex_shrink_0()
                .child(select)
                .into_any_element()
        }
        Some(match self.active_algo {
            AsymmetricAlgo::MlKem => wrap(140., &self.ml_kem.param_select, label, None),
            AsymmetricAlgo::MlDsa => wrap(128., &self.ml_dsa.param_select, label, None),
            AsymmetricAlgo::SlhDsa => wrap(
                136.,
                &self.slh_dsa.param_select,
                label,
                Some(gpui_kit::rems(24.)),
            ),
            _ => return None,
        })
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        let algo = self.active_algo;
        let active_tab = self.active_tab();

        let algo_select = div().w(px(128.)).flex_shrink_0().child(
            Select::new(&self.algo_select)
                .id("asym-algo-select")
                .accessibility_id("asym-algo-select")
                .accessibility_label(s.nav.asymmetric)
                .menu_width(px(164.))
                .small(),
        );

        let mut tabs = TabBar::new("asym-tabs")
            .segmented()
            .small()
            .selected_index(active_tab.index_in(algo))
            .on_click(cx.listener(|this, ix: &usize, _, cx| {
                let algo = this.active_algo;
                let next = AsymmetricTab::from_index_in(algo, *ix);
                let common = this.buffers_mut_for(algo);
                if common.active_tab != next
                    || common.error.is_some()
                    || common.verify_result.is_some()
                {
                    common.active_tab = next;
                    common.clear_error();
                    common.verify_result = None;
                    cx.notify();
                }
            }));
        for tab in algo.tabs() {
            tabs = tabs.child(Tab::new().label(tab.display_name(locale)));
        }

        let mut left = h_flex()
            .items_center()
            .gap_2p5()
            .flex_wrap()
            .child(algo_select);
        if algo.has_params()
            && let Some(param_select) = self.render_param_select(cx)
        {
            left = left.child(param_select);
        }
        left = left.child(tabs);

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
            .child(left)
            .child(
                Button::new("asym-clear")
                    .label(s.common.clear)
                    .small()
                    .ghost()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.clear_all(window, cx);
                    })),
            )
    }

    pub(super) fn render_error_alert(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let locale = current_locale(cx);
        let message = self.active_buffers().error.as_ref()?.message(locale);
        Some(
            div().px_4().pt_3().flex_shrink_0().child(
                Alert::error("asym-error-alert", message)
                    .visible(true)
                    .on_close(cx.listener(|this, _, _, cx| {
                        let common = this.active_buffers_mut();
                        common.clear_error();
                        cx.notify();
                    })),
            ),
        )
    }
}

impl Render for AsymmetricView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let panel = match self.active_tab() {
            AsymmetricTab::Keys => self.render_keys_panel(cx).into_any_element(),
            AsymmetricTab::Crypto => self.render_crypto_panel(cx).into_any_element(),
            AsymmetricTab::Sign => self.render_sign_panel(cx).into_any_element(),
            AsymmetricTab::Kem => self.render_kem_panel(cx).into_any_element(),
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
