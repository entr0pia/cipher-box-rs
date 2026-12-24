use cipher_core::symmetric::{CipherMode, PaddingMode, SymmetricAlgorithm};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, Subscription, Window,
    component::{
        IndexPath,
        input::{InputState, TextareaState},
        select::{SearchableVec, SelectEvent, SelectState},
    },
};

use crate::{
    i18n::{self, Locale},
    settings::{AppPreferences, current_locale},
};

pub mod state;
mod view;

use self::state::{
    DEFAULT_PLAINTEXT, INPUT_FORMATS, KEY_IV_FORMATS, OUTPUT_FORMATS, SymmetricAction,
    SymmetricState, algorithm_items, format_items, index_of_format, mode_items, padding_items,
};

pub struct SymmetricView {
    pub(super) state: SymmetricState,
    last_locale: Locale,
    pub(super) algo_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) mode_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) padding_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) key_input: Entity<InputState>,
    pub(super) key_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) iv_input: Entity<InputState>,
    pub(super) iv_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) aad_input: Entity<InputState>,
    pub(super) input: Entity<TextareaState>,
    pub(super) in_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) output: Entity<TextareaState>,
    pub(super) out_fmt_select: Entity<SelectState<SearchableVec<&'static str>>>,
    _subscriptions: Vec<Subscription>,
}

impl SymmetricView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);

        let mut state = SymmetricState::default();
        let default_key = state.generate_random_key();
        let default_iv = state.generate_random_iv();

        let algo_ix = SymmetricAlgorithm::ALL
            .iter()
            .position(|a| *a == state.algorithm)
            .unwrap_or(0);
        let mode_ix = CipherMode::ALL
            .iter()
            .position(|m| *m == state.mode)
            .unwrap_or(0);
        let pad_ix = PaddingMode::ALL
            .iter()
            .position(|p| *p == state.padding)
            .unwrap_or(0);

        let algo_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(algorithm_items()),
                Some(IndexPath::default().row(algo_ix)),
                window,
                cx,
            )
        });
        let mode_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(mode_items(state.algorithm, locale)),
                Some(IndexPath::default().row(mode_ix)),
                window,
                cx,
            )
        });
        let padding_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(padding_items()),
                Some(IndexPath::default().row(pad_ix)),
                window,
                cx,
            )
        });

        let key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(state.key_placeholder(locale))
                .default_value(default_key)
        });
        let key_fmt_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(format_items(&KEY_IV_FORMATS, locale)),
                Some(IndexPath::default().row(index_of_format(&KEY_IV_FORMATS, state.key_format))),
                window,
                cx,
            )
        });

        let iv_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(state.iv_placeholder(locale))
                .default_value(default_iv)
        });
        let iv_fmt_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(format_items(&KEY_IV_FORMATS, locale)),
                Some(IndexPath::default().row(index_of_format(&KEY_IV_FORMATS, state.iv_format))),
                window,
                cx,
            )
        });

        let aad_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.symmetric.aad_placeholder));

        let input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.symmetric.input_placeholder)
                .default_value(DEFAULT_PLAINTEXT)
        });
        let in_fmt_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(format_items(&INPUT_FORMATS, locale)),
                Some(IndexPath::default().row(index_of_format(&INPUT_FORMATS, state.input_format))),
                window,
                cx,
            )
        });

        let output = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(s.symmetric.output_placeholder)
        });
        let out_fmt_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(format_items(&OUTPUT_FORMATS, locale)),
                Some(
                    IndexPath::default().row(index_of_format(&OUTPUT_FORMATS, state.output_format)),
                ),
                window,
                cx,
            )
        });

        let subscriptions = vec![
            cx.subscribe_in(&algo_select, window, Self::on_algo_event),
            cx.subscribe_in(&mode_select, window, Self::on_mode_event),
            cx.subscribe_in(&padding_select, window, Self::on_padding_event),
            cx.subscribe_in(&key_fmt_select, window, Self::on_key_fmt_event),
            cx.subscribe_in(&iv_fmt_select, window, Self::on_iv_fmt_event),
            cx.subscribe_in(&in_fmt_select, window, Self::on_in_fmt_event),
            cx.subscribe_in(&out_fmt_select, window, Self::on_out_fmt_event),
            cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
                this.sync_locale(window, cx);
            }),
        ];

        let mut view = Self {
            state,
            last_locale: locale,
            algo_select,
            mode_select,
            padding_select,
            key_input,
            key_fmt_select,
            iv_input,
            iv_fmt_select,
            aad_input,
            input,
            in_fmt_select,
            output,
            out_fmt_select,
            _subscriptions: subscriptions,
        };
        view.run_cipher(true, window, cx);
        view
    }

    pub fn execute_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let is_encrypt = self.state.operation == SymmetricAction::Encrypt;
        self.run_cipher(is_encrypt, window, cx);
    }

    pub(super) fn set_operation(&mut self, operation: SymmetricAction, cx: &mut Context<Self>) {
        if self.state.operation != operation || self.state.error.is_some() {
            self.state.set_operation(operation);
            cx.notify();
        }
    }

    pub fn swap_io(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let out_text = self.output.read(cx).value();
        self.state.input_format = self.state.output_format;
        let in_ix = index_of_format(&INPUT_FORMATS, self.state.input_format);
        self.in_fmt_select.update(cx, |sel, cx| {
            sel.set_selected_index(Some(IndexPath::default().row(in_ix)), window, cx);
        });
        self.input
            .update(cx, |st, cx| st.set_value(out_text, window, cx));
        self.output
            .update(cx, |st, cx| st.set_value("", window, cx));
        self.state.error = None;
        cx.notify();
    }

    pub fn copy_output(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let out_text = self.output.read(cx).value();
        if !out_text.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(out_text.to_string()));
        }
    }

    pub fn clear_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.input.update(cx, |st, cx| st.set_value("", window, cx));
        self.output
            .update(cx, |st, cx| st.set_value("", window, cx));
        self.state.error = None;
        cx.notify();
    }

    pub fn status_text(&self, cx: &App) -> (String, String) {
        self.state.status_text(current_locale(cx))
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = current_locale(cx);
        if self.last_locale == locale {
            return;
        }
        self.last_locale = locale;
        let s = i18n::strings(locale);

        let key_ph = self.state.key_placeholder(locale);
        self.key_input
            .update(cx, |st, cx| st.set_placeholder(key_ph, window, cx));
        let iv_ph = self.state.iv_placeholder(locale);
        self.iv_input
            .update(cx, |st, cx| st.set_placeholder(iv_ph, window, cx));
        self.aad_input.update(cx, |st, cx| {
            st.set_placeholder(s.symmetric.aad_placeholder, window, cx);
        });
        self.input.update(cx, |st, cx| {
            st.set_placeholder(s.symmetric.input_placeholder, window, cx);
        });
        self.output.update(cx, |st, cx| {
            st.set_placeholder(s.symmetric.output_placeholder, window, cx);
        });

        self.sync_mode_select(locale, window, cx);
        Self::refresh_format_select(
            &self.key_fmt_select,
            &KEY_IV_FORMATS,
            self.state.key_format,
            locale,
            window,
            cx,
        );
        Self::refresh_format_select(
            &self.iv_fmt_select,
            &KEY_IV_FORMATS,
            self.state.iv_format,
            locale,
            window,
            cx,
        );
        Self::refresh_format_select(
            &self.in_fmt_select,
            &INPUT_FORMATS,
            self.state.input_format,
            locale,
            window,
            cx,
        );
        Self::refresh_format_select(
            &self.out_fmt_select,
            &OUTPUT_FORMATS,
            self.state.output_format,
            locale,
            window,
            cx,
        );
        cx.notify();
    }

    fn refresh_format_select(
        select: &Entity<SelectState<SearchableVec<&'static str>>>,
        formats: &[cipher_core::BytesFormat],
        selected: cipher_core::BytesFormat,
        locale: Locale,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items = SearchableVec::new(format_items(formats, locale));
        let row = index_of_format(formats, selected);
        select.update(cx, |sel, cx| {
            sel.set_items(items, window, cx);
            sel.set_selected_index(Some(IndexPath::default().row(row)), window, cx);
        });
    }

    pub(super) fn run_cipher(
        &mut self,
        is_encrypt: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key_text = self.key_input.read(cx).value();
        let iv_text = self.iv_input.read(cx).value();
        let aad_text = self.aad_input.read(cx).value();
        let input_text = self.input.read(cx).value();

        match self
            .state
            .execute(is_encrypt, &key_text, &iv_text, &aad_text, &input_text)
        {
            Ok(result) => {
                self.state.error = None;
                self.output
                    .update(cx, |st, cx| st.set_value(result, window, cx));
            }
            Err(err) => {
                self.state.error = Some(err);
            }
        }
        cx.notify();
    }

    pub(super) fn fill_random_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = current_locale(cx);
        let key = self.state.generate_random_key();
        let fmt_ix = index_of_format(&KEY_IV_FORMATS, self.state.key_format);
        self.key_fmt_select.update(cx, |sel, cx| {
            sel.set_selected_index(Some(IndexPath::default().row(fmt_ix)), window, cx);
        });
        let placeholder = self.state.key_placeholder(locale);
        self.key_input.update(cx, |st, cx| {
            st.set_placeholder(placeholder, window, cx);
            st.set_value(key, window, cx);
        });
        self.state.error = None;
        cx.notify();
    }

    pub(super) fn fill_random_iv(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.state.uses_iv() {
            return;
        }
        let locale = current_locale(cx);
        let iv = self.state.generate_random_iv();
        let fmt_ix = index_of_format(&KEY_IV_FORMATS, self.state.iv_format);
        self.iv_fmt_select.update(cx, |sel, cx| {
            sel.set_selected_index(Some(IndexPath::default().row(fmt_ix)), window, cx);
        });
        let placeholder = self.state.iv_placeholder(locale);
        self.iv_input.update(cx, |st, cx| {
            st.set_placeholder(placeholder, window, cx);
            st.set_value(iv, window, cx);
        });
        self.state.error = None;
        cx.notify();
    }

    pub(super) fn dismiss_error(&mut self, cx: &mut Context<Self>) {
        self.state.error = None;
        cx.notify();
    }

    fn sync_mode_select(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<Self>) {
        let items = SearchableVec::new(mode_items(self.state.algorithm, locale));
        let row = if self.state.algorithm.is_aead_only() {
            0
        } else {
            CipherMode::ALL
                .iter()
                .position(|m| *m == self.state.mode)
                .unwrap_or(0)
        };
        self.mode_select.update(cx, |sel, cx| {
            sel.set_items(items, window, cx);
            sel.set_selected_index(Some(IndexPath::default().row(row)), window, cx);
        });
    }

    fn on_algo_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .algo_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&algo) = SymmetricAlgorithm::ALL.get(row)
            && self.state.algorithm != algo
        {
            self.state.algorithm = algo;
            let locale = current_locale(cx);
            self.sync_mode_select(locale, window, cx);
            self.fill_random_key(window, cx);
            if self.state.uses_iv() {
                self.fill_random_iv(window, cx);
            }
            self.state.error = None;
            cx.notify();
        }
    }

    fn on_mode_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        if self.state.is_mode_disabled() {
            return;
        }
        let row = self
            .mode_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&mode) = CipherMode::ALL.get(row)
            && self.state.mode != mode
        {
            self.state.mode = mode;
            if self.state.uses_iv() {
                self.fill_random_iv(window, cx);
            }
            self.state.error = None;
            cx.notify();
        }
    }

    fn on_padding_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .padding_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&padding) = PaddingMode::ALL.get(row) {
            self.state.padding = padding;
            self.state.error = None;
            cx.notify();
        }
    }

    fn on_key_fmt_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .key_fmt_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&fmt) = KEY_IV_FORMATS.get(row) {
            self.state.key_format = fmt;
            cx.notify();
        }
    }

    fn on_iv_fmt_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .iv_fmt_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&fmt) = KEY_IV_FORMATS.get(row) {
            self.state.iv_format = fmt;
            cx.notify();
        }
    }

    fn on_in_fmt_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .in_fmt_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&fmt) = INPUT_FORMATS.get(row)
            && self.state.input_format != fmt
        {
            self.state.input_format = fmt;
            if !self.input.read(cx).value().is_empty() {
                self.execute_primary(window, cx);
            } else {
                self.state.error = None;
                cx.notify();
            }
        }
    }

    fn on_out_fmt_event(
        &mut self,
        _: &Entity<SelectState<SearchableVec<&'static str>>>,
        event: &SelectEvent<SearchableVec<&'static str>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let SelectEvent::Confirm(Some(_)) = event else {
            return;
        };
        let row = self
            .out_fmt_select
            .read(cx)
            .selected_index(cx)
            .map_or(0, |ix| ix.row);
        if let Some(&fmt) = OUTPUT_FORMATS.get(row)
            && self.state.output_format != fmt
        {
            self.state.output_format = fmt;
            if !self.input.read(cx).value().is_empty() {
                self.execute_primary(window, cx);
            } else {
                self.state.error = None;
                cx.notify();
            }
        }
    }
}
