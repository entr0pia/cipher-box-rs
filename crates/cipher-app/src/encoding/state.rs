use cipher_core::{
    CipherError,
    encoding::{self, EncodingAlgorithm},
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, Subscription, Window,
    component::{
        IndexPath,
        input::{InputEvent, TextareaState},
        select::{SearchableVec, SelectEvent, SelectState},
    },
};

use crate::{
    i18n::{self, Locale},
    settings::{self, AppPreferences},
};

#[derive(Debug, Clone)]
pub(super) enum DecodeError {
    InvalidEncoding,
    Other(String),
}

impl DecodeError {
    fn from_cipher_error(err: CipherError) -> Self {
        match err {
            CipherError::InvalidEncoding => Self::InvalidEncoding,
            other => Self::Other(other.to_string()),
        }
    }

    pub(super) fn message(&self, locale: Locale) -> String {
        match self {
            Self::InvalidEncoding => i18n::strings(locale).encoding.decode_failed.to_string(),
            Self::Other(detail) => i18n::error_detail(locale, detail),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodingMode {
    #[default]
    Encode,
    Decode,
}

impl EncodingMode {
    pub(super) const fn index(self) -> usize {
        match self {
            Self::Encode => 0,
            Self::Decode => 1,
        }
    }

    pub(super) const fn from_index(ix: usize) -> Self {
        match ix {
            1 => Self::Decode,
            _ => Self::Encode,
        }
    }
}

pub struct EncodingView {
    locale: Locale,
    pub(super) mode: EncodingMode,
    pub(super) algorithm: EncodingAlgorithm,
    pub(super) algo_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) input_state: Entity<TextareaState>,
    pub(super) output_state: Entity<TextareaState>,
    pub(super) input_bytes: usize,
    pub(super) output_bytes: usize,
    pub(super) error: Option<DecodeError>,
    _subscriptions: Vec<Subscription>,
}

impl EncodingView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let locale = settings::current_locale(cx);
        let strings = i18n::strings(locale);
        let default_input = strings.encoding.default_input;

        let algorithm = EncodingAlgorithm::default();
        let algo_items = SearchableVec::new(
            EncodingAlgorithm::ALL
                .iter()
                .map(|algo| algo.display_name())
                .collect::<Vec<_>>(),
        );
        let algo_select =
            cx.new(|cx| SelectState::new(algo_items, Some(IndexPath::default()), window, cx));

        let input_state = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(10)
                .placeholder(strings.encoding.input_placeholder)
                .default_value(default_input)
        });
        let output_state = cx.new(|cx| TextareaState::new(window, cx).rows(10));

        let select_sub = cx.subscribe_in(
            &algo_select,
            window,
            |this, _, event: &SelectEvent<SearchableVec<&'static str>>, _, cx| {
                let SelectEvent::Confirm(Some(label)) = event else {
                    return;
                };
                if let Some(next_algo) = parse_algorithm(label)
                    && this.algorithm != next_algo
                {
                    this.algorithm = next_algo;
                    this.error = None;
                    cx.notify();
                }
            },
        );

        let input_sub = cx.subscribe_in(
            &input_state,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if matches!(event, InputEvent::Change) {
                    let next_len = state.read(cx).value().len();
                    if this.input_bytes != next_len {
                        this.input_bytes = next_len;
                        cx.notify();
                    }
                }
            },
        );

        let locale_sub = cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
            this.sync_locale(window, cx);
        });

        let mut view = Self {
            locale,
            mode: EncodingMode::default(),
            algorithm,
            algo_select,
            input_state,
            output_state,
            input_bytes: default_input.len(),
            output_bytes: 0,
            error: None,
            _subscriptions: vec![select_sub, input_sub, locale_sub],
        };
        view.encode(window, cx);
        view
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next_locale = settings::current_locale(cx);
        if self.locale == next_locale {
            return;
        }
        self.locale = next_locale;
        let strings = i18n::strings(next_locale);
        self.input_state.update(cx, |state, cx| {
            state.set_placeholder(strings.encoding.input_placeholder, window, cx);
        });
        cx.notify();
    }

    pub(super) fn set_mode(&mut self, mode: EncodingMode, cx: &mut Context<Self>) {
        if self.mode != mode || self.error.take().is_some() {
            self.mode = mode;
            self.error = None;
            cx.notify();
        }
    }

    pub fn execute_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.mode {
            EncodingMode::Encode => self.encode(window, cx),
            EncodingMode::Decode => self.decode(window, cx),
        }
    }

    fn encode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = self.input_state.read(cx).value();
        let encoded = encoding::encode(self.algorithm, input.as_ref());
        self.input_bytes = input.len();
        self.output_bytes = encoded.len();
        self.error = None;
        self.output_state
            .update(cx, |state, cx| state.set_value(encoded, window, cx));
        cx.notify();
    }

    fn decode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = self.input_state.read(cx).value();
        self.input_bytes = input.len();
        match encoding::decode(self.algorithm, input.as_ref()) {
            Ok(decoded) => {
                self.output_bytes = decoded.len();
                self.error = None;
                self.output_state
                    .update(cx, |state, cx| state.set_value(decoded, window, cx));
            }
            Err(err) => {
                self.output_bytes = 0;
                self.error = Some(DecodeError::from_cipher_error(err));
                self.output_state
                    .update(cx, |state, cx| state.set_value("", window, cx));
            }
        }
        cx.notify();
    }

    pub fn swap_io(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let output = self.output_state.read(cx).value();
        self.input_bytes = output.len();
        self.output_bytes = 0;
        self.error = None;
        self.input_state
            .update(cx, |state, cx| state.set_value(output, window, cx));
        self.output_state
            .update(cx, |state, cx| state.set_value("", window, cx));
        cx.notify();
    }

    pub fn copy_output(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let output = self.output_state.read(cx).value();
        if !output.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(output.to_string()));
        }
    }

    pub fn clear_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.input_bytes = 0;
        self.output_bytes = 0;
        self.error = None;
        self.input_state
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.output_state
            .update(cx, |state, cx| state.set_value("", window, cx));
        cx.notify();
    }

    pub(super) fn dismiss_error(&mut self, cx: &mut Context<Self>) {
        if self.error.take().is_some() {
            cx.notify();
        }
    }

    pub fn status_text(&self, cx: &App) -> (String, String) {
        let locale = settings::current_locale(cx);
        let strings = i18n::strings(locale);
        let left = i18n::status_encoding(locale, self.algorithm.display_name());
        let right = if self.error.is_some() {
            strings.encoding.decode_failed
        } else {
            strings.common.ready
        };
        (left, right.to_string())
    }
}

fn parse_algorithm(label: &str) -> Option<EncodingAlgorithm> {
    EncodingAlgorithm::ALL
        .into_iter()
        .find(|algo| algo.display_name() == label)
}
