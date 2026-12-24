use std::path::PathBuf;

use cipher_core::{
    BytesFormat, CipherError, SecretBytes, decode_bytes, encode_bytes,
    hash::{HashAlgorithm, digest_bytes, digest_file, hmac_bytes, hmac_file},
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, ExternalPaths, PathPromptOptions,
    SharedString, Subscription, Window,
    component::{
        IndexPath,
        input::{InputEvent, InputState, TextareaState},
        select::{SearchableVec, SelectEvent, SelectState},
    },
};

use crate::{
    i18n::{self, Locale},
    settings::{AppPreferences, current_locale},
    shared::{TaskStatus, format_label_localized},
};

pub(super) const DEFAULT_TEXT: &str = r"C:\data\sample.bin";

const ALGO_LABELS: [&str; 8] = [
    "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "BLAKE3", "SM3",
];

const OUTPUT_FORMAT_INDICES: [BytesFormat; 3] =
    [BytesFormat::Hex, BytesFormat::HexUpper, BytesFormat::Base64];
const BYTE_FORMAT_LABELS: [&str; 3] = ["UTF-8", "Hex", "Base64"];

const DEFAULT_ALGO_INDEX: usize = 2; // SHA-256

#[derive(Debug, Clone)]
enum HashError {
    HmacUnsupported(HashAlgorithm),
    HmacKeyParse(BytesFormat),
    InputParse(BytesFormat),
    Io(String),
    Algorithm(String),
    Other(String),
}

impl HashError {
    fn from_cipher(err: &CipherError) -> Self {
        match err {
            CipherError::Io(io_err) => Self::Io(io_err.to_string()),
            CipherError::AlgorithmError(msg) => Self::Algorithm(msg.clone()),
            other => Self::Other(other.to_string()),
        }
    }

    fn format(&self, locale: Locale) -> String {
        match self {
            Self::HmacUnsupported(algo) => i18n::hash_hmac_unsupported(locale, algo.display_name()),
            Self::HmacKeyParse(fmt) => {
                i18n::hash_hmac_key_parse_failed(locale, format_label_localized(*fmt, locale))
            }
            Self::InputParse(fmt) => {
                i18n::hash_input_parse_failed(locale, format_label_localized(*fmt, locale))
            }
            Self::Io(detail) => i18n::file_read_failed(locale, detail),
            Self::Algorithm(msg) => i18n::error_detail(locale, msg),
            Self::Other(msg) => msg.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashSource {
    Bytes,
    File {
        path: PathBuf,
        name: String,
        size: u64,
    },
}

pub struct HashView {
    pub(super) algorithm: HashAlgorithm,
    pub(super) output_format: BytesFormat,
    pub(super) input_format: BytesFormat,
    pub(super) hmac_key_format: BytesFormat,
    pub(super) hmac_enabled: bool,
    pub(super) source: HashSource,
    pub(super) status: TaskStatus,
    last_error: Option<HashError>,
    revision: u64,

    pub(super) algo_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) output_format_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) input_format_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) hmac_key_format_select: Entity<SelectState<SearchableVec<&'static str>>>,
    pub(super) hmac_key_input: Entity<InputState>,
    pub(super) input_textarea: Entity<TextareaState>,
    pub(super) output_textarea: Entity<TextareaState>,

    _subscriptions: Vec<Subscription>,
}

impl HashView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);

        let algo_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(ALGO_LABELS.to_vec()),
                Some(IndexPath::new(DEFAULT_ALGO_INDEX)),
                window,
                cx,
            )
        });
        let output_format_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(output_format_labels(locale)),
                Some(IndexPath::new(0)),
                window,
                cx,
            )
        });
        let input_format_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(BYTE_FORMAT_LABELS.to_vec()),
                Some(IndexPath::new(0)),
                window,
                cx,
            )
        });
        let hmac_key_format_select = cx.new(|cx| {
            SelectState::new(
                SearchableVec::new(BYTE_FORMAT_LABELS.to_vec()),
                Some(IndexPath::new(0)),
                window,
                cx,
            )
        });
        let hmac_key_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.hash.hmac_key_placeholder));
        let input_textarea = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder(s.hash.input_placeholder)
                .rows(8)
                .default_value(DEFAULT_TEXT)
        });
        let output_textarea = cx.new(|cx| TextareaState::new(window, cx).rows(4));

        let mut subscriptions = Vec::with_capacity(7);

        subscriptions.push(
            cx.observe_global_in::<AppPreferences>(window, |this, window, cx| {
                this.sync_locale(window, cx);
            }),
        );

        subscriptions.push(cx.subscribe_in(
            &algo_select,
            window,
            |this, _, event: &SelectEvent<SearchableVec<&'static str>>, _window, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    this.algorithm = parse_algorithm(label);
                    this.clear_stale_status();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &output_format_select,
            window,
            |this, _, event: &SelectEvent<SearchableVec<&'static str>>, _window, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    let locale = current_locale(cx);
                    this.output_format = parse_output_format(label, locale);
                    this.clear_stale_status();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &input_format_select,
            window,
            |this, _, event: &SelectEvent<SearchableVec<&'static str>>, window, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    let next = parse_byte_format(label);
                    if this.input_format != next {
                        this.input_format = next;
                        if !this.is_file_mode() && !this.input_textarea.read(cx).value().is_empty()
                        {
                            this.execute_primary(window, cx);
                        } else {
                            this.clear_stale_status();
                            cx.notify();
                        }
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &hmac_key_format_select,
            window,
            |this, _, event: &SelectEvent<SearchableVec<&'static str>>, _window, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    this.hmac_key_format = parse_byte_format(label);
                    this.clear_stale_status();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &input_textarea,
            window,
            |this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change)
                    && !this.is_file_mode()
                    && this.status != TaskStatus::Idle
                {
                    this.clear_stale_status();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &hmac_key_input,
            window,
            |this, _, event: &InputEvent, window, cx| match event {
                InputEvent::Change if this.hmac_enabled => {
                    if this.status != TaskStatus::Idle {
                        this.clear_stale_status();
                        cx.notify();
                    }
                }
                InputEvent::PressEnter {
                    secondary: false, ..
                } => {
                    this.execute_primary(window, cx);
                }
                _ => {}
            },
        ));

        let mut view = Self {
            algorithm: HashAlgorithm::Sha256,
            output_format: BytesFormat::Hex,
            input_format: BytesFormat::Utf8,
            hmac_key_format: BytesFormat::Utf8,
            hmac_enabled: false,
            source: HashSource::Bytes,
            status: TaskStatus::Idle,
            last_error: None,
            revision: 0,
            algo_select,
            output_format_select,
            input_format_select,
            hmac_key_format_select,
            hmac_key_input,
            input_textarea,
            output_textarea,
            _subscriptions: subscriptions,
        };
        view.execute_primary(window, cx);
        view
    }

    fn sync_locale(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);

        let selected_out_idx = self.output_format_select.read(cx).selected_index(cx);
        let out_items = output_format_labels(locale);
        self.output_format_select.update(cx, |state, cx| {
            state.set_items(SearchableVec::new(out_items), window, cx);
            state.set_selected_index(selected_out_idx, window, cx);
        });

        self.input_textarea.update(cx, |state, cx| {
            state.set_placeholder(s.hash.input_placeholder, window, cx);
        });
        self.hmac_key_input.update(cx, |state, cx| {
            state.set_placeholder(s.hash.hmac_key_placeholder, window, cx);
        });

        if let Some(ref err) = self.last_error {
            self.status = TaskStatus::Failed(err.format(locale));
        }

        cx.notify();
    }

    pub fn execute_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rev = self.next_revision();
        let locale = current_locale(cx);

        let hmac_key = if self.hmac_enabled {
            if !self.algorithm.supports_hmac() {
                let err = HashError::HmacUnsupported(self.algorithm);
                self.set_output("", window, cx);
                self.set_error(err, locale);
                cx.notify();
                return;
            }
            let raw_key = self.hmac_key_input.read(cx).value();
            match decode_bytes(raw_key.as_ref(), self.hmac_key_format) {
                Ok(bytes) => Some(SecretBytes::new(bytes)),
                Err(_) => {
                    let err = HashError::HmacKeyParse(self.hmac_key_format);
                    self.set_output("", window, cx);
                    self.set_error(err, locale);
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };

        let algorithm = self.algorithm;
        let output_format = self.output_format;

        match &self.source {
            // 文本态下任何内容（包括形如文件路径的字符串）一律按普通字节处理，严禁探测文件系统。
            HashSource::Bytes => {
                let raw_input = self.input_textarea.read(cx).value();
                let data = match decode_bytes(raw_input.as_ref(), self.input_format) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        let err = HashError::InputParse(self.input_format);
                        self.set_output("", window, cx);
                        self.set_error(err, locale);
                        cx.notify();
                        return;
                    }
                };

                let result = match hmac_key {
                    Some(key) => hmac_bytes(algorithm, key.as_bytes(), &data),
                    None => digest_bytes(algorithm, &data),
                };

                match result {
                    Ok(digest) => {
                        let encoded = encode_bytes(&digest, output_format);
                        self.set_output(encoded, window, cx);
                        self.clear_error();
                    }
                    Err(err) => {
                        let err = HashError::from_cipher(&err);
                        self.set_output("", window, cx);
                        self.set_error(err, locale);
                    }
                }
                cx.notify();
            }
            HashSource::File { path, .. } => {
                let path = path.clone();
                self.last_error = None;
                self.status = TaskStatus::Running;
                cx.notify();

                let task = cx.background_spawn(async move {
                    match hmac_key {
                        Some(key) => hmac_file(algorithm, key.as_bytes(), &path),
                        None => digest_file(algorithm, &path),
                    }
                });

                cx.spawn_in(window, async move |this, cx| {
                    let result = task.await;
                    let _ = this.update_in(cx, |this, window, cx| {
                        if this.revision != rev {
                            return;
                        }
                        let locale = current_locale(cx);
                        match result {
                            Ok(digest) => {
                                let encoded = encode_bytes(&digest, output_format);
                                this.set_output(encoded, window, cx);
                                this.clear_error();
                            }
                            Err(err) => {
                                let err = HashError::from_cipher(&err);
                                this.set_output("", window, cx);
                                this.set_error(err, locale);
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
        }
    }

    pub fn swap_io(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_file_mode() {
            return;
        }
        let output = self.output_text(cx);
        if output.is_empty() {
            return;
        }
        let next_input_format = match self.output_format {
            BytesFormat::Hex | BytesFormat::HexUpper => BytesFormat::Hex,
            BytesFormat::Base64 | BytesFormat::Base64Url => BytesFormat::Base64,
            BytesFormat::Utf8 => BytesFormat::Utf8,
        };
        self.input_format = next_input_format;
        let idx = byte_format_index(next_input_format);
        self.input_format_select.update(cx, |state, cx| {
            state.set_selected_index(Some(IndexPath::new(idx)), window, cx);
        });
        self.input_textarea.update(cx, |state, cx| {
            state.set_value(output, window, cx);
        });
        self.set_output("", window, cx);
        self.clear_stale_status();
        cx.notify();
    }

    pub fn copy_output(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let text = self.output_text(cx);
        if !text.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    pub fn clear_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.next_revision();
        self.source = HashSource::Bytes;
        self.clear_error();
        self.input_textarea.update(cx, |state, cx| {
            state.set_value("", window, cx);
        });
        self.set_output("", window, cx);
        cx.notify();
    }

    pub fn status_text(&self, cx: &App) -> (String, String) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        let hmac_prefix = if self.hmac_enabled { "HMAC-" } else { "" };
        let mode = if self.is_file_mode() {
            s.hash.mode_file
        } else {
            s.hash.mode_text
        };
        let right = match &self.status {
            TaskStatus::Idle => s.common.ready,
            TaskStatus::Running => s.common.computing,
            TaskStatus::Failed(_) => s.common.error,
        };
        (
            i18n::status_hash(locale, hmac_prefix, self.algorithm.display_name(), mode),
            right.to_string(),
        )
    }

    pub fn is_file_mode(&self) -> bool {
        matches!(self.source, HashSource::File { .. })
    }

    pub fn output_text(&self, cx: &App) -> String {
        self.output_textarea.read(cx).value().to_string()
    }

    pub fn set_file_source(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| path.display().to_string());
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.source = HashSource::File { path, name, size };
        self.set_output("", window, cx);
        self.clear_stale_status();
        cx.notify();
    }

    pub fn clear_file_source(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.is_file_mode() {
            return;
        }
        self.source = HashSource::Bytes;
        self.set_output("", window, cx);
        self.clear_stale_status();
        cx.notify();
    }

    pub(super) fn set_hmac_enabled(
        &mut self,
        enabled: bool,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.hmac_enabled != enabled {
            self.hmac_enabled = enabled;
            self.clear_stale_status();
            cx.notify();
        }
    }

    pub(super) fn on_drop_files(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(path) = paths.paths().first() {
            self.set_file_source(path.clone(), window, cx);
        }
    }

    pub(super) fn pick_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = i18n::strings(current_locale(cx)).hash.pick_file_prompt;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from(prompt)),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.set_file_source(path, window, cx);
            });
        })
        .detach();
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(self.status, TaskStatus::Running)
    }

    pub(super) fn is_hmac_unsupported_error(&self) -> bool {
        matches!(self.last_error, Some(HashError::HmacUnsupported(_)))
    }

    fn clear_stale_status(&mut self) {
        self.next_revision();
        self.clear_error();
    }

    fn set_error(&mut self, err: HashError, locale: Locale) {
        self.status = TaskStatus::Failed(err.format(locale));
        self.last_error = Some(err);
    }

    fn clear_error(&mut self) {
        self.status = TaskStatus::Idle;
        self.last_error = None;
    }

    fn next_revision(&mut self) -> u64 {
        self.revision = self.revision.wrapping_add(1);
        self.revision
    }

    fn set_output(
        &self,
        text: impl Into<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = text.into();
        self.output_textarea.update(cx, |state, cx| {
            state.set_value(text, window, cx);
        });
    }
}

fn output_format_labels(locale: Locale) -> Vec<&'static str> {
    OUTPUT_FORMAT_INDICES
        .into_iter()
        .map(|fmt| format_label_localized(fmt, locale))
        .collect()
}

fn parse_algorithm(label: &str) -> HashAlgorithm {
    HashAlgorithm::ALL
        .into_iter()
        .find(|algo| algo.display_name() == label)
        .unwrap_or(HashAlgorithm::Sha256)
}

fn parse_output_format(label: &str, locale: Locale) -> BytesFormat {
    OUTPUT_FORMAT_INDICES
        .into_iter()
        .find(|fmt| format_label_localized(*fmt, locale) == label)
        .unwrap_or(BytesFormat::Hex)
}

fn parse_byte_format(label: &str) -> BytesFormat {
    match label {
        "Hex" => BytesFormat::Hex,
        "Base64" => BytesFormat::Base64,
        _ => BytesFormat::Utf8,
    }
}

fn byte_format_index(format: BytesFormat) -> usize {
    match format {
        BytesFormat::Utf8 => 0,
        BytesFormat::Hex | BytesFormat::HexUpper => 1,
        BytesFormat::Base64 | BytesFormat::Base64Url => 2,
    }
}
