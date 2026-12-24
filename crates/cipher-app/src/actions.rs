use gpui_kit::{App, KeyBinding};

gpui_kit::actions!(cipher_box, [Execute, SwapIo, CopyOutput, ClearAll]);

pub const APP_KEY_CONTEXT: &str = "CipherBox";

pub const EXECUTE_KEY: &str = if cfg!(target_os = "macos") {
    "cmd-enter"
} else {
    "ctrl-enter"
};

pub fn bind_app_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new(EXECUTE_KEY, Execute, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-s", SwapIo, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-c", CopyOutput, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-l", ClearAll, Some(APP_KEY_CONTEXT)),
    ]);
}
