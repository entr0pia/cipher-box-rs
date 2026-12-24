use gpui_kit::{App, KeyBinding};

gpui_kit::actions!(cipher_box, [Execute, SwapIo, CopyOutput, ClearAll]);

pub const APP_KEY_CONTEXT: &str = "CipherBox";

pub fn bind_app_keys(cx: &mut App) {
    let execute_key = if cfg!(target_os = "macos") {
        "cmd-enter"
    } else {
        "ctrl-enter"
    };
    cx.bind_keys([
        KeyBinding::new(execute_key, Execute, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-s", SwapIo, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-c", CopyOutput, Some(APP_KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-l", ClearAll, Some(APP_KEY_CONTEXT)),
    ]);
}
