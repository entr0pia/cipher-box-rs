use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cipher_core::{
    BytesFormat, encode_bytes,
    encoding::{self, EncodingAlgorithm},
    hash::{HashAlgorithm, digest_bytes, digest_file},
};
use gpui_kit::test::{
    ElementSnapshot, TestAppContextExt as _, TestEventExt as _, TestQueryExt as _,
    TestWindowExt as _,
};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, Bounds, ElementId, Entity, MouseButton, TestAppContext,
    Window, WindowBounds, WindowOptions, component::ActiveTheme as _, px, size,
};

use crate::actions;
use crate::app::{AppShell, NavItem};
use crate::i18n::Locale;
use crate::settings::{
    AppPreferences, LocalePreference, ThemePreference, current_locale, current_locale_pref,
    current_preferences,
};

const REAL_FILE_BYTES: &[u8] = b"REAL-FILE-BYTES-12345";
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(contents: &[u8]) -> Self {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("cipher-box-ui-test-{pid}-{nanos}-{seq}.bin"));
        std::fs::write(&path, contents).expect("write temp file");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn open_app_window(cx: &mut TestAppContext) -> (AnyWindowHandle, Entity<AppShell>) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        cx.set_global(AppPreferences::default());
        actions::bind_app_keys(cx);
    });

    cx.update(|cx| {
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    Default::default(),
                    size(px(1200.), px(760.)),
                ))),
                window_min_size: Some(size(px(900.), px(540.))),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| AppShell::new(window, cx)),
        )
    })
    .await
    .expect("open test window")
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = digest_bytes(HashAlgorithm::Sha256, data).expect("sha256 bytes");
    encode_bytes(&digest, BytesFormat::Hex)
}

fn sha256_hex_file(path: &Path) -> String {
    let digest = digest_file(HashAlgorithm::Sha256, path).expect("sha256 file");
    encode_bytes(&digest, BytesFormat::Hex)
}

fn click_snapshot(window: &mut Window, snapshot: &ElementSnapshot, cx: &mut App) {
    let center = snapshot.bounds().center();
    window.pointer_down(center, MouseButton::Left, cx);
    window.pointer_up(center, MouseButton::Left, cx);
}

fn click_nav(window: &mut Window, label: &str, cx: &mut App) {
    let item = window
        .find_all_by_label(label)
        .into_iter()
        .find(|el| {
            el.path().last().is_some_and(
                |id| matches!(id, ElementId::Name(name) if name.as_ref() == "sidebar-item"),
            )
        })
        .unwrap_or_else(|| panic!("missing sidebar item with label {label:?}"));
    click_snapshot(window, &item, cx);
}

fn find_input_in_pane(window: &Window, pane_id: &str) -> ElementSnapshot {
    window
        .elements()
        .into_iter()
        .find(|el| {
            let path = el.path();
            path.iter()
                .any(|id| matches!(id, ElementId::Name(name) if name.as_ref() == pane_id))
                && path.last().is_some_and(
                    |id| matches!(id, ElementId::Name(name) if name.as_ref() == "input-state"),
                )
        })
        .unwrap_or_else(|| panic!("missing input-state inside {pane_id:?}"))
}

fn click_tab_in_bar(window: &mut Window, bar_id: &str, index: usize, cx: &mut App) {
    let tab = window
        .elements()
        .into_iter()
        .find(|el| {
            let path = el.path();
            path.iter()
                .any(|id| matches!(id, ElementId::Name(name) if name.as_ref() == bar_id))
                && path.last() == Some(&ElementId::Integer(index as u64))
        })
        .unwrap_or_else(|| panic!("missing tab {index} in bar {bar_id:?}"));
    click_snapshot(window, &tab, cx);
}

#[gpui_kit::test]
async fn sidebar_switch_preserves_state(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;
    let sample = "hello-preserve-state-123";
    let expected = encoding::encode(EncodingAlgorithm::Base64, sample);

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);

        window.click("enc-clear", cx);
        let enc_in = find_input_in_pane(window, "enc-input-pane");
        click_snapshot(window, &enc_in, cx);
        window.input(sample, cx);
        window.click("enc-run", cx);

        assert_eq!(
            find_input_in_pane(window, "enc-input-pane").value(),
            Some(sample)
        );
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some(expected.as_str())
        );

        click_nav(window, "哈希", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Hash);

        click_nav(window, "对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Symmetric);

        click_nav(window, "非对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Asymmetric);

        click_nav(window, "编码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);
        assert_eq!(
            find_input_in_pane(window, "enc-input-pane").value(),
            Some(sample)
        );
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some(expected.as_str())
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn hash_path_string_hashes_literal_bytes_not_file(cx: &mut TestAppContext) {
    let temp = TempFile::new(REAL_FILE_BYTES);
    let path_str = temp.path().to_string_lossy().into_owned();
    let expected_path_hash = sha256_hex_bytes(path_str.as_bytes());
    let file_content_hash = sha256_hex_bytes(REAL_FILE_BYTES);
    assert_ne!(expected_path_hash, file_content_hash);

    let (handle, shell) = open_app_window(cx).await;
    let hash_view = cx.read(|cx| shell.read(cx).hash.clone());

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "哈希", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Hash);
        assert!(!hash_view.read(cx).is_file_mode());

        window.click("hash-clear", cx);
        let hash_in = find_input_in_pane(window, "hash-drop-zone");
        click_snapshot(window, &hash_in, cx);
        window.input(&path_str, cx);
        window.click("hash-run", cx);

        assert!(!hash_view.read(cx).is_file_mode());
        let output = hash_view.read(cx).output_text(cx);
        assert_eq!(output, expected_path_hash);
        assert_ne!(output, file_content_hash);
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn hash_file_mode_streams_file_and_clears_back_to_text(cx: &mut TestAppContext) {
    let temp = TempFile::new(REAL_FILE_BYTES);
    let path = temp.path().to_path_buf();
    let path_str = path.to_string_lossy().into_owned();
    let expected_file_hash = sha256_hex_file(&path);
    let expected_path_hash = sha256_hex_bytes(path_str.as_bytes());
    assert_ne!(expected_file_hash, expected_path_hash);

    let (handle, shell) = open_app_window(cx).await;
    let hash_view = cx.read(|cx| shell.read(cx).hash.clone());

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "哈希", cx);
        window.click("hash-clear", cx);
        let hash_in = find_input_in_pane(window, "hash-drop-zone");
        click_snapshot(window, &hash_in, cx);
        window.input(&path_str, cx);
        window.click("hash-run", cx);
        assert!(!hash_view.read(cx).is_file_mode());
        assert_eq!(hash_view.read(cx).output_text(cx), expected_path_hash);

        hash_view.update(cx, |view, cx| {
            view.set_file_source(path.clone(), window, cx);
        });
        window.render_frame(cx);
        assert!(hash_view.read(cx).is_file_mode());
        assert_eq!(
            hash_view.read(cx).output_text(cx),
            "",
            "entering file mode should clear old digest without auto-computing"
        );
    })
    .expect("enter file mode");

    cx.background_executor.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        assert_eq!(hash_view.read(cx).output_text(cx), "");
        window.click("hash-run", cx);
    })
    .expect("run file hash");

    cx.background_executor.run_until_parked();
    let hash_view_wait = hash_view.clone();
    let expected_wait = expected_file_hash.clone();
    cx.wait_for(handle, Duration::from_secs(5), move |_, cx| {
        hash_view_wait.read(cx).output_text(cx) == expected_wait
    })
    .await;

    cx.update_window(handle, |_, window, cx| {
        assert!(hash_view.read(cx).is_file_mode());
        assert_eq!(hash_view.read(cx).output_text(cx), expected_file_hash);

        hash_view.update(cx, |view, cx| {
            view.clear_file_source(window, cx);
        });
        window.render_frame(cx);
        assert!(!hash_view.read(cx).is_file_mode());
        assert_eq!(
            hash_view.read(cx).output_text(cx),
            "",
            "clearing file mode should clear old digest without auto-computing"
        );

        window.click("hash-run", cx);
        assert_eq!(hash_view.read(cx).output_text(cx), expected_path_hash);
    })
    .expect("clear file mode");
}

#[gpui_kit::test]
async fn global_execute_action_triggers_encoding(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;
    let sample = "ctrl-enter-execute-check";
    let expected = encoding::encode(EncodingAlgorithm::Base64, sample);

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);

        window.click("enc-clear", cx);
        let enc_in = find_input_in_pane(window, "enc-input-pane");
        click_snapshot(window, &enc_in, cx);
        window.input(sample, cx);
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some("")
        );

        window.press(actions::EXECUTE_KEY, cx);
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some(expected.as_str())
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn theme_toggle_switches_mode(cx: &mut TestAppContext) {
    let (handle, _shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let initial_dark = cx.theme().is_dark();

        window.click("theme-toggle", cx);
        assert_ne!(
            cx.theme().is_dark(),
            initial_dark,
            "first click on theme-toggle should flip theme mode"
        );

        window.click("theme-toggle", cx);
        assert_eq!(
            cx.theme().is_dark(),
            initial_dark,
            "second click on theme-toggle should restore theme mode"
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn encoding_layout_fills_height_and_keeps_toolbar_single_row(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);

        let in_textarea = find_input_in_pane(window, "enc-input-pane");
        let out_textarea = find_input_in_pane(window, "enc-output-pane");
        let algo = window.find("enc-algo");
        let run_btn = window.find("enc-run");

        let in_ta_h = in_textarea.bounds().size.height;
        let out_ta_h = out_textarea.bounds().size.height;
        let algo_w = algo.bounds().size.width;
        let y_diff = (algo.bounds().center().y - run_btn.bounds().center().y).abs();

        assert!(
            in_ta_h > px(300.),
            "enc-input-pane textarea collapsed: height={in_ta_h:?}, bounds={:?}",
            in_textarea.bounds()
        );
        assert!(
            out_ta_h > px(300.),
            "enc-output-pane textarea collapsed: height={out_ta_h:?}, bounds={:?}",
            out_textarea.bounds()
        );
        assert!(
            algo_w <= px(160.),
            "enc-algo select too wide: width={algo_w:?}, bounds={:?}",
            algo.bounds()
        );
        assert!(
            y_diff < px(12.),
            "enc-algo and enc-run wrapped to different rows: algo={:?}, run_btn={:?}, y_diff={y_diff:?}",
            algo.bounds(),
            run_btn.bounds()
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn other_views_panes_fill_height(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        click_nav(window, "哈希", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Hash);
        let hash_in = find_input_in_pane(window, "hash-drop-zone");
        let hash_out = find_input_in_pane(window, "hash-output-card");
        let hash_in_h = hash_in.bounds().size.height;
        let hash_out_h = hash_out.bounds().size.height;

        click_nav(window, "对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Symmetric);
        let sym_in = find_input_in_pane(window, "sym-input-pane");
        let sym_in_h = sym_in.bounds().size.height;

        click_nav(window, "非对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Asymmetric);
        let asym_pub = find_input_in_pane(window, "asym-pub-key-pane");
        let asym_pub_h = asym_pub.bounds().size.height;

        assert!(
            hash_in_h > px(200.),
            "hash-drop-zone textarea collapsed: height={hash_in_h:?}"
        );
        assert!(
            hash_out_h >= px(80.),
            "hash-output-card textarea collapsed: height={hash_out_h:?}"
        );
        assert!(
            sym_in_h > px(200.),
            "sym-input-pane textarea collapsed: height={sym_in_h:?}"
        );
        assert!(
            asym_pub_h > px(200.),
            "asym-pub-key-pane textarea collapsed: height={asym_pub_h:?}"
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn settings_locale_switch_updates_ui_without_losing_input(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;
    let sample = "keep-across-locale-switch";
    let expected = encoding::encode(EncodingAlgorithm::Base64, sample);

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(current_locale_pref(cx), LocalePreference::System);
        assert_eq!(current_locale(cx), Locale::ZhCn);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);

        window.click("enc-clear", cx);
        let enc_in = find_input_in_pane(window, "enc-input-pane");
        click_snapshot(window, &enc_in, cx);
        window.input(sample, cx);
        window.click("enc-run", cx);
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some(expected.as_str())
        );

        click_nav(window, "设置", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Settings);
        assert_eq!(current_locale_pref(cx), LocalePreference::System);

        let locale_select = window.find("settings-locale");
        assert!(
            locale_select.bounds().size.width <= px(180.),
            "settings-locale select too wide: {:?}",
            locale_select.bounds()
        );

        // Index 0 (System) -> 2 (English)
        window.click("settings-locale", cx);
        window.press("down", cx);
        window.press("down", cx);
        window.press("enter", cx);
    })
    .expect("select English locale");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert_eq!(current_locale_pref(cx), LocalePreference::En);
        assert_eq!(current_locale(cx), Locale::En);
        let (status_left, _) = shell.read(cx).active_status(cx);
        assert!(
            status_left.contains("Settings"),
            "expected English settings status, got {status_left:?}"
        );
        assert_eq!(
            window.find("settings-locale").label(),
            Some("Language"),
            "settings-locale label should switch to English"
        );

        click_nav(window, "Encoding", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);
        assert_eq!(
            find_input_in_pane(window, "enc-input-pane").value(),
            Some(sample)
        );
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some(expected.as_str())
        );
        let (enc_status_left, _) = shell.read(cx).active_status(cx);
        assert!(
            enc_status_left.starts_with("Encoding · "),
            "expected English encoding status, got {enc_status_left:?}"
        );

        // Switch back to Settings and select index 1 (简体中文)
        click_nav(window, "Settings", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Settings);
        window.click("settings-locale", cx);
        window.press("up", cx);
        window.press("enter", cx);
    })
    .expect("select ZhCn locale");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(current_locale_pref(cx), LocalePreference::ZhCn);
        assert_eq!(current_locale(cx), Locale::ZhCn);
        let (zh_status_left, _) = shell.read(cx).active_status(cx);
        assert!(
            zh_status_left.contains("设置"),
            "expected Chinese settings status, got {zh_status_left:?}"
        );

        // Switch to index 0 (跟随系统) and verify selected index is preserved
        window.click("settings-locale", cx);
        window.press("up", cx);
        window.press("enter", cx);
    })
    .expect("select System locale");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(current_locale_pref(cx), LocalePreference::System);
        assert_eq!(current_locale(cx), Locale::ZhCn);
        let locale_select_after = window.find("settings-locale");
        assert!(
            locale_select_after.bounds().size.width <= px(180.),
            "settings-locale select too wide after switch: {:?}",
            locale_select_after.bounds()
        );
    })
    .expect("verify System locale");
}

#[gpui_kit::test]
async fn settings_theme_three_modes_and_titlebar_sync(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        click_nav(window, "设置", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Settings);

        window.click("settings-theme-light", cx);
        assert_eq!(current_preferences(cx).theme, ThemePreference::Light);
        assert!(!cx.theme().is_dark());

        window.click("settings-theme-dark", cx);
        assert_eq!(current_preferences(cx).theme, ThemePreference::Dark);
        assert!(cx.theme().is_dark());

        window.click("settings-theme-system", cx);
        assert_eq!(current_preferences(cx).theme, ThemePreference::System);

        window.click("theme-toggle", cx);
        let after_toggle = current_preferences(cx).theme;
        assert_ne!(after_toggle, ThemePreference::System);
        let expected_theme = if cx.theme().is_dark() {
            ThemePreference::Dark
        } else {
            ThemePreference::Light
        };
        assert_eq!(after_toggle, expected_theme);
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn encoding_mode_switch_does_not_calculate_or_error(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;
    let invalid_base64 = "not!valid@base64#文本";

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Encoding);

        window.click("enc-clear", cx);
        let enc_in = find_input_in_pane(window, "enc-input-pane");
        click_snapshot(window, &enc_in, cx);
        window.input(invalid_base64, cx);

        // Switching mode to Decode must NOT compute or enter error state.
        click_tab_in_bar(window, "enc-mode", 1, cx);
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some("")
        );
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert!(window.try_find("enc-alert").is_none());

        // Explicit click on enc-run triggers decode and enters error state.
        window.click("enc-run", cx);
        assert_eq!(
            shell.read(cx).active_status(cx).1,
            "解码失败",
            "clicking enc-run on invalid Base64 should fail decode"
        );
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some("")
        );

        // Switching back to Encode clears stale error state.
        click_tab_in_bar(window, "enc-mode", 0, cx);
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");

        // Valid Base64 decode works only after clicking enc-run.
        window.click("enc-clear", cx);
        let enc_in = find_input_in_pane(window, "enc-input-pane");
        click_snapshot(window, &enc_in, cx);
        window.input("aGVsbG8=", cx);
        click_tab_in_bar(window, "enc-mode", 1, cx);
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some("")
        );
        window.click("enc-run", cx);
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert_eq!(
            find_input_in_pane(window, "enc-output-pane").value(),
            Some("hello")
        );
    })
    .expect("update window");
}

#[gpui_kit::test]
async fn hash_input_format_switch_auto_recomputes(cx: &mut TestAppContext) {
    let hex_input = "68656c6c6f"; // "hello"
    let expected_utf8_hash = sha256_hex_bytes(hex_input.as_bytes());
    let expected_hex_hash = sha256_hex_bytes(b"hello");
    assert_ne!(expected_utf8_hash, expected_hex_hash);

    let (handle, shell) = open_app_window(cx).await;
    let hash_view = cx.read(|cx| shell.read(cx).hash.clone());

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "哈希", cx);
        window.click("hash-clear", cx);
        let hash_in = find_input_in_pane(window, "hash-drop-zone");
        click_snapshot(window, &hash_in, cx);
        window.input(hex_input, cx);
        window.click("hash-run", cx);
        assert_eq!(hash_view.read(cx).output_text(cx), expected_utf8_hash);

        // Switch hash-in-fmt from UTF-8 (0) -> Hex (1); should auto-recompute.
        window.click("hash-in-fmt", cx);
        window.press("down", cx);
        window.press("enter", cx);
    })
    .expect("switch hash input format");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(hash_view.read(cx).output_text(cx), expected_hex_hash);
    })
    .expect("verify hash auto-recompute");
}

#[gpui_kit::test]
async fn symmetric_format_switches_auto_recompute_and_tab_stays_manual(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;
    let initial_b64 = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    let initial_b64_set = initial_b64.clone();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Symmetric);

        let out = find_input_in_pane(window, "sym-output-pane")
            .value()
            .expect("initial ciphertext")
            .to_string();
        assert!(!out.is_empty());
        *initial_b64_set.borrow_mut() = out;

        // Switching sym-out-fmt from Base64 (0) -> Hex (1) auto-recomputes.
        window.click("sym-out-fmt", cx);
        window.press("down", cx);
        window.press("enter", cx);
    })
    .expect("switch symmetric output format");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let initial = initial_b64.borrow().clone();
        let hex_out = find_input_in_pane(window, "sym-output-pane")
            .value()
            .expect("hex ciphertext")
            .to_string();
        assert_ne!(hex_out, initial);
        let decoded_b64 = cipher_core::decode_bytes(&initial, BytesFormat::Base64)
            .expect("valid base64 ciphertext");
        let decoded_hex =
            cipher_core::decode_bytes(&hex_out, BytesFormat::Hex).expect("valid hex ciphertext");
        assert_eq!(decoded_hex, decoded_b64);

        // Switching sym-in-fmt from UTF-8 (0) -> Hex (1) on "6869" auto-recomputes.
        window.click("sym-clear", cx);
        let sym_in = find_input_in_pane(window, "sym-input-pane");
        click_snapshot(window, &sym_in, cx);
        window.input("6869", cx);
        assert_eq!(
            find_input_in_pane(window, "sym-output-pane").value(),
            Some("")
        );

        window.click("sym-in-fmt", cx);
        window.press("down", cx);
        window.press("enter", cx);
    })
    .expect("switch symmetric input format");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let enc_hex_input = find_input_in_pane(window, "sym-output-pane")
            .value()
            .expect("encrypted hex bytes")
            .to_string();
        assert!(!enc_hex_input.is_empty());

        // Switching top tab Encrypt (0) -> Decrypt (1) must NOT auto-recompute.
        click_tab_in_bar(window, "sym-op-tab", 1, cx);
        assert_eq!(
            find_input_in_pane(window, "sym-output-pane").value(),
            Some(enc_hex_input.as_str())
        );
    })
    .expect("verify symmetric auto-recompute and manual tab switch");
}

#[gpui_kit::test]
async fn app_assets_embeds_brand_logo(_cx: &mut TestAppContext) {
    use gpui_kit::AssetSource as _;

    let data = crate::app_assets::AppAssets
        .load(crate::app_assets::LOGO_ASSET_PATH)
        .expect("load brand logo")
        .expect("brand logo bytes present");
    assert!(data.starts_with(b"\x89PNG\r\n\x1a\n"));
}
