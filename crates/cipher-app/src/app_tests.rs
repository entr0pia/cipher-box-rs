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

const SELECT_ALL_KEY: &str = if cfg!(target_os = "macos") {
    "cmd-a"
} else {
    "ctrl-a"
};

fn select_step(window: &mut Window, select_id: &'static str, delta: isize, cx: &mut App) {
    window.click(select_id, cx);
    let key = if delta >= 0 { "down" } else { "up" };
    for _ in 0..delta.unsigned_abs() {
        window.press(key, cx);
    }
    window.press("enter", cx);
}

fn asym_tab_count(window: &Window) -> usize {
    window
        .elements()
        .into_iter()
        .filter(|el| {
            let path = el.path();
            path.iter()
                .any(|id| matches!(id, ElementId::Name(name) if name.as_ref() == "asym-tabs"))
                && matches!(path.last(), Some(ElementId::Integer(_)))
        })
        .count()
}

fn tab_bar_has_label(window: &Window, bar_id: &str, label: &str) -> bool {
    let tab_bounds: Vec<_> = window
        .elements()
        .into_iter()
        .filter(|el| {
            let path = el.path();
            path.iter()
                .any(|id| matches!(id, ElementId::Name(name) if name.as_ref() == bar_id))
                && matches!(path.last(), Some(ElementId::Integer(_)))
        })
        .map(|el| el.bounds())
        .collect();
    window.find_all_by_label(label).into_iter().any(|el| {
        let center = el.bounds().center();
        tab_bounds.iter().any(|b| b.contains(&center))
    })
}

fn replace_input_in_pane(window: &mut Window, pane_id: &str, value: &str, cx: &mut App) {
    let input = find_input_in_pane(window, pane_id);
    click_snapshot(window, &input, cx);
    window.press(SELECT_ALL_KEY, cx);
    window.press("backspace", cx);
    if !value.is_empty() {
        window.input(value, cx);
    }
}

fn replace_single_line_input(
    window: &mut Window,
    input_id: &'static str,
    value: &str,
    cx: &mut App,
) {
    let input = find_input_in_pane(window, input_id);
    click_snapshot(window, &input, cx);
    window.press(SELECT_ALL_KEY, cx);
    window.press("backspace", cx);
    if !value.is_empty() {
        window.input(value, cx);
    }
    window.render_frame(cx);
    assert_eq!(
        find_input_in_pane(window, input_id).value(),
        Some(value),
        "failed to replace value of {input_id:?}"
    );
}

fn tamper_base64_char(b64: &str) -> String {
    let mut chars: Vec<char> = b64.chars().collect();
    let idx = chars
        .iter()
        .position(|c| c.is_ascii_alphanumeric())
        .expect("base64 alphanumeric char");
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

fn has_element_named(window: &Window, target_id: &str) -> bool {
    window.elements().into_iter().any(|el| {
        el.path()
            .iter()
            .any(|id| matches!(id, ElementId::Name(name) if name.as_ref() == target_id))
    })
}

fn has_verify_tag(window: &Window, expected_label: &str) -> bool {
    has_element_named(window, "asym-verify-tag")
        || window
            .elements()
            .into_iter()
            .any(|el| el.label() == Some(expected_label))
}

fn has_error_alert(window: &Window, expected_substring: &str) -> bool {
    has_element_named(window, "asym-error-alert")
        || window
            .elements()
            .into_iter()
            .any(|el| el.label().is_some_and(|l| l.contains(expected_substring)))
}

async fn wait_for_asym_idle(
    cx: &mut TestAppContext,
    handle: AnyWindowHandle,
    shell: &Entity<AppShell>,
) {
    cx.background_executor.run_until_parked();
    let shell_wait = shell.clone();
    cx.wait_for(handle, Duration::from_secs(10), move |_, cx| {
        let (_, right) = shell_wait.read(cx).active_status(cx);
        right != "生成中…" && right != "计算中…"
    })
    .await;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
    })
    .expect("render after async asymmetric op");
}

async fn wait_for_asym_output(
    cx: &mut TestAppContext,
    handle: AnyWindowHandle,
    shell: &Entity<AppShell>,
    pane_id: &'static str,
) -> String {
    cx.background_executor.run_until_parked();
    let shell_wait = shell.clone();
    cx.wait_for(handle, Duration::from_secs(10), move |window, cx| {
        let (_, right) = shell_wait.read(cx).active_status(cx);
        let busy = right == "生成中…" || right == "计算中…";
        let input = find_input_in_pane(window, pane_id);
        let val = input.value().unwrap_or("");
        !busy && !val.is_empty()
    })
    .await;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        find_input_in_pane(window, pane_id)
            .value()
            .expect("output pane value")
            .to_string()
    })
    .expect("read async asymmetric output")
}

#[gpui_kit::test]
async fn asymmetric_algo_switch_converges_tabs_and_preserves_buffers(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "非对称密码", cx);
        assert_eq!(shell.read(cx).active_nav(), NavItem::Asymmetric);

        // SM2 (index 0): 3 tabs, no param select.
        assert!(window.try_find("asym-param-select").is_none());
        assert_eq!(asym_tab_count(window), 3);
        assert!(tab_bar_has_label(window, "asym-tabs", "加解密"));
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            ("非对称密码 · SM2 · 加解密".to_string(), "就绪".to_string())
        );
        replace_input_in_pane(window, "asym-crypto-in-pane", "sm2-saved-input", cx);

        // SM2 (0) -> Ed25519 (2): 2 tabs (no 加解密), no param select.
        select_step(window, "asym-algo-select", 2, cx);
    })
    .expect("select Ed25519");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("asym-param-select").is_none());
        assert_eq!(asym_tab_count(window), 2);
        assert!(!tab_bar_has_label(window, "asym-tabs", "加解密"));
        assert!(tab_bar_has_label(window, "asym-tabs", "密钥"));
        assert!(tab_bar_has_label(window, "asym-tabs", "签名验签"));
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert!(window.try_find("asym-ml-dsa-context").is_none());
        assert!(window.try_find("asym-slh-dsa-context").is_none());
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · Ed25519 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );
        replace_input_in_pane(window, "asym-sign-msg-pane", "ed25519-saved-msg", cx);

        // Ed25519 (2) -> ML-KEM (3): only 密钥 and 密钥封装, param select visible.
        select_step(window, "asym-algo-select", 1, cx);
    })
    .expect("select ML-KEM");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("asym-param-select").is_some());
        assert_eq!(asym_tab_count(window), 2);
        assert!(!tab_bar_has_label(window, "asym-tabs", "加解密"));
        assert!(!tab_bar_has_label(window, "asym-tabs", "签名验签"));
        assert!(tab_bar_has_label(window, "asym-tabs", "密钥"));
        assert!(tab_bar_has_label(window, "asym-tabs", "密钥封装"));
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-KEM-768 · 密钥".to_string(),
                "就绪".to_string()
            )
        );

        // ML-KEM (3) -> ML-DSA (4): 2 tabs (no 加解密), param select visible.
        select_step(window, "asym-algo-select", 1, cx);
    })
    .expect("select ML-DSA");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("asym-param-select").is_some());
        assert_eq!(asym_tab_count(window), 2);
        assert!(!tab_bar_has_label(window, "asym-tabs", "加解密"));
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert!(window.try_find("asym-ml-dsa-context").is_some());
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-DSA-65 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );

        // ML-DSA (4) -> SLH-DSA (5): 2 tabs (no 加解密), status shows full SLH-DSA name.
        select_step(window, "asym-algo-select", 1, cx);
    })
    .expect("select SLH-DSA");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("asym-param-select").is_some());
        assert_eq!(asym_tab_count(window), 2);
        assert!(!tab_bar_has_label(window, "asym-tabs", "加解密"));
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · SLH-DSA-SHA2-128f · 密钥".to_string(),
                "就绪".to_string()
            )
        );
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert!(window.try_find("asym-slh-dsa-context").is_some());
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · SLH-DSA-SHA2-128f · 签名验签".to_string(),
                "就绪".to_string()
            )
        );

        // SLH-DSA param switch updates status bar without auto-computing.
        select_step(window, "asym-param-select", -1, cx);
    })
    .expect("switch SLH-DSA param");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let (left, right) = shell.read(cx).active_status(cx);
        assert!(
            left.starts_with("非对称密码 · SLH-DSA-") && left.ends_with(" · 签名验签"),
            "unexpected SLH-DSA status: {left:?}"
        );
        assert_ne!(left, "非对称密码 · SLH-DSA-SHA2-128f · 签名验签");
        assert_eq!(right, "就绪");

        // Switch back to Ed25519 (5 -> 2): tab and message buffer preserved.
        select_step(window, "asym-algo-select", -3, cx);
    })
    .expect("switch back to Ed25519");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · Ed25519 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );
        assert_eq!(
            find_input_in_pane(window, "asym-sign-msg-pane").value(),
            Some("ed25519-saved-msg")
        );

        // Switch back to SM2 (2 -> 0): tab and crypto input buffer preserved.
        select_step(window, "asym-algo-select", -2, cx);
    })
    .expect("switch back to SM2");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            ("非对称密码 · SM2 · 加解密".to_string(), "就绪".to_string())
        );
        assert_eq!(
            find_input_in_pane(window, "asym-crypto-in-pane").value(),
            Some("sm2-saved-input")
        );
    })
    .expect("verify SM2 preserved state");
}

#[gpui_kit::test]
async fn asymmetric_ml_kem_full_flow_reencode_and_contracts(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "非对称密码", cx);
        // SM2 (0) -> ML-KEM (3)
        select_step(window, "asym-algo-select", 3, cx);
    })
    .expect("navigate to ML-KEM");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-KEM-768 · 密钥".to_string(),
                "就绪".to_string()
            )
        );
        window.click("asym-gen-key", cx);
    })
    .expect("generate ML-KEM keypair");

    let pub_key = wait_for_asym_output(cx, handle, &shell, "asym-pub-key-pane").await;
    let priv_key = cx
        .update_window(handle, |_, window, _| {
            find_input_in_pane(window, "asym-priv-key-pane")
                .value()
                .expect("ML-KEM private key")
                .to_string()
        })
        .expect("read private key");
    assert!(pub_key.starts_with("-----BEGIN"));
    assert!(priv_key.starts_with("-----BEGIN"));

    // Switching key format must NOT clear or regenerate keypair.
    cx.update_window(handle, |_, window, cx| {
        select_step(window, "asym-ml-kem-key-fmt", 1, cx);
    })
    .expect("switch ML-KEM key format to Base64");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            find_input_in_pane(window, "asym-pub-key-pane").value(),
            Some(pub_key.as_str())
        );
        assert_eq!(
            find_input_in_pane(window, "asym-priv-key-pane").value(),
            Some(priv_key.as_str())
        );

        // Switch to 密钥封装 tab and encapsulate via actions::EXECUTE_KEY.
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-KEM-768 · 密钥封装".to_string(),
                "就绪".to_string()
            )
        );
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("execute ML-KEM encapsulate");

    let ct_b64 = wait_for_asym_output(cx, handle, &shell, "asym-kem-ct-pane").await;
    let ss_b64 = cx
        .update_window(handle, |_, window, cx| {
            let ss = find_input_in_pane(window, "asym-kem-ss-pane")
                .value()
                .expect("ML-KEM shared secret")
                .to_string();
            assert!(!ss.is_empty());

            // Left ciphertext pane must be read-only in Encapsulate mode.
            let ct_in = find_input_in_pane(window, "asym-kem-ct-pane");
            click_snapshot(window, &ct_in, cx);
            window.input("TAMPER", cx);
            assert_eq!(
                find_input_in_pane(window, "asym-kem-ct-pane").value(),
                Some(ct_b64.as_str()),
                "ciphertext pane should be read-only in encapsulate mode"
            );
            ss
        })
        .expect("verify encapsulate outputs and readonly");

    let ct_raw =
        cipher_core::decode_bytes(&ct_b64, BytesFormat::Base64).expect("decode ML-KEM-768 ct");
    let ss_raw =
        cipher_core::decode_bytes(&ss_b64, BytesFormat::Base64).expect("decode ML-KEM-768 ss");
    assert_eq!(ct_raw.len(), 1088);
    assert_eq!(ss_raw.len(), 32);

    // Format switch Base64 -> Hex -> Base64 re-encodes in place without re-encapsulating.
    cx.update_window(handle, |_, window, cx| {
        select_step(window, "asym-kem-fmt", -1, cx);
    })
    .expect("switch KEM format to Hex");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let ct_hex = find_input_in_pane(window, "asym-kem-ct-pane")
            .value()
            .expect("hex ciphertext")
            .to_string();
        let ss_hex = find_input_in_pane(window, "asym-kem-ss-pane")
            .value()
            .expect("hex shared secret")
            .to_string();
        assert_eq!(
            cipher_core::decode_bytes(&ct_hex, BytesFormat::Hex).expect("valid hex ct"),
            ct_raw
        );
        assert_eq!(
            cipher_core::decode_bytes(&ss_hex, BytesFormat::Hex).expect("valid hex ss"),
            ss_raw
        );

        select_step(window, "asym-kem-fmt", 1, cx);
    })
    .expect("switch KEM format back to Base64");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            find_input_in_pane(window, "asym-kem-ct-pane").value(),
            Some(ct_b64.as_str())
        );
        assert_eq!(
            find_input_in_pane(window, "asym-kem-ss-pane").value(),
            Some(ss_b64.as_str())
        );

        // Switch 封装 -> 解封装: must stay manual and keep ciphertext for reuse.
        click_tab_in_bar(window, "asym-kem-mode", 1, cx);
        assert!(window.try_find("asym-error-alert").is_none());
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert_eq!(
            find_input_in_pane(window, "asym-kem-ct-pane").value(),
            Some(ct_b64.as_str())
        );

        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("execute ML-KEM decapsulate");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert_eq!(
            find_input_in_pane(window, "asym-kem-ss-pane").value(),
            Some(ss_b64.as_str())
        );

        // Tamper 1 byte in ciphertext (same valid length) -> implicit rejection yields different ss.
        let tampered = tamper_base64_char(&ct_b64);
        replace_input_in_pane(window, "asym-kem-ct-pane", &tampered, cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("decapsulate tampered ciphertext");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        let ss_tampered = find_input_in_pane(window, "asym-kem-ss-pane")
            .value()
            .expect("tampered shared secret")
            .to_string();
        assert_ne!(ss_tampered, ss_b64);
        assert_eq!(
            cipher_core::decode_bytes(&ss_tampered, BytesFormat::Base64)
                .expect("decode tampered ss")
                .len(),
            32
        );

        // Restore valid ciphertext and verify decapsulation recovers original shared secret.
        replace_input_in_pane(window, "asym-kem-ct-pane", &ct_b64, cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("decapsulate restored ciphertext");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert_eq!(
            find_input_in_pane(window, "asym-kem-ss-pane").value(),
            Some(ss_b64.as_str())
        );

        // Invalid length ciphertext triggers error alert; mode switch clears it without auto-compute.
        replace_input_in_pane(window, "asym-kem-ct-pane", "AAAA", cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("decapsulate invalid length ciphertext");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "错误");
        assert!(
            has_error_alert(window, "密文长度"),
            "expected asym-error-alert for invalid ciphertext length"
        );

        click_tab_in_bar(window, "asym-kem-mode", 0, cx);
        assert!(!has_error_alert(window, "密文长度"));
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");

        // Trigger invalid length error again, then verify parameter switch clears stale error.
        click_tab_in_bar(window, "asym-kem-mode", 1, cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("re-trigger invalid length error");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "错误");
        assert!(has_error_alert(window, "密文长度"));
        select_step(window, "asym-param-select", 1, cx);
    })
    .expect("switch ML-KEM parameter set");

    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(!has_error_alert(window, "密文长度"));
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-KEM-1024 · 密钥封装".to_string(),
                "就绪".to_string()
            )
        );
    })
    .expect("verify ML-KEM param switch clears error");
}

#[gpui_kit::test]
async fn asymmetric_ed25519_sign_verify_reencode_and_contracts(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "非对称密码", cx);
        // SM2 (0) -> Ed25519 (2)
        select_step(window, "asym-algo-select", 2, cx);
    })
    .expect("navigate to Ed25519");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · Ed25519 · 密钥".to_string(),
                "就绪".to_string()
            )
        );
        window.click("asym-gen-key", cx);
    })
    .expect("generate Ed25519 keypair");

    let pub_key = wait_for_asym_output(cx, handle, &shell, "asym-pub-key-pane").await;
    let priv_key = cx
        .update_window(handle, |_, window, _| {
            find_input_in_pane(window, "asym-priv-key-pane")
                .value()
                .expect("Ed25519 private key")
                .to_string()
        })
        .expect("read Ed25519 private key");

    // Switching key format must not regenerate or clear keys.
    cx.update_window(handle, |_, window, cx| {
        select_step(window, "asym-ed25519-key-fmt", 2, cx);
    })
    .expect("switch Ed25519 key format to Hex");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            find_input_in_pane(window, "asym-pub-key-pane").value(),
            Some(pub_key.as_str())
        );
        assert_eq!(
            find_input_in_pane(window, "asym-priv-key-pane").value(),
            Some(priv_key.as_str())
        );

        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · Ed25519 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );
        replace_input_in_pane(window, "asym-sign-msg-pane", "hello-ed25519", cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("sign Ed25519 message");

    let sig_hex = wait_for_asym_output(cx, handle, &shell, "asym-sig-out-pane").await;
    let sig_raw =
        cipher_core::decode_bytes(&sig_hex, BytesFormat::Hex).expect("decode Ed25519 hex sig");
    assert_eq!(sig_raw.len(), 64);

    // Format switch Hex -> Base64 -> Hex re-encodes losslessly.
    cx.update_window(handle, |_, window, cx| {
        select_step(window, "asym-sig-fmt", 1, cx);
    })
    .expect("switch Ed25519 sig format to Base64");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let sig_b64 = find_input_in_pane(window, "asym-sig-out-pane")
            .value()
            .expect("base64 signature")
            .to_string();
        assert_eq!(
            cipher_core::decode_bytes(&sig_b64, BytesFormat::Base64).expect("decode base64 sig"),
            sig_raw
        );

        // Switch to 公钥验签 without auto-computing.
        click_tab_in_bar(window, "asym-sign-mode", 1, cx);
        assert!(!has_element_named(window, "asym-verify-tag"));
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("verify Ed25519 signature");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "验签通过");
        assert!(
            has_verify_tag(window, "验签通过"),
            "expected asym-verify-tag (验签通过)"
        );

        // Switching signature format clears verify tag and re-encodes back to Hex.
        select_step(window, "asym-sig-fmt", -1, cx);
    })
    .expect("switch Ed25519 sig format back to Hex");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(!has_element_named(window, "asym-verify-tag"));
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert_eq!(
            find_input_in_pane(window, "asym-sig-out-pane").value(),
            Some(sig_hex.as_str())
        );

        // Verify fails after modifying message.
        replace_input_in_pane(window, "asym-sign-msg-pane", "hello-ed25519-tampered", cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("verify tampered Ed25519 message");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "验签失败");
        assert!(
            has_verify_tag(window, "验签失败"),
            "expected asym-verify-tag (验签失败)"
        );

        // Switching mode back to 私钥签名 clears verify tag.
        click_tab_in_bar(window, "asym-sign-mode", 0, cx);
        assert!(!has_element_named(window, "asym-verify-tag"));
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
    })
    .expect("verify mode switch clears Ed25519 verify tag");
}

#[gpui_kit::test]
async fn asymmetric_ml_dsa_sign_verify_context_and_param_switch(cx: &mut TestAppContext) {
    let (handle, shell) = open_app_window(cx).await;

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        click_nav(window, "非对称密码", cx);
        // SM2 (0) -> ML-DSA (4)
        select_step(window, "asym-algo-select", 4, cx);
    })
    .expect("navigate to ML-DSA");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-DSA-65 · 密钥".to_string(),
                "就绪".to_string()
            )
        );
        window.click("asym-gen-key", cx);
    })
    .expect("generate ML-DSA keypair");

    let _pub_key = wait_for_asym_output(cx, handle, &shell, "asym-pub-key-pane").await;

    cx.update_window(handle, |_, window, cx| {
        click_tab_in_bar(window, "asym-tabs", 1, cx);
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-DSA-65 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );
        replace_input_in_pane(window, "asym-sign-msg-pane", "ml-dsa-msg", cx);
        replace_single_line_input(window, "asym-ml-dsa-context", "ctx-2026", cx);
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("sign ML-DSA message with context");

    let sig_b64 = wait_for_asym_output(cx, handle, &shell, "asym-sig-out-pane").await;
    let sig_raw =
        cipher_core::decode_bytes(&sig_b64, BytesFormat::Base64).expect("decode ML-DSA-65 sig");
    assert_eq!(sig_raw.len(), 3309);

    // Format switch Base64 -> Hex -> Base64 re-encodes losslessly.
    cx.update_window(handle, |_, window, cx| {
        select_step(window, "asym-sig-fmt", -1, cx);
    })
    .expect("switch ML-DSA sig format to Hex");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        let sig_hex = find_input_in_pane(window, "asym-sig-out-pane")
            .value()
            .expect("ML-DSA hex signature")
            .to_string();
        assert_eq!(
            cipher_core::decode_bytes(&sig_hex, BytesFormat::Hex).expect("decode hex sig"),
            sig_raw
        );
        select_step(window, "asym-sig-fmt", 1, cx);
    })
    .expect("switch ML-DSA sig format back to Base64");
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(
            find_input_in_pane(window, "asym-sig-out-pane").value(),
            Some(sig_b64.as_str())
        );

        // Switch to 公钥验签 without auto-computing and verify matching context passes.
        click_tab_in_bar(window, "asym-sign-mode", 1, cx);
        assert!(!has_element_named(window, "asym-verify-tag"));
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("verify ML-DSA with matching context");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "验签通过");
        assert!(
            has_verify_tag(window, "验签通过"),
            "expected asym-verify-tag (验签通过)"
        );

        // Changing Context clears verify tag immediately and fails verification.
        replace_single_line_input(window, "asym-ml-dsa-context", "ctx-wrong", cx);
    })
    .expect("edit ML-DSA context to ctx-wrong");

    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert_eq!(shell.read(cx).active_status(cx).1, "就绪");
        assert!(!has_element_named(window, "asym-verify-tag"));
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("verify ML-DSA with mismatched context");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "验签失败");
        assert!(
            has_verify_tag(window, "验签失败"),
            "expected asym-verify-tag (验签失败)"
        );

        // Context over 255 bytes triggers error alert and clears verify tag.
        let long_ctx = "a".repeat(256);
        replace_single_line_input(window, "asym-ml-dsa-context", &long_ctx, cx);
    })
    .expect("edit ML-DSA context to >255 bytes");

    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(!has_element_named(window, "asym-verify-tag"));
        window.press(actions::EXECUTE_KEY, cx);
    })
    .expect("verify ML-DSA with >255 byte context");

    wait_for_asym_idle(cx, handle, &shell).await;
    cx.update_window(handle, |_, window, cx| {
        assert_eq!(shell.read(cx).active_status(cx).1, "错误");
        assert!(has_error_alert(window, "255"));
        assert!(!has_element_named(window, "asym-verify-tag"));

        // Switching parameter set clears stale error and stays manual.
        select_step(window, "asym-param-select", 1, cx);
    })
    .expect("switch ML-DSA parameter set");

    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        assert!(!has_error_alert(window, "255"));
        assert_eq!(
            shell.read(cx).active_status(cx),
            (
                "非对称密码 · ML-DSA-87 · 签名验签".to_string(),
                "就绪".to_string()
            )
        );
    })
    .expect("verify ML-DSA param switch clears error");
}
