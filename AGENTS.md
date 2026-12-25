# AGENTS.md

Technical guide for AI coding agents working on `cipher-box-rs`.

## Project Overview

`cipher-box-rs` is a cross-platform desktop cryptography toolbox written in Rust (edition 2024) using `gpui-kit` (`1.1.0`). It is structured as a two-crate Cargo workspace separating pure cryptographic logic from the desktop UI:

- `crates/cipher-core` — Pure Rust cryptography library with zero UI or windowing dependencies. Provides encoding, hashing/HMAC, symmetric encryption, classic & post-quantum asymmetric cryptography (`SM2`, `RSA`, `Ed25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`), and Chinese GM algorithms (`SM2`, `SM3`, `SM4`).
- `crates/cipher-app` — Desktop GUI built on `gpui-kit` with a persistent sidebar shell, i18n (`zh-CN` / `en`), theme switching, and settings persistence.

Refer to `docs/specs/architecture.md` for current baseline specifications, `docs/specs/ui-ux.md` for desktop UI/UX and interaction standards, and `docs/changes/` for active feature designs before implementation.

## Repository Structure

Rust 2024 module style is enforced throughout (use `foo.rs` + `foo/`, not `foo/mod.rs`).

```text
cipher-box-rs/
├── Cargo.toml                        # Workspace manifest & [workspace.dependencies]
├── docs/
│   ├── specs/                        # Living source-of-truth specs (no date/version prefix)
│   │   ├── architecture.md           # Baseline architecture and functional spec
│   │   └── ui-ux.md                  # Desktop UI/UX and interaction standards
│   └── changes/                      # Active feature changes & dated archives
│       ├── <change-name>/            # In-flight design.md
│       └── archive/                  # Completed changes: YYYY-MM-DD-<change-name>/
└── crates/
    ├── cipher-core/                  # Pure crypto engine (NO gpui-kit dependency)
    │   ├── src/
    │   │   ├── lib.rs                # Public API seam & re-exports
    │   │   ├── error.rs              # CipherError (thiserror)
    │   │   ├── format.rs             # BytesFormat, SecretBytes (ZeroizeOnDrop)
    │   │   ├── encoding.rs           # encoding/{base,text}.rs
    │   │   ├── hash.rs               # hash/{digest,hmac}.rs (64 KiB streaming Read)
    │   │   ├── symmetric.rs          # symmetric/{types,block,aead}.rs
    │   │   └── asymmetric.rs         # asymmetric/{keypair,pqc_types,rsa,sm2,ed25519,ml_kem,ml_dsa,slh_dsa}.rs
    │   └── tests/                    # Standard test vectors (NIST / RFC / GM/T, incl. ed25519/ml_kem/ml_dsa/slh_dsa)
    └── cipher-app/                   # GPUI Kit desktop application
        └── src/
            ├── main.rs               # App bootstrap, preferences load, key bindings
            ├── app.rs                # AppShell: TitleBar, Sidebar, Workspace, StatusBar
            ├── app_tests.rs          # GPUI UI integration tests
            ├── actions.rs            # GPUI actions! & key bindings (CipherBox context)
            ├── i18n.rs               # i18n/{en,zh_cn}.rs
            ├── settings.rs           # settings/{state,view}.rs (AppPreferences global)
            ├── shared.rs             # shared/{io_pane,key_field}.rs thin compositions
            ├── encoding.rs           # encoding/{state,view}.rs
            ├── hash.rs               # hash/{state,view}.rs
            ├── symmetric.rs          # symmetric/{state,view}.rs
            └── asymmetric.rs         # asymmetric/{state,ops,panels,view}.rs
```

## Setup & Development Commands

```sh
# Run the desktop application (debug)
cargo run -p cipher-app

# Build optimized release binary
cargo build --release -p cipher-app

# Run all workspace tests
cargo test --workspace

# Run fast pure-crypto unit & standard-vector tests only (no GPUI compile/link)
cargo test -p cipher-core

# Run GPUI UI integration tests and app unit tests
cargo test -p cipher-app

# Run a single integration test file or test case
cargo test -p cipher-core --test hash_vectors
cargo test -p cipher-core sm3

# Formatting and lint checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
```

## Architecture & Domain Invariants

1. **Strict Dependency Direction**:
   - `cipher-core` must never depend on `gpui-kit` or any UI crate.
   - `cipher-app` feature modules (`encoding`, `hash`, `symmetric`, `asymmetric`, `settings`) may depend only on `cipher-core`, `shared`, `i18n`, `actions`, and `settings` helpers—never on sibling feature internals.
2. **RustCrypto Trait Alignment**:
   - All shared crate versions are pinned in root `[workspace.dependencies]`.
   - Maintain a single compatible RustCrypto trait generation (`cipher 0.5`, `digest 0.11`, `aead 0.6`, `elliptic-curve 0.14`, `signature 3.0`, `pkcs8 0.11`, `spki 0.8`, `kem 0.3`, `sha2 0.11`, `sha3 0.12`, `hmac 0.13`, `rand_core 0.10`), including `ed25519-dalek 3.0`, `ml-kem 0.3`, `ml-dsa 0.1`, and `slh-dsa 0.2`. Note that SM4-GCM uses `aes_gcm::AesGcm<sm4::Sm4, U12>`.
3. **Sensitive Memory Handling**:
   - Store symmetric keys and sensitive byte buffers in `SecretBytes` (`ZeroizeOnDrop`) rather than raw `Vec<u8>` where possible.
4. **Hash Input Dual-Mode Contract**:
   - Typed or pasted content in the Hash text input is ALWAYS hashed as literal bytes (`HashSource::Bytes`), even if the string looks like a local file path. Never probe the filesystem for typed text.
   - File hashing (`HashSource::File(PathBuf)`) is entered ONLY via drag-and-drop (`ExternalPaths`) or the file picker, reading file contents through `std::io::Read` in 64 KiB chunks (`STREAM_BUFFER_SIZE`) on a background executor.
5. **Async Tasks & Stale Result Protection**:
   - Expensive operations (file hashing, asymmetric key generation, ML-KEM encapsulation/decapsulation, ML-DSA/SLH-DSA sign/verify) must run on `cx.background_spawn(...)` with monotonic revision counters (`keygen_revision`, `op_revision`) so stale completions are discarded if inputs or selections change mid-flight.
   - Never trigger side effects, async work, or unconditional `cx.notify()` inside `Render::render`.
6. **Settings & Test Isolation**:
   - Runtime preferences live in the `AppPreferences` GPUI global and persist to `settings.ini` under `%APPDATA%/cipher-box-rs/` (Windows) or `$XDG_CONFIG_HOME/cipher-box-rs/` / `~/.config/cipher-box-rs/` (Unix).
   - Under `#[cfg(test)]`, `load_preferences` and `save_preferences` are no-ops and `detect_system_locale()` returns `Locale::ZhCn` deterministically so tests never touch user config files.
7. **Interaction & Cross-Platform Shortcut Contract**:
   - The primary execute shortcut is defined in `actions::EXECUTE_KEY` (`cmd-enter` on macOS, `ctrl-enter` on Windows/Linux). UI integration tests MUST press `actions::EXECUTE_KEY` instead of hardcoding `"ctrl-enter"`.
   - Switching operation modes, parameter sets, or tabs (Encode/Decode, Encrypt/Decrypt, Sign/Verify, Encapsulate/Decapsulate) MUST stay manual—never auto-compute or enter an error state on mode switch, and clear stale errors / verify badges.
   - Switching encoding formats updates output immediately: Hash and Symmetric auto-recompute when input is non-empty; Asymmetric `Hex`/`Base64` format switches re-encode existing valid output bytes in place without re-running randomized or slow operations.
   - `CopyOutput` copies the shared secret when on the ML-KEM Key Encapsulation tab.

## GPUI Kit & Code Style Guidelines

- **Reuse Standard Components**: Compose UI directly from `gpui_kit::component` (`TitleBar`, `Sidebar`, `StatusBar`, `TabBar`, `Input`, `Textarea`, `Select`, `Switch`, `Button`, `ButtonGroup`, `Clipboard`, `Alert`, `Resizable`, `Form`). Do not build custom base controls when a `gpui-kit` component exists.
- **Theme Tokens & Scale**: Always read colors from `cx.theme()` and prefer `rem`-based layout helpers. Avoid raw hex/RGB colors and minimize direct `px(...)` literals to documented window/chrome boundaries.
- **UI Restraint**: Keep copy concise; avoid adding unnecessary small grey explanatory text beneath controls that are already self-evident.
- **Internationalization**: Add every new user-facing string to `crates/cipher-app/src/i18n.rs`, `i18n/en.rs`, and `i18n/zh_cn.rs` simultaneously.
- **File Size Limits**: Keep logic files under 600 lines and declarative UI view files under 1500 lines (excluding `#[cfg(test)]`). Split by responsibility when approaching limits.
- **Paths & Hygiene**: Never commit machine-specific or username-containing paths in tracked files.

## Documentation & Change Workflow

`docs/` follows a lightweight spec-driven layout separating current truth from in-flight changes:

- **`docs/specs/`** — Evergreen source-of-truth specs (`architecture.md`, `ui-ux.md`) with stable, prefix-free paths. Update these when behavior changes permanently.
- **`docs/changes/<change-name>/`** — Self-contained folder for a planned or in-flight feature (`design.md`, no date or version prefix while active); let the implementing agent plan execution dynamically rather than pre-authoring a static checklist.
- **`docs/changes/archive/YYYY-MM-DD-<change-name>/`** — Once a change is implemented and verified, fold durable rules back into `docs/specs/` and archive the change folder with its completion date prefix.

## Testing Expectations

- Add or update standard test vectors in `crates/cipher-core/tests/` whenever adding or modifying cryptographic algorithms.
- Add or update `#[gpui_kit::test]` cases in `crates/cipher-app/src/app_tests.rs` for navigation state preservation, keyboard actions, and UI interaction contracts.
- CI (`.github/workflows/ci.yml`) runs formatting, Clippy with `-D warnings`, and workspace tests on Linux, Windows, and macOS.
- Release automation (`.github/workflows/release.yml`) builds release archives for `windows-x86_64`, `macos-aarch64`, `macos-x86_64`, and `linux-x86_64`, generates `SHA256SUMS.txt`, and publishes a GitHub Release on `v*` tags.
- Before finishing any change, verify all three commands pass cleanly:
  1. `cargo fmt --all -- --check`
  2. `cargo clippy --workspace --all-targets -- -D warnings`
  3. `cargo test --workspace`
