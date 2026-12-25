<div align="center">
  <img src="./crates/cipher-app/assets/logo.png" alt="cipher-box-rs logo" width="96" />
  <h1>cipher-box-rs</h1>
  <p>English | <a href="./README.zh-CN.md">简体中文</a></p>
</div>

A fast, native, cross-platform desktop cryptography toolbox built with **Rust** and **[GPUI Kit](https://gpui-kit.com/)**, supporting classic international standards, Chinese commercial cryptography (**SM2**, **SM3**, **SM4**), and NIST post-quantum standards (**ML-KEM**, **ML-DSA**, **SLH-DSA**).

## Screenshots

<table>
  <tr>
    <td align="center"><img src="./images/encoding.jpg" alt="Encoding" width="100%" /><br /><sub>Encoding</sub></td>
    <td align="center"><img src="./images/hash.jpg" alt="Hash &amp; HMAC" width="100%" /><br /><sub>Hash &amp; HMAC</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="./images/symmetric.jpg" alt="Symmetric Cryptography" width="100%" /><br /><sub>Symmetric Cryptography</sub></td>
    <td align="center"><img src="./images/asymmetric.jpg" alt="Asymmetric Cryptography" width="100%" /><br /><sub>Asymmetric Cryptography</sub></td>
  </tr>
</table>

## Features

### Encoding
- Bidirectional encoding and decoding for **Base64**, **Base64URL**, **Hex**, **Base32**, **URL** percent-encoding, and **Unicode** escapes.
- One-click input/output swap for chained transformations and instant byte-length readouts.

### Hashing & HMAC
- Supports **MD5**, **SHA-1**, **SHA-256**, **SHA-384**, **SHA-512**, **SHA3-256**, **BLAKE3**, and **SM3**.
- Toggleable **HMAC** mode with UTF-8, Hex, or Base64 keys (supported for all algorithms except BLAKE3).
- Output in lowercase Hex, uppercase Hex, or Base64.
- **Unambiguous Text vs. File Mode**:
  - Typing or pasting any text—even a local file path—hashes the literal string bytes.
  - Dragging and dropping a file onto the input area or clicking **Pick File** switches to File mode and streams the file contents in 64 KiB chunks on a background thread.

### Symmetric Cryptography
- Algorithms: **AES-128**, **AES-192**, **AES-256**, **SM4-128**, and **ChaCha20-Poly1305**.
- Modes: **GCM**, **CBC**, **CTR**, and **ECB** (mode, padding, IV/Nonce, and AAD fields adapt automatically to the selected algorithm).
- Padding: **PKCS7** and **NoPadding**.
- Key and IV/Nonce input in UTF-8, Hex, or Base64 with one-click cryptographically secure random generation, plus optional **AAD** for AEAD modes.

### Asymmetric Cryptography
- Grouped algorithm selector separating **Classic** (`SM2`, `RSA`, `Ed25519`) and **Post-Quantum** (`ML-KEM`, `ML-DSA`, `SLH-DSA`) algorithms, with on-demand parameter set selection and capability-adaptive tabs.
- **SM2**: Key pair generation (PEM / Hex), public-key encryption & private-key decryption with **C1C3C2** (default) or **C1C2C3** order, and signing/verification with customizable **User ID** (default `1234567812345678`).
- **RSA**: Asynchronous **2048 / 3072 / 4096-bit** key pair generation (PKCS#8 / PKCS#1 PEM), **OAEP-SHA256** and **PKCS1v15** encryption/decryption, and **PSS-SHA256** / **PKCS1v15-SHA256** signing and verification.
- **Ed25519**: Key pair generation (**PEM** default, also **Base64** / **Hex**) and deterministic 64-byte signing/verification (**Hex** default, also **Base64**).
- **ML-KEM** (FIPS 203): **ML-KEM-512 / 768 / 1024** (default `ML-KEM-768`) with a dedicated **Key Encapsulation** tab; keys default to **PEM** (**Base64** / **Hex** supported), ciphertext and 32-byte shared secret default to **Base64** (**Hex** supported).
- **ML-DSA** (FIPS 204): **ML-DSA-44 / 65 / 87** (default `ML-DSA-65`) with optional **Context** (up to 255 bytes); keys default to **PEM**, signatures default to **Base64**.
- **SLH-DSA** (FIPS 205): All 12 **SHA2** and **SHAKE** parameter sets (`128s/128f/192s/192f/256s/256f`, default `SLH-DSA-SHA2-128f`) with optional **Context** (up to 255 bytes); keys default to **PEM**, signatures default to **Base64**.

### Desktop Experience
- Native GPU-accelerated UI with collapsible sidebar that preserves state across tools and resizable input/output panes.
- **Light**, **Dark**, and **Follow System** appearance themes, plus quick toggle in the title bar.
- Built-in **English** and **Simplified Chinese** interface localization (`Follow System` by default), with preferences persisted automatically.
- Sensitive key buffers are wiped from memory on drop via `zeroize`.

## Installation

### Download Prebuilt Binaries

Prebuilt archives for Windows (`x86_64`), macOS (`aarch64` / `x86_64`), and Linux (`x86_64`) with `SHA256SUMS.txt` are published on the [GitHub Releases](https://github.com/entr0pia/cipher-box-rs/releases) page whenever a `v*` tag is pushed.

### Build from Source

#### Prerequisites
- **Rust** toolchain (`1.85+`, Rust 2024 edition) — install via [rustup](https://rustup.rs/).
- Native graphics driver / SDK required by GPUI on your platform (Windows DirectX/Vulkan, macOS Metal, or Linux Vulkan).

#### Clone & Run

```sh
git clone https://github.com/entr0pia/cipher-box-rs.git
cd cipher-box-rs
cargo run --release -p cipher-app
```

#### Build Release Binary

```sh
cargo build --release -p cipher-app
```

The compiled binary will be available at `target/release/cipher-app` (or `target/release/cipher-app.exe` on Windows).

#### Install Locally via Cargo

```sh
cargo install --path crates/cipher-app
cipher-app
```

## Keyboard Shortcuts

| Action | Windows / Linux | macOS |
| --- | --- | --- |
| Execute primary action | `Ctrl + Enter` | `Cmd + Enter` |
| Swap input and output | `Ctrl + Shift + S` | `Ctrl + Shift + S` |
| Copy output (shared secret on KEM tab) | `Ctrl + Shift + C` | `Ctrl + Shift + C` |
| Clear all | `Ctrl + Shift + L` | `Ctrl + Shift + L` |

## Workspace Layout

- `crates/cipher-core` — Pure Rust cryptography library (zero UI dependencies) with NIST, RFC, and GM/T standard test vectors.
- `crates/cipher-app` — Desktop application built with `gpui-kit`.
- `docs/specs/architecture.md` — Architecture and functional design specification.
- `docs/specs/ui-ux.md` — Desktop UI/UX and interaction specification.
- `AGENTS.md` — Developer and coding-agent reference.

## License

Licensed under the [GNU General Public License v3.0](./LICENSE).
