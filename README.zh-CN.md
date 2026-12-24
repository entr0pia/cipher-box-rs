<div align="center">
  <img src="./crates/cipher-app/assets/logo.png" alt="cipher-box-rs logo" width="96" />
  <h1>cipher-box-rs</h1>
  <p><a href="./README.md">English</a> | 简体中文</p>
</div>

基于 **Rust** 与 **[GPUI Kit](https://gpui-kit.com/)** 构建的跨平台原生桌面密码学工具箱，支持国际主流密码算法与国密 **SM2 / SM3 / SM4** 算法。

## 界面预览

<table>
  <tr>
    <td align="center"><img src="./images/encoding.jpg" alt="编码转换" width="100%" /><br /><sub>编码转换</sub></td>
    <td align="center"><img src="./images/hash.jpg" alt="哈希与 HMAC" width="100%" /><br /><sub>哈希与 HMAC</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="./images/symmetric.jpg" alt="对称密码" width="100%" /><br /><sub>对称密码</sub></td>
    <td align="center"><img src="./images/asymmetric.jpg" alt="非对称密码" width="100%" /><br /><sub>非对称密码</sub></td>
  </tr>
</table>

## 核心功能

### 编码转换
- 支持 **Base64**、**Base64URL**、**Hex**、**Base32**、**URL** 百分号编码与 **Unicode** 转义双向编解码。
- 支持输入输出一键互换与实时字节长度显示。

### 哈希与 HMAC
- 支持 **MD5**、**SHA-1**、**SHA-256**、**SHA-384**、**SHA-512**、**SHA3-256**、**BLAKE3** 与国密 **SM3**。
- 支持开启 **HMAC** 模式，密钥支持 UTF-8、Hex 与 Base64 格式，除 BLAKE3 外全部算法均支持 HMAC。
- 摘要支持小写 Hex、大写 Hex 与 Base64 输出。
- **文本态与文件态严格分离**：
  - 在输入框中键入或粘贴任何内容，即便形如本地文件路径，也严格按字符串字节计算摘要。
  - 将本地文件直接拖放到输入区或点击「选择文件」时切换为文件态，并在后台线程以 64 KiB 分块流式计算文件本体，大文件不占满内存。

### 对称密码
- 支持 **AES-128**、**AES-192**、**AES-256**、国密 **SM4-128** 与 **ChaCha20-Poly1305**。
- 支持 **GCM**、**CBC**、**CTR**、**ECB** 工作模式与 **PKCS7 / NoPadding** 填充，界面参数随算法与模式自动联动。
- 密钥与 IV/Nonce 支持 UTF-8、Hex、Base64 输入及一键密码学安全随机生成；AEAD 模式支持附加认证数据 AAD。

### 非对称密码
- **SM2**：支持 Hex 与 PEM 格式密钥对生成；公钥加密与私钥解密支持 **C1C3C2** 默认顺序及 **C1C2C3** 切换；签名与验签支持自定义 **User ID**，默认 `1234567812345678`。
- **RSA**：支持 **2048 / 3072 / 4096** 位后台异步密钥对生成，支持 PKCS#8 / PKCS#1 PEM 格式；支持 **OAEP-SHA256** / **PKCS1v15** 加解密与 **PSS-SHA256** / **PKCS1v15-SHA256** 签名验签。

### 桌面体验
- 原生 GPU 加速渲染，左侧可折叠导航切换工具时自动保留各自输入与结果，输入输出区支持自由拖拽分栏。
- 支持**浅色**、**深色**与**跟随系统**主题，标题栏提供快捷切换按钮。
- 内置**简体中文**与**英文**界面，默认跟随系统语言并自动持久化用户偏好。
- 敏感密钥缓冲通过 `zeroize` 在释放时自动清零。

## 安装与运行

### 下载预编译安装包

每次推送 `v*` 标签时，GitHub Actions 会自动构建 Windows（`x86_64`）、macOS（`aarch64` / `x86_64`）与 Linux（`x86_64`）安装包并附带 `SHA256SUMS.txt`，可在 [GitHub Releases](https://github.com/entr0pia/cipher-box-rs/releases) 页面直接下载。

### 从源码编译

#### 环境要求
- **Rust** 工具链 `1.85+` 及 Rust 2024 edition，可通过 [rustup](https://rustup.rs/) 安装。
- 对应系统的图形驱动环境：Windows DirectX/Vulkan、macOS Metal 或 Linux Vulkan。

#### 克隆并运行

```sh
git clone https://github.com/entr0pia/cipher-box-rs.git
cd cipher-box-rs
cargo run --release -p cipher-app
```

#### 编译发布版本

```sh
cargo build --release -p cipher-app
```

编译产物位于 `target/release/cipher-app`，Windows 下为 `target/release/cipher-app.exe`。

#### 通过 Cargo 安装到本地

```sh
cargo install --path crates/cipher-app
cipher-app
```

## 快捷键

| 功能 | Windows / Linux | macOS |
| --- | --- | --- |
| 执行当前主操作 | `Ctrl + Enter` | `Cmd + Enter` |
| 互换输入与输出 | `Ctrl + Shift + S` | `Ctrl + Shift + S` |
| 复制输出 | `Ctrl + Shift + C` | `Ctrl + Shift + C` |
| 清空内容 | `Ctrl + Shift + L` | `Ctrl + Shift + L` |

## 工程结构

- `crates/cipher-core`：纯 Rust 密码学内核，零 UI 依赖，包含 NIST、RFC 与国密标准测试向量。
- `crates/cipher-app`：基于 `gpui-kit` 的桌面应用。
- `docs/design-spec.md`：架构与功能规格文档。
- `AGENTS.md`：面向 AI 编码智能体的工程指南。

## 许可证

本项目基于 [GNU General Public License v3.0](./LICENSE) 协议开源。
