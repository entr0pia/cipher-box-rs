# cipher-box-rs 设计与需求规格文档

## 1. 项目定位与设计原则

`cipher-box-rs` 是基于 Rust 与 `gpui-kit` 构建的桌面端密码学工具箱，覆盖对称密码、非对称密码、哈希与编码转换四类核心能力，原生支持国密 SM2、SM3、SM4、经典 Ed25519 以及 NIST 后量子标准 ML-KEM、ML-DSA 与 SLH-DSA。

核心工程原则如下：

- **内核与界面彻底解耦**：纯 Rust 密码学引擎与 GPUI 桌面应用拆分为独立 Crate，内核零 UI 依赖，可独立高速编译、测试及复用。
- **零造轮子**：界面全部组合 `gpui_kit::component` 内置组件；密码学原语、填充、密钥格式与编码表全部复用 RustCrypto 及社区成熟 Crate。
- **按能力垂直组织**：桌面端按业务能力划分模块，每个模块内聚自身状态与视图，不使用全局扁平的 `views/`、`models/` 目录。
- **界面克制与清晰引导**：遵循 GPUI Kit Design Guides，严格使用 `cx.theme()` 语义令牌与 `rem` 比例尺，避免多余的灰色小字说明，通过清晰层级与控件本身传达交互。
- **安全与性能边界**：敏感密钥缓冲使用 `zeroize` 在释放时擦除；大文件哈希与非对称密钥生成在后台线程异步执行，禁止阻塞 UI 线程。

---

## 2. 工程架构与目录规范

采用**双 Crate Cargo Workspace** 方案，遵循 Rust 2024 模块规范，不使用 `mod.rs`。单文件代码规模控制在 600 行以内，声明式 UI 视图文件不超过 1500 行。

```text
cipher-box-rs/
├── Cargo.toml                        # Workspace 编排与统一依赖版本管理
├── docs/
│   ├── specs/
│   │   ├── architecture.md           # 总体架构与功能规格（本文档）
│   │   └── ui-ux.md                  # 桌面端 UI/UX 与交互规范
│   └── changes/                      # 规划中与进行中的增量变更及归档
└── crates/
    ├── cipher-core/                  # 纯 Rust 密码学内核，零 UI 依赖
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── lib.rs                # 公共边界与统一 re-export
    │   │   ├── error.rs              # 强类型 CipherError
    │   │   ├── format.rs             # UTF-8 / Hex / Base64 字节编解码
    │   │   ├── encoding.rs           # 编码模块入口
    │   │   ├── encoding/
    │   │   │   ├── base.rs           # Base64 / Base64URL / Base32 / Hex
    │   │   │   └── text.rs           # URL 百分号编码 / Unicode 转义
    │   │   ├── hash.rs               # 哈希与 HMAC 模块入口
    │   │   ├── hash/
    │   │   │   ├── digest.rs         # 流式与字节切片摘要统一实现
    │   │   │   └── hmac.rs           # 流式与字节切片 HMAC 统一实现
    │   │   ├── symmetric.rs          # 对称密码模块入口
    │   │   ├── symmetric/
    │   │   │   ├── types.rs          # 算法、模式、填充与密钥校验
    │   │   │   ├── block.rs          # AES 与 SM4 的 ECB / CBC / CTR
    │   │   │   └── aead.rs           # AES-GCM / SM4-GCM / ChaCha20-Poly1305
    │   │   ├── asymmetric.rs         # 非对称密码模块入口
    │   │   └── asymmetric/
    │   │       ├── keypair.rs        # KeyPair、KemEncapsulation 与通用密钥格式
    │   │       ├── pqc_types.rs      # ML-KEM / ML-DSA / SLH-DSA 参数集元信息
    │   │       ├── rsa.rs            # RSA 加解密与签名验签
    │   │       ├── sm2.rs            # SM2 加解密与签名验签
    │   │       ├── ed25519.rs        # Ed25519 密钥生成与签名验签
    │   │       ├── ml_kem.rs         # ML-KEM 密钥生成、封装与解封装
    │   │       ├── ml_dsa.rs         # ML-DSA 密钥生成与带 Context 签名验签
    │   │       └── slh_dsa.rs        # SLH-DSA 12 参数集密钥生成与签验签
    │   └── tests/                    # 官方标准测试向量集成测试
    │       ├── encoding_vectors.rs
    │       ├── hash_vectors.rs
    │       ├── symmetric_vectors.rs
    │       ├── asymmetric_vectors.rs
    │       ├── ed25519_vectors.rs
    │       ├── ml_kem_vectors.rs
    │       ├── ml_dsa_vectors.rs
    │       └── slh_dsa_vectors.rs
    └── cipher-app/                   # GPUI Kit 桌面应用
        ├── Cargo.toml                # 仅依赖 cipher-core 与 gpui-kit
        └── src/
            ├── main.rs               # 窗口初始化、按键绑定与启动
            ├── app.rs                # AppShell：Sidebar 导航与工作区编排
            ├── actions.rs            # 全局 GPUI Actions 与快捷键定义
            ├── shared.rs             # 跨能力薄组合模块入口
            ├── shared/
            │   ├── io_pane.rs        # 输入输出区与格式切换组合
            │   └── key_field.rs      # 密钥/IV 输入框与随机生成组合
            ├── encoding.rs
            ├── encoding/
            │   ├── state.rs
            │   └── view.rs
            ├── hash.rs
            ├── hash/
            │   ├── state.rs
            │   └── view.rs
            ├── symmetric.rs
            ├── symmetric/
            │   ├── state.rs
            │   └── view.rs
            ├── asymmetric.rs
            └── asymmetric/
                ├── state.rs
                ├── ops.rs
                ├── panels.rs
                └── view.rs
```

### 依赖方向约束

依赖关系严格单向向下：

1. `cipher-app` 依赖 `cipher-core` 与 `gpui-kit`。
2. `cipher-app` 内各业务能力模块仅可依赖 `cipher-core` 与 `shared`，能力模块之间禁止互相导入内部实现。
3. `cipher-core` 不得依赖任何图形界面或平台窗口库。

---

## 3. 核心依赖选型

所有第三方依赖版本集中在根 `Cargo.toml` 的 `[workspace.dependencies]` 中声明，重点确保 RustCrypto 家族下 `cipher` 与 `digest` 的 Trait 代际一致，避免版本分裂导致的 Trait 不兼容。

| 领域 | 选用 Crate | 用途说明 |
| --- | --- | --- |
| 桌面框架 | `gpui-kit` | 应用框架、主题、组件库与默认图标集 |
| 对称密码与模式 | `aes`、`sm4`、`cbc`、`ctr`、`ecb`、`cipher` | AES 与 SM4 分组加密、工作模式及 PKCS7 填充 |
| AEAD 认证加密 | `aes-gcm`、`chacha20poly1305`、`aead` | AES-GCM、SM4-GCM 与 ChaCha20-Poly1305 |
| 非对称与密钥编码 | `sm2`、`rsa`、`ed25519-dalek`、`ml-kem`、`ml-dsa`、`slh-dsa`、`pkcs8`、`spki`、`elliptic-curve`、`signature`、`kem` | 经典与后量子密钥生成、PEM/DER/裸字节解析、加解密、签验签与密钥封装 |
| 哈希与 HMAC | `sm3`、`sha2`、`sha3`、`md-5`、`sha1`、`blake3`、`hmac`、`digest` | 统一 `Digest` 泛型驱动的全部摘要与 HMAC 计算 |
| 编码转换 | `base64`、`hex`、`data-encoding`、`percent-encoding` | Base64、Base64URL、Hex、Base32、URL 编解码 |
| 安全与基础工具 | `zeroize`、`rand`、`thiserror` | 密钥内存清零、密码学安全随机数、结构化错误定义 |

---

## 4. 功能需求与算法规格

### 4.1 对称密码

- **支持算法**：AES-128、AES-192、AES-256、SM4-128、ChaCha20-Poly1305。
- **工作模式**：
  - AES 与 SM4 支持 `GCM`、`CBC`、`CTR`、`ECB`。
  - ChaCha20-Poly1305 固定使用 AEAD 模式，隐藏无关的模式与填充选项。
- **填充方式**：`CBC` 与 `ECB` 支持 `PKCS7` 与 `NoPadding`；`CTR` 与 AEAD 模式自动禁用填充选项。
- **密钥与 IV/Nonce**：
  - 输入格式支持 `UTF-8`、`Hex`、`Base64`。
  - 提供一键随机生成符合当前算法长度要求的密钥与 IV/Nonce。
  - 在 `GCM` 与 `ChaCha20-Poly1305` 模式下支持可选的附加认证数据 AAD。
- **明文与密文格式**：明文默认 `UTF-8`，可切 `Hex`、`Base64`；密文默认 `Base64`，可切 `Hex`。

### 4.2 非对称密码

支持三类经典算法（**SM2**、**RSA**、**Ed25519**）与全部三项 NIST 正式后量子标准（**ML-KEM**、**ML-DSA**、**SLH-DSA**），按算法能力自适应展示「密钥」「加解密」「签名验签」「密钥封装」子标签，完整扩展设计存档见 [2026-12-25-asymmetric-pqc/design.md](../changes/archive/2026-12-25-asymmetric-pqc/design.md)。所有私钥、种子与共享密钥在内存中通过 `SecretBytes` 或 `Zeroizing` 管理，释放时自动清零；解析 PEM 时校验 OID 与当前算法及参数集一致。

- **SM2**：
  - 密钥对生成：基于国密 SM2 曲线，支持 PEM 与裸 Hex 公私钥导入导出。
  - 加解密：支持密文拼接顺序切换，默认 `C1C3C2`，兼容旧标准 `C1C2C3`；密文格式支持 `Hex` 与 `Base64`。
  - 签名与验签：支持自定义用户标识 User ID，默认值 `1234567812345678`；输出签名支持 `Hex` 与 `Base64`，默认 `Hex`，验签返回明确布尔结果。
- **RSA**：
  - 密钥对生成：支持 2048、3072、4096 位，异步后台执行并显示运行状态，支持 PKCS#8 / PKCS#1 / SPKI PEM 格式。
  - 加解密：支持 `OAEP-SHA256` 与 `PKCS1v15`。
  - 签名与验签：支持 `PSS-SHA256` 与 `PKCS1v15-SHA256`，默认 `Hex` 输出。
- **Ed25519**：
  - 密钥对生成：默认 `PEM`，支持 `PEM`、`Base64` 与 `Hex`。
  - 签名与验签：纯 Ed25519 确定性 64 字节签名，支持 `Hex` 与 `Base64`，默认 `Hex`。
- **ML-KEM**（NIST FIPS 203）：
  - 参数集：支持 `ML-KEM-512`、`ML-KEM-768` 与 `ML-KEM-1024`，默认 `ML-KEM-768`。
  - 密钥格式：默认 `PEM`，支持 `PEM`、`Base64` 与 `Hex`；私钥解析兼容 64 字节种子与完整展开私钥。
  - 密钥封装：封装输出密文与 32 字节共享密钥；解封装严格校验密文长度，合法长度密文篡改遵循隐式拒绝机制输出伪随机共享密钥；密文与共享密钥支持 `Base64` 与 `Hex`，默认 `Base64`。
- **ML-DSA**（NIST FIPS 204）：
  - 参数集：支持 `ML-DSA-44`、`ML-DSA-65` 与 `ML-DSA-87`，默认 `ML-DSA-65`。
  - 密钥格式：默认 `PEM`，支持 `PEM`、`Base64` 与 `Hex`；私钥解析兼容 32 字节种子与完整展开私钥。
  - 签名与验签：支持可选 `Context` 输入，上限 255 字节；签名支持 `Base64` 与 `Hex`，默认 `Base64`。
- **SLH-DSA**（NIST FIPS 205）：
  - 参数集：完整覆盖 `SHA2` 与 `SHAKE` 两族全部 12 个参数集（`128s / 128f / 192s / 192f / 256s / 256f`），默认 `SLH-DSA-SHA2-128f`。
  - 密钥格式：默认 `PEM`，支持 `PEM`、`Base64` 与 `Hex`。
  - 签名与验签：支持可选 `Context` 输入，上限 255 字节；签名支持 `Base64` 与 `Hex`，默认 `Base64`。

### 4.3 哈希与 MAC

- **支持算法**：MD5、SHA-1、SHA-256、SHA-384、SHA-512、SHA3-256、BLAKE3、SM3。
- **HMAC 支持**：开启 HMAC 开关后，支持输入密钥并切换 `UTF-8` / `Hex` / `Base64` 格式，覆盖 HMAC-SHA256、HMAC-SHA512、HMAC-SM3、HMAC-SHA1、HMAC-MD5。
- **输出格式**：支持小写 Hex、大写 Hex、Base64。
- **输入源双态契约**：
  - **文本态 `HashSource::Bytes`**：在输入文本框中键入或粘贴的任何内容，即使其格式完全符合操作系统文件路径，一律作为普通字符串字节处理，绝不执行文件系统路径探测。
  - **文件态 `HashSource::File(PathBuf)`**：仅当用户通过操作系统文件拖放事件 `ExternalPaths` 将文件拖入输入区域，或点击「选择文件」导入本地文件时进入文件态。界面展示当前文件名与字节大小，并提供一键清除回到文本态。
  - 文件态下，内核层通过 `std::io::Read` 固定 64 KB 缓冲流式读取文件本体，在后台线程执行摘要计算，避免大文件占满内存。

### 4.4 编码转换

- **支持格式**：Base64、Base64URL、Hex、Base32、URL 百分号编码、Unicode 转义。
- **交互能力**：支持双向编码与解码、一键将输出回填至输入以便链式处理。

---

## 5. 内核接口与数据流设计

### 5.1 统一数据格式与错误模型

`cipher-core` 对外只暴露领域语义类型，不泄漏底层加密库错误细节：

- `BytesFormat`：`Utf8`、`Hex`、`HexUpper`、`Base64`、`Base64Url`。
- `CipherError`：使用 `thiserror` 定义，区分 `InvalidEncoding`、`InvalidKeyLength { expected, actual }`、`InvalidIvLength { expected, actual }`、`InvalidPadding`、`AuthenticationFailed`、`InvalidKeyFormat`、`SignatureInvalid`、`ContextTooLong { max, actual }`、`InvalidCiphertextLength { expected, actual }`、`Io(std::io::Error)`、`AlgorithmError(String)`。
- 敏感密钥载体：封装 `SecretBytes` 并派生 `ZeroizeOnDrop`，避免密钥长期驻留内存。

### 5.2 流式哈希统一契约

`cipher-core::hash` 以 `Read` 为唯一核心实现路径：

```rust
pub fn digest_reader<R: std::io::Read>(
    algorithm: HashAlgorithm,
    reader: &mut R,
) -> Result<Vec<u8>, CipherError>;

pub fn digest_bytes(
    algorithm: HashAlgorithm,
    data: &[u8],
) -> Result<Vec<u8>, CipherError>;
```

`digest_bytes` 内部直接将 `&[u8]` 作为 `Read` 转发给 `digest_reader`，HMAC 采用相同的 `hmac_reader` / `hmac_bytes` 成对接口，保证文本与文件计算结果与算法分支完全一致。

### 5.3 异步任务与状态机

耗时操作采用统一异步状态模型，禁止在 `render` 中触发计算或变更状态：

- 适用场景：大文件哈希、全部非对称算法密钥对生成、ML-KEM 封装/解封装及 ML-DSA/SLH-DSA 签名/验签。
- 调度机制：由事件回调调用 `cx.background_spawn(...)` 在后台执行，密钥生成与密码运算各自持有递增的 `revision: u64`。任务返回时核对 `revision`，若已过时直接丢弃结果。
- 显式状态：`TaskStatus::Idle`、`TaskStatus::Running`、`TaskStatus::Failed(String)`。运行中禁用重复提交，保留上一次有效界面上下文。

---

## 6. 桌面界面与 GPUI Kit 规范

完整的界面结构、组件选型、交互契约与验收清单见独立规范 [ui-ux.md](./ui-ux.md)，本节保留架构级要点。

### 6.1 窗口布局结构

采用 GPUI Kit 标准 **Sidebar Workspace** 桌面壳布局：

- 根窗口使用 `v_flex().size_full()`，包含 `TitleBar`、中部主区 `h_flex().items_stretch().flex_1().min_h_0()` 与 `StatusBar`。
- 左侧为固定最小与默认宽度的 `Sidebar`，承载四项一级导航：编码、哈希、对称密码、非对称密码。
- 右侧工作区采用 `flex_1().min_w_0().min_h_0()`，由 `AppShell` 持久化持有四个功能模块的 `Entity`，切换导航时保留用户已填密钥、输入与输出内容。
- 参数区与输入输出区之间保持对齐脊线，输入输出面板采用可拖拽的 `Resizable` 分栏；仅内容溢出的面板启用 `Scrollable`。

### 6.2 组件复用映射

应用层不编写自定义基础控件，全部由 `gpui_kit::component` 组合而成：

| 界面元素 | 复用组件 | 使用约束 |
| --- | --- | --- |
| 窗口栏与状态栏 | `TitleBar`、`StatusBar` | 保持窗口拖拽区，状态栏展示当前算法或后台进度 |
| 左侧能力切换 | `Sidebar`、`SidebarMenu` | 选中态由组件表面表达，不添加 web 风格左侧竖条 |
| 子任务切换 | `TabBar`、`Tab` | 按算法能力展示非对称「密钥」「加解密」「签名验签」「密钥封装」及模式切换 |
| 文本与密文编辑 | `Textarea`、`Input` | 密钥、密文与摘要统一使用等宽字体，保留清晰焦点环 |
| 参数配置表单 | `Form`、`Select`、`Switch` | 控件标签简短直接，非对称顶栏使用分组 `Select` 与按需参数集 `Select` |
| 分栏与容器 | `Resizable`、`GroupBox` | 输入输出可调比例，避免卡片套卡片 |
| 命令与反馈 | `Button`、`ButtonGroup`、`Clipboard`、`Alert` | 仅默认提交操作使用 `primary`，错误内联呈现 |

### 6.3 键盘与交互规范

通过 GPUI `actions!` 统一定义常用操作并绑定快捷键，按钮、菜单与快捷键共用同一命令入口：

- `Execute`：通过 `actions::EXECUTE_KEY` 按平台绑定，macOS 为 `cmd-enter`，Windows / Linux 为 `ctrl-enter`，触发当前视图主操作；集成测试必须引用 `actions::EXECUTE_KEY`。
- `SwapIo`：将输出内容回填到输入区。
- `CopyOutput`：复制当前结果到剪贴板，在密钥封装页复制共享密钥。
- `ClearAll`：清空当前输入与输出。

操作触发边界统一遵循以下规范：

- **模式切换保持手动**：切换编码/解码、加密/解密、签名/验签、封装/解封装等操作方向或子标签时，不自动执行计算，也不触发报错，同时清除过时的错误提示与验签结果。
- **格式切换即时生效**：在哈希与对称模块切换输入/输出格式时，若输入非空则自动重算；在非对称模块切换 `Hex` / `Base64` 编码格式时，对已有有效结果原地重编码为目标格式，不重复触发随机化或耗时密码运算。

---

## 7. 验证与测试策略

测试按层次下沉，优先在最低成本层验证正确性：

1. **`cipher-core` 标准向量测试**：
   - 使用 NIST、RFC 与国密标准向量验证 AES、SM4、SM3、SM2、Ed25519、ML-KEM、ML-DSA、SLH-DSA、SHA-2、SHA-3、BLAKE3 与 Base64/Hex/Base32。
   - 覆盖边界与异常场景：空输入、非法密钥/IV 长度、密文单比特篡改导致 AEAD 或 SM2 解密失败、ML-KEM 隐式拒绝与非法密文长度、ML-DSA/SLH-DSA 超 255 字节 Context 拦截、PEM OID 参数集不匹配、错误公钥验签失败、大文件流式分块摘要与一次性内存摘要逐字节一致。
2. **`cipher-app` UI 集成测试**：
   - 使用 `#[gpui_kit::test]` 验证核心交互流程：侧边栏切换保留状态、哈希模块输入形如文件路径的字符串时严格按文本计算、拖放文件切换至文件态并可清除回退。
3. **运行期检查**：
   - 执行 `cargo fmt --check`、`cargo clippy --workspace --all-targets` 与 `cargo test --workspace`。
   - 检查窗口在最小尺寸、浅色与深色主题下的层级、对齐与溢出表现。
