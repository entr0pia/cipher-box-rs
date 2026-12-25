# 非对称密码扩展设计文档：Ed25519 与后量子密码标准

- **状态**：已实施（2026-12-25）

本文档在 [architecture.md](../../../specs/architecture.md) 的架构基线之上，定义 `cipher-box-rs` 非对称密码模块的扩展方案，新增现代椭圆曲线签名算法 **Ed25519** 以及 NIST 已正式发布的全部三项后量子密码 FIPS 标准：**ML-KEM**、**ML-DSA** 与 **SLH-DSA**。

---

## 1. 算法范围与边界

### 1.1 纳入范围

| 算法 | 所属类别 | 标准依据 | 支持能力 | 默认参数集 |
| --- | --- | --- | --- | --- |
| SM2 | 经典国密 | GB/T 32918 / GM/T 0003 | 密钥、加解密、签名验签 | — |
| RSA | 经典国际 | PKCS#1 / OAEP / PSS | 密钥、加解密、签名验签 | 2048 位 |
| **Ed25519** | **经典国际** | **RFC 8032 / RFC 8410** | **密钥、签名验签** | — |
| **ML-KEM** | **后量子标准** | **NIST FIPS 203** | **密钥、密钥封装** | **ML-KEM-768** |
| **ML-DSA** | **后量子标准** | **NIST FIPS 204** | **密钥、签名验签** | **ML-DSA-65** |
| **SLH-DSA** | **后量子标准** | **NIST FIPS 205** | **密钥、签名验签** | **SLH-DSA-SHA2-128f** |

### 1.2 暂不纳入

- **FN-DSA / FIPS 206** 与 **HQC**：尚未正式发布最终 FIPS 标准文本，当前阶段不纳入，架构层面预留独立算法枚举与子模块扩展位。
- **LMS / XMSS**：属于有状态哈希签名，要求跨会话持久化单调递增状态且严禁回滚重用，不适合无状态桌面工具箱的粘贴交互模型。

---

## 2. 依赖选型与 Trait 代际对齐

所有新增 Crate 均接入根 `Cargo.toml` 的 `[workspace.dependencies]`，与现有工作区 Trait 代际完全一致，无多版本分裂：

| Crate | 版本 | 启用特性 | 对齐的现有工作区核心 Trait |
| --- | --- | --- | --- |
| `ed25519-dalek` | `3.0.0` | `alloc`, `pkcs8`, `pem`, `rand_core`, `zeroize` | `signature 3`, `pkcs8 0.11`, `sha2 0.11`, `rand_core 0.10` |
| `ml-kem` | `0.3.8` | `alloc`, `pkcs8`, `pem`, `zeroize` | `kem 0.3`, `pkcs8 0.11`, `sha3 0.12`, `rand_core 0.10` |
| `ml-dsa` | `0.1.3` | `alloc`, `pkcs8`, `rand_core`, `zeroize` | `signature 3`, `pkcs8 0.11`, `rand_core 0.10` |
| `slh-dsa` | `0.2.0` | `alloc`, `zeroize` | `signature 3`, `pkcs8 0.11`, `digest 0.11`, `sha2 0.11`, `hmac 0.13`, `rand_core 0.10` |

`cipher-core` 仍保持零 UI 依赖；所有私钥字节与临时种子在内存中统一通过 `SecretBytes` 或 `zeroize::Zeroizing` 管理，释放时自动清零。

---

## 3. 算法规格与密钥格式

### 3.1 Ed25519

- **密钥格式**：支持 `PEM`、`Base64`、`Hex`，默认 `PEM`。
  - `PEM` 采用 RFC 8410 定义的 PKCS#8 私钥与 SPKI 公钥。
  - `Hex` 与 `Base64` 对应 32 字节原始公钥与 32 字节私钥种子。
- **签名与验签**：纯 Ed25519 确定性签名，输出固定 64 字节，编解码支持 `Hex` 与 `Base64`。
- **解析策略**：输入含 `-----BEGIN` 时走 PEM 解析，否则按 32 字节原始密钥解析，自动兼容 Hex 与 Base64；长度不符返回 `CipherError::InvalidKeyLength` 或 `CipherError::InvalidKeyFormat`。

### 3.2 ML-KEM

- **参数集与字节长度**：

| 参数集 | 安全级别 | 公钥字节 | 私钥字节 | 种子字节 | 密文字节 | 共享密钥字节 |
| --- | --- | --- | --- | --- | --- | --- |
| `ML-KEM-512` | NIST Level 1 | 800 | 1632 | 64 | 768 | 32 |
| `ML-KEM-768` | NIST Level 3 | 1184 | 2400 | 64 | 1088 | 32 |
| `ML-KEM-1024` | NIST Level 5 | 1568 | 3168 | 64 | 1568 | 32 |

- **密钥格式**：支持 `PEM`、`Base64`、`Hex`，默认 `PEM`。
  - `PEM` 按标准 OID 编码为 SPKI 公钥与 PKCS#8 私钥。
  - 裸 `Base64` / `Hex` 生成时导出标准编码字节；解析私钥时同时兼容 64 字节种子与完整展开私钥，便于与外部工具及 NIST ACVP 测试向量互通。
  - 解析 PEM 时校验 OID 与当前所选参数集一致，不匹配时返回明确错误，不静默修改界面选项。
- **核心操作**：
  - **封装**：读取公钥，随机生成并同时输出 `密文` 与 32 字节 `共享密钥`。
  - **解封装**：读取私钥与 `密文`，恢复 32 字节 `共享密钥`。FIPS 203 隐式拒绝机制下，密文被篡改时不会报错而是输出伪随机密钥，仅当密文长度不合法或解码失败时返回错误。

### 3.3 ML-DSA

- **参数集与字节长度**：

| 参数集 | 安全级别 | 公钥字节 | 展开私钥字节 | 种子字节 | 签名字节 |
| --- | --- | --- | --- | --- | --- |
| `ML-DSA-44` | NIST Level 2 | 1312 | 2560 | 32 | 2420 |
| `ML-DSA-65` | NIST Level 3 | 1952 | 4032 | 32 | 3309 |
| `ML-DSA-87` | NIST Level 5 | 2592 | 4896 | 32 | 4627 |

- **密钥格式**：支持 `PEM`、`Base64`、`Hex`，默认 `PEM`。解析私钥时兼容 PEM、32 字节种子以及展开私钥字节。
- **上下文字符串 Context**：符合 FIPS 204 规范，支持可选 `Context` 输入，默认空字符串，最大 255 字节；超长时直接返回参数校验错误。
- **签名与验签**：输出原始字节签名，支持 `Base64` 与 `Hex` 编码，默认 `Base64`。

### 3.4 SLH-DSA

- **参数集覆盖**：完整支持 FIPS 205 定义的全部 12 个参数集，分为 `SHA2` 与 `SHAKE` 两个底层哈希族，每族包含 `128s / 128f / 192s / 192f / 256s / 256f`：

| 安全级别 | 公钥字节 | 私钥字节 | `s` 签名字节 | `f` 签名字节 |
| --- | --- | --- | --- | --- |
| 128 位 | 32 | 64 | 7,856 | 17,088 |
| 192 位 | 48 | 96 | 16,224 | 35,664 |
| 256 位 | 64 | 128 | 29,792 | 49,856 |

- **默认参数集**：选用 `SLH-DSA-SHA2-128f`，交互签名延迟低；选择 `s` 系列时因计算耗时较长，全程在后台线程异步执行。
- **密钥格式**：支持 `PEM`、`Base64`、`Hex`，默认 `PEM`。
- **上下文字符串 Context**：符合 FIPS 205 规范，支持可选 `Context` 输入，最大 255 字节。
- **签名与验签**：输出原始字节签名，默认 `Base64` 以控制超长签名在文本框中的展示长度，同时支持 `Hex`。

---

## 4. `cipher-core` 模块与接口设计

### 4.1 目录拆分

沿用 Rust 2024 模块风格，按算法独立拆文件，单文件控制在 600 行以内：

```text
crates/cipher-core/src/
├── error.rs                      # 新增 ContextTooLong / KeyParameterMismatch 错误变体
├── asymmetric.rs                 # 统一导出全部非对称类型与函数
└── asymmetric/
    ├── keypair.rs                # KeyPair、KemOutput、StandardKeyFormat、SM2/RSA 类型
    ├── pqc_types.rs              # MlKemParam、MlDsaParam、SlhDsaParam 及其字节尺寸元信息
    ├── sm2.rs                    # 既有 SM2 实现
    ├── rsa.rs                    # 既有 RSA 实现
    ├── ed25519.rs                # Ed25519 密钥生成与签验签
    ├── ml_kem.rs                 # ML-KEM 密钥生成、封装与解封装
    ├── ml_dsa.rs                 # ML-DSA 密钥生成与带 Context 签验签
    └── slh_dsa.rs                # SLH-DSA 12 参数集密钥生成与带 Context 签验签
```

### 4.2 核心公共 API

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StandardKeyFormat {
    #[default]
    Pem,
    Base64,
    Hex,
}

#[derive(Debug, Clone)]
pub struct KemEncapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: SecretBytes,
}

// Ed25519
pub fn ed25519_generate_keypair(format: StandardKeyFormat) -> Result<KeyPair, CipherError>;
pub fn ed25519_sign(private_key: &str, message: &[u8]) -> Result<Vec<u8>, CipherError>;
pub fn ed25519_verify(public_key: &str, message: &[u8], signature: &[u8]) -> Result<bool, CipherError>;

// ML-KEM
pub fn ml_kem_generate_keypair(param: MlKemParam, format: StandardKeyFormat) -> Result<KeyPair, CipherError>;
pub fn ml_kem_encapsulate(param: MlKemParam, public_key: &str) -> Result<KemEncapsulation, CipherError>;
pub fn ml_kem_decapsulate(param: MlKemParam, private_key: &str, ciphertext: &[u8]) -> Result<SecretBytes, CipherError>;

// ML-DSA
pub fn ml_dsa_generate_keypair(param: MlDsaParam, format: StandardKeyFormat) -> Result<KeyPair, CipherError>;
pub fn ml_dsa_sign(param: MlDsaParam, private_key: &str, message: &[u8], context: &[u8]) -> Result<Vec<u8>, CipherError>;
pub fn ml_dsa_verify(param: MlDsaParam, public_key: &str, message: &[u8], signature: &[u8], context: &[u8]) -> Result<bool, CipherError>;

// SLH-DSA
pub fn slh_dsa_generate_keypair(param: SlhDsaParam, format: StandardKeyFormat) -> Result<KeyPair, CipherError>;
pub fn slh_dsa_sign(param: SlhDsaParam, private_key: &str, message: &[u8], context: &[u8]) -> Result<Vec<u8>, CipherError>;
pub fn slh_dsa_verify(param: SlhDsaParam, public_key: &str, message: &[u8], signature: &[u8], context: &[u8]) -> Result<bool, CipherError>;
```

### 4.3 错误模型补充

在 `CipherError` 中补充两项精确领域错误：

- `ContextTooLong { max: usize, actual: usize }`：ML-DSA 与 SLH-DSA 的上下文超过 255 字节。
- `InvalidCiphertextLength { expected: usize, actual: usize }`：ML-KEM 解封装输入密文长度与当前参数集不匹配。

---

## 5. 桌面端交互与 UI 设计

界面延续现有 v1.0 实机视觉语言并遵循 [ui-ux.md](../../../specs/ui-ux.md)，全部由 `gpui_kit::component` 组合而成，不自造基础控件，不在控件下方堆砌灰色说明文字。

### 5.1 顶部工作区导航

算法从 2 个扩展至 6 个后，原有的 `ButtonGroup` 横向空间不足且后续难以扩展。顶栏统一调整为与编码、哈希、对称密码一致的 `Select` 选择器结构：

- **算法选择器**：使用单个分组 `Select`，分为两组：
  - `经典算法`：SM2、RSA、Ed25519
  - `后量子标准`：ML-KEM、ML-DSA、SLH-DSA
- **参数集选择器**：仅在选中 `ML-KEM`、`ML-DSA`、`SLH-DSA` 时紧跟算法选择器出现，跨全部子标签生效并实时同步至状态栏。RSA 位数仅影响密钥生成，继续保留在「密钥」子标签工具栏中。
- **能力自适应子标签 `TabBar`**：
  - `SM2`、`RSA`：`密钥` | `加解密` | `签名验签`
  - `Ed25519`、`ML-DSA`、`SLH-DSA`：`密钥` | `签名验签`
  - `ML-KEM`：`密钥` | `密钥封装`
  - 每个算法各自记忆当前子标签，切换算法后保留各自密钥、输入、参数与结果互不干扰。

### 5.2 各子标签工具栏与双栏布局

所有子标签均沿用现有 `h_resizable` 双栏 `render_pane_card` 结构，并在卡片标题栏右侧展示实时字节长度与复制按钮，与编码模块保持一致。

1. **密钥子标签**
   - 工具栏：`格式` 选择器 + 主按钮 `生成密钥对`。
   - 双栏：左栏 `公钥`，右栏 `私钥`，头部各自显示实时字节数与 `复制` 按钮。
2. **加解密子标签**
   - 仅 SM2 与 RSA 可见，交互与 v1.0 保持完全一致。
3. **签名验签子标签**
   - 工具栏左侧：
     - SM2：`User ID` 输入框
     - RSA：签名方案选择器
     - Ed25519：无额外参数项
     - ML-DSA / SLH-DSA：`Context` 单行输入框
     - 通用项：`Hex / Base64` 格式选择器 + `私钥签名 | 公钥验签` 分段开关 + 主按钮
   - 工具栏右侧：验签状态 `Tag`，仅在验签完成后显示，修改消息、签名或 Context 时自动清除。
   - 双栏：左栏 `消息`，右栏 `签名`。
4. **密钥封装子标签**
   - 仅 ML-KEM 可见，严格遵循 KEM 语义而非伪装为普通加解密：
   - 工具栏：`Hex / Base64` 编码格式选择器 + `封装 | 解封装` 分段开关 + 主按钮 `封装` / `解封装`。
   - 左栏 `密文`：封装模式下为只读输出区，解封装模式下自动切换为可编辑输入区，用户可直接沿用刚封装出的密文验证解封装，无需二次复制粘贴。
   - 右栏 `共享密钥`：封装与解封装模式下均展示生成的 32 字节共享密钥，头部提供字节数与 `复制` 按钮。

### 5.3 异步任务与性能防护

SLH-DSA 签名以及大尺寸参数集的密钥生成耗时显著高于传统椭圆曲线算法：

- `AlgoBuffers` 在原有 `keygen_revision` 与 `keygen_status` 基础上，新增 `op_revision: u64` 与 `op_status: TaskStatus`。
- 密钥生成、ML-KEM 封装/解封装、ML-DSA 与 SLH-DSA 签名/验签全部通过 `cx.background_spawn` 在后台线程执行。
- 运行期间主按钮展示加载态并禁用重复触发，状态栏右侧显示 `生成中…` 或 `计算中…`；若执行期间用户清空或发起新任务，过时结果凭 `revision` 校验直接丢弃。
- 对于长达数万字符的 SLH-DSA 签名，使用单层只读/可编辑 `Textarea` 原生滚动，不嵌套额外滚动容器。

### 5.4 交互契约、状态栏与快捷键

- **模式切换保持手动**：切换算法、参数集、子标签或操作方向（加密/解密、签名/验签、封装/解封装）时，严禁自动触发计算或进入错误态，并自动清除过时的 `error` 与 `verify_result`。
- **格式切换即时生效**：
  - 在加解密、签名验签、密钥封装子标签中切换 `Hex` / `Base64` 编码格式时，若对应结果区已有符合旧格式的有效字节内容，原地无损重编码为新格式，不重新执行随机化加密/封装或耗时的 SLH-DSA 签名；若结果区为空或处于未解析文本，则仅更新目标格式并清除过时错误。
  - 在密钥子标签中切换密钥格式时，不自动重新生成密钥对；仅更新后续生成格式并清除过时错误。
- **状态栏**：
  - 经典算法：`非对称密码 · Ed25519 · 签名验签`
  - 后量子算法：`非对称密码 · ML-KEM-768 · 密钥封装`、`非对称密码 · SLH-DSA-SHA2-128f · 签名验签`
- **跨平台快捷键**：
  - 主执行动作统一使用 `actions::EXECUTE_KEY`：macOS 为 `cmd-enter`，Windows / Linux 为 `ctrl-enter`，触发当前子标签主操作。
  - `CopyOutput`：密钥页复制公钥、加解密页复制输出、签验签页复制签名、密钥封装页复制共享密钥。
  - `ClearAll`：清空当前子标签双栏内容并重置错误与验签状态。
  - `SwapIo`：仅在加解密子标签生效。

### 5.5 `cipher-app` 代码组织

现有 `crates/cipher-app/src/asymmetric/view.rs` 已达 1316 行，为严守单文件长度限制，按职责拆分为四个文件：

```text
crates/cipher-app/src/asymmetric/
├── state.rs       # AsymmetricAlgo、能力矩阵、各算法状态与任务 revision 状态机
├── ops.rs         # 异步与同步密码操作调度、格式校验与结果回写
├── panels.rs      # 密钥、加解密、签名验签、密钥封装四个面板的声明式渲染
└── view.rs        # AsymmetricView 实体初始化、事件订阅、顶栏与 Render 入口
```

---

## 6. 国际化词条补充

所有新增用户可见文案同步写入 `i18n.rs`、`i18n/zh_cn.rs` 与 `i18n/en.rs`：

| 键名 | 简体中文 | English |
| --- | --- | --- |
| `group_classic` | 经典算法 | Classic |
| `group_pqc` | 后量子标准 | Post-Quantum |
| `param_label` | 参数集 | Parameter set |
| `tab_kem` | 密钥封装 | Key Encapsulation |
| `encapsulate` | 封装 | Encapsulate |
| `decapsulate` | 解封装 | Decapsulate |
| `ciphertext` | 密文 | Ciphertext |
| `shared_secret` | 共享密钥 | Shared secret |
| `ciphertext_placeholder` | 封装密文 | Encapsulated ciphertext |
| `shared_secret_placeholder` | 32 字节共享密钥 | 32-byte shared secret |
| `context_label` | Context | Context |
| `context_placeholder` | 可选上下文 | Optional context |
| `err_context_too_long` | 上下文长度超过 255 字节上限 | Context exceeds the 255-byte limit |
| `err_ciphertext_length` | 密文长度与当前参数集不匹配 | Ciphertext length does not match the selected parameter set |

---

## 7. 测试与验证计划

1. **`cipher-core` 标准向量与属性测试**
   - **Ed25519**：覆盖 RFC 8032 官方测试向量、PEM/Base64/Hex 密钥往返、篡改消息或签名验签返回 `Ok(false)`。
   - **ML-KEM**：覆盖 `512 / 768 / 1024` 密钥生成与封装/解封装共享密钥一致、篡改密文产生不同共享密钥、非法密文长度报错、PEM/种子/展开私钥往返、NIST ACVP 确定性测试向量。
   - **ML-DSA**：覆盖 `44 / 65 / 87` 签验签往返、非空 `Context` 匹配与不匹配校验、超 255 字节 `Context` 报错、PEM/种子/展开私钥往返。
   - **SLH-DSA**：覆盖 `SHA2` 与 `SHAKE` 族代表性参数集签验签往返、Context 校验、PEM/裸密钥往返与参数集 OID 不匹配校验。
2. **`cipher-app` UI 集成测试**
   - 算法切换时子标签按能力正确收敛与恢复，原算法缓冲区状态不丢失。
   - 切换至 `ML-KEM` 显示 `密钥` 与 `密钥封装` 两栏，完成封装后切至解封装可直接解出一致共享密钥。
   - 切换至 `Ed25519` / `ML-DSA` / `SLH-DSA` 不显示 `加解密` 标签，完成签验签并校验 `Tag` 与状态栏显示。
   - 验证交互契约：切换操作方向（如 `封装 -> 解封装`、`私钥签名 -> 公钥验签`）与参数集不自动触发计算或报错，并清除过时状态；切换 `Hex <-> Base64` 对已有有效输出原地无损重编码。
   - 所有快捷键测试统一使用 `actions::EXECUTE_KEY`，禁止硬编码 `"ctrl-enter"`。
3. **提交前门禁**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
4. **完成后归档**
   - 将已落地的长期规格与算法范围同步回 `docs/specs/architecture.md` 与 `docs/specs/ui-ux.md`，并更新 `README.md`、`README.zh-CN.md`、`AGENTS.md`。
   - 已归档至 `docs/changes/archive/2026-12-25-asymmetric-pqc/`。
