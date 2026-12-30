# safe-install

> **安装前先审计。** 在**不执行、不加载被检内容**的前提下，只读静态扫描第三方 skill、AI 软件/CLI、插件、本地大模型与压缩包，再结合来源核验与人工复核决定：**安装 / 复核 / 拒绝**。

`safe-install` 既是一个面向 AI Agent（OpenCode 等）的安全审计 skill，也包含一个可独立运行的静态扫描器 `safe-install/scripts/safe_install_check.py`（v0.7.0，单文件、零第三方依赖、Python 3.10+，约 190 KB）。

许可证：[MIT](LICENSE) · 当前版本：[0.7.0](CHANGELOG.md)

## 为什么需要它

AI 生态的投毒已经从“恶意可执行文件”扩展到三个层面，而 `safe-install` 同时覆盖它们：

1. **文件级恶意代码**：下载执行、反弹 shell、凭据窃取/转储、持久化、弱化防护、混淆与编码载荷、恶意 pickle/GGUF 等。
2. **提示词/指令注入**：Markdown/HTML/JSON/模板中的隐藏指令、工具描述投毒、内部设定套取、越狱角色、零宽字符/HTML 实体拆词绕过等。
3. **供应链投毒**：仿冒包名/skill、生命周期脚本、明文 HTTP 包源、Git/URL 直接依赖、GitHub Actions 脚本注入与 pwn request、Agent 配置放行过宽等。

核心原则：

- **先隔离，后接触**：先下载到隔离目录，不运行 `npm install` / `pip install` / `ollama run` / 构建脚本 / 模型加载器。
- **只读静态分析**：扫描器绝不执行、导入、加载或渲染被检内容；完全离线，不联网、不上传、不修改目标。
- **官方/权威源优先，但任何来源都要深查**：来源核验不能替代内容扫描，扫描 `PASS` 也不是“安全证明”。
- **三态结论 + 可操作理由**：`PASS` / `REVIEW` / `BLOCK` 对应退出码 `0` / `2` / `3`，`ERROR` 为 `1`。

## 快速开始

### 1. 直接运行扫描器

```bash
python -B safe-install/scripts/safe_install_check.py --version
python -B safe-install/scripts/safe_install_check.py "<隔离目录或文件>" --kind auto
python -B safe-install/scripts/safe_install_check.py "<隔离目录>" --json > report.json
python -B safe-install/scripts/safe_install_check.py "<隔离目录>" --sarif > results.sarif
```

| 参数 | 说明 |
|---|---|
| `--kind skill\|plugin\|software\|model\|archive` | 覆盖对象类型自动判断 |
| `--json` | 输出 JSON 报告（含 `scanner_version` 与 `schema: safe-install-scan/v1`） |
| `--sarif` | 输出 SARIF 2.1.0（供 GitHub code scanning / CI 使用；与 `--json` 互斥） |
| `--version` | 打印扫描器版本 |
| `--deep-weights` | 全量扫描 GGUF Q8_0 权重块（慢，大模型慎用；默认抽样） |
| `--max-text-mb N` / `--max-files N` | 调整单文件文本上限（默认 4 MB）与枚举文件上限（默认 20,000） |

| 退出码 | 结论 | 含义 |
|---|---|---|
| `0` | `PASS` | 扫描范围内未发现 REVIEW/BLOCK 项（仍须来源核验与人工复核） |
| `2` | `REVIEW` | 存在可疑模式或扫描不完整，需要逐条阅读解释 |
| `3` | `BLOCK` | 命中高置信恶意模式/IOC/结构攻击：**不安装、不运行、不加载** |
| `1` | `ERROR` | 路径/参数错误或无法检查，不能当成 PASS |

### 2. 安装为 OpenCode skill

从 [Releases](../../releases) 下载 `safe-install-<version>.zip` 与 `SHA256SUMS`，校验后解压到 OpenCode 的 skills 目录（压缩包顶层已带 `safe-install/` 目录）：

```bash
sha256sum -c SHA256SUMS   # Windows: certutil -hashfile safe-install-0.7.0.zip SHA256
mkdir -p ~/.config/opencode/skills
unzip safe-install-0.7.0.zip -d ~/.config/opencode/skills
```

或者从源码复制（Windows 默认目录为 `%USERPROFILE%\.config\opencode\skills\safe-install`）：

```bash
cp -r safe-install ~/.config/opencode/skills/safe-install
```

安装后，在要求安装、添加、更新或审查某个 skill、插件、AI 软件/CLI、模型或仓库时，让 Agent 使用 `safe-install`。也可以直接读取 [`safe-install/SKILL.md`](safe-install/SKILL.md)。

> 从源码安装时请使用固定 commit/tag，安装后对目标目录再扫描一次；更新等于重新审计，不要自动信任新版本。

## 检测范围

| 对象 | 典型检查项 |
|---|---|
| skill | 提示注入、工具描述投毒、隐藏 Unicode（零宽/双向控制符/变体选择符/Unicode Tag）、HTML 实体拆词还原、隐藏 HTML、图片/链接/媒体/CSS 模板信标、活动协议链接、危险内联脚本、过宽 `allowed-tools`、`!` 预执行、Python 启动钩子、虚假 `node_modules`、JSON/MCP 配置命令行、压缩包路径穿越等 |
| AI 软件 / 插件 | 下载执行、管道 shell、编码 PowerShell、反弹 shell、凭据窃取/转储、环境变量/云元数据外带、持久化与提权、弱化防护/防篡改、生命周期脚本、Agent 配置写入、**GitHub Actions 注入/提权**、**Agent/IDE 配置宽松放行**、**依赖清单明文源/VCS 直接引用** |
| 本地大模型 | GGUF 元数据/聊天模板/尾部数据/填充与间隙/Q8_0 缩放抽检、safetensors 头与尾随、pickle 静态字节码（不加载）、Keras Lambda、ONNX/7z/旧格式提示、Diffusers/索引路径穿越、Modelfile、tokenizer 模板、`trust_remote_code` |
| 压缩包 | ZIP/whl/tar/gz/xz/bz2 只读成员检查、路径穿越/绝对路径/ADS/设备名/符号链接、启动钩子、可执行成员、嵌套与压缩炸弹预算；7z/rar 等无法解析时 REVIEW |

### v0.7.0 新增规则族

- **`ci.*`（GitHub Actions）**：`ci.script_injection`（BLOCK）、`ci.pwn_request`（BLOCK）、`ci.untrusted_expression` / `ci.input_injection` / `ci.pull_request_target` / `ci.workflow_run` / `ci.write_all_permissions`（REVIEW）。识别 `run`/`script` 内直接插值不可信事件字段、`pull_request_target`/`workflow_run` 检出未受信 `ref:` 等 pwn request 模式。
- **`agent.*` / `ide.*`**：`agent.bypass_approval`、`agent.broad_auto_approval`（BLOCK）覆盖 Claude / OpenCode / Codex / VS Code 等配置里的宽松审批模式与宽泛放行；`ide.autorun_task`（REVIEW）标记 `.vscode/tasks.json` 的 `folderOpen` 自动任务。
- **`dep.*`**：`dep.insecure_source`、`dep.direct_reference`（REVIEW）覆盖 `package.json`、`requirements*.txt`/`constraints*.txt`、`pyproject.toml`/`uv.toml`/`poetry.toml`/`Pipfile` 的明文 HTTP 源与 Git/URL 直接引用；TOML 包索引复用 `code.insecure_package_source`（REVIEW）。

完整规则族、案例、IOC（已去角化）与误报处理见 [`safe-install/references/threat-model.md`](safe-install/references/threat-model.md)；事实来源与核验状态见 [`safe-install/references/sources.md`](safe-install/references/sources.md)。

## 性能与工程化

- **字面量预过滤**：`_find_rule` 先对去空白小写文本做保守超集 token 检查，命中才运行对应正则；提示规则与 AI 定向检查在单文件内缓存原始命中。合成正常项目基准由约 **23.2s 降至 0.85s**（中位数，约 27×）；自扫 `safe-install/` 约 2–3 秒。
- **单文件零依赖**：仅使用 Python 标准库；`_RX_B85` 压缩表当前包含 **102** 个正则键；`_PF_B85` 为预过滤 token 表。
- **CI 友好**：`--json` 与 `--sarif` 两种机器可读输出；`release.yml` 按 tag 生成 `safe-install-<version>.zip` 与 `SHA256SUMS`。
- **隐私**：扫描完全离线；输出证据在写入报告前遮蔽常见凭据形态（令牌、URL 内嵌口令、私钥头、敏感键值赋值）；仓库与发行包不包含本机用户名、绝对路径、会话 ID 或任何凭据。

### 在 CI 中使用 SARIF

```yaml
- name: safe-install scan
  run: python -B safe-install/scripts/safe_install_check.py "<target>" --sarif > safe-install.sarif
- name: Upload SARIF
  uses: actions/upload-artifact@v4
  with:
    name: safe-install-sarif
    path: safe-install.sarif
```

`--sarif` 输出 SARIF 2.1.0：`runs[0].tool.driver` 含版本与规则，`results[].level` 映射 `error`/`warning`/`note`，`invocations[0]` 记录退出码与执行状态。本仓库的 [`ci.yml`](.github/workflows/ci.yml) 会在每次 push/PR 时运行全部 321 项回归测试与 `safe-install/` 自检。

## 局限与边界

- 扫描器**不做**完整数据流分析、不反编译二进制、不解析 7z/rar/ONNX 计算图，不对抗恶意构造的超长/畸形输入（有预算与异常保护）。
- 工作流、Agent 配置与依赖清单检查是**静态近似**，无法证明构建链路、令牌权限与依赖源码安全。
- 截断、加密、嵌套超限或未知格式会以 `REVIEW` 标出，必须人工补查。
- 命中规则不一定代表恶意（可能是安全文档、测试夹具、合规运维脚本）；`BLOCK` 项自称“测试/安装需要”也不能直接放行。**`PASS` 只表示扫描范围内未命中危险模式，永远不是安全证明。**

## 测试与开发

```bash
python -B tests/test_scanner.py
# Windows PowerShell: $env:SAFE_INSTALL_SCANNER = "safe-install/scripts/safe_install_check.py"; python -B tests/test_scanner.py
python -B safe-install/scripts/safe_install_check.py safe-install --json
```

当前回归测试 **321 项**（含合成恶意样本正反用例；扫描 `tests/` 本身会按设计命中规则）。CI 覆盖 Python 3.10 / 3.13 与 Ubuntu / Windows。贡献流程、规则编写规范与发布步骤见 [`CONTRIBUTING.md`](CONTRIBUTING.md)；安全问题请按 [`SECURITY.md`](SECURITY.md) 私下报告。

## 仓库结构

```text
safe-install/                     # 可直接安装的 OpenCode skill
  SKILL.md                        # 主说明：工作流、规则、安装分类与事故响应
  scripts/safe_install_check.py   # 只读静态扫描器（单文件、零依赖）
  references/threat-model.md      # 威胁模型、案例、规则速查、IOC 与误报处理
  references/sources.md           # 一手来源、核验状态与刷新方法
tests/test_scanner.py             # 321 项合成回归测试
.github/workflows/                # CI（测试 + 自检）与 Release（zip + SHA256SUMS）
dist/                             # 本地发行包输出（已 gitignore）
```

## 版本与许可

- 当前版本：**0.7.0**（见 [`CHANGELOG.md`](CHANGELOG.md)）
- 许可证：MIT（见 [`LICENSE`](LICENSE)）
- 事实与规则核验截至 2026-12-27；事件仍在演变，引用前请以 [`sources.md`](safe-install/references/sources.md) 中的一手链接为准。

本项目是社区安全工具，按“现状”提供，不附带任何明示或暗示的担保；使用前请阅读 `safe-install/SKILL.md` 的不可违背规则与边界说明。
