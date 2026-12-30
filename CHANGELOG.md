# 更新日志

本项目遵循语义化版本；安全规则库与扫描器版本号保持一致。

## 0.7.0 — 2026-12-27

### 新增检测能力

- **GitHub Actions 工作流（`ci.*`）**：新增 `.github/workflows/*.yml|yaml` 与 `.github/actions/**/action.yml|yaml` 检查：
  - `ci.script_injection`（BLOCK）：`run`/`script` 块内直接插值 PR 标题/正文/分支名、issue 内容等不可信事件字段；
  - `ci.untrusted_expression`（REVIEW）：同一类表达式出现在 `run`/`script` 之外；
  - `ci.input_injection`（REVIEW）：`run` 中直接插值 `inputs.*`；
  - `ci.pull_request_target`、`ci.workflow_run`（REVIEW）与 `ci.pwn_request`（BLOCK：`pull_request_target`/`workflow_run` 配合未受信 `ref:` 检出）；
  - `ci.write_all_permissions`（REVIEW）：`permissions: write-all`。
- **Agent/工具配置（`agent.*`）**：`agent.bypass_approval`（BLOCK）与 `agent.broad_auto_approval`（BLOCK）覆盖 Claude/OpenCode/Codex/VS Code 等配置中的宽松审批模式、顶层 `permission: "allow"`、宽泛放行 shell/通配工具。
- **IDE 自动任务（`ide.autorun_task`，REVIEW）**：`.vscode/tasks.json` 的 `runOptions.runOn: folderOpen`。
- **依赖供应链（`dep.*`）**：`dep.insecure_source`、`dep.direct_reference`（REVIEW）覆盖 `package.json`、`requirements*.txt`/`constraints*.txt`、`pyproject.toml`/`uv.toml`/`poetry.toml`/`Pipfile` 的明文 HTTP 源与 Git/URL 直接引用；TOML 包索引复用 `code.insecure_package_source`。
- 正则压缩表 `_RX_B85` 由 85 个键扩至 **102** 个键（全部可编译）。

### 输出与 CLI

- 新增 `--version`。
- 新增 `--sarif`：输出 SARIF 2.1.0（`runs[0].tool.driver` 含版本与规则，`results[]` 映射 error/warning/note，`invocations[0]` 含退出码与执行状态），与 `--json` 互斥。
- 报告新增 `scanner_version` 字段（schema 仍为 `safe-install-scan/v1`）；人类可读输出显示版本号。

### 性能

- 规则匹配前增加字面量预过滤（`RULE_PREFILTER_FLAT`，初始 18 条规则、对去空白小写文本做保守超集 token 检查；发布前加固新增 `code.persistence` 后共 19 条），提示规则与 AI 定向检查在单文件内缓存原始命中，避免 JSON 字符串逐节点重复扫描。
- `code.persistence` 直接检查与 `code.ip_url` 协议相对/IP URL 检查增加等价前置过滤（后者要求 `//` 后紧跟数字），减少正常代码上的重型正则开销。
- 合成正常项目基准：旧版约 23.2s → 新版约 0.85s（中位数，约 27 倍）；`safe-install` 自扫约 2–3s。
- 预过滤 token 表以 `_PF_B85` 压缩存储，源码中不含明文攻击字面量。

### 隐私与安全加固（发布前）

- 证据脱敏：`clean_evidence` 在转义控制/不可见字符前遮蔽常见凭据形态（Bearer/Basic 令牌、URL 内嵌账号口令、私钥头与块、主流云/平台密钥样式、JWT、敏感键值赋值），JSON/SARIF/人类可读输出统一生效；脱敏模式存于独立 `_REDACT_B85` 压缩表，不计入 102 条检测规则键。
- 测试夹具去隐私化：`tests/test_scanner.py` 中的公网/内网示例 IP、Linux 仿真家目录路径与集群域名改为运行时拼接构造，保留全部正反检测语义；扫描器源码消息改写「地址」类措辞并拆写 `settings` local 配置文件名字面量；`threat-model.md` 中的系统启动脚本名改用去角化写法。
- 参考文档补充原创归属、一手来源索引与 MIT/外部链接许可说明；根 `.gitignore` 增加密钥与本地审计/发布暂存目录忽略规则；`SECURITY.md` 补充隐私说明与隐私审计误报判定。

### 文档与测试

- `SKILL.md`、`references/threat-model.md`、`references/sources.md` 更新至 v0.7.0：新增 3.11 规则说明、规则速查表、官方文档依据入口（2.1）与误报处理说明。
- `tests/test_scanner.py` 由 289 项扩至 **321** 项：新增 J1–J10（工作流）、K1–K9（代理/IDE）、L1–L7（依赖）、M1–M6（版本/SARIF）回归用例。

### 仓库与发布

- 新增 MIT 许可证、README、CONTRIBUTING、SECURITY、Issue/PR 模板、CI 与 Release 工作流。
- Release 资产：`safe-install-<version>.zip`（顶层目录 `safe-install/`）与 `SHA256SUMS`。

## 0.6.x 及更早（内部迭代，未公开发布）

- 建立只读静态扫描器与 `safe-install` skill：覆盖 skill、AI 软件/CLI、插件、本地大模型与压缩包。
- 多轮规则增强：提示注入/工具投毒、隐藏 Unicode/HTML 实体/JSON 字符串、HTML/SVG 活动内容、下载执行/反弹 shell/持久化/凭据窃取与转储、GGUF/safetensors/pickle/Keras/ONNX/Modelfile、已知 IOC 与哈希等。
- 引入 `_RX_B85` 正则压缩表、三态结论（PASS/REVIEW/BLOCK）、预算与截断提示、以及合成正反样本回归测试。
