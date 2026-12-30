# 贡献指南

感谢愿意改进 `safe-install`！这是一个安全审计工具，改动规则或扫描逻辑时请优先保证**低误报、可解释、只读、无副作用**。

## 开发环境

- Python 3.10+（仅标准库，无第三方依赖）

## 本地检查

在仓库根目录运行：

```bash
# 全部回归测试（321 项；默认使用工作区内的扫描器）
python -B tests/test_scanner.py

# 只扫描工作区版本（不依赖全局安装）
SAFE_INSTALL_SCANNER=safe-install/scripts/safe_install_check.py python -B tests/test_scanner.py
# Windows PowerShell: $env:SAFE_INSTALL_SCANNER = "safe-install/scripts/safe_install_check.py"

# 自检：safe-install/ 必须 PASS，且只允许 INFO scan.complete
python -B safe-install/scripts/safe_install_check.py safe-install --json

# 版本与 SARIF
python -B safe-install/scripts/safe_install_check.py --version
python -B safe-install/scripts/safe_install_check.py safe-install --sarif > safe-install.sarif
```

请始终带 `python -B`，避免生成 `__pycache__`。`tests/test_scanner.py` 含**合成的**恶意样本，扫描 `tests/` 会按设计得到 BLOCK/REVIEW；所以 CI 的自检只扫描 `safe-install/`。

## 新增或修改检测规则

1. **先写测试**：在 `tests/test_scanner.py` 增加合成正例与反例（命中与不命中都要），并立即备份测试文件（本机安全软件可能误删含攻击串的测试夹具）。
2. **测试夹具拆分攻击串**：使用字符串拼接（如 `"a" + "b"`）或分片构造，避免在扫描器源码、文档与测试中留下会直接命中规则的明文串或敏感串。
3. **正则进 `_RX_B85`**：所有检测正则存放在 `_RX_B85` 压缩表（`_RX` 解码）并通过 `_rx("name")` 引用；不要新增散落的明文正则常量。新增键后同步更新 `references/sources.md`、`references/threat-model.md` 里的键数说明。证据脱敏模式（非检测规则）存放在独立 `_REDACT_B85` 压缩表，不计入 102 条检测规则键，也避免源码出现明文凭据样式。
4. **预过滤保持保守**：若新规则加入 `RULE_PREFILTER`，每个 token 必须是对应正则**字面锚点的保守超集**（宁可多跑正则，不能漏检），更新 `_PF_B85` 后跑全量测试与预过滤回归。
5. **文档同步**：更新 `safe-install/SKILL.md`、`references/threat-model.md`（规则说明 + 速查表 + 误报处理）与 `references/sources.md`（一手依据/官方文档链接；未核验的只标线索）。
6. **自检 PASS**：文档不能触发 `prompt.*`、`ioc.known_ioc` 等规则；扫描器源码（含压缩表外的字符串与消息）不得包含可命中的明文攻击串或凭据样式。相互引用规则名时可用反引号/拆写规避误报；调整证据脱敏规则时同步更新 `_REDACT_B85` 与回归断言。
7. **同步全局副本（如已安装）**：把 `safe-install/` 下四个文件复制到本机 OpenCode skill 目录并核对 SHA-256，然后工作区与全局各跑一次完整测试与自检。

## 规则设计原则

- 只做**只读静态分析**：不执行、不导入、不加载、不渲染被检内容，不发起网络请求。
- 三态结论：`BLOCK`（高置信恶意模式/IOC/结构攻击）、`REVIEW`（可疑或需人工解释）、`INFO`（提示）；只有 `INFO` 时为 `PASS`。
- 每条 finding 带稳定规则名、严重度、文件路径、行号（可得时）、说明与非敏感证据片段；证据输出前转义原始不可见字符并遮蔽常见凭据形态（令牌、URL 内嵌口令、私钥头、密钥样式赋值），JSON/SARIF/人类可读输出统一复用。
- 避免把安全文档、正常构建脚本、限定到子命令的白名单、普通 registry 依赖误报为 BLOCK；无法确定时优先 REVIEW 并说明人工核对点。
- 遵守扫描预算（单文件 4 MB、文本总量 64 MB、归档解压 64 MB / 5,000 成员等）；截断或超限必须以 REVIEW/INFO 明确标出，不能静默跳过。

## 提交与 PR

- 一个 PR 聚焦一个主题（规则 / 修复误报 / 文档 / 工程化），说明动机、误报评估与测试结果。
- 填写 PR 模板中的检查项：测试通过、`safe-install` 自检 PASS、无隐私信息（本机用户名、绝对路径、会话 ID、凭据）、规则变更已同步文档与键数。
- 不要在 Issue/PR/测试夹具中粘贴真实凭据、真实恶意样本或可直接运行的攻击命令。
- 提交信息建议使用 `feat:`、`fix:`、`docs:`、`test:`、`chore:` 前缀；不要求签署 CLA。

## 发布流程（维护者）

1. 更新 `SCANNER_VERSION`、`CHANGELOG.md` 与文档键数说明。
2. 全量测试（工作区 + 全局）通过；`safe-install` 自检 PASS。
3. 打 tag 并推送：`git tag v0.7.0 && git push origin v0.7.0`；如已配置 GPG/SSH 提交签名，建议对提交与 tag 签名以显示 Verified 标记。
4. Release 工作流会重新测试、生成 `safe-install-<version>.zip` 与 `SHA256SUMS` 并创建 GitHub Release。
