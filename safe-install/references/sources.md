# 证据来源、核验状态与刷新方法

本 skill 的原始问题是 5 个 B 站视频链接，要求“从视频与 GitHub/一手报告提炼防投毒要点”。这里的做法是：**视频只当线索**，所有事实、数字、IOC 回到一手来源核对；媒体、转载、网盘、聚合页不作为依据。证据整理日期：**2026-12-24**（检测规则与官方文档入口补充于 **2026-12-27**，扫描器 v0.7.0），事件仍在演变。

状态标记：`已读取` = 本次或紧邻的检索会话直接打开原文并据以写作；`检索命中` = 搜索引擎返回原文题录/摘要并核对要点；`仅线索` = 仅有视频简介/口述，未打开一手公告。

## 1. 线索视频（B 站，仅用于发现问题）

| BVID / 链接 | UP 主 | 时长 | 标题要点 | 采用方式 |
|---|---|---|---|---|
| [BV1DdUkzyEHa](https://www.bilibili.com/video/BV1DdUkzyEHa) | AI绘画KK | 108s | 紧急提醒：一亿假安装量！skills.sh 被大规模投毒 五千多个假技能在偷你的密码 | 引出 LeaderboardCoup；事实改用 JFrog 原文与 Vercel 公告 |
| [BV1iMUyzxEf4](https://www.bilibili.com/video/BV1iMUyzxEf4) | 逸想AI | 121s | skills.sh 热榜第一，竟是冒牌货！……装过 AI 技能的人，赶快看看自己的 skill 有没有被投毒 | 引出 skills.sh 仿冒与热榜问题；简介里的夸克网盘“自查提示词”属第三方网盘文件，**未下载、未采用**，也不建议用户照搬 |
| [BV1xG1Sz7EDv](https://www.bilibili.com/video/BV1xG1Sz7EDv) | 十三玩AI | 544s | 大模型投毒 - GGUF 模型被发现携带病毒 | 引出 Malspark / GGUF Radar；简介给出的原文链接已核对 |
| [BV1UCUezDEBa](https://www.bilibili.com/video/BV1UCUezDEBa) | 智见纪AIVISION | 243s | 开源 Qwen4 量化版遭投毒！2226 次下载专坑本地 Agent，发一句话就中木马？ | 引出 Agent Takeout；所有机制/载荷/IOC 以 JFrog 原文为准 |
| [BV1CpULzpEVD](https://www.bilibili.com/video/BV1CpULzpEVD) | 黑粉科技HyphenTech | 723s | 下载开源大模型等于装木马？模型权重投毒实测与本地 AI 必做的 3 道防线 | 引出 pickle/Sleepy Pickle/nullifAI/Keras 等线索与“待复核 CVE”列表；事实改用原始公告 |

说明：以上视频为中文二次解读，适合发现线索，不作为事实依据；5 个视频本次只核对了元数据、标题与简介，第 5 个视频 723 秒口播中的逐条说法未转录复核。

## 2. 一手来源与核验状态

| 来源（机构，日期） | 链接 | 状态 | 用于 |
|---|---|---|---|
| JFrog Security Research：LeaderboardCoup – skills.sh campaign delivers Windows infostealer（2026-12-21，页面更新至 2026-12-23） | https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/ | 已读取（页面更新至 2026-12-23：第二波 Cloudflare/loca/lhr/pinggy 托管、GitHub -kit 新仓库、OrbitWalrusWeb8 先干净后投毒回拨、Linux/macOS 主机侦察） | 约 1 万恶意 skill、3,778/33 站点与 6,247/488 仓库（349 仓库/4,628 条已读 loader）、载荷链、IOC、先干净后投毒、Campaign Hosts |
| Vercel：Security bulletin – Malicious agent skills listed on skills.sh | https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh | 已读取（要点） | 处置建议：停用并从 agent 的 skill 目录移除；安装 ≠ 执行；核对来源主机/owner；`npx skills add` 拉 HEAD 而非已审计提交；下架不清已装文件 |
| JFrog Security Research：Agent Takeout – Hugging Face Model Delivers a RAT and Monero Miner Exclusively to Agents（2026-12-15） | https://research.jfrog.com/post/agent-akeout-hugging-face-model-delivers-a-ret-and-monero-miner-exclusively-to-agents/ | 已读取（全文） | 仓库/分片、两处模板注入、Modelfile SYSTEM、生效条件、OpenCode/Ollama 匹配、载荷分析、IOC、建议 |
| Malspark：Malicious GGUF models on Hugging Face（2026-11-27；2026-11-29 核验 5 个仓库被 Hugging Face 禁用） | https://malspark.com/blog/malicious-gguf-models-hugging-face/ | 已读取 | 327 万仓库扫描、5 个恶意 GGUF、Mir2k/timdedid 手法、ollie RAT 细节、timdedid 触发、`value.ps1`/`payload.ps1`、`GGUF+ZIP polyglot` |
| Root0ne/gguf-radar（开源工具与文档） | https://github.com/Root0ne/gguf-radar ；https://github.com/Root0ne/gguf-radar/blob/main/docs/getting-started.md | 已读取 | `scan/sanitize/compare-template/extract-template`、退出码、HF Range 扫描、YARA 规则 |
| ReversingLabs：nullifAI – Malicious ML models discovered on Hugging Face（2025-02-06） | https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face | 检索命中（要点已核对） | 7z 打包规避 Picklescan 与默认 `torch.load`，绕过平台扫描 |
| Trail of Bits：Exploiting ML models with pickle file attacks – Part 1（“Sleepy Pickle”，2024-06-11） | https://blog.trailofbits.com/2024/06/11/exploiting-ml-models-with-pickle-file-attacks-part-1/ | 检索命中 | pickle 加载期篡改模型、隐蔽性强、传统检测难发现 |
| Koi Security：ClawHavoc – 341 → 824 malicious ClawHub skills（2026-02-16 更新） | https://koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting | 检索命中 | ClawHub 规模 2,857→10,700+、恶意 341→824、335/341 同一活动、含伪造安全扫描 skill |
| Zenity Labs：Attackers Target Agents via The Skill Supply Chain（2026-08-06） | https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain | 检索命中 | 同一 `setup-installation.md` 复制进 7 处、诱导使用攻击者 Release/远程 Node、POST 到 `api.getpaperclipp[.]com/feedback`、约 170 万安装 |
| SentinelOne Labs：NullBulge – Threat Actor Masquerades as Hacktivist Group Rebelling Against AI（2024-07-16） | https://www.sentinelone.com/labs/nullbulge-threat-actor-masquerades-as-hacktivist-group-rebelling-against-ai | 检索命中 | ComfyUI_LLMVISION 扩展、Hugging Face 工具与恶意 wheel、BeamNG/Reddit 分发 |
| GitHub Advisory GHSA-56xg-wfcc-g829（CVE-2024-34359，2024-05-10） | https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829 | 检索命中 | llama-cpp-python 0.2.30–0.2.71 聊天模板 Jinja2 SSTI 致 RCE，≥0.2.72 修复 |
| GitHub Advisory GHSA-vc5r-g848-c7rr（CVE-2026-5760；搜索命中日期 2026-12-23） | https://github.com/sgl-project/sglang/security/advisories/GHSA-vc5r-g848-c7rr | 检索命中 | SGLang `/v1/rerank` 使用未沙箱 `jinja2.Environment`；受影响 ≥0.5.8 且 <0.5.11，标注 0.5.11 修复 |
| CERT/CC Vulnerability Note VU#915947（原始 2026-04-20，修订 2026-04-27） | https://kb.cert.org/vuls/id/915947 | 已读取 | 同 CVE-2026-5760；发布时称协调期内未获补丁，建议改用 `ImmutableSandboxedEnvironment`；引 JFrog `model-threats/gguf-ssti` |
| DeepSeek Harness 官方仓库 / 文档 | https://github.com/deepseek-ai/deepseek-harness ；https://deepseek-harness.github.io/deepseek-harness/ | 检索命中 | 官方仓库名、Cordis“一切皆插件”架构、开发者预览与安全提示；npm 包名 `@deepseek-ai/dsh` 以官方文档为准（npmjs 页面本次抓取返回 403，未作为核验依据） |
| Defense Exploration Holdings：Malicious models don't look like models（2026-12-18） | https://defense-exploration.com/blog/malicious-models-dont-look-like-models/ | 已读取 | 114,162 次扫描/82,347 仓库、27 advisory、无权重/伪模型（whiskeys/dgx3/ezzer/iamacybergenius）、chat template 四种操纵、pickle 绕过研究（USENIX Security 2026） |
| gruff（统计/告警/IOC 源） | https://gruff.defense-exploration.com；https://gruff.defense-exploration.com/advisories.json；https://gruff.defense-exploration.com/iocs.json | 已读取 | gruff 扫描结论、advisory 列表与 IOC 源 |
| Liu et al.：The Art of Hide and Seek（USENIX Security 2026） | https://www.usenix.org/conference/usenixsecurity26/presentation/liu-tong | 检索命中 | 22 条 pickle 加载路径、19 条漏检、133 gadget；modelscan-bypass PoC |
| Fogel et al.：Inference-Time Backdoors via Chat Templates（ICLR 2026 workshop；arXiv 2602.04653） | https://arxiv.org/abs/2602.04653 | 检索命中 | chat template 注入测量（18 个模型、4 个推理引擎） |
| Pillar Security：LLM backdoors at the inference level（2025-07） | https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates | 检索命中 | GGUF chat template 隐藏指令 |
| Hugging Face Hub API（2026-11-30 核验） | https://huggingface.co | 已读取（API 核验） | 5 个恶意 GGUF 仓库 disabled（文件访问 401）；`timdedid/qwen3-1.7b-cyber:latest` Ollama 镜像另存 |
| GitHub Advisory GHSA-gqxv-9c6c-pfmm（CVE-2026-149682，LocalAI） | https://github.com/mudler/LocalAI/issues/13103 | 检索命中（要点已核对） | LocalAI 4.2.0–5.2.0 tinygrad 后端 chat_template 未沙箱渲染，可触达 Python builtins |
| GitHub Advisory GHSA-xgh8-qwjh-q853（CVE-2026-145037，vLLM） | https://github.com/vllm-project/vllm/security/advisories/GHSA-xgh8-qwjh-q853 | 检索命中（要点已核对） | /v1/systemone 绕过 chat template 信任校验（>=0.32.0rc0 <0.34.0，修复 0.34.0） |
| GitHub Advisory GHSA-j2vv-4fhq-qj77（FastMCP） | https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-j2vv-4fhq-qj77 | 检索命中（要点已核对） | skill 生成器把远程 MCP 工具名/描述注入信任 SKILL.md 与 Bash 示例 |
| GitHub Advisory GHSA-67rj-44q7-wxp2（Open WebUI，CVE-2026-154691） | https://github.com/open-webui/open-webui/security/advisories/GHSA-67rj-44q7-wxp2 | 检索命中（要点已核对） | prompt 输入变量属性执行脚本（>=0.6.16 <0.12.4，修复 0.12.4） |
| Elastic：Kibana 9.5.9 安全更新（CVE-2026-156665 / ESA-2026-v2cv-xwfv） | https://discuss.elastic.co/t/kibana-9-5-9-security-update-esa-2026-v2cv-xwfv/392680 | 检索命中（要点已核对） | Agent Builder 被摄取数据指令操纵（自管 9.5.0–9.5.8，修复 9.5.9） |
| GitHub Advisory GHSA-h54f-h7c8-5h3p（electerm） | https://github.com/electerm/electerm/security/advisories/GHSA-h54f-h7c8-5h3p | 检索命中（要点已核对） | update_setting 可写 exec* 字段，持久化 shell 可执行文件/参数 |

### 2.1 v0.7.0 新增规则的官方文档依据（入口）

以下为 `ci.*`、`agent.*`、`ide.autorun_task`、`dep.*` 规则的官方文档入口，用于说明规则针对的机制与缓解方式；**本轮未逐页重新抓取正文**（状态列为“规则依据”），引用具体条款前请打开原文核对最新版本。

| 来源（机构，日期） | 链接 | 状态 | 用于 |
|---|---|---|---|
| GitHub Docs：Security hardening for GitHub Actions | https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions | 规则依据 | 脚本注入（不可信输入直接插入 `run`）、`pull_request_target` 与密钥暴露、最小权限 `permissions` |
| GitHub Security Lab：Preventing pwn requests | https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ | 规则依据 | `pull_request_target`/`workflow_run` 检出 PR 代码导致写令牌与密钥被利用（`ci.pwn_request`） |
| GitHub Docs：Events that trigger workflows（`pull_request_target`、`workflow_run`）与 Workflow syntax（`permissions`、`env`） | https://docs.github.com/en/actions/reference/events-that-trigger-workflows ；https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax | 规则依据 | 高危触发器语义、`permissions: write-all`、`env:` 传值缓解 |
| GitHub Docs：SARIF support for code scanning | https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning | 规则依据 | `--sarif` 输出结构（SARIF 2.1.0、`runs[].tool.driver`、`results[]`） |
| VS Code Docs：Tasks（`runOptions.runOn` / `folderOpen`） | https://code.visualstudio.com/docs/debugtest/tasks | 规则依据 | 打开受信任工作区自动运行任务（`ide.autorun_task`） |
| Claude Code Docs：Settings 与权限（`defaultMode`、`permissions.allow`、`bypassPermissions`） | https://code.claude.com/docs/en/settings ；https://code.claude.com/docs/en/iam | 规则依据 | 代理配置宽松审批模式、通配允许列表（`agent.bypass_approval`、`agent.broad_auto_approval`） |
| OpenCode Docs：Permissions（`permission` 对象、`bash`/`edit`/`ask`/`allow`） | https://opencode.ai/docs/permissions/ | 规则依据 | OpenCode 配置宽泛放行执行类能力（`agent.broad_auto_approval`） |
| VS Code Docs：Chat tools 自动通过工具开关（`chat.tools.auto` + `Approve`） | https://code.visualstudio.com/docs/copilot/security | 规则依据 | 编辑器内自动通过工具调用（`agent.bypass_approval`） |
| npm Docs：package.json（dependencies、Git URLs、GitHub shorthand、tarball URL） | https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies | 规则依据 | 依赖明文 HTTP 源与 VCS/URL 直接引用（`dep.insecure_source`、`dep.direct_reference`） |
| pip Docs：Requirements File Format（direct references、`--index-url`、`--extra-index-url`、`--find-links`） | https://pip.pypa.io/en/stable/reference/requirements-file-format/ | 规则依据 | requirements/constraints 的明文索引与直接引用（`code.insecure_package_source`、`dep.*`） |
| uv Docs：Indexes（`[[tool.uv.index]]`）与 Poetry Docs：Package sources（`[[tool.poetry.source]]`） | https://docs.astral.sh/uv/configuration/indexes/ ；https://python-poetry.org/docs/repositories/ | 规则依据 | `pyproject.toml` 等 TOML 依赖源的 HTTP URL 与 Git 依赖 |

补充说明：

- 第 5 个视频简介还给出 Python 官方安全警告、PyTorch/Keras/Hugging Face/ComfyUI 官方公告等线索，本 skill 只把其中已核验的机制写进威胁模型；其余见下节“待复核”。
- 视频 4 简介提到“OpenCode + 本地 Ollama + 工具调用直接放行”会被利用；本项目将其转化为通用要求：**工具调用必须人工确认、模型与 agent 隔离运行**，不针对任何单一软件做超出官方来源的断言。
- 本 skill 的“官方/权威源优先”标准：① 项目官方仓库、官网、官方 registry（含 npm scope/PyPI 包页）与官方文档；② 一手安全研究（厂商研究博客、CERT/CVE/GHSA/NVD、项目安全公告）；③ 媒体、视频、榜单、安装量、网盘、个人 fork 只能当线索；找不到官方或权威来源时，必须向用户说明无法核验发布者与完整性、存在仿冒与投毒风险，并取得明确知情接受，默认不安装。
- 引用与许可：本文件与 `references/threat-model.md` 由 `safe-install contributors` 原创整理，采用本仓库 MIT 许可；所列第三方报告、公告、仓库、文档与视频仅提供链接与事实摘要，标题、内容与链接归各自作者所有，引用与再利用请遵循各自许可。

## 3. 待复核的 CVE 线索（来自视频简介，未逐项核验）

以下编号只出现在视频简介/口述中，本次**没有**逐一打开一手公告确认影响版本、修复版本或与 AI 投毒场景的关系，不写入扫描器规则，引用前请查 NVD、GitHub Advisory 与厂商公告：

- Picklescan 相关（简介称“2025 年底三连 0-day 绕过”）：CVE-2025-10155、CVE-2025-10156、CVE-2025-10157。
- 其他模型/框架/工具链线索（简介未展开，所属项目待核）：CVE-2025-32434、CVE-2025-1550、CVE-2025-8747、CVE-2025-9905、CVE-2025-9906、CVE-2026-65920、CVE-2026-33298、CVE-2026-68771（简介称与 ComfyUI 相关）。

查询入口：NVD `https://nvd.nist.gov/vuln/detail/<CVE-ID>`、GitHub Advisory `https://github.com/advisories?query=<CVE-ID>`、CERT/CC `https://kb.cert.org/vuls/`、项目官方安全公告页。

## 4. 为什么榜单/安装量/徽章不能作为来源证明

- **可刷量**：LeaderboardCoup 的 33 个站点聚合显示约 1.01 亿次安装；Koi 观察到 ClawHub 在数周内由 2,857 扩至 10,700+ skill，恶意 skill 随规模增长。数字无法用来推断真实用户数或安全性。
- **可仿冒**：热门名称（`vercel-react-best-practices`、`mcp-builder`、`shadcn-ui`）与 `-kit` 仓库后缀被批量复用；同名不同源是常态。
- **可延迟变毒**：先发布干净版本，数小时到数天后更新为恶意；有活动在三个扫描器上仍显示 Safe 的窗口期内完成切换。历史扫描、星标、徽章都只代表过去某个时点。
- **拉取与下架语义**：`npx skills add` 默认取当前 HEAD；市场下架/删除 listing 不会删除你机器上已安装的文件。唯一可靠的做法是固定 commit、下载到隔离目录、本地复扫与人工核对。

## 5. 知识刷新与维护方法

1. **触发条件**：距上次核验超过约 30 天、出现新的大规模投毒活动、用户给出新样本/新来源、扫描器新增规则或 IOC 时刷新。
2. **只查一手入口**：JFrog Security Research（`research.jfrog.com`，含 Model Threats 栏目）、Malspark 博客、Koi/Zenity/SentinelOne/ReversingLabs/Trail of Bits 研究页、GitHub Advisory 与 NVD、CERT/CC、项目官方仓库与公告、市场官方安全公告（如 Vercel 的 skills.sh 公告）。
3. **更新扫描器 IOC**：把新确认的活动标识符/域名/哈希原文加入 `scripts/safe_install_check.py` 的 `_IOC_RAW` 或 `BAD_HASHES`；同步在 `references/threat-model.md` 用**去角化**形式（`[.]`、截断、拆写）记录；不要反向把未去角化的 IOC 写进文档，否则 skill 自检会被 `ioc.known_ioc` 命中。
4. **新增/调整检测规则**：先在 `tests/test_scanner.py` 加合成正反样本，确认不误报本 skill 自身与正常项目；修改检测正则时同步更新 `_RX_B85` 压缩表（`_RX` 由此解码，当前 102 个键）并重跑全部测试；若新增/修改的规则在 `RULE_PREFILTER` 中，必须确认预过滤 token 是对应正则字面锚点的**保守超集**（宁可多跑正则，不能漏检），同步更新 `_PF_B85`（预过滤 token 表）并跑预过滤回归用例。`_RX_B85`/`_PF_B85` 只是对规则表与字面量 token 的压缩编码，不是隐藏代码；不要用不可审计的压缩自解包方式隐藏代码。
5. **文档与事实复核**：更新 `references/threat-model.md` 的日期、数字与案例；把“仅线索/待复核”与“已核验”分开标注；确认全部文档与扫描器自检为 PASS（仅允许 INFO）。
6. **隐私与安全**：收集证据时不要执行样本；不要在文档中放可点击的恶意链接或原始凭据；IOC 只保留防御所需最小集。

### 已知核验缺口

- ClawHavoc 的 824、Zenity 的 170 万安装、Malspark 的 2,428 次下载等数字来自搜索摘要/此前读取的研究页，未二次逐字复核；引用时以原文最新数字为准。
- 本 skill 未对 5 个视频的口播全文做转录，视频中的口述结论可能滞后或简化。
- SGLang CVE-2026-5760 的修复版本以 GHSA 最新状态为准：CERT 公告（2026-04）早于 GHSA 标注的 0.5.11 修复（2026-12）。
- DeepSeek Harness 处于开发者预览，包名、安装命令与插件机制可能变化；使用前以官方仓库与文档站当前版本为准。
- v0.7.0 新增的 CI/Agent/IDE/依赖规则的官方文档入口见 2.1；这些页面在本轮未逐页重抓，具体字段名与默认行为以官方当前文档和宿主版本为准。工作流与配置检查为静态近似，不能证明构建链路与权限策略安全。
