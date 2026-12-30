## 改动摘要

<!-- 说明改了什么、为什么，以及关联的 Issue（如有）。 -->

## 改动类型

- [ ] 检测规则 / 误报修复
- [ ] 扫描器 / CLI / SARIF / 性能
- [ ] 文档 / 测试
- [ ] CI / 发布 / 宣传工程

## 验证

- [ ] `python -B tests/test_scanner.py` 全部通过（当前 321 项，或说明新增数量）
- [ ] `python -B safe-install/scripts/safe_install_check.py safe-install --json` 为 PASS（仅 INFO）
- [ ] 规则变更已同步 `SKILL.md`、`references/threat-model.md`、`references/sources.md` 与 `_RX_B85` 键数说明
- [ ] 若改动 `RULE_PREFILTER`：token 仍是正则字面锚点的保守超集，并已重跑预过滤回归
- [ ] 测试夹具使用合成/拆分字符串，未加入可运行的恶意载荷

## 隐私与安全

- [ ] 未包含真实凭据、API Key、个人路径/用户名、会话 ID 或内网地址
- [ ] 未加入真实恶意样本或未经去角化的 IOC
- [ ] 文档与扫描器自检不含会被规则直接命中的明文攻击串

## 备注

<!-- 性能数据、误报评估、需要人工复核的边界等。 -->
