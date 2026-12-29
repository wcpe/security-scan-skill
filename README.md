# security-scan

一个「分层代码安全扫描与修复闭环」AI 编码技能：先用内置规则引擎预筛 source·sink·sanitizer 候选点，再由模型逐条验证「输入是否真的攻击者可控、调用链是否真的抵达危险汇聚点、路径上的净化函数是否真的防得住」，只输出带完整传播路径与可核验证据的 findings（Severity / CWE·OWASP / Location），产出 Markdown 与自包含 HTML 报告，并在用户确认后落地修复、跑原有测试、复扫确认同路径风险消失。

**未经用户明确确认不得改动代码。**

## 定位：与 privacy-guard 互补

| 技能 | 管什么 |
|---|---|
| **security-scan**（本仓） | 可被利用的漏洞与污点链路：SQL/命令注入、SSRF、路径穿越、反序列化、XSS/XXE、越权等 |
| [privacy-guard](https://github.com/wcpe/privacy-guard-skill) | 硬编码密钥与 PII 泄露：凭证、身份证/银行卡/手机号、内网地址、环境元数据、敏感文件 |

两者同属同一技能族，互不替代：security-scan 的 SKILL.md 明确把「只找硬编码密钥与 PII 泄露」划给 privacy-guard。

## 四种扫描模式

| 模式 | 扫描范围 | 分析强度 | 典型时机 |
|---|---|---|---|
| **L1 静态快检** | 本轮刚生成 / 刚改动的代码片段 | 高危模式匹配，秒级 | 手动快检或显式启用写入检查 |
| **L2 轻量扫描** | 工作区未提交的增量变更 | 语义理解单变更的可控性与汇聚点 | 单个编码任务收尾时 |
| **L3 深度扫描** | 已提交但未审查的变更 + 跨文件调用链 | 跨文件跨函数完整污点数据流追踪 | 提交后、推送 / 发 PR / 发布 / 部署前 |
| **全量扫描** | 整仓，或指定目录 / 文件 | 同 L3，按模块分治 | 整仓审计、接手陌生项目、安全专项 |

## 安装

### Claude Code 插件

仓库根带 `.claude-plugin/plugin.json` manifest，`skills/` + `commands/` 沿用 Claude Code 插件布局：

```text
# 从 wcpe 市场安装
/plugin marketplace add wcpe/plugin-marketplaces
/plugin install security-scan@wcpe
```

斜杠命令：`/security-scan`（默认 L2）、`/security-scan-l1`、`/security-scan-l3`、`/security-scan-full`。

### Codex 插件

仓库带 `.codex-plugin/plugin.json`（`skills` 指向 `./skills/`），可先从 wcpe 市场安装：

```bash
codex plugin marketplace add <plugin-marketplaces 本地路径>
codex plugin add security-scan@wcpe
```

### Devin 插件

仓库带 `.devin-plugin/plugin.json` manifest + `skills/security-scan/SKILL.md`（Devin 的插件加载约定）。在 Devin 侧用仓库 URL 安装插件后，`security-scan` 技能即被模型按触发词自动调用；引擎脚本（`scripts/*.py`）由会话内的 exec 工具直接执行，仅需 `python3`（可选 `ripgrep` 加速预筛）。

### Hook 与 MCP

插件默认不注册 `PreToolUse` 或 `PostToolUse`，不会在每次命令或编辑时启动 Node 钩子，也不会默认拦截提交。可以手动运行下文的 L1 快检，或使用技能、斜杠命令和 MCP。已单独配置的 Git 钩子和 Claude 项目设置不受影响。

- **可选工具钩子**。需要会话内检查时，可在自己的插件副本中按宿主选择 `hooks/optional/` 下的模板。Claude Code 将 `claude.json` 复制到 `hooks/hooks.json`，Codex 或 Devin 在对应的插件清单中将 `hooks` 设为 `./hooks/optional/codex.json` 或 `./hooks/optional/devin.json`。启用后，匹配的命令或编辑会启动 Node。提交门检查暂存区新增行，命中高置信规则时阻断提交，推送前仅提示运行 L3。写入钩子对刚写入的内容执行 L1 快检。
- **MCP 工具**：`security_scan` 收集 L2/L3/整仓/指定 `paths` 范围并预筛候选点；`security_scan_l1` 检查文件或代码片段；`security_scan_rules` 查询规则；`security_scan_read_doc` 读取技能与语言参考。MCP 只读，不直接改代码。
- 预筛命中不是漏洞判定；仍要按 `SKILL.md` 验证 source → sink → sanitizer 的完整因果链，确认后才修复。

### Antigravity 插件

仓库带 `.antigravity-plugin/plugin.json` manifest，通过 Antigravity CLI 一键安装后自动加载 `skills/security-scan`（支持自然语言触发或 `/security-scan` 显式调用），并同步到 Antigravity App 与 CLI：

```bash
agy plugin install https://github.com/wcpe/security-scan-skill
agy plugin list
```

### 任何只认技能目录的 agent

把 `skills/security-scan/` 整个目录拷进 agent 的技能目录即可（opencode、Cursor、Gemini CLI 等通用）。

## 引擎脚本（也可脱离技能直接跑）

以下命令在**本仓库根目录**执行；在目标项目里调用时，把 `skills/...` 换成 `$SKILL/scripts/...`（技能目录绝对路径）。

```bash
# L1 快检指定文件
python skills/security-scan/scripts/l1_check.py --file src/foo.py --file src/bar.py

# 收集扫描范围 → 规则预筛出候选点
python skills/security-scan/scripts/collect_scope.py --mode l3 --base origin/main --out .tmp/scope.json
python skills/security-scan/scripts/prefilter.py --scope .tmp/scope.json --out .tmp/candidates.json

# 或扫描指定目录/文件（MCP 的 mode=paths 等价入口）
python skills/security-scan/scripts/collect_scope.py --mode paths --path src/auth --path src/export --out .tmp/scope.json

# 模型逐条验证后渲染报告（findings.json 由验证环节产出）
python skills/security-scan/scripts/render_report.py --findings .tmp/findings.json --out-dir .tmp/security-scan
# 同一目录会同时生成 report.md、report.html 与 report.sarif（可上传 Code Scanning）

# 可选，预览 Claude Code 项目级写入检查的 settings.json 变更
python skills/security-scan/scripts/install_l1_hook.py --scope project --dry-run
```

`install_l1_hook.py` 只用于 Claude Code 写入检查，不安装 Git 原生钩子。如需启用，请先核对预览，再移除 `--dry-run`。

语言专项规则见 `references/lang/`（java-kotlin / js-ts / python / go / rust / php / csharp / ruby），污点分析方法论见 `references/taint-analysis.md`，报告结构见 `references/report-format.md`。

## 项目配置 `.security-scan.json`

目标项目根目录可放 `.security-scan.json`，`prefilter.py` 与 L1 Hook 都会自动读取：

```json
{
  "rules": ["security-rules/custom.json"],
  "ignore_paths": ["testdata/**"],
  "allow": [
    { "rule": "java-sink-runtime-exec", "path": "src/generated/**", "reason": "生成代码里命令模板固定" },
    { "fingerprint": "c7cca1d7284e686e", "reason": "已确认是测试夹具" }
  ]
}
```

- `rules` 追加项目自定义规则文件，格式与内置 `rules.json` 相同；同 id 后加载覆盖默认规则。
- `ignore_paths` 是 glob，直接跳过匹配文件。
- `allow` 必须写 `reason`，按 rule + path 或 fingerprint 定向豁免；命中后不计入 candidates，但会在输出的 `suppressed` 里计数与列明，不会悄悄吞掉。
- 没有该文件时行为保持兼容；配置 JSON 损坏或规则缺失会在结果里记录 `config_error`，不打断 Hook/扫描。

## 目录结构

```
.mcp.json                       # Claude MCP 配置
.codex-mcp.json                 # Codex MCP 配置
hooks/optional/                 # 可选工具钩子模板（claude.json、codex.json、devin.json）
plugin.json                     # agent-plugins 根清单
.antigravity-plugin/plugin.json # Antigravity 插件 manifest
.claude-plugin/plugin.json      # Claude Code 插件 manifest
.codex-plugin/plugin.json       # Codex 插件 manifest
.devin-plugin/plugin.json       # Devin 插件 manifest
hooks/                          # 跨宿主 Hook 启动器与提交门
mcp/security-scan-mcp.mjs       # 只读 MCP server
commands/                       # Claude Code 斜杠命令（4 个模式入口）
skills/security-scan/
  SKILL.md                      # 技能正文：模式路由、验证纪律、报告与修复闭环
  scripts/                      # 检测引擎：collect_scope / prefilter / l1_check / render_report / install_l1_hook + rules.json
  references/                   # taint-analysis 方法论、报告格式、8 种语言专项规则
```

## 边界

- 纯性能问题（N+1、慢查询）、纯代码风格 / 可读性 review、纯重构、从零写新功能、license 合规——不是本技能目标。
- 与人工代码审查、渗透测试、SAST/SCA、组织现有安全流程是互补关系，不替代它们。

## 许可

MIT
