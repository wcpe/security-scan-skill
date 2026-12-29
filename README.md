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

仓库带 `.devin-plugin/plugin.json` manifest + `skills/security-scan/SKILL.md`（Devin 的插件加载约定）。在 Devin 侧用仓库 URL 安装插件后，`security-scan` 技能即被模型按触发词自动调用；引擎脚本（`scripts/*.py`）由会话内的 exec 工具直接执行，仅需 `python3` 和读取变更时使用的 Git。

### 0.5.0 的按需命令

安装插件只加载技能和宿主支持的命令。扫描运行时只依赖 Python 3 标准库，读取 Git 变更时还需要 Git。插件不再注册 Node MCP、提交门或编辑钩子。旧版手工配置的服务和钩子不会自动删除，升级前请核对对应配置。

将 `$CLI` 设为 `skills/security-scan/scripts/security_scan.py` 的实际路径，在目标项目目录执行以下命令。需要指定仓库时，给 `scan` 或 `staged` 传入 `--repo <项目目录>`。

| 原工具 | 按需命令 |
|---|---|
| `security_scan` | `python "$CLI" scan --mode l2`，另支持 `l3 --base <ref>`、`full` 和 `paths --path src`。可重复传 `--path`，`--max-candidates` 默认 500 |
| `security_scan_l1` | `python "$CLI" l1 --file src/foo.py`，或 `python "$CLI" l1 --stdin --filename foo.py` 从标准输入读取 UTF-8 代码片段 |
| `security_scan_rules` | `python "$CLI" rules --language python --kind sink --l1-only`，按需省略筛选条件 |
| `security_scan_read_doc` | `python "$CLI" doc references/lang/python.md`，仅限技能说明和内置参考文档 |
| 暂存区检查 | `python "$CLI" staged`，只检查 Git 索引中新增的行。未命中返回 0，命中 L1 模式返回 2，读取失败返回 1 |

暂存检查可由已有的 Git 提交流程显式调用，也可手动执行。提交前要检查时运行 `staged`，推送前建议运行 L3。原有 Claude Code 项目级 Python 写入检查仍可由用户选择安装。上述预筛结果需要结合技能说明核实，不能据此直接认定漏洞。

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

# 或扫描指定目录/文件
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
plugin.json                     # agent-plugins 根清单
.antigravity-plugin/plugin.json # Antigravity 插件 manifest
.claude-plugin/plugin.json      # Claude Code 插件 manifest
.codex-plugin/plugin.json       # Codex 插件 manifest
.devin-plugin/plugin.json       # Devin 插件 manifest
commands/                       # Claude Code 斜杠命令（4 个模式入口）
skills/security-scan/
  SKILL.md                      # 技能正文：模式路由、验证纪律、报告与修复闭环
  scripts/                      # 按需入口 security_scan.py 与检测引擎 collect_scope / prefilter / l1_check / render_report / install_l1_hook + rules.json
  references/                   # taint-analysis 方法论、报告格式、8 种语言专项规则
```

## 边界

- 纯性能问题（N+1、慢查询）、纯代码风格 / 可读性 review、纯重构、从零写新功能、license 合规——不是本技能目标。
- 与人工代码审查、渗透测试、SAST/SCA、组织现有安全流程是互补关系，不替代它们。

## 许可

MIT
