#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

const HERE = dirname(fileURLToPath(import.meta.url))
const PLUGIN_ROOT = resolve(HERE, '..')
const SKILL_ROOT = join(PLUGIN_ROOT, 'skills', 'security-scan')
const SCRIPTS = join(SKILL_ROOT, 'scripts')
const { findPython } = createRequire(import.meta.url)('../hooks/find-python.cjs')
const SERVER = { name: 'security-scan', version: '0.2.0' }

const TOOLS = [
  {
    name: 'security_scan',
    description:
      '收集 L2/L3/全量扫描范围并运行规则预筛，返回候选 source/sink/sanitizer 点。只读；预筛不是漏洞判定，必须继续按 SKILL.md 验证因果链。',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: '项目根目录，建议绝对路径' },
        mode: { type: 'string', enum: ['l2', 'l3', 'full', 'paths'], description: 'l2=工作区变更 / l3=已提交变更 / full=整仓 / paths=指定文件或目录' },
        base: { type: 'string', description: 'L3 比较基线，如 origin/main、HEAD~3' },
        paths: { type: 'array', items: { type: 'string' }, description: 'paths 模式下要扫描的文件或目录，可相对项目根' },
        max_candidates: { type: 'number', description: '最多返回候选点数量，默认 500' },
      },
      required: ['mode'],
    },
  },
  {
    name: 'security_scan_l1',
    description: '对指定文件或一段代码运行 L1 高置信模式快检。只读；命中不等于漏洞。',
    inputSchema: {
      type: 'object',
      properties: {
        files: { type: 'array', items: { type: 'string' }, description: '要检查的文件路径' },
        filename: { type: 'string', description: 'snippet 模式下的文件名/扩展名，如 Example.java' },
        snippet: { type: 'string', description: '要检查的代码片段' },
      },
    },
  },
  {
    name: 'security_scan_rules',
    description: '按语言、规则类型或 L1 标记查询规则库，帮助解释命中项。',
    inputSchema: {
      type: 'object',
      properties: {
        language: { type: 'string', description: 'java、kotlin、python、javascript 等' },
        kind: { type: 'string', enum: ['source', 'sink', 'sanitizer', 'secret', 'config'] },
        l1_only: { type: 'boolean' },
      },
    },
  },
  {
    name: 'security_scan_read_doc',
    description: '读取 security-scan 的技能说明、污点方法或语言规则文档。',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'SKILL.md、references/taint-analysis.md、references/lang/java-kotlin.md 等' },
      },
      required: ['name'],
    },
  },
]

function send (message) {
  process.stdout.write(JSON.stringify(message) + '\n')
}

function ok (id, result) {
  send({ jsonrpc: '2.0', id, result })
}

function error (id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } })
}

function text (value, isError = false) {
  return { content: [{ type: 'text', text: value }], isError }
}

function python () {
  const found = findPython()
  if (!found) throw new Error('未找到可用的 Python；security-scan 引擎依赖 python。')
  return found
}

function projectRoot (args) {
  const base = process.env.DEVIN_PROJECT_DIR || process.env.CLAUDE_PROJECT_DIR || process.cwd()
  const dir = resolve(base, args.path || '.')
  if (dir === PLUGIN_ROOT && !(args.path && isAbsolute(args.path))) {
    throw new Error('请用 path 参数传入要扫描的项目根目录（绝对路径）；MCP 进程当前在插件目录。')
  }
  return dir
}

function projectBase () {
  return process.env.DEVIN_PROJECT_DIR || process.env.CLAUDE_PROJECT_DIR || process.cwd()
}

function run (command, args, options = {}) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    maxBuffer: options.maxBuffer || 64 * 1024 * 1024,
    input: options.input,
  })
}

function readJson (file) {
  return JSON.parse(readFileSync(file, 'utf8'))
}

function l1Check (args) {
  const py = python()
  const files = []
  let tempDir = null
  try {
    if (args.snippet !== undefined) {
      tempDir = mkdtempSync(join(tmpdir(), 'security-scan-mcp-'))
      const filename = String(args.filename || 'snippet.java')
      const file = join(tempDir, filename.replace(/[\\/]/g, '_'))
      writeFileSync(file, String(args.snippet), 'utf8')
      files.push(file)
    }
    for (const file of args.files || []) files.push(resolve(projectBase(), file))
    if (!files.length) return text('请提供 files 或 snippet。', true)
    const argv = [join(SCRIPTS, 'l1_check.py')]
    for (const file of files) argv.push('--file', file)
    const result = run(py, argv)
    const output = [result.stdout, result.stderr].filter(Boolean).join('\n').trim()
    return text(output || 'L1 未输出结果。', Boolean(result.error))
  } finally {
    if (tempDir) rmSync(tempDir, { recursive: true, force: true })
  }
}

function scopeScan (args) {
  const py = python()
  const dir = projectRoot(args)
  const mode = args.mode === 'full' ? 'repo' : args.mode
  const tempDir = mkdtempSync(join(tmpdir(), 'security-scan-mcp-'))
  const scopeFile = join(tempDir, 'scope.json')
  const candidatesFile = join(tempDir, 'candidates.json')
  try {
    const collectArgs = [join(SCRIPTS, 'collect_scope.py'), '--mode', mode, '--repo', dir, '--out', scopeFile]
    if (args.base && mode === 'l3') collectArgs.push('--base', String(args.base))
    if (mode === 'paths') {
      const paths = Array.isArray(args.paths) ? args.paths.map(String).filter(Boolean) : []
      if (!paths.length) return text('mode=paths 需要 paths 数组，至少提供一个文件或目录。', true)
      for (const target of paths) collectArgs.push('--path', target)
    }
    const scope = run(py, collectArgs)
    if (scope.status !== 0) {
      return text((scope.stderr || scope.stdout || 'collect_scope.py 执行失败').trim(), true)
    }
    const prefilterArgs = [
      join(SCRIPTS, 'prefilter.py'),
      '--scope', scopeFile,
      '--out', candidatesFile,
      '--max-candidates', String(args.max_candidates || 500),
    ]
    const prefilter = run(py, prefilterArgs)
    if (prefilter.status !== 0) {
      return text((prefilter.stderr || prefilter.stdout || 'prefilter.py 执行失败').trim(), true)
    }
    const scopeData = readJson(scopeFile)
    const candidates = readJson(candidatesFile)
    return text(JSON.stringify({
      mode: args.mode,
      path: dir,
      scope: {
        files: scopeData.files ? scopeData.files.length : undefined,
        changed_lines: scopeData.changed_lines,
        languages: scopeData.languages,
        notes: scopeData.notes,
      },
      candidates,
      next:
        '这只是候选点。请读取 SKILL.md 与 references/taint-analysis.md，逐条验证 source 是否攻击者可控、调用链是否抵达 sink、路径上的 sanitizer 是否真正有效；不要把预筛命中直接当漏洞。',
    }, null, 2))
  } finally {
    rmSync(tempDir, { recursive: true, force: true })
  }
}

function queryRules (args) {
  const rules = readJson(join(SCRIPTS, 'rules.json')).rules || []
  const language = args.language ? String(args.language).toLowerCase() : ''
  const filtered = rules.filter((rule) => {
    if (args.l1_only && !rule.l1) return false
    if (args.kind && rule.kind !== args.kind) return false
    if (language && !(rule.lang || []).map((x) => String(x).toLowerCase()).includes(language) && !(rule.lang || []).includes('any')) return false
    return true
  })
  return text(JSON.stringify({ count: filtered.length, rules: filtered }, null, 2))
}

function readDoc (args) {
  const name = String(args.name || '')
  const allowed = new Set(['SKILL.md'])
  for (const file of readdirSync(join(SKILL_ROOT, 'references'))) {
    if (file.endsWith('.md')) allowed.add(`references/${file}`)
  }
  const langDir = join(SKILL_ROOT, 'references', 'lang')
  try {
    for (const file of readdirSync(langDir)) {
      if (file.endsWith('.md')) allowed.add(`references/lang/${file}`)
    }
  } catch {}
  if (!allowed.has(name)) return text(`不允许读取: ${name}`, true)
  return text(readFileSync(join(SKILL_ROOT, name), 'utf8'))
}

function handle (message) {
  const { id, method, params } = message
  if (method === 'initialize') {
    return ok(id, {
      protocolVersion: (params && params.protocolVersion) || '2024-11-05',
      capabilities: { tools: {} },
      serverInfo: SERVER,
    })
  }
  if (method === 'notifications/initialized') return
  if (method === 'tools/list') return ok(id, { tools: TOOLS })
  if (method === 'tools/call') {
    const name = params && params.name
    const args = (params && params.arguments) || {}
    try {
      if (name === 'security_scan') return ok(id, scopeScan(args))
      if (name === 'security_scan_l1') return ok(id, l1Check(args))
      if (name === 'security_scan_rules') return ok(id, queryRules(args))
      if (name === 'security_scan_read_doc') return ok(id, readDoc(args))
      return error(id, -32601, `unknown tool: ${name}`)
    } catch (err) {
      return ok(id, text(`工具执行异常：${err.message}`, true))
    }
  }
  if (id !== undefined) error(id, -32601, `method not found: ${method}`)
}

let buffer = ''
process.stdin.setEncoding('utf8')
process.stdin.on('data', (chunk) => {
  buffer += chunk
  let index
  while ((index = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, index).trim()
    buffer = buffer.slice(index + 1)
    if (!line) continue
    try {
      handle(JSON.parse(line))
    } catch {}
  }
})
