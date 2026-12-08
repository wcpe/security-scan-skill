#!/usr/bin/env node
'use strict'
const { spawnSync } = require('child_process')
const { mkdtempSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const path = require('path')
const { findPython } = require('./find-python.cjs')

const CODE_EXT = new Set([
  '.py', '.pyw', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.vue', '.svelte', '.java', '.kt', '.kts', '.go', '.php', '.phtml', '.rb',
  '.rake', '.erb', '.rs', '.cs', '.cshtml', '.razor', '.xml', '.sql', '.sh',
  '.bash', '.ps1', '.yml', '.yaml', '.json', '.toml', '.properties', '.ini',
  '.env', '.html', '.htm', '.jsp',
])
const MAX_FILES = 200
const MAX_SPARSE_LINES = 200000
const ARG = '("[^"]+"|\'[^\']+\'|[^\\s;&|]+)'

function allow () {
  process.exit(0)
}

function block (reason) {
  const antigravity = process.env.AGENT_HOOK_HOST === 'antigravity'
  const payload = antigravity
    ? { decision: 'deny', reason }
    : {
        decision: 'block',
        reason,
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      }
  process.stdout.write(JSON.stringify(payload) + '\n', () => process.exit(antigravity ? 0 : 2))
}

function runGit (repo, args) {
  const r = spawnSync('git', ['-c', 'core.quotepath=false', '-C', repo, ...args], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  })
  if (r.error || r.status !== 0) return null
  return r.stdout
}

function unquote (value) {
  return value.replace(/^["']|["']$/g, '')
}

function resolveRepo (input, toolInput, command, gitDirArg) {
  let base = String(
    toolInput.Cwd || toolInput.workdir || input.cwd ||
    (Array.isArray(input.workspacePaths) && input.workspacePaths[0]) ||
    process.cwd()
  )
  const cd = command.match(new RegExp('^\\s*cd\\s+' + ARG + '\\s*&&'))
  if (cd) base = path.resolve(base, unquote(cd[1]))
  return gitDirArg ? path.resolve(base, unquote(gitDirArg)) : path.resolve(base)
}

function isScannable (relPath) {
  const ext = path.extname(relPath).toLowerCase()
  const name = path.basename(relPath)
  return CODE_EXT.has(ext) || name === 'Dockerfile' || name === 'Makefile'
}

function parseStagedDiff (diffText) {
  const entries = []
  let current = null
  let newLine = 0
  for (const line of String(diffText || '').split(/\r?\n/)) {
    if (line.startsWith('diff --git ')) {
      if (current && current.added.length) entries.push(current)
      current = { path: '', added: [] }
      newLine = 0
      continue
    }
    if (!current) continue
    if (line.startsWith('+++ b/')) {
      current.path = line.slice(6).trim()
      continue
    }
    if (line.startsWith('+++ ')) {
      const target = line.slice(4).replace(/\t$/, '')
      if (target !== '/dev/null') current.path = target.replace(/^b\//, '').trim()
      continue
    }
    if (line.startsWith('@@')) {
      const match = line.match(/@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/)
      newLine = match ? Number(match[1]) : 0
      continue
    }
    if (!current.path || newLine <= 0) continue
    if (line.startsWith('+') && !line.startsWith('+++')) {
      current.added.push({ line: newLine, text: line.slice(1) })
      newLine += 1
      continue
    }
    if (line.startsWith('-') && !line.startsWith('---')) continue
    if (line.startsWith(' ')) newLine += 1
  }
  if (current && current.added.length) entries.push(current)
  return entries
}

function stagedAddedEntries (repo) {
  const diff = runGit(repo, ['diff', '--cached', '--unified=0', '--no-color', '--no-ext-diff'])
  if (diff === null) return []
  return parseStagedDiff(diff).filter((entry) => entry.path && isScannable(entry.path))
}

function sparseContent (entry) {
  if (!entry.added.length) return ''
  const maxLine = Math.max(...entry.added.map((item) => item.line))
  // 防止在超大的生成文件/压缩文件里因一条靠后的新增行分配巨大数组。
  // 超过上限时回退为只扫新增行本身，宁少保真行号也不把 Hook 卡死。
  if (maxLine > MAX_SPARSE_LINES) return entry.added.map((item) => item.text).join('\n')
  const lines = Array.from({ length: maxLine }, () => '')
  for (const item of entry.added) {
    if (item.line > 0 && item.line <= maxLine) lines[item.line - 1] = item.text
  }
  return lines.join('\n')
}

function runL1 (python, l1Script, tempDir, relPath, content, index) {
  const tempFile = path.join(tempDir, `${index}-${path.basename(relPath)}`)
  writeFileSync(tempFile, content, 'utf8')
  const payload = JSON.stringify({
    hook_event_name: 'PreToolUse',
    tool_name: 'Write',
    tool_input: { file_path: tempFile, content },
    cwd: path.dirname(tempFile),
  })
  const r = spawnSync(python, [l1Script], {
    input: payload,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  })
  if (r.error && r.error.code === 'ENOBUFS') return `${relPath}: L1 输出超过 32MB，无法确认安全性`
  if (r.status === 2) return (r.stderr || '').trim() || `${relPath}: 命中 L1 高危模式`
  return ''
}

function readInput () {
  return new Promise((resolve, reject) => {
    let raw = ''
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', (chunk) => { raw += chunk })
    process.stdin.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')) } catch (error) { reject(error) }
    })
    process.stdin.on('error', reject)
  })
}

async function main () {
  const input = await readInput()
  const toolInput = input.tool_input || input.toolCall && input.toolCall.args || {}
  const command = String(toolInput.CommandLine || toolInput.command || '')
  const commitRe = new RegExp('\\bgit\\s+(?:-C\\s+' + ARG + '\\s+)?commit\\b', 'g')
  const commits = Array.from(command.matchAll(commitRe))

  if (!commits.length) {
    if (/\bgit\s+(?:-C\s+\S+\s+)?push\b/.test(command)) {
      console.error('[security-scan] 检测到 git push：推送前建议先运行 security-scan L3（跨文件污点追踪），并把报告留在 .tmp/。')
    }
    return allow()
  }
  if (/--no-verify\b/.test(command)) return allow()

  const python = findPython()
  if (!python) {
    console.error('[security-scan] 提交门跳过：未找到可用的 python。装好 Python 后自动生效。')
    return allow()
  }

  const l1Script = path.join(__dirname, '..', 'skills', 'security-scan', 'scripts', 'l1_check.py')
  const repos = Array.from(new Set(commits.map((m) => resolveRepo(input, toolInput, command, m[1]))))
  const tempDir = mkdtempSync(path.join(tmpdir(), 'security-scan-hook-'))
  const hits = []
  try {
    let index = 0
    for (const repo of repos) {
      const entries = stagedAddedEntries(repo)
      if (entries.length > MAX_FILES) {
        console.error(`[security-scan] 暂存变更文件超过 ${MAX_FILES} 个，仅扫描前 ${MAX_FILES} 个。`)
      }
      for (const entry of entries.slice(0, MAX_FILES)) {
        const content = sparseContent(entry)
        if (content === null || !content.trim()) continue
        const hit = runL1(python, l1Script, tempDir, entry.path, content, index++)
        if (hit) hits.push(`仓库 ${repo}\n${hit}`)
      }
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true })
  }

  if (!hits.length) return allow()
  const reason = '[security-scan] ⛔ 暂存区代码命中 L1 高危模式，已拦下本次提交：\n\n' +
    hits.join('\n\n') +
    '\n\n请先修复或确认命中不是真实漏洞；确认后如需绕过，可显式使用 `git commit --no-verify`。' +
    '需要语义与数据流判定时，改用 L2/L3。'
  block(reason)
}

main().catch((error) => {
  console.error(`[security-scan] ${error && error.message ? error.message : String(error)}`)
  process.exit(0)
})
