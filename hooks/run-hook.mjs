#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = dirname(fileURLToPath(import.meta.url))
const pluginRoot = resolve(scriptDir, '..')
const projectDir = process.env.DEVIN_PROJECT_DIR || process.env.CLAUDE_PROJECT_DIR || ''

function resolveTargetHost (root) {
  const host = process.env.AGENT_HOOK_HOST || ''
  let current = resolve(root)
  for (;;) {
    if (existsSync(join(current, '.devin-plugin', 'plugin.json'))) return 'devin'
    current = dirname(current)
    if (current === dirname(current)) break
  }
  if (host) return host
  if (process.env.CLAUDE_PLUGIN_ROOT) return 'claude'
  if (process.env.CODEX_PLUGIN_ROOT) return 'codex'
  return ''
}

function findNode () {
  const execPath = process.execPath
  if (execPath && existsSync(execPath)) return execPath
  for (const candidate of [
    process.env.NVM_BIN && join(process.env.NVM_BIN, 'node'),
    join(process.env.HOME || '', '.volta', 'bin', 'node'),
    '/usr/local/bin/node',
    '/opt/homebrew/bin/node',
    '/usr/bin/node',
    '/usr/bin/nodejs',
  ].filter(Boolean)) {
    if (existsSync(candidate)) return candidate
  }
  return null
}

function findTarget (root, name) {
  if (name) {
    const direct = join(scriptDir, name)
    if (existsSync(direct)) return direct
  }
  const fallback = join(scriptDir, name || '')
  return existsSync(fallback) ? fallback : null
}

function main () {
  let host = ''
  const args = process.argv.slice(2)
  if (args[0] === '--host') {
    host = args[1] || ''
    args.splice(0, 2)
  }
  const targetName = args[0]
  if (!targetName) return 0

  const effectiveHost = host || resolveTargetHost(pluginRoot)
  if (effectiveHost === 'claude' && process.env.DEVIN_PLUGIN_ROOT) return 0
  const target = findTarget(pluginRoot, targetName)
  const node = findNode()
  if (!target || !node) return 0

  const child = spawn(node, [target], {
    cwd: projectDir && existsSync(projectDir) ? projectDir : process.cwd(),
    stdio: 'inherit',
    env: { ...process.env, AGENT_HOOK_HOST: effectiveHost },
  })
  child.on('exit', (code, signal) => {
    if (signal) process.exit(0)
    process.exit(code === 2 ? 2 : 0)
  })
  child.on('error', () => process.exit(0))
  return null
}

try {
  const exitCode = main()
  if (typeof exitCode === 'number') process.exit(exitCode)
} catch {
  process.exit(0)
}
