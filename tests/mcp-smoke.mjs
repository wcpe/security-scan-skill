#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { dirname, join } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const pluginRoot = dirname(dirname(fileURLToPath(import.meta.url)))
const child = spawn(process.execPath, [join(pluginRoot, 'mcp', 'security-scan-mcp.mjs')], {
  stdio: ['pipe', 'pipe', 'pipe'],
})
const pending = new Map()
let nextId = 1

createInterface({ input: child.stdout }).on('line', (line) => {
  let message
  try {
    message = JSON.parse(line)
  } catch {
    throw new Error(`invalid MCP output: ${line}`)
  }
  if (message.id === undefined) return
  const waiter = pending.get(message.id)
  if (!waiter) return
  pending.delete(message.id)
  if (message.error) waiter.reject(new Error(message.error.message || 'MCP error'))
  else waiter.resolve(message.result)
})

child.stderr.on('data', (chunk) => {
  const text = String(chunk).trim()
  if (text) console.error(`[security-scan-mcp] ${text}`)
})

function request (method, params = {}) {
  const id = nextId++
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id)
      reject(new Error(`timeout: ${method}`))
    }, 15000)
    pending.set(id, {
      resolve: (value) => {
        clearTimeout(timer)
        resolve(value)
      },
      reject: (error) => {
        clearTimeout(timer)
        reject(error)
      },
    })
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`)
  })
}

async function callText (name, args = {}) {
  const result = await request('tools/call', { name, arguments: args })
  if (result?.isError) throw new Error(`${name}: ${result.content?.[0]?.text || 'error'}`)
  return result.content[0].text
}

function assert (condition, message) {
  if (!condition) throw new Error(message)
}

async function main () {
  const init = await request('initialize', { protocolVersion: '2024-11-05' })
  assert(init.serverInfo?.name === 'security-scan', 'server name')

  const tools = await request('tools/list')
  const names = new Set(tools.tools.map((tool) => tool.name))
  for (const name of ['security_scan', 'security_scan_l1', 'security_scan_rules', 'security_scan_read_doc']) {
    assert(names.has(name), `missing tool: ${name}`)
  }

  const rules = JSON.parse(await callText('security_scan_rules', { language: 'java', l1_only: true }))
  assert(rules.count > 0, 'java L1 rules')
  assert(rules.rules.some((rule) => rule.id === 'java-sink-runtime-exec'), 'runtime exec rule')

  const l1 = await callText('security_scan_l1', {
    filename: 'Example.java',
    snippet: 'Runtime.getRuntime().exec(cmd);\n',
  })
  assert(/命中|runtime|exec|command/i.test(l1), 'L1 snippet should report a hit')

  const doc = await callText('security_scan_read_doc', { name: 'references/taint-analysis.md' })
  assert(doc.length > 100, 'taint analysis document')

  const scope = await callText('security_scan', { path: pluginRoot, mode: 'full', max_candidates: 20 })
  assert(/scope|candidates|next|候选/i.test(scope), 'scope/prefilter result')

  console.log('security-scan MCP smoke test passed')
}

main()
  .catch((error) => {
    console.error(error.stack || error.message)
    process.exitCode = 1
  })
  .finally(() => {
    child.stdin.end()
    child.kill()
  })
