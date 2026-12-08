#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
const { findPython } = require('./find-python.cjs')
const scriptDir = dirname(fileURLToPath(import.meta.url))
const pluginRoot = resolve(scriptDir, '..')
const l1Script = join(pluginRoot, 'skills', 'security-scan', 'scripts', 'l1_check.py')

function allow () {
  process.exit(0)
}

function main () {
  const python = findPython()
  if (!python || !existsSync(l1Script)) return allow()

  const child = spawn(python, [l1Script], {
    stdio: 'inherit',
    env: process.env,
  })
  child.on('error', allow)
  child.on('exit', (code, signal) => {
    if (signal) return allow()
    process.exit(code === 2 ? 2 : 0)
  })
}

try {
  main()
} catch {
  allow()
}
