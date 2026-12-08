import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createInterface } from 'node:readline';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const expectedTools = [
  'security_scan',
  'security_scan_l1',
  'security_scan_rules',
  'security_scan_read_doc',
];

test('MCP initialize and tools/list expose the four configured security tools', async (t) => {
  const child = spawn(process.execPath, [join(repoRoot, 'mcp', 'security-scan-mcp.mjs')], {
    cwd: repoRoot,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const pending = new Map();
  let nextId = 1;

  const lines = createInterface({ input: child.stdout });
  lines.on('line', (line) => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (message.id === undefined) return;
    const waiter = pending.get(message.id);
    if (!waiter) return;
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(message.error.message || 'MCP error'));
    else waiter.resolve(message.result);
  });

  child.on('error', (error) => {
    for (const waiter of pending.values()) waiter.reject(error);
    pending.clear();
  });
  child.stderr.on('data', () => {});

  function request (method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`timeout: ${method}`));
      }, 10000);
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  t.after(() => {
    child.stdin.end();
    child.kill();
  });

  const init = await request('initialize', {
    protocolVersion: '2024-11-05',
    clientInfo: { name: 'security-scan-tests', version: '1.0.0' },
  });
  assert.equal(init.serverInfo?.name, 'security-scan');
  assert.equal(init.serverInfo?.version, '0.3.0');

  const listed = await request('tools/list');
  const names = listed.tools.map((tool) => tool.name).sort();
  assert.deepEqual(names, expectedTools.slice().sort());
  for (const tool of listed.tools) {
    assert.equal(tool.inputSchema?.type, 'object', `${tool.name} input schema`);
  }

  const doc = await request('tools/call', {
    name: 'security_scan_read_doc',
    arguments: { name: 'SKILL.md' },
  });
  assert.match(doc.content?.[0]?.text || '', /# security-scan/);

  const project = mkdtempSync(join(tmpdir(), 'sec-mcp-paths-'));
  mkdirSync(join(project, 'src'), { recursive: true });
  writeFileSync(join(project, 'src', 'Demo.java'), [
    'class Demo {',
    '    void run(String cmd) {',
    '        Runtime.getRuntime().exec(cmd);',
    '    }',
    '}',
  ].join('\n') + '\n', 'utf8');
  try {
    const scan = await request('tools/call', {
      name: 'security_scan',
      arguments: { mode: 'paths', path: project, paths: ['src'] },
    });
    const payload = JSON.parse(scan.content?.[0]?.text || '{}');
    assert.equal(payload.mode, 'paths');
    assert.equal(payload.scope.files, 1);
    assert.ok(payload.candidates.total_candidates >= 1, 'paths mode should prefilter src/Demo.java');
    assert.ok(payload.candidates.candidates.some((item) => item.rule_id === 'java-sink-runtime-exec'));
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});
