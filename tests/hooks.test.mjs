import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readJson = (...p) => JSON.parse(readFileSync(path.join(repoRoot, ...p), 'utf8'));
const readText = (...p) => readFileSync(path.join(repoRoot, ...p), 'utf8');

const WRITE_MATCHER = '^(apply_patch|Edit|Write|MultiEdit|edit|write|str_replace_editor|replace)$';
const WRITE_TOOLS = [
  'apply_patch',
  'Edit',
  'Write',
  'MultiEdit',
  'edit',
  'write',
  'str_replace_editor',
  'replace',
];

const HOSTS = [
  ['Claude', ['hooks', 'optional', 'claude.json'], 'Bash', 'claude'],
  ['Codex', ['hooks', 'optional', 'codex.json'], '^Bash$', 'codex'],
  ['Devin', ['hooks', 'optional', 'devin.json'], '^exec$', 'devin'],
];

function eventsOf (config) {
  return config.hooks || config;
}

test('optional templates preserve the commit gate and the same write-tool L1 matcher', () => {
  for (const [label, file, preMatcher, host] of HOSTS) {
    const events = eventsOf(readJson(...file));
    const pre = events.PreToolUse.find((group) => group.matcher === preMatcher);
    assert.ok(pre, `${label}: missing commit gate matcher ${preMatcher}`);
    assert.match(pre.hooks[0].command, /run-hook\.mjs/, `${label}: commit gate launcher`);
    assert.match(pre.hooks[0].command, /guard-security-scan\.js/, `${label}: commit gate target`);

    const post = events.PostToolUse.find((group) => group.matcher === WRITE_MATCHER);
    assert.ok(post, `${label}: missing unified write matcher`);
    assert.equal(post.matcher, WRITE_MATCHER);
    assert.match(post.hooks[0].command, /run-hook\.mjs/, `${label}: L1 launcher`);
    assert.match(post.hooks[0].command, new RegExp(`--host ${host}\\b`), `${label}: host argument`);
    assert.match(post.hooks[0].command, /l1-hook\.mjs/, `${label}: L1 target`);
  }
});

test('write matcher covers every required tool name and nothing else', () => {
  const alternatives = WRITE_MATCHER.slice(2, -2).split('|').sort();
  assert.deepEqual(alternatives, WRITE_TOOLS.slice().sort());

  const installer = readText('skills', 'security-scan', 'scripts', 'install_l1_hook.py');
  for (const tool of WRITE_TOOLS) {
    assert.ok(installer.includes(tool), `install_l1_hook.py missing ${tool}`);
  }
});

test('hook entrypoints fail open on malformed input or missing targets', () => {
  const runHook = path.join(repoRoot, 'hooks', 'run-hook.mjs');
  const guard = path.join(repoRoot, 'hooks', 'guard-security-scan.js');
  const l1Hook = path.join(repoRoot, 'hooks', 'l1-hook.mjs');

  const cases = [
    ['missing target', [runHook, '--host', 'claude', 'missing-hook.js'], '{}'],
    ['malformed direct L1 input', [l1Hook], 'not-json'],
    ['malformed guard input', [guard], 'not-json'],
    ['malformed launcher input', [runHook, '--host', 'claude', 'l1-hook.mjs'], 'not-json'],
  ];

  for (const [label, args, input] of cases) {
    const result = spawnSync(process.execPath, args, {
      cwd: repoRoot,
      input,
      encoding: 'utf8',
      timeout: 30000,
    });
    assert.equal(
      result.status,
      0,
      `${label} should fail open; status=${result.status}; stderr=${result.stderr}`,
    );
  }
});
