import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readJson = (...p) => JSON.parse(readFileSync(path.join(repoRoot, ...p), 'utf8'));
const readText = (...p) => readFileSync(path.join(repoRoot, ...p), 'utf8');

const ROOT_KEYS = [
  '$schema',
  'author',
  'description',
  'homepage',
  'license',
  'name',
  'repository',
  'version',
];

function mcpServerPath (value) {
  return value
    .replace(/^\$\{(?:CLAUDE_)?PLUGIN_ROOT\}\//, '')
    .replace(/^\.\//, '');
}

test('root agent-plugins manifest and four host manifests stay aligned', () => {
  const root = readJson('plugin.json');
  const codex = readJson('.codex-plugin', 'plugin.json');
  const claude = readJson('.claude-plugin', 'plugin.json');
  const devin = readJson('.devin-plugin', 'plugin.json');
  const antigravity = readJson('.antigravity-plugin', 'plugin.json');

  assert.equal(root.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
  assert.deepEqual(Object.keys(root).sort(), ROOT_KEYS.slice().sort());
  assert.equal(root.name, 'security-scan');
  assert.equal(root.version, '0.4.0');
  assert.equal(root.description, codex.description);
  assert.deepEqual(root.author, codex.author);
  assert.equal(root.homepage, codex.homepage);
  assert.equal(root.repository, codex.repository);
  assert.equal(root.license, codex.license);

  for (const manifest of [codex, claude, devin, antigravity]) {
    assert.equal(manifest.name, 'security-scan');
    assert.equal(manifest.version, '0.4.0');
    assert.equal(manifest.license, 'MIT');
    assert.equal(manifest.repository, 'https://github.com/wcpe/security-scan-skill');
  }
});

test('tool hooks require explicit opt-in on every host', () => {
  for (const dir of ['.', '.claude-plugin', '.codex-plugin', '.devin-plugin', '.antigravity-plugin']) {
    assert.equal(readJson(dir, 'plugin.json').hooks, undefined, dir);
  }
  for (const file of ['hooks.json', 'hooks/hooks.json', 'hooks/codex.json']) {
    assert.ok(!existsSync(path.join(repoRoot, file)), `unexpected default hook file: ${file}`);
  }
});

test('Claude / Codex / Devin declare the shared skills tree and valid host paths', () => {
  const codex = readJson('.codex-plugin', 'plugin.json');
  const claude = readJson('.claude-plugin', 'plugin.json');
  const devin = readJson('.devin-plugin', 'plugin.json');

  for (const manifest of [codex, claude, devin]) {
    assert.equal(manifest.skills, './skills/');
  }

  assert.equal(codex.skills, './skills/');
  assert.equal(codex.mcpServers, './.codex-mcp.json');
  assert.equal(claude.mcpServers, './.mcp.json');

  const devinServer = devin.mcpServers['security-scan'];
  assert.equal(devinServer.command, 'node');
  assert.equal(devinServer.cwd, '.');
  assert.equal(mcpServerPath(devinServer.args[0]), 'mcp/security-scan-mcp.mjs');

  for (const relative of [
    'skills/security-scan/SKILL.md',
    'hooks/optional/claude.json',
    'hooks/optional/codex.json',
    'hooks/optional/devin.json',
    '.mcp.json',
    '.codex-mcp.json',
    'mcp_config.json',
  ]) {
    assert.ok(existsSync(path.join(repoRoot, relative)), `missing ${relative}`);
  }
});

test('all MCP declarations resolve to the same stdio server', () => {
  const configs = [
    ['Claude', readJson('.mcp.json')],
    ['Codex', readJson('.codex-mcp.json')],
    ['generic', readJson('mcp_config.json')],
    ['Devin', readJson('.devin-plugin', 'plugin.json')],
  ];

  for (const [label, config] of configs) {
    const server = config.mcpServers['security-scan'];
    assert.ok(server, `${label} missing security-scan server`);
    assert.equal(server.command, 'node', `${label} command`);
    assert.equal(mcpServerPath(server.args[0]), 'mcp/security-scan-mcp.mjs', `${label} script`);
  }
  assert.ok(existsSync(path.join(repoRoot, 'mcp', 'security-scan-mcp.mjs')));
});

test('skill, command, hook, MCP, and license paths exist', () => {
  assert.ok(existsSync(path.join(repoRoot, 'plugin.json')));
  assert.ok(existsSync(path.join(repoRoot, 'skills', 'security-scan', 'SKILL.md')));
  for (const command of [
    'security-scan.md',
    'security-scan-l1.md',
    'security-scan-l3.md',
    'security-scan-full.md',
  ]) {
    assert.ok(existsSync(path.join(repoRoot, 'commands', command)));
  }
  assert.ok(existsSync(path.join(repoRoot, 'LICENSE')));
  for (const file of [
    'hooks/optional/claude.json',
    'hooks/optional/codex.json',
    'hooks/optional/devin.json',
    'hooks/run-hook.mjs',
    'hooks/l1-hook.mjs',
    'hooks/guard-security-scan.js',
    '.mcp.json',
    '.codex-mcp.json',
    'mcp_config.json',
    'mcp/security-scan-mcp.mjs',
  ]) {
    assert.ok(existsSync(path.join(repoRoot, file)), `missing ${file}`);
  }
});

test('commands resolve engine scripts from the plugin root', () => {
  const l1 = readText('commands', 'security-scan-l1.md');
  assert.match(l1, /\$\{CLAUDE_PLUGIN_ROOT\}\/skills\/security-scan\/scripts\/l1_check\.py/);
  assert.doesNotMatch(l1, /python skills\/security-scan\/scripts/);
  for (const file of [
    'security-scan.md',
    'security-scan-l1.md',
    'security-scan-l3.md',
    'security-scan-full.md',
  ]) {
    assert.doesNotMatch(
      readText('commands', file),
      /python\s+(?:\.\/)?skills\//,
      `${file} must not depend on the caller's working directory`,
    );
  }
});
