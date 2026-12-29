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

test('root agent-plugins manifest and four host manifests stay aligned', () => {
  const root = readJson('plugin.json');
  const codex = readJson('.codex-plugin', 'plugin.json');
  const claude = readJson('.claude-plugin', 'plugin.json');
  const devin = readJson('.devin-plugin', 'plugin.json');
  const antigravity = readJson('.antigravity-plugin', 'plugin.json');

  assert.equal(root.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
  assert.deepEqual(Object.keys(root).sort(), ROOT_KEYS.slice().sort());
  assert.equal(root.name, 'security-scan');
  assert.equal(root.version, '0.5.0');
  assert.equal(root.description, codex.description);
  assert.deepEqual(root.author, codex.author);
  assert.equal(root.homepage, codex.homepage);
  assert.equal(root.repository, codex.repository);
  assert.equal(root.license, codex.license);

  for (const manifest of [codex, claude, devin, antigravity]) {
    assert.equal(manifest.name, 'security-scan');
    assert.equal(manifest.version, '0.5.0');
    assert.equal(manifest.license, 'MIT');
    assert.equal(manifest.repository, 'https://github.com/wcpe/security-scan-skill');
  }
});

test('no host registers a background server or an automatic tool hook', () => {
  for (const dir of ['.', '.claude-plugin', '.codex-plugin', '.devin-plugin', '.antigravity-plugin']) {
    const manifest = readJson(dir, 'plugin.json');
    assert.equal(manifest.hooks, undefined, dir);
    assert.equal(manifest.mcpServers, undefined, dir);
    if (['.claude-plugin', '.codex-plugin', '.devin-plugin'].includes(dir)) {
      assert.equal(manifest.skills, './skills/');
    }
  }
  for (const file of [
    'hooks.json', 'hooks/hooks.json', 'hooks/codex.json', 'hooks/optional/claude.json',
    'hooks/optional/devin.json', 'hooks/optional/codex.json', 'hooks/run-hook.mjs',
    'hooks/guard-security-scan.js', 'hooks/l1-hook.mjs', '.mcp.json',
    '.codex-mcp.json', 'mcp_config.json', 'mcp/security-scan-mcp.mjs',
  ]) {
    assert.ok(!existsSync(path.join(repoRoot, file)), 'unexpected runtime file: ' + file);
  }
});

test('all skill, command, Python CLI and license paths exist', () => {
  for (const file of [
    'skills/security-scan/SKILL.md',
    'commands/security-scan.md', 'commands/security-scan-l1.md',
    'commands/security-scan-l3.md', 'commands/security-scan-full.md',
    'skills/security-scan/scripts/security_scan.py',
    'skills/security-scan/scripts/l1_check.py',
    'skills/security-scan/scripts/collect_scope.py',
    'skills/security-scan/scripts/prefilter.py',
    'skills/security-scan/scripts/render_report.py',
    'skills/security-scan/scripts/install_l1_hook.py',
    'skills/security-scan/scripts/rules.json', 'LICENSE',
  ]) {
    assert.ok(existsSync(path.join(repoRoot, file)), 'missing ' + file);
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
