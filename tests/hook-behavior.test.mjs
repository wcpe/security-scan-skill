import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { findPython } = require('../hooks/find-python.cjs');
const python = findPython() || 'python';
const l1Script = path.join(repoRoot, 'skills', 'security-scan', 'scripts', 'l1_check.py');
const commitGuard = path.join(repoRoot, 'hooks', 'guard-security-scan.js');
const renderReport = path.join(repoRoot, 'skills', 'security-scan', 'scripts', 'render_report.py');

function tempDir(prefix) {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function git(dir, ...args) {
  execFileSync('git', args, { cwd: dir, stdio: 'ignore' });
}

function gitRepo(lines) {
  const dir = tempDir('sec-hook-test-');
  git(dir, 'init', '-q');
  git(dir, 'config', 'user.email', 'test@example.com');
  git(dir, 'config', 'user.name', 'test');
  git(dir, 'checkout', '-q', '-b', 'main');
  writeFileSync(path.join(dir, 'Demo.java'), lines.join('\n') + '\n', 'utf8');
  git(dir, 'add', 'Demo.java');
  git(dir, 'commit', '-qm', 'init');
  return dir;
}

function stageFile(dir, lines) {
  writeFileSync(path.join(dir, 'Demo.java'), lines.join('\n') + '\n', 'utf8');
  git(dir, 'add', 'Demo.java');
}

function runNode(script, payload) {
  return spawnSync(process.execPath, [script], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30000,
  });
}

function runPython(script, args = [], payload = null) {
  return spawnSync(python, [script, ...args], {
    input: payload === null ? undefined : JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30000,
  });
}

function commitPayload(dir) {
  return {
    tool_input: { command: 'git commit -m x', workdir: dir },
    cwd: dir,
  };
}

function riskyLines(extra = []) {
  return ['class Demo {', '    void run(String cmd) {', '        Runtime.getRuntime().exec(cmd);', ...extra, '    }', '}'];
}

test('提交门只扫暂存新增行：新增高危阻断，既有与删除不阻断', (t) => {
  const dirs = [];
  t.after(() => dirs.forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  const fresh = gitRepo(['class Demo {', '}']);
  dirs.push(fresh);
  stageFile(fresh, riskyLines());
  const blocked = runNode(commitGuard, commitPayload(fresh));
  assert.equal(blocked.status, 2, `new risky line should block; stderr=${blocked.stderr}`);
  assert.match(blocked.stderr + blocked.stdout, /command-injection|Runtime\.getRuntime/);

  const existing = gitRepo(riskyLines());
  dirs.push(existing);
  stageFile(existing, riskyLines(['        System.out.println("ok");']));
  const allowedExisting = runNode(commitGuard, commitPayload(existing));
  assert.equal(allowedExisting.status, 0, `existing risky line should not block; stderr=${allowedExisting.stderr}`);

  const deleted = gitRepo(riskyLines());
  dirs.push(deleted);
  stageFile(deleted, ['class Demo {', '    void run(String cmd) {', '    }', '}']);
  const allowedDelete = runNode(commitGuard, commitPayload(deleted));
  assert.equal(allowedDelete.status, 0, `deleted risky line should not block; stderr=${allowedDelete.stderr}`);
});

test('L1 能解析 apply_patch 单文件、多文件，且删除行不误报', (t) => {
  const dir = tempDir('sec-l1-patch-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(path.join(dir, 'src', 'A.java'), riskyLines().join('\n') + '\n', 'utf8');
  writeFileSync(path.join(dir, 'src', 'B.java'), ['class B {', '    void go(String cmd) {', '        Runtime.getRuntime().exec(cmd);', '    }', '}'].join('\n') + '\n', 'utf8');

  const patch = [
    '*** Begin Patch',
    '*** Update File: src/A.java',
    '@@',
    '+        Runtime.getRuntime().exec(cmd);',
    '*** Update File: src/B.java',
    '@@',
    '+        Runtime.getRuntime().exec(cmd);',
    '*** End Patch',
  ].join('\n');
  const blocked = runPython(l1Script, [], {
    tool_name: 'apply_patch',
    tool_input: { patch },
    cwd: dir,
  });
  assert.equal(blocked.status, 2, blocked.stderr);
  assert.match(blocked.stderr, /src[/\\]A\.java/);
  assert.match(blocked.stderr, /src[/\\]B\.java/);

  const deletePatch = [
    '*** Begin Patch',
    '*** Update File: src/A.java',
    '@@',
    '-        Runtime.getRuntime().exec(cmd);',
    '+        System.out.println("ok");',
    '*** End Patch',
  ].join('\n');
  const allowed = runPython(l1Script, [], {
    tool_name: 'apply_patch',
    tool_input: { patch: deletePatch },
    cwd: dir,
  });
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.equal(allowed.stderr.trim(), '');
});

test('项目 .security-scan.json 的定向 allow 与 ignore_paths 对 L1 生效', (t) => {
  const dir = tempDir('sec-l1-config-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(path.join(dir, 'src', 'Demo.java'), riskyLines().join('\n') + '\n', 'utf8');
  writeFileSync(path.join(dir, '.security-scan.json'), JSON.stringify({
    allow: [{ rule: 'java-sink-runtime-exec', path: 'src/**', reason: '测试定向豁免' }],
  }), 'utf8');
  const patch = [
    '*** Begin Patch',
    '*** Update File: src/Demo.java',
    '@@',
    '+        Runtime.getRuntime().exec(cmd);',
    '*** End Patch',
  ].join('\n');
  const allowed = runPython(l1Script, [], {
    tool_name: 'apply_patch',
    tool_input: { patch },
    cwd: dir,
  });
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.match(allowed.stderr, /定向豁免/);

  writeFileSync(path.join(dir, '.security-scan.json'), JSON.stringify({
    ignore_paths: ['src/**'],
  }), 'utf8');
  const ignored = runPython(l1Script, [], {
    tool_name: 'apply_patch',
    tool_input: { patch },
    cwd: dir,
  });
  assert.equal(ignored.status, 0, ignored.stderr);
  assert.match(ignored.stderr, /定向豁免/);
});

test('render_report 生成可解析 SARIF 并保留文件行号', (t) => {
  const dir = tempDir('sec-report-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const findings = {
    target: 'smoke', mode: 'L1', repo: dir,
    scanned: { files: 1, lines: 10, candidates: 1 },
    scan_started_at: 'x', scan_finished_at: 'x', verdict: 'block', summary: 'smoke',
    findings: [{
      id: 'SEC-001', severity: 'high', confidence: 'confirmed', title: '命令注入',
      category: 'command-injection', cwe: 'CWE-78', owasp: 'A03',
      location: { file: 'src/a.py', line: 12 }, summary: 'summary',
      flow: [], trigger_condition: 'x', sanitizer_analysis: 'x', impact: 'x',
      remediation: 'x', fix_status: 'open',
    }],
    not_reported: [{ file: 'src/b.py', line: 1, rule_id: 'x', reason: 'not exploitable' }],
  };
  const findingsPath = path.join(dir, 'findings.json');
  writeFileSync(findingsPath, JSON.stringify(findings), 'utf8');
  const result = runPython(renderReport, ['--findings', findingsPath, '--out-dir', dir]);
  assert.equal(result.status, 0, result.stderr);
  const sarif = JSON.parse(readFileSync(path.join(dir, 'report.sarif'), 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 1);
  const location = sarif.runs[0].results[0].locations[0].physicalLocation;
  assert.equal(location.artifactLocation.uri, 'src/a.py');
  assert.equal(location.region.startLine, 12);
});
