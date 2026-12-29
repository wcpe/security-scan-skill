import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const cli = path.join(repoRoot, 'skills', 'security-scan', 'scripts', 'security_scan.py');
const l1Script = path.join(repoRoot, 'skills', 'security-scan', 'scripts', 'l1_check.py');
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

function runPython(script, args = [], payload = null) {
  return spawnSync(python, [script, ...args], {
    input: payload === null ? undefined : JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30000,
  });
}

function staged(dir) {
  return runPython(cli, ['staged', '--repo', dir]);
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
  // 工作区恢复安全内容后仍须只读 Git 索引。
  writeFileSync(path.join(fresh, 'Demo.java'), 'class Demo {}', 'utf8');
  const blocked = staged(fresh);
  assert.match(blocked.stderr, /Demo\.java:3 /);
  assert.equal(blocked.status, 2, `new risky line should block; stderr=${blocked.stderr}`);
  assert.match(blocked.stderr + blocked.stdout, /command-injection|Runtime\.getRuntime/);

  const existing = gitRepo(riskyLines());
  dirs.push(existing);
  stageFile(existing, riskyLines(['        System.out.println("ok");']));
  writeFileSync(path.join(existing, 'Demo.java'), riskyLines().join('\n'), 'utf8');
  const allowedExisting = staged(existing);
  assert.equal(allowedExisting.status, 0, `existing risky line should not block; stderr=${allowedExisting.stderr}`);

  const deleted = gitRepo(riskyLines());
  dirs.push(deleted);
  stageFile(deleted, ['class Demo {', '    void run(String cmd) {', '    }', '}']);
  const allowedDelete = staged(deleted);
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

test('暂存检查保留文件名、行号和项目豁免配置', (t) => {
  const repo = gitRepo(['class Demo {}']);
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  const target = '空 格.java';
  writeFileSync(path.join(repo, target), riskyLines().join('\n'), 'utf8');
  git(repo, 'add', target);
  const first = staged(repo);
  assert.equal(first.status, 2, first.stderr);
  assert.match(first.stderr, /空 格\.java:3 /);
  writeFileSync(path.join(repo, '.security-scan.json'), JSON.stringify({
    allow: [{ rule: 'java-sink-runtime-exec', path: target, reason: '测试豁免' }],
  }));
  const exempt = staged(repo);
  assert.equal(exempt.status, 0, exempt.stderr);
  assert.match(exempt.stderr, /已豁免/);
});

test('按需范围扫描支持 paths/full/l2/l3，保留候选和截断标志', (t) => {
  const repo = gitRepo(['class Demo {}']);
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  stageFile(repo, riskyLines());
  for (const mode of ['paths', 'full', 'l2', 'l3']) {
    const opts = ['scan', '--repo', repo, '--mode', mode, '--max-candidates', '1'];
    if (mode === 'paths') opts.push('--path', 'Demo.java');
    if (mode === 'l3') {
      git(repo, 'commit', '-qm', 'fixture');
      opts.push('--base', 'HEAD~1');
    }
    const scan = runPython(cli, opts);
    assert.equal(scan.status, 0, scan.stderr);
    const payload = JSON.parse(scan.stdout);
    assert.equal(payload.mode, mode);
    assert.equal(payload.scope.files, 1);
    assert.equal(payload.candidates.total_candidates, 1);
    assert.equal(payload.candidates.candidates[0].rule_id, 'java-sink-runtime-exec');
    assert.ok(payload.candidates.truncated);
  }
  assert.equal(runPython(cli, ['scan', '--repo', repo, '--mode', 'paths']).status, 1);
});

test('L1 文件与 UTF-8 片段、内置规则查询和受限文档读取', (t) => {
  const dir = tempDir('sec-cli-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'Example.java');
  writeFileSync(file, riskyLines().join('\n'), 'utf8');
  const result = spawnSync(python, [cli, 'l1', '--stdin', '--filename', '测试.java', '--file', file], {
    input: riskyLines().join('\n'), encoding: 'utf8', timeout: 30000,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /测试\.java:3 /);
  assert.match(result.stdout, /Example\.java:3 /);
  const rules = JSON.parse(runPython(cli, ['rules', '--l1-only', '--language', 'Java', '--kind', 'sink']).stdout);
  assert.ok(rules.rules.some(r => r.id === 'java-sink-runtime-exec'));
  assert.ok(rules.rules.every(r => r.kind === 'sink' && r.l1));
  assert.equal(rules.count, rules.rules.length);
  assert.match(runPython(cli, ['doc', 'SKILL.md']).stdout, /# security-scan/);
  assert.ok(runPython(cli, ['doc', 'references/lang/java-kotlin.md']).stdout.length > 100);
  assert.equal(runPython(cli, ['doc', '../SKILL.md']).status, 1);
  assert.equal(runPython(cli, ['doc', 'scripts/rules.json']).status, 1);
});
