// Local pre-push gate: replicates every .github/workflows/ci.yml step in
// workflow order, PLUS a `dart format --set-exit-if-changed` gate the CI
// lacks (pub.dev's scorecard checks formatting even though ci.yml doesn't).
//
//   node scripts/local-ci.mjs [--fast]
//
// --fast skips the two full randomized test suites (dart test / npm test)
// for quick iterations; the FULL run is mandatory before any push.

import { execSync, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const FAST = process.argv.includes('--fast');
const DART_PKG = join(ROOT, 'packages', 'hpke');
const TS_PKG = join(ROOT, 'packages', 'hpke-js');

const gates = [];
let failures = 0;

const run = (name, cwd, cmd, { stdio = 'pipe' } = {}) => {
  gates.push(name);
  console.log(`==> ${name}`);
  const res = spawnSync(cmd[0], cmd.slice(1), { cwd, encoding: 'utf8', stdio });
  if (res.status !== 0) {
    failures++;
    console.error(`FAIL  ${name}`);
    if (res.stdout) process.stdout.write(res.stdout + '\n');
    if (res.stderr) process.stderr.write(res.stderr + '\n');
  } else {
    console.log(`PASS  ${name}`);
  }
};

// dart-test job (ci.yml), plus the format gate.
run('dart pub get', DART_PKG, ['dart', 'pub', 'get']);
run('dart analyze --fatal-infos', DART_PKG, ['dart', 'analyze', '--fatal-infos']);
run('dart format --set-exit-if-changed (lib+test+bin+tool)', DART_PKG, ['dart', 'format', '--set-exit-if-changed', 'lib', 'test', 'bin', 'tool']);
if (!FAST) {
  run('dart test (full, randomized)', DART_PKG, ['dart', 'test', '--test-randomize-ordering-seed=random']);
}

// node-test job (ci.yml).
run('npm install', ROOT, ['npm', 'install']);
{
  // grep exits 1 on NO match — which is the PASS condition here (CI has the
  // same inverted gate), so run it bare and invert.
  gates.push('no node: imports in TS src (isomorphic guard)');
  console.log('==> no node: imports in TS src (isomorphic guard)');
  const res = spawnSync('grep', ['-rEn', "(from|require\\() ['\"]node:", 'src'], { cwd: TS_PKG, encoding: 'utf8', stdio: 'pipe' });
  if (res.status === 0) {
    failures++;
    console.error('FAIL  no node: imports in TS src (isomorphic guard)');
    if (res.stdout) process.stdout.write(res.stdout + '\n');
  } else if (res.status > 1) {
    failures++;
    console.error(`FAIL  isomorphic guard: grep exited ${res.status}`);
    if (res.stderr) process.stderr.write(res.stderr + '\n');
  } else {
    console.log('PASS  no node: imports in TS src (isomorphic guard)');
  }
}
run('tsc --noEmit (TS twin)', TS_PKG, ['npx', 'tsc', '--noEmit']);
run('build TS twin (tsup)', TS_PKG, ['npm', 'run', 'build']);
if (!FAST) {
  run('npm test (full, shuffled)', TS_PKG, ['npm', 'test']);
}

// cross-check job (ci.yml).
run('cross-check (dart==js)', ROOT, ['node', 'scripts/cross-check.mjs']);
run('gen-golden --check', ROOT, ['node', 'scripts/gen-golden.mjs', '--check']);
run('suite parity', ROOT, ['node', 'scripts/check-suite-parity.mjs']);
run('fuzz', ROOT, ['node', 'scripts/fuzz.mjs']);

const passed = gates.length - failures;
console.log(`\nlocal-ci: ${passed}/${gates.length} gates passed${failures > 0 ? ` — ${failures} FAILED` : ' — all green'}`);
process.exit(failures > 0 ? 1 : 0);
