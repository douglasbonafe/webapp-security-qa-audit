// Self-test for the test suite itself (a mutation-style check).
//
//   1. fixed build, all defects off      -> every test must pass.
//   2. vulnerable build, all defects on  -> every functional/baseline test
//      passes, every security test fails at its final assertion (after
//      recording evidence), and every planted defect is caught.
//   3. one run per defect (skipped with --quick) -> only the tests tagged
//      with that defect fail; everything else passes. This proves each test
//      catches its own defect and does not depend on another one.
//
// Writes results/fixed.json and results/vulnerable.json for the report.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { loadResults, defectOf, kindOf } from '../audit/results.js';
import { FINDINGS } from '../audit/catalog.js';
import { ALL_DEFECTS } from '../src/app.js';

const quick = process.argv.includes('--quick');
const RESULTS = 'results';
fs.mkdirSync(RESULTS, { recursive: true });
const problems = [];
const check = (cond, msg) => { if (!cond) problems.push(msg); };

function run(label, env, outFile) {
  process.stdout.write(`\n=== ${label} ===\n`);
  const r = spawnSync(process.execPath, [path.join('node_modules', '@playwright', 'test', 'cli.js'), 'test'], {
    env: { ...process.env, ...env, PW_JSON_OUTPUT: outFile },
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
  });
  const tests = loadResults(outFile);
  const counts = tests.reduce((acc, t) => ({ ...acc, [t.status]: (acc[t.status] || 0) + 1 }), {});
  process.stdout.write(`exit=${r.status} ${JSON.stringify(counts)}\n`);
  if (!tests.length) process.stdout.write(r.stdout + r.stderr);
  return { exit: r.status, tests };
}

// Catalog and tags must agree before anything else.
const catalogIds = FINDINGS.map((f) => f.id).sort();
check(JSON.stringify(catalogIds) === JSON.stringify([...ALL_DEFECTS].sort()), `catalog ids ${catalogIds} != planted defects ${ALL_DEFECTS}`);

// 1. fixed
const fixed = run('fixed build (APP_MODE=fixed)', { APP_MODE: 'fixed', APP_DEFECTS: '' }, path.join(RESULTS, 'fixed.json'));
check(fixed.exit === 0, 'fixed: playwright exited non-zero');
for (const t of fixed.tests) {
  check(t.status === 'passed', `fixed: "${t.fullTitle}" is ${t.status}`);
  check(kindOf(t) !== 'untagged', `"${t.fullTitle}" has no @security/@functional/@baseline tag`);
  if (kindOf(t) === 'security') check(FINDINGS.some((f) => f.id === defectOf(t)), `security test "${t.fullTitle}" has no known defect tag`);
}

// 2. vulnerable, all defects
const vuln = run('vulnerable build, all defects (APP_MODE=vulnerable)', { APP_MODE: 'vulnerable', APP_DEFECTS: '' }, path.join(RESULTS, 'vulnerable.json'));
check(vuln.exit !== 0, 'vulnerable: playwright exited zero, expected failures');
for (const t of vuln.tests) {
  if (kindOf(t) === 'security') {
    check(t.status === 'failed', `vulnerable: security test "${t.fullTitle}" is ${t.status}, expected failed`);
    check(t.evidence !== null, `vulnerable: "${t.fullTitle}" failed before recording evidence (a control step broke, not the defect check)`);
  } else {
    check(t.status === 'passed', `vulnerable: ${kindOf(t)} test "${t.fullTitle}" is ${t.status}, expected passed`);
  }
}
const caught = {};
for (const id of ALL_DEFECTS) {
  caught[id] = vuln.tests.filter((t) => defectOf(t) === id && t.status === 'failed').length;
  check(caught[id] > 0, `vulnerable: planted defect ${id} was not caught by any test`);
}

// 3. isolation: one defect at a time
const isolation = {};
if (!quick) {
  for (const id of ALL_DEFECTS) {
    const r = run(`vulnerable build, only ${id} (APP_DEFECTS=${id})`, { APP_MODE: 'vulnerable', APP_DEFECTS: id }, path.join(RESULTS, `isolation-${id}.json`));
    const failed = r.tests.filter((t) => t.status !== 'passed');
    const expected = r.tests.filter((t) => defectOf(t) === id);
    const ok = failed.length === expected.length && failed.every((t) => defectOf(t) === id);
    isolation[id] = ok ? `caught by ${failed.length}, no other test affected` : `FAILED: ${failed.map((t) => t.title).join('; ')}`;
    check(ok, `isolation ${id}: expected exactly the ${id} tests to fail, got [${failed.map((t) => t.title).join('; ')}]`);
  }
}

// Summary
console.log('\n=== Summary ===');
const n = (tests, s) => tests.filter((t) => t.status === s).length;
console.log(`fixed:      ${n(fixed.tests, 'passed')}/${fixed.tests.length} passed`);
console.log(`vulnerable: ${n(vuln.tests, 'failed')} security tests failed as expected, ${n(vuln.tests, 'passed')} functional/baseline passed`);
console.log('defect  caught-by(all-on)  isolation');
for (const id of ALL_DEFECTS) console.log(`${id}     ${String(caught[id]).padEnd(18)} ${isolation[id] || 'skipped (--quick)'}`);

if (problems.length) {
  console.error(`\nSELFTEST FAILED (${problems.length} problem(s)):`);
  for (const p of problems) console.error(` - ${p}`);
  process.exit(1);
}
console.log(`\nSELFTEST PASSED: all ${fixed.tests.length} tests green on fixed; all ${ALL_DEFECTS.length} planted defects caught on vulnerable${quick ? '' : ', each in isolation'}.`);
