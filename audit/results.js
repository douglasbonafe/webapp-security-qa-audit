// Flatten a Playwright JSON report into one record per test.
import fs from 'node:fs';

const ANSI = /\u001b\[[0-9;]*m/g;

export function loadResults(file) {
  if (!fs.existsSync(file)) throw new Error(`${file} not found. Run "npm run selftest" first.`);
  const report = JSON.parse(fs.readFileSync(file, 'utf8'));
  const out = [];
  const walk = (suite, parents) => {
    for (const spec of suite.specs || []) {
      for (const t of spec.tests) {
        const last = t.results[t.results.length - 1] || {};
        const ev = (last.attachments || []).find((a) => a.name === 'evidence' && a.body);
        out.push({
          file: spec.file,
          title: spec.title,
          fullTitle: [...parents, spec.title].join(' > '),
          tags: spec.tags || [],
          status: last.status || 'skipped', // passed | failed | timedOut | skipped | interrupted
          error: last.error ? last.error.message.replace(ANSI, '') : null,
          evidence: ev ? JSON.parse(Buffer.from(ev.body, 'base64').toString('utf8')) : null,
        });
      }
    }
    for (const child of suite.suites || []) walk(child, [...parents, child.title]);
  };
  for (const s of report.suites) walk(s, []);
  return out;
}

export const defectOf = (t) => t.tags.find((tag) => /^D\d\d$/.test(tag)) || null;
export const kindOf = (t) => (t.tags.includes('security') ? 'security' : t.tags.includes('functional') ? 'functional' : t.tags.includes('baseline') ? 'baseline' : 'untagged');
