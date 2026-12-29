import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSbom, analyzeSbom, dependencyDepths, formatReport } from '../src/index.js';

const clean = (over = {}) => ({
  bomFormat: 'CycloneDX', specVersion: '1.5',
  components: [{
    type: 'library', name: 'clean-lib', version: '2.4.1', scope: 'required',
    'bom-ref': 'clean-lib@2.4.1', purl: 'pkg:npm/clean-lib@2.4.1',
    hashes: [{ alg: 'SHA-256', content: 'aa'.repeat(32) }],
    licenses: [{ license: { id: 'MIT' } }],
    ...over,
  }],
});
const ids = (r) => r.findings.map((f) => f.id);

test('parseSbom normalizes component fields', () => {
  const p = parseSbom(clean());
  assert.equal(p.components[0].name, 'clean-lib');
  assert.equal(p.components[0].version, '2.4.1');
  assert.equal(p.components[0].purl, 'pkg:npm/clean-lib@2.4.1');
  assert.equal(p.components[0].scope, 'required');
  assert.equal(p.components[0].bomRef, 'clean-lib@2.4.1');
  assert.deepEqual(p.components[0].hashes, [{ alg: 'SHA-256', value: 'aa'.repeat(32) }]);
  assert.deepEqual(p.components[0].licenses, ['MIT']);
});
test('parseSbom accepts a JSON string and license expressions', () => {
  const doc = clean({ licenses: [{ expression: 'MIT OR Apache-2.0' }] });
  assert.deepEqual(parseSbom(JSON.stringify(doc)).components[0].licenses, ['MIT OR Apache-2.0']);
});
test('parseSbom rejects non-CycloneDX and missing components', () => {
  assert.throws(() => parseSbom({ bomFormat: 'SPDX', components: [] }), TypeError);
  assert.throws(() => parseSbom({ bomFormat: 'CycloneDX' }), TypeError);
  assert.throws(() => parseSbom(null), TypeError);
});
test('clean component produces no findings and grade A', () => {
  const r = analyzeSbom(clean());
  assert.equal(r.score, 0);
  assert.equal(r.grade, 'A');
  assert.equal(r.findings.length, 0);
});
test('missing version is flagged', () => {
  const r = analyzeSbom(clean({ version: undefined }));
  assert.ok(ids(r).includes('missing-version'));
});
test('missing hashes, license and purl are flagged', () => {
  const r = analyzeSbom(clean({ hashes: [], licenses: [], purl: undefined }));
  assert.ok(ids(r).includes('missing-hashes'));
  assert.ok(ids(r).includes('missing-license'));
  assert.ok(ids(r).includes('missing-purl'));
});
test('copyleft licenses are flagged for review, MIT is not', () => {
  assert.ok(ids(analyzeSbom(clean({ licenses: [{ license: { id: 'AGPL-3.0-only' } }] })))
    .includes('copyleft-license-review'));
  assert.ok(!ids(analyzeSbom(clean())).includes('copyleft-license-review'));
});
test('duplicate name with multiple versions is flagged once', () => {
  const doc = clean();
  doc.components.push({ ...doc.components[0], version: '2.5.0', 'bom-ref': 'clean-lib@2.5.0' });
  const r = analyzeSbom(doc);
  assert.equal(r.summary['duplicate-versions'], 1);
});
test('same name and same version is not a duplicate-versions finding', () => {
  const doc = clean();
  doc.components.push({ ...doc.components[0] });
  assert.ok(!ids(analyzeSbom(doc)).includes('duplicate-versions'));
});
test('pre-release versions are flagged', () => {
  for (const v of ['1.0.0-alpha.1', '2.0.0-beta2', '3.1.0-rc.1', '0.9-dev']) {
    assert.ok(ids(analyzeSbom(clean({ version: v }))).includes('prerelease-version'), v);
  }
  assert.ok(!ids(analyzeSbom(clean({ version: '1.0.0' }))).includes('prerelease-version'));
});
test('known-exploited match scores critical with CVE evidence', () => {
  const r = analyzeSbom(clean(), { knownExploited: [{ name: 'Clean-Lib', cve: 'SAMPLE-KEV-001' }] });
  const f = r.findings.find((x) => x.id === 'known-exploited-match');
  assert.equal(f.severity, 'critical');
  assert.equal(f.points, 40);
  assert.match(f.evidence, /SAMPLE-KEV-001/);
  assert.ok(f.mitre.includes('T1190'));
});
test('known-exploited entry for another version does not match', () => {
  const r = analyzeSbom(clean(), { knownExploited: [{ name: 'clean-lib', version: '1.0.0', cve: 'SAMPLE-1' }] });
  assert.ok(!ids(r).includes('known-exploited-match'));
});
test('deep transitive chain beyond threshold is flagged', () => {
  const doc = clean();
  doc.dependencies = [
    { ref: 'clean-lib@2.4.1', dependsOn: ['b'] },
    { ref: 'b', dependsOn: ['c'] },
    { ref: 'c', dependsOn: ['d'] },
    { ref: 'd', dependsOn: ['e'] },
    { ref: 'e', dependsOn: [] },
  ];
  const r = analyzeSbom(doc, { depthThreshold: 3 });
  assert.equal(r.maxDepth, 4);
  assert.ok(ids(r).includes('deep-transitive-chain'));
  assert.ok(!ids(analyzeSbom(doc, { depthThreshold: 4 })).includes('deep-transitive-chain'));
});
test('dependency cycles do not hang or crash', () => {
  const doc = clean();
  doc.dependencies = [
    { ref: 'clean-lib@2.4.1', dependsOn: ['b'] },
    { ref: 'b', dependsOn: ['clean-lib@2.4.1'] },
  ];
  const depths = dependencyDepths(parseSbom(doc));
  assert.ok(Number.isFinite(depths.get('clean-lib@2.4.1')));
});
test('score is capped at 100 while raw points are kept', () => {
  const doc = { bomFormat: 'CycloneDX', components: Array.from({ length: 10 }, (_, i) => ({ name: `bare-${i}` })) };
  const r = analyzeSbom(doc);
  assert.equal(r.score, 100);
  assert.ok(r.rawScore > 100);
  assert.equal(r.grade, 'F');
});
test('findings are sorted by points descending with evidence and MITRE', () => {
  const r = analyzeSbom(clean({ hashes: [] }), { knownExploited: [{ name: 'clean-lib', cve: 'SAMPLE-2' }] });
  assert.equal(r.findings[0].id, 'known-exploited-match');
  for (const f of r.findings) {
    assert.ok(f.evidence.length > 0);
    assert.ok(f.mitre.includes('T1195.002') || f.mitre.includes('T1190'));
  }
});
test('formatReport states the offline, caller-supplied-list limit', () => {
  const text = formatReport(analyzeSbom(clean()));
  assert.match(text, /risk score: 0\/100/);
  assert.match(text, /no live KEV/i);
});
test('empty components array analyzes cleanly', () => {
  const r = analyzeSbom({ bomFormat: 'CycloneDX', components: [] });
  assert.equal(r.componentCount, 0);
  assert.equal(r.score, 0);
});
