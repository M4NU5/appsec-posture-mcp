// Unit tests for cross-source deduplication
// Run with: node --import tsx/esm --test src/normalise/dedup.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDedupKey,
  computeRichnessScore,
  backfillFromDuplicate,
  deduplicateFindings,
} from './dedup.js';
import type { NormalisedFinding } from './finding.js';

// ── Test fixture factory ──────────────────────────────────────────────────────

let _seq = 0;
function makeF(overrides: Partial<NormalisedFinding> = {}): NormalisedFinding {
  const n = ++_seq;
  const base: NormalisedFinding = {
    id: `dependabot:owner/repo:${n}`,
    source: 'dependabot',
    sourceId: String(n),
    repo: 'owner/repo',
    severity: 'high',
    inKevCatalog: false,
    cweIds: [],
    state: 'open',
    firstDetectedAt: new Date('2024-01-01T00:00:00Z'),
    lastUpdatedAt: new Date('2024-01-01T00:00:00Z'),
    title: `Finding ${n}`,
    description: `Description ${n}`,
    fixAvailable: false,
    exploitabilityScore: 0,
    slaBreached: false,
    ageDays: 0,
  };
  return { ...base, ...overrides };
}

// ── buildDedupKey ─────────────────────────────────────────────────────────────

test('buildDedupKey: dependabot with CVE + package → key', () => {
  const f = makeF({
    cveId: 'CVE-2024-1234',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
  });
  assert.equal(buildDedupKey(f), 'CVE-2024-1234:owner/repo:lodash');
});

test('buildDedupKey: falls back to ghsaId when no CVE', () => {
  const f = makeF({
    ghsaId: 'GHSA-xxxx-xxxx-xxxx',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
  });
  assert.equal(buildDedupKey(f), 'GHSA-xxxx-xxxx-xxxx:owner/repo:lodash');
});

test('buildDedupKey: no CVE or GHSA → null', () => {
  const f = makeF({
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
  });
  assert.equal(buildDedupKey(f), null);
});

test('buildDedupKey: no dependency.package → null', () => {
  const f = makeF({ cveId: 'CVE-2024-1234' });
  assert.equal(buildDedupKey(f), null);
});

test('buildDedupKey: osv source uses dependency key', () => {
  const f = makeF({
    source: 'osv',
    cveId: 'CVE-2024-1234',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
  });
  assert.equal(buildDedupKey(f), 'CVE-2024-1234:owner/repo:lodash');
});

test('buildDedupKey: secret_scanning → null (never deduped)', () => {
  const f = makeF({ source: 'secret_scanning' });
  assert.equal(buildDedupKey(f), null);
});

test('buildDedupKey: code_scanning with CWE + filePath → key', () => {
  const f = makeF({
    source: 'code_scanning',
    cweIds: ['CWE-79'],
    filePath: 'src/app.ts',
    lineNumber: 42,
  });
  // lineBucket = Math.floor(42/10)*10 = 40
  assert.equal(buildDedupKey(f), 'CWE-79:owner/repo:src/app.ts:40');
});

test('buildDedupKey: code_scanning without filePath → null', () => {
  const f = makeF({ source: 'code_scanning', cweIds: ['CWE-79'] });
  assert.equal(buildDedupKey(f), null);
});

test('buildDedupKey: code_scanning line bucketing groups ±5 lines', () => {
  const f43 = makeF({ source: 'code_scanning', cweIds: ['CWE-79'], filePath: 'src/app.ts', lineNumber: 43 });
  const f47 = makeF({ source: 'code_scanning', cweIds: ['CWE-79'], filePath: 'src/app.ts', lineNumber: 47 });
  const f50 = makeF({ source: 'code_scanning', cweIds: ['CWE-79'], filePath: 'src/app.ts', lineNumber: 50 });
  assert.equal(buildDedupKey(f43), buildDedupKey(f47)); // same bucket [40]
  assert.notEqual(buildDedupKey(f43), buildDedupKey(f50)); // different buckets [40] vs [50]
});

// ── computeRichnessScore ──────────────────────────────────────────────────────

test('computeRichnessScore: empty finding → 0', () => {
  assert.equal(computeRichnessScore(makeF()), 0);
});

test('computeRichnessScore: fully enriched finding scores higher', () => {
  const rich = makeF({
    cvssScore: 9.8,
    epssScore: 0.7,
    epssPercentile: 0.95,
    inKevCatalog: true,
    cweIds: ['CWE-79'],
    remediation: 'Upgrade to 4.17.21',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', fixedVersion: '4.17.21', scope: 'runtime' },
    description: 'A'.repeat(150),
  });
  const bare = makeF();
  assert.ok(computeRichnessScore(rich) > computeRichnessScore(bare));
});

test('computeRichnessScore: inKevCatalog false does not add points', () => {
  const a = makeF({ inKevCatalog: false });
  const b = makeF({ inKevCatalog: true });
  assert.equal(computeRichnessScore(b) - computeRichnessScore(a), 2);
});

// ── backfillFromDuplicate ─────────────────────────────────────────────────────

test('backfillFromDuplicate: fills missing cvssScore from duplicate', () => {
  const primary = makeF({ cvssScore: undefined });
  const dup = makeF({ cvssScore: 9.8 });
  const merged = backfillFromDuplicate(primary, dup);
  assert.equal(merged.cvssScore, 9.8);
  assert.equal(merged.id, primary.id); // identity preserved
});

test('backfillFromDuplicate: primary cvssScore not overwritten', () => {
  const primary = makeF({ cvssScore: 7.0 });
  const dup = makeF({ cvssScore: 9.8 });
  const merged = backfillFromDuplicate(primary, dup);
  assert.equal(merged.cvssScore, 7.0);
});

test('backfillFromDuplicate: fills fixedVersion from duplicate dependency', () => {
  const primary = makeF({
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
  });
  const dup = makeF({
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', fixedVersion: '4.17.21', scope: 'runtime' },
  });
  const merged = backfillFromDuplicate(primary, dup);
  assert.equal(merged.dependency?.fixedVersion, '4.17.21');
  assert.equal(merged.fixAvailable || merged.dependency?.fixedVersion != null, true);
});

test('backfillFromDuplicate: inKevCatalog OR-merged', () => {
  const primary = makeF({ inKevCatalog: false });
  const dup = makeF({ inKevCatalog: true });
  assert.equal(backfillFromDuplicate(primary, dup).inKevCatalog, true);
  assert.equal(backfillFromDuplicate(dup, primary).inKevCatalog, true);
});

test('backfillFromDuplicate: longer description wins', () => {
  const primary = makeF({ description: 'Short.' });
  const dup = makeF({ description: 'Much longer description with more detail about the vulnerability.' });
  const merged = backfillFromDuplicate(primary, dup);
  assert.equal(merged.description, dup.description);
});

// ── deduplicateFindings — core scenarios ─────────────────────────────────────

test('same CVE from Dependabot + OSV → one merged finding, one suppressed', () => {
  const dep = makeF({
    id: 'dependabot:owner/repo:1',
    source: 'dependabot',
    cveId: 'CVE-2024-1234',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', scope: 'runtime' },
    cvssScore: 9.8,
    epssScore: 0.5,
    epssPercentile: 0.9,
  });
  const osv = makeF({
    id: 'osv:owner/repo:GHSA-xxxx',
    source: 'osv',
    cveId: 'CVE-2024-1234',
    dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '4.17.20', fixedVersion: '4.17.21', scope: 'runtime' },
  });

  const { findings, suppressed } = deduplicateFindings([dep, osv]);

  assert.equal(findings.length, 1);
  assert.equal(suppressed.length, 1);
  // Dependabot wins (richer: has CVSS + EPSS)
  assert.equal(findings[0].id, dep.id);
  // fixedVersion backfilled from OSV
  assert.equal(findings[0].dependency?.fixedVersion, '4.17.21');
  // suppressed record has duplicateOf set
  assert.equal(suppressed[0].duplicateOf, dep.id);
  assert.equal(suppressed[0].id, osv.id);
});

test('different CVEs → both kept', () => {
  const a = makeF({ cveId: 'CVE-2024-0001', dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });
  const b = makeF({ cveId: 'CVE-2024-0002', dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });

  const { findings, suppressed } = deduplicateFindings([a, b]);
  assert.equal(findings.length, 2);
  assert.equal(suppressed.length, 0);
});

test('same CVE, different packages → both kept', () => {
  const a = makeF({ cveId: 'CVE-2024-1234', dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });
  const b = makeF({ cveId: 'CVE-2024-1234', dependency: { package: 'underscore', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });

  const { findings, suppressed } = deduplicateFindings([a, b]);
  assert.equal(findings.length, 2);
  assert.equal(suppressed.length, 0);
});

test('same CVE, different repos → both kept', () => {
  const a = makeF({ repo: 'owner/repo-a', cveId: 'CVE-2024-1234', dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });
  const b = makeF({ repo: 'owner/repo-b', cveId: 'CVE-2024-1234', dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });

  const { findings, suppressed } = deduplicateFindings([a, b]);
  assert.equal(findings.length, 2);
  assert.equal(suppressed.length, 0);
});

test('GHSA-only dedup (no CVE yet) → dedup works on GHSA ID', () => {
  const dep = makeF({
    id: 'dependabot:owner/repo:10',
    source: 'dependabot',
    ghsaId: 'GHSA-xxxx-xxxx-xxxx',
    cveId: undefined,
    dependency: { package: 'express', ecosystem: 'npm', currentVersion: '4.0.0', scope: 'runtime' },
    cvssScore: 7.5,
  });
  const osv = makeF({
    id: 'osv:owner/repo:GHSA-xxxx',
    source: 'osv',
    ghsaId: 'GHSA-xxxx-xxxx-xxxx',
    cveId: undefined,
    dependency: { package: 'express', ecosystem: 'npm', currentVersion: '4.0.0', scope: 'runtime' },
  });

  const { findings, suppressed } = deduplicateFindings([dep, osv]);
  assert.equal(findings.length, 1);
  assert.equal(suppressed.length, 1);
  assert.equal(suppressed[0].duplicateOf, dep.id);
});

test('neither CVE nor GHSA → no dedup, both kept', () => {
  const a = makeF({ dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });
  const b = makeF({ dependency: { package: 'lodash', ecosystem: 'npm', currentVersion: '1.0.0', scope: 'runtime' } });

  const { findings, suppressed } = deduplicateFindings([a, b]);
  assert.equal(findings.length, 2);
  assert.equal(suppressed.length, 0);
});

test('three-way overlap → one winner, two suppressed', () => {
  const shared = {
    cveId: 'CVE-2024-9999',
    dependency: { package: 'axios', ecosystem: 'npm', currentVersion: '0.21.0', scope: 'runtime' as const },
  };
  const dep = makeF({ ...shared, id: 'dependabot:owner/repo:20', source: 'dependabot', cvssScore: 9.8, epssScore: 0.8 });
  const osv1 = makeF({ ...shared, id: 'osv:owner/repo:a', source: 'osv' });
  const osv2 = makeF({ ...shared, id: 'osv:owner/repo:b', source: 'osv' });

  const { findings, suppressed } = deduplicateFindings([dep, osv1, osv2]);
  assert.equal(findings.length, 1);
  assert.equal(suppressed.length, 2);
  assert.equal(findings[0].id, dep.id); // richest wins
  for (const s of suppressed) {
    assert.equal(s.duplicateOf, dep.id);
  }
});

test('backfill correctness: winner missing fixedVersion, loser has it → merged has it', () => {
  const winner = makeF({
    id: 'dependabot:owner/repo:30',
    source: 'dependabot',
    cveId: 'CVE-2024-5555',
    dependency: { package: 'chalk', ecosystem: 'npm', currentVersion: '2.0.0', scope: 'runtime' },
    cvssScore: 8.0,  // makes it the richest
  });
  const loser = makeF({
    id: 'osv:owner/repo:31',
    source: 'osv',
    cveId: 'CVE-2024-5555',
    dependency: { package: 'chalk', ecosystem: 'npm', currentVersion: '2.0.0', fixedVersion: '5.0.0', scope: 'runtime' },
  });

  const { findings } = deduplicateFindings([winner, loser]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].dependency?.fixedVersion, '5.0.0');
});

test('tiebreaker: equal richness → more recently updated wins', () => {
  const older = makeF({
    id: 'dependabot:owner/repo:40',
    source: 'dependabot',
    cveId: 'CVE-2024-7777',
    dependency: { package: 'moment', ecosystem: 'npm', currentVersion: '2.0.0', scope: 'runtime' },
    lastUpdatedAt: new Date('2024-01-01T00:00:00Z'),
  });
  const newer = makeF({
    id: 'osv:owner/repo:41',
    source: 'osv',
    cveId: 'CVE-2024-7777',
    dependency: { package: 'moment', ecosystem: 'npm', currentVersion: '2.0.0', scope: 'runtime' },
    lastUpdatedAt: new Date('2024-06-01T00:00:00Z'),
  });

  const { findings } = deduplicateFindings([older, newer]);
  assert.equal(findings[0].id, newer.id);
});

test('secret_scanning findings are never deduped', () => {
  const s1 = makeF({ source: 'secret_scanning', secret_type: 'aws_key' } as Partial<NormalisedFinding>);
  const s2 = makeF({ source: 'secret_scanning', secret_type: 'aws_key' } as Partial<NormalisedFinding>);

  const { findings, suppressed } = deduplicateFindings([s1, s2]);
  assert.equal(findings.length, 2);
  assert.equal(suppressed.length, 0);
});

test('findings with no key pass through unmodified', () => {
  const plain = makeF(); // no cveId, no ghsaId, no dependency
  const { findings, suppressed } = deduplicateFindings([plain]);
  assert.equal(findings.length, 1);
  assert.equal(suppressed.length, 0);
  assert.deepEqual(findings[0], plain);
});
