// Unit tests for CVE status handling
// Run with: node --import tsx/esm src/normalise/finding.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mapCveStatus, isRejectedCve, normaliseDependabotAlert, normaliseCodeScanningAlert, normaliseSecretScanningAlert } from './finding.js';
import type { NormalisedFinding } from './finding.js';
import type { DependabotAlert, CodeScanningAlert, SecretScanningAlert } from '../clients/github.js';
import type { CveDetail } from '../clients/nvd.js';

// ── mapCveStatus ─────────────────────────────────────────────────────────────

test('mapCveStatus: Rejected → rejected', () => {
  assert.equal(mapCveStatus('Rejected'), 'rejected');
});

test('mapCveStatus: REJECTED (lowercase) → rejected', () => {
  assert.equal(mapCveStatus('REJECTED'), 'rejected');
});

test('mapCveStatus: Disputed → disputed', () => {
  assert.equal(mapCveStatus('Disputed'), 'disputed');
});

test('mapCveStatus: Published → published', () => {
  assert.equal(mapCveStatus('Published'), 'published');
});

test('mapCveStatus: Analyzed → published', () => {
  assert.equal(mapCveStatus('Analyzed'), 'published');
});

test('mapCveStatus: Modified → published', () => {
  assert.equal(mapCveStatus('Modified'), 'published');
});

test('mapCveStatus: Awaiting Analysis → published', () => {
  assert.equal(mapCveStatus('Awaiting Analysis'), 'published');
});

test('mapCveStatus: undefined → undefined', () => {
  assert.equal(mapCveStatus(undefined), undefined);
});

// ── isRejectedCve ─────────────────────────────────────────────────────────────

test('isRejectedCve: returns true for rejected status', () => {
  const f = { cveStatus: 'rejected' } as Partial<NormalisedFinding> as NormalisedFinding;
  assert.equal(isRejectedCve(f), true);
});

test('isRejectedCve: returns false for published status', () => {
  const f = { cveStatus: 'published' } as Partial<NormalisedFinding> as NormalisedFinding;
  assert.equal(isRejectedCve(f), false);
});

test('isRejectedCve: returns false when cveStatus is undefined', () => {
  const f = {} as NormalisedFinding;
  assert.equal(isRejectedCve(f), false);
});

// ── normaliseDependabotAlert propagates cveStatus ────────────────────────────

const baseAlert: DependabotAlert = {
  number: 42,
  state: 'open',
  created_at: '2024-01-01T00:00:00Z',
  security_advisory: {
    ghsa_id: 'GHSA-xxxx-xxxx-xxxx',
    cve_id: 'CVE-2024-1234',
    summary: 'Test vuln',
    severity: 'high',
  },
};

const baseCveDetail: CveDetail = {
  cveId: 'CVE-2024-1234',
  publishedDate: new Date('2024-01-01'),
  lastModifiedDate: new Date('2024-01-01'),
  status: 'Published',
  description: 'Test',
  inKevCatalog: false,
  cweIds: [],
  affectedPackages: [],
};

test('normaliseDependabotAlert: cveStatus published propagated', () => {
  const finding = normaliseDependabotAlert(baseAlert, 'owner/repo', { ...baseCveDetail, status: 'Published' });
  assert.equal(finding.cveStatus, 'published');
});

test('normaliseDependabotAlert: cveStatus rejected propagated', () => {
  const finding = normaliseDependabotAlert(baseAlert, 'owner/repo', { ...baseCveDetail, status: 'Rejected' });
  assert.equal(finding.cveStatus, 'rejected');
  assert.equal(isRejectedCve(finding), true);
});

test('normaliseDependabotAlert: cveStatus disputed propagated', () => {
  const finding = normaliseDependabotAlert(baseAlert, 'owner/repo', { ...baseCveDetail, status: 'Disputed' });
  assert.equal(finding.cveStatus, 'disputed');
});

test('normaliseDependabotAlert: cveStatus undefined when no cveDetail', () => {
  const finding = normaliseDependabotAlert(baseAlert, 'owner/repo');
  assert.equal(finding.cveStatus, undefined);
});

// ── Rejected findings excluded from critical filter ──────────────────────────

// ── fixAvailable ─────────────────────────────────────────────────────────────

test('Dependabot with dependency but no fixedVersion → fixAvailable false', () => {
  // fixedVersion is populated by OSV enrichment, not the GitHub alert itself.
  // Without enrichment it is always false even when a dependency is present.
  const alertWithDep: DependabotAlert = {
    ...baseAlert,
    dependency: { package: { name: 'lodash', ecosystem: 'npm' } },
  };
  const finding = normaliseDependabotAlert(alertWithDep, 'owner/repo', baseCveDetail);
  assert.equal(finding.fixAvailable, false);
});

test('Dependabot without fixedVersion → fixAvailable false', () => {
  const finding = normaliseDependabotAlert(baseAlert, 'owner/repo', baseCveDetail);
  assert.equal(finding.fixAvailable, false);
});

test('code scanning with rule description → fixAvailable true', () => {
  const alert: CodeScanningAlert = {
    number: 1,
    state: 'open',
    created_at: '2024-01-01T00:00:00Z',
    rule: { id: 'js/xss', severity: 'high', description: 'Cross-site scripting' },
  };
  const finding = normaliseCodeScanningAlert(alert, 'owner/repo');
  assert.equal(finding.fixAvailable, true);
});

test('code scanning without rule description → fixAvailable false', () => {
  const alert: CodeScanningAlert = {
    number: 2,
    state: 'open',
    created_at: '2024-01-01T00:00:00Z',
    rule: { id: 'js/xss', severity: 'high' },
  };
  const finding = normaliseCodeScanningAlert(alert, 'owner/repo');
  assert.equal(finding.fixAvailable, false);
});

test('secret scanning → fixAvailable always false', () => {
  const alert: SecretScanningAlert = {
    number: 1,
    state: 'open',
    created_at: '2024-01-01T00:00:00Z',
    secret_type: 'github_personal_access_token',
  };
  const finding = normaliseSecretScanningAlert(alert, 'owner/repo');
  assert.equal(finding.fixAvailable, false);
});

test('rejected CVE is excluded by isRejectedCve filter', () => {
  const findings = [
    normaliseDependabotAlert(baseAlert, 'owner/repo', { ...baseCveDetail, status: 'Published' }),
    normaliseDependabotAlert({ ...baseAlert, number: 43 }, 'owner/repo', { ...baseCveDetail, status: 'Rejected' }),
  ];
  const active = findings.filter((f) => !isRejectedCve(f));
  assert.equal(active.length, 1);
  assert.equal(active[0].sourceId, '42');
});
