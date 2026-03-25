// Unit tests for the re-normalisation hook and schema versioning
// Run with: node --import tsx/esm --test src/normalise/renormalise.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createDb, upsertFinding, getStaleFindings } from '../cache/sqlite.js';
import { reNormaliseAll, NORMALISATION_SCHEMA_VERSION } from './renormalise.js';
import type { NormalisedFinding } from './finding.js';

// ── Helpers ───────────────────────────────────────────────────────────────────

function makeDb() {
  return createDb(':memory:');
}

function makeFinding(overrides: Partial<NormalisedFinding> = {}): NormalisedFinding {
  const firstDetectedAt = new Date('2024-01-01T00:00:00Z');
  return {
    id: 'dependabot:org/repo:1',
    source: 'dependabot',
    sourceId: '1',
    repo: 'org/repo',
    severity: 'high',
    inKevCatalog: false,
    cweIds: [],
    state: 'open',
    firstDetectedAt,
    lastUpdatedAt: firstDetectedAt,
    title: 'Test finding',
    description: 'A test vulnerability',
    fixAvailable: false,
    exploitabilityScore: 0,
    slaBreached: false,
    ageDays: 0,
    ...overrides,
  };
}

// ── Schema version constant ───────────────────────────────────────────────────

test('NORMALISATION_SCHEMA_VERSION is a positive integer', () => {
  assert.ok(Number.isInteger(NORMALISATION_SCHEMA_VERSION));
  assert.ok(NORMALISATION_SCHEMA_VERSION >= 1);
});

// ── getStaleFindings ──────────────────────────────────────────────────────────

test('getStaleFindings returns nothing when db is empty', () => {
  const db = makeDb();
  const stale = getStaleFindings(db, NORMALISATION_SCHEMA_VERSION);
  assert.equal(stale.length, 0);
});

test('getStaleFindings returns findings with schema_version 0 when current is 1', () => {
  const db = makeDb();
  // Insert with schema_version stamped as current version first
  const f = makeFinding();
  upsertFinding(db, f);

  // Manually reset schema_version to 0 to simulate a stale record
  db.prepare(`UPDATE findings SET schema_version = 0 WHERE id = ?`).run(f.id);

  const stale = getStaleFindings(db, 1);
  assert.equal(stale.length, 1);
  assert.equal(stale[0].id, f.id);
});

test('getStaleFindings excludes up-to-date findings', () => {
  const db = makeDb();
  upsertFinding(db, makeFinding({ id: 'dependabot:org/repo:1' }));
  upsertFinding(db, makeFinding({ id: 'dependabot:org/repo:2' }));

  // Mark one as stale
  db.prepare(`UPDATE findings SET schema_version = 0 WHERE id = ?`).run('dependabot:org/repo:1');

  const stale = getStaleFindings(db, NORMALISATION_SCHEMA_VERSION);
  assert.equal(stale.length, 1);
  assert.equal(stale[0].id, 'dependabot:org/repo:1');
});

// ── reNormaliseAll ────────────────────────────────────────────────────────────

test('reNormaliseAll returns { updated: 0 } when nothing is stale', () => {
  const db = makeDb();
  upsertFinding(db, makeFinding());
  const result = reNormaliseAll(db);
  assert.equal(result.updated, 0);
});

test('reNormaliseAll updates stale findings and bumps schema_version', () => {
  const db = makeDb();
  const f = makeFinding();
  upsertFinding(db, f);

  // Force stale
  db.prepare(`UPDATE findings SET schema_version = 0 WHERE id = ?`).run(f.id);
  assert.equal(getStaleFindings(db, NORMALISATION_SCHEMA_VERSION).length, 1);

  const result = reNormaliseAll(db);
  assert.equal(result.updated, 1);

  // Should no longer be stale
  assert.equal(getStaleFindings(db, NORMALISATION_SCHEMA_VERSION).length, 0);
});

test('reNormaliseAll recomputes exploitabilityScore from stored enrichment data', () => {
  const db = makeDb();
  // Finding with CVSS score that should produce a non-zero exploitability score
  const f = makeFinding({ cvssScore: 9.8, inKevCatalog: true, exploitabilityScore: 0 });
  upsertFinding(db, f);

  // Force stale so re-normalisation runs
  db.prepare(`UPDATE findings SET schema_version = 0 WHERE id = ?`).run(f.id);

  reNormaliseAll(db);

  // Read back and verify exploitabilityScore was recomputed (not left as 0)
  const updated = getStaleFindings(db, NORMALISATION_SCHEMA_VERSION + 1); // version+1 → all are stale → we read all
  // Actually read via direct query instead
  const row = db.prepare(`SELECT raw_json FROM findings WHERE id = ?`).get(f.id) as { raw_json: string };
  const rehydrated = JSON.parse(row.raw_json) as NormalisedFinding;
  // cvss(9.8/10*35=34.3) + kev(15) = ~49 minimum
  assert.ok(rehydrated.exploitabilityScore > 40, `expected score > 40, got ${rehydrated.exploitabilityScore}`);
});

test('reNormaliseAll handles multiple stale findings in a single transaction', () => {
  const db = makeDb();
  for (let i = 0; i < 5; i++) {
    upsertFinding(db, makeFinding({ id: `dependabot:org/repo:${i}`, sourceId: String(i) }));
  }

  // Mark all stale
  db.prepare(`UPDATE findings SET schema_version = 0`).run();
  assert.equal(getStaleFindings(db, NORMALISATION_SCHEMA_VERSION).length, 5);

  const result = reNormaliseAll(db);
  assert.equal(result.updated, 5);
  assert.equal(getStaleFindings(db, NORMALISATION_SCHEMA_VERSION).length, 0);
});

test('reNormaliseAll re-normalises suppressed (duplicate) findings too', () => {
  const db = makeDb();
  const primary = makeFinding({ id: 'dep:org/repo:1', sourceId: '1' });
  const suppressed = makeFinding({ id: 'dep:org/repo:2', sourceId: '2', duplicateOf: primary.id });
  upsertFinding(db, primary);
  upsertFinding(db, suppressed);

  db.prepare(`UPDATE findings SET schema_version = 0`).run();

  const result = reNormaliseAll(db);
  assert.equal(result.updated, 2);
});

// ── SLA recomputation ─────────────────────────────────────────────────────────

test('reNormaliseAll recomputes slaBreached for old findings', () => {
  const db = makeDb();
  // Finding detected 200 days ago — should breach SLA for 'high' (30-day threshold)
  const oldDate = new Date(Date.now() - 200 * 86_400_000);
  const f = makeFinding({ firstDetectedAt: oldDate, severity: 'high', slaBreached: false });
  upsertFinding(db, f);

  db.prepare(`UPDATE findings SET schema_version = 0 WHERE id = ?`).run(f.id);
  reNormaliseAll(db);

  const row = db.prepare(`SELECT raw_json FROM findings WHERE id = ?`).get(f.id) as { raw_json: string };
  const rehydrated = JSON.parse(row.raw_json) as NormalisedFinding;
  assert.equal(rehydrated.slaBreached, true);
});
