import type Database from 'better-sqlite3';
import { reNormaliseFinding } from './finding.js';
import type { SlaThresholds } from './finding.js';
import { DEFAULT_SLA_THRESHOLDS, DEFAULT_SLA_GRACE_PERIOD_HOURS } from './exploitability.js';
import { getStaleFindings, upsertFinding } from '../cache/sqlite.js';
import { NORMALISATION_SCHEMA_VERSION } from './version.js';

export { NORMALISATION_SCHEMA_VERSION };

export interface ReNormaliseResult {
  /** Number of findings whose computed fields were updated. */
  updated: number;
}

/**
 * Re-run all computed fields (exploitabilityScore, slaDueDate, slaBreached, ageDays)
 * for every cached finding whose schema_version is below the current constant.
 *
 * This avoids re-fetching from external APIs — the persisted raw_json contains all
 * enrichment data (cvssScore, epssScore, inKevCatalog, etc.) needed to recompute.
 *
 * Call this after every polling cycle so that formula changes take effect without
 * waiting for the next API refresh.
 */
export function reNormaliseAll(
  db: Database.Database,
  thresholds: SlaThresholds = DEFAULT_SLA_THRESHOLDS,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
): ReNormaliseResult {
  const stale = getStaleFindings(db, NORMALISATION_SCHEMA_VERSION);
  if (stale.length === 0) return { updated: 0 };

  const run = db.transaction((findings: typeof stale) => {
    for (const f of findings) {
      const updated = reNormaliseFinding(f, thresholds, gracePeriodHours);
      upsertFinding(db, updated);
    }
  });
  run(stale);

  console.log(
    `[renormalise] updated ${stale.length} finding(s) to schema_version ${NORMALISATION_SCHEMA_VERSION}`,
  );
  return { updated: stale.length };
}
