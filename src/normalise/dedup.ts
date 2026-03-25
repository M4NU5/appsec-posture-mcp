import type { NormalisedFinding } from './finding.js';

// ── Dedup key builders ───────────────────────────────────────────────────────

/**
 * Tier 1 — Dependency findings (Dependabot ↔ OSV).
 * Key: `{vulnerabilityId}:{repo}:{dependency.package}`
 * Fallback chain: cveId → ghsaId → null (no dedup possible).
 */
function buildDependencyDedupKey(f: NormalisedFinding): string | null {
  const vulnId = f.cveId ?? f.ghsaId;
  if (!vulnId || !f.dependency?.package) return null;
  return `${vulnId}:${f.repo}:${f.dependency.package}`;
}

/**
 * Tier 2 — Code scanning findings (multiple SAST tools, Phase 2).
 * Key: `{primaryCwe}:{repo}:{filePath}:{lineBucket}`
 * Line numbers are bucketed in groups of 10 to tolerate ±5-line drift between tools.
 */
function buildCodeScanDedupKey(f: NormalisedFinding): string | null {
  if (!f.filePath || !f.cweIds.length) return null;
  const lineBucket = Math.floor((f.lineNumber ?? 0) / 10) * 10;
  return `${f.cweIds[0]}:${f.repo}:${f.filePath}:${lineBucket}`;
}

/**
 * Route a finding to the correct key builder based on source.
 * Returns null when dedup should not be attempted (secret_scanning, or insufficient data).
 */
export function buildDedupKey(f: NormalisedFinding): string | null {
  if (f.source === 'dependabot' || f.source === 'osv') {
    return buildDependencyDedupKey(f);
  }
  if (f.source === 'code_scanning') {
    return buildCodeScanDedupKey(f);
  }
  return null; // secret_scanning — no overlap with any other source
}

// ── Richness scoring ─────────────────────────────────────────────────────────

/**
 * Score a finding by enrichment completeness.
 * Higher = richer data. Used to pick the winning record when deduplicating.
 */
export function computeRichnessScore(f: NormalisedFinding): number {
  let score = 0;
  if (f.cvssScore != null)            score += 3; // drives severity
  if (f.epssScore != null)            score += 3; // drives exploitability
  if (f.epssPercentile != null)       score += 1;
  if (f.inKevCatalog === true)        score += 2; // only true is meaningful
  if (f.cweIds.length > 0)           score += 1;
  if (f.remediation)                  score += 1;
  if (f.dependency?.fixedVersion)     score += 2; // actionable
  if (f.description.length > 100)    score += 1;
  return score;
}

// ── Merge-on-win backfill ─────────────────────────────────────────────────────

/**
 * Backfill null/empty fields on the primary record from the duplicate.
 * The primary identity (id, source, sourceId) is always preserved.
 * Computed fields (exploitabilityScore, ageDays, sla*) are NOT recomputed here —
 * the re-normalisation hook is responsible for that after bulk formula changes.
 */
export function backfillFromDuplicate(
  primary: NormalisedFinding,
  duplicate: NormalisedFinding,
): NormalisedFinding {
  return {
    ...primary,
    cveId:          primary.cveId          ?? duplicate.cveId,
    ghsaId:         primary.ghsaId         ?? duplicate.ghsaId,
    cveStatus:      primary.cveStatus      ?? duplicate.cveStatus,
    cvssScore:      primary.cvssScore      ?? duplicate.cvssScore,
    cvssVector:     primary.cvssVector     ?? duplicate.cvssVector,
    epssScore:      primary.epssScore      ?? duplicate.epssScore,
    epssPercentile: primary.epssPercentile ?? duplicate.epssPercentile,
    // KEV: logical OR — if either source knows it's in KEV, it is
    inKevCatalog:   primary.inKevCatalog || duplicate.inKevCatalog,
    cweIds:         primary.cweIds.length > 0 ? primary.cweIds : duplicate.cweIds,
    remediation:    primary.remediation    ?? duplicate.remediation,
    description:    primary.description.length >= duplicate.description.length
                      ? primary.description
                      : duplicate.description,
    dependency: primary.dependency
      ? {
          ...primary.dependency,
          fixedVersion: primary.dependency.fixedVersion ?? duplicate.dependency?.fixedVersion,
        }
      : duplicate.dependency,
    // fixAvailable must follow the (possibly updated) dependency.fixedVersion
    fixAvailable: primary.fixAvailable || duplicate.fixAvailable,
  };
}

// ── Main dedup function ───────────────────────────────────────────────────────

export interface DedupResult {
  /** Deduplicated primaries, with backfill applied from their duplicates. */
  findings: NormalisedFinding[];
  /** Suppressed losers, each with `duplicateOf` set to the primary's id. */
  suppressed: NormalisedFinding[];
}

/**
 * Deduplicates a mixed array of NormalisedFindings produced by all normalisers.
 *
 * Algorithm:
 * 1. Group findings by dedup key. Findings that produce no key are passed through.
 * 2. For each group of 2+, sort by richness score (desc) then lastUpdatedAt (desc).
 * 3. The top record is the primary. All others are suppressed.
 * 4. Backfill null fields on the primary from each loser in order.
 *
 * Suppressed records are returned separately so they can be stored in SQLite
 * for audit/re-normalisation — MCP tool queries filter them out by default
 * (`WHERE duplicate_of IS NULL`).
 */
export function deduplicateFindings(findings: NormalisedFinding[]): DedupResult {
  const buckets = new Map<string, NormalisedFinding[]>();
  const noKey: NormalisedFinding[] = [];

  // Step 1 — group by dedup key
  for (const f of findings) {
    const key = buildDedupKey(f);
    if (key === null) {
      noKey.push(f);
      continue;
    }
    const bucket = buckets.get(key) ?? [];
    bucket.push(f);
    buckets.set(key, bucket);
  }

  const dedupedFindings: NormalisedFinding[] = [...noKey];
  const suppressedFindings: NormalisedFinding[] = [];

  // Step 2 — resolve each bucket
  for (const bucket of buckets.values()) {
    if (bucket.length === 1) {
      dedupedFindings.push(bucket[0]);
      continue;
    }

    // Sort: richest first, then most recently updated as tiebreaker
    bucket.sort((a, b) => {
      const scoreDiff = computeRichnessScore(b) - computeRichnessScore(a);
      if (scoreDiff !== 0) return scoreDiff;
      return b.lastUpdatedAt.getTime() - a.lastUpdatedAt.getTime();
    });

    // Step 3 — winner takes the throne, backfill from each loser
    let primary = bucket[0];
    for (let i = 1; i < bucket.length; i++) {
      primary = backfillFromDuplicate(primary, bucket[i]);
      suppressedFindings.push({ ...bucket[i], duplicateOf: primary.id });
    }

    dedupedFindings.push(primary);
  }

  return { findings: dedupedFindings, suppressed: suppressedFindings };
}
