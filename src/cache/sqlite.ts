import Database from 'better-sqlite3';
import type { NormalisedFinding } from '../normalise/finding.js';
import type { CveDetail } from '../clients/nvd.js';
import type { DedupResult } from '../normalise/dedup.js';
import { NORMALISATION_SCHEMA_VERSION } from '../normalise/version.js';

// ── Types ────────────────────────────────────────────────────────────────────

export interface FindingFilters {
  repo?: string;
  severity?: string | string[];
  state?: string;
  slaBreached?: boolean;
  source?: string;
  cveId?: string;
  includeDuplicates?: boolean;  // default false — excludes suppressed records
}

export interface TrendSnapshot {
  snapshotAt: Date;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  slaBreachedCount: number;
  kevExposedCount: number;
}

export interface KevEntry {
  cveId: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  dueDate?: string;
}

// ── Schema ───────────────────────────────────────────────────────────────────

const SCHEMA = `
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  repo TEXT NOT NULL,
  cve_id TEXT,
  ghsa_id TEXT,
  cve_status TEXT,
  severity TEXT NOT NULL,
  state TEXT NOT NULL,
  fix_available INTEGER NOT NULL DEFAULT 0,
  exploitability_score INTEGER NOT NULL,
  sla_due_date TEXT,
  sla_breached INTEGER NOT NULL DEFAULT 0,
  age_days INTEGER NOT NULL,
  first_detected_at TEXT NOT NULL,
  last_updated_at TEXT NOT NULL,
  duplicate_of TEXT,
  raw_json TEXT NOT NULL,
  schema_version INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS cve_detail (
  cve_id TEXT PRIMARY KEY,
  cvss_score REAL,
  cvss_vector TEXT,
  epss_score REAL,
  epss_percentile REAL,
  in_kev INTEGER NOT NULL DEFAULT 0,
  description TEXT,
  raw_json TEXT NOT NULL,
  fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kev_catalog (
  cve_id TEXT PRIMARY KEY,
  vendor_project TEXT,
  product TEXT,
  vulnerability_name TEXT,
  date_added TEXT,
  due_date TEXT
);

CREATE TABLE IF NOT EXISTS trend_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_at TEXT NOT NULL,
  critical_count INTEGER NOT NULL,
  high_count INTEGER NOT NULL,
  medium_count INTEGER NOT NULL,
  low_count INTEGER NOT NULL,
  sla_breached_count INTEGER NOT NULL,
  kev_exposed_count INTEGER NOT NULL
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_findings_posture
  ON findings (severity, state, sla_breached)
  WHERE duplicate_of IS NULL;

CREATE INDEX IF NOT EXISTS idx_findings_repo
  ON findings (repo, state)
  WHERE duplicate_of IS NULL;

CREATE INDEX IF NOT EXISTS idx_findings_cve_id
  ON findings (cve_id);

CREATE INDEX IF NOT EXISTS idx_findings_duplicate_of
  ON findings (duplicate_of);
`;

// ── Serialisation helpers ─────────────────────────────────────────────────────

function serialiseFinding(f: NormalisedFinding): Record<string, unknown> {
  return {
    id: f.id,
    source: f.source,
    source_id: f.sourceId,
    repo: f.repo,
    cve_id: f.cveId ?? null,
    ghsa_id: f.ghsaId ?? null,
    cve_status: f.cveStatus ?? null,
    severity: f.severity,
    state: f.state,
    fix_available: f.fixAvailable ? 1 : 0,
    exploitability_score: f.exploitabilityScore,
    sla_due_date: f.slaDueDate?.toISOString() ?? null,
    sla_breached: f.slaBreached ? 1 : 0,
    age_days: f.ageDays,
    first_detected_at: f.firstDetectedAt.toISOString(),
    last_updated_at: f.lastUpdatedAt.toISOString(),
    duplicate_of: f.duplicateOf ?? null,
    raw_json: JSON.stringify(f),
    schema_version: NORMALISATION_SCHEMA_VERSION,
  };
}

function deserialiseFinding(row: Record<string, unknown>): NormalisedFinding {
  const raw = JSON.parse(row.raw_json as string) as Record<string, unknown>;
  // Rehydrate Date fields that JSON.parse returns as strings
  return {
    ...(raw as unknown as NormalisedFinding),
    firstDetectedAt: new Date(raw.firstDetectedAt as string),
    lastUpdatedAt: new Date(raw.lastUpdatedAt as string),
    slaDueDate: raw.slaDueDate ? new Date(raw.slaDueDate as string) : undefined,
  };
}

// ── Database factory ──────────────────────────────────────────────────────────

export function createDb(path?: string): Database.Database {
  const dbPath = path ?? process.env.SQLITE_PATH ?? '/data/appsec.db';
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  // Run schema in a single exec — idempotent via IF NOT EXISTS
  db.exec(SCHEMA);
  // Migration: add schema_version column to pre-existing databases
  const hasSchemaVersion = (
    db.prepare(`SELECT COUNT(*) as cnt FROM pragma_table_info('findings') WHERE name = 'schema_version'`)
      .get() as { cnt: number }
  ).cnt > 0;
  if (!hasSchemaVersion) {
    db.exec(`ALTER TABLE findings ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 0`);
  }
  return db;
}

// ── Findings ──────────────────────────────────────────────────────────────────

const UPSERT_FINDING_SQL = `
  INSERT INTO findings (
    id, source, source_id, repo, cve_id, ghsa_id, cve_status,
    severity, state, fix_available, exploitability_score,
    sla_due_date, sla_breached, age_days,
    first_detected_at, last_updated_at, duplicate_of, raw_json,
    schema_version, updated_at
  ) VALUES (
    @id, @source, @source_id, @repo, @cve_id, @ghsa_id, @cve_status,
    @severity, @state, @fix_available, @exploitability_score,
    @sla_due_date, @sla_breached, @age_days,
    @first_detected_at, @last_updated_at, @duplicate_of, @raw_json,
    @schema_version, datetime('now')
  )
  ON CONFLICT(id) DO UPDATE SET
    source          = excluded.source,
    source_id       = excluded.source_id,
    repo            = excluded.repo,
    cve_id          = excluded.cve_id,
    ghsa_id         = excluded.ghsa_id,
    cve_status      = excluded.cve_status,
    severity        = excluded.severity,
    state           = excluded.state,
    fix_available   = excluded.fix_available,
    exploitability_score = excluded.exploitability_score,
    sla_due_date    = excluded.sla_due_date,
    sla_breached    = excluded.sla_breached,
    age_days        = excluded.age_days,
    first_detected_at = excluded.first_detected_at,
    last_updated_at = excluded.last_updated_at,
    duplicate_of    = excluded.duplicate_of,
    raw_json        = excluded.raw_json,
    schema_version  = excluded.schema_version,
    updated_at      = datetime('now')
`;

export function upsertFindings(db: Database.Database, result: DedupResult): void {
  const stmt = db.prepare(UPSERT_FINDING_SQL);
  const run = db.transaction((findings: NormalisedFinding[]) => {
    for (const f of findings) {
      stmt.run(serialiseFinding(f));
    }
  });
  run([...result.findings, ...result.suppressed]);
}

/** Upsert a single finding — used by the re-normalisation hook and dismiss action. */
export function upsertFinding(db: Database.Database, f: NormalisedFinding): void {
  db.prepare(UPSERT_FINDING_SQL).run(serialiseFinding(f));
}

/** Look up a single finding by its stable ID. Returns null if not found. */
export function getFindingById(
  db: Database.Database,
  id: string,
): NormalisedFinding | null {
  const row = db.prepare(
    `SELECT raw_json FROM findings WHERE id = ?`,
  ).get(id) as { raw_json: string } | undefined;
  return row ? deserialiseFinding({ raw_json: row.raw_json }) : null;
}

/**
 * Return all findings (including suppressed duplicates) whose schema_version
 * is below the supplied currentVersion. Used to drive re-normalisation.
 */
export function getStaleFindings(
  db: Database.Database,
  currentVersion: number,
): NormalisedFinding[] {
  return (
    db.prepare(
      `SELECT raw_json FROM findings WHERE schema_version < @version ORDER BY exploitability_score DESC`,
    ).all({ version: currentVersion }) as { raw_json: string }[]
  ).map((row) => deserialiseFinding({ raw_json: row.raw_json }));
}

export function getFindings(
  db: Database.Database,
  filters: FindingFilters = {},
): NormalisedFinding[] {
  const conditions: string[] = [];
  const params: Record<string, unknown> = {};

  if (!filters.includeDuplicates) {
    conditions.push('duplicate_of IS NULL');
  }
  if (filters.repo != null) {
    conditions.push('repo = @repo');
    params.repo = filters.repo;
  }
  if (filters.severity != null) {
    const severities = Array.isArray(filters.severity) ? filters.severity : [filters.severity];
    const placeholders = severities.map((_, i) => `@sev${i}`).join(', ');
    conditions.push(`severity IN (${placeholders})`);
    severities.forEach((s, i) => { params[`sev${i}`] = s; });
  }
  if (filters.state != null) {
    conditions.push('state = @state');
    params.state = filters.state;
  }
  if (filters.slaBreached != null) {
    conditions.push('sla_breached = @sla_breached');
    params.sla_breached = filters.slaBreached ? 1 : 0;
  }
  if (filters.source != null) {
    conditions.push('source = @source');
    params.source = filters.source;
  }
  if (filters.cveId != null) {
    conditions.push('cve_id = @cve_id');
    params.cve_id = filters.cveId;
  }

  const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const sql = `SELECT raw_json FROM findings ${where} ORDER BY exploitability_score DESC`;

  return (db.prepare(sql).all(params) as { raw_json: string }[])
    .map((row) => deserialiseFinding({ raw_json: row.raw_json }));
}

// ── CVE detail ────────────────────────────────────────────────────────────────

export function upsertCveDetail(db: Database.Database, cve: CveDetail): void {
  db.prepare(`
    INSERT INTO cve_detail (
      cve_id, cvss_score, cvss_vector, epss_score, epss_percentile,
      in_kev, description, raw_json, fetched_at
    ) VALUES (
      @cve_id, @cvss_score, @cvss_vector, @epss_score, @epss_percentile,
      @in_kev, @description, @raw_json, @fetched_at
    )
    ON CONFLICT(cve_id) DO UPDATE SET
      cvss_score      = excluded.cvss_score,
      cvss_vector     = excluded.cvss_vector,
      epss_score      = excluded.epss_score,
      epss_percentile = excluded.epss_percentile,
      in_kev          = excluded.in_kev,
      description     = excluded.description,
      raw_json        = excluded.raw_json,
      fetched_at      = excluded.fetched_at
  `).run({
    cve_id: cve.cveId,
    cvss_score: cve.cvssV3Score ?? null,
    cvss_vector: cve.cvssV3Vector ?? null,
    epss_score: cve.epssScore ?? null,
    epss_percentile: cve.epssPercentile ?? null,
    in_kev: cve.inKevCatalog ? 1 : 0,
    description: cve.description,
    raw_json: JSON.stringify(cve),
    fetched_at: new Date().toISOString(),
  });
}

export function getCveDetail(db: Database.Database, cveId: string): CveDetail | null {
  const row = db.prepare('SELECT raw_json FROM cve_detail WHERE cve_id = ?').get(cveId) as
    | { raw_json: string }
    | undefined;
  if (!row) return null;
  const raw = JSON.parse(row.raw_json) as Record<string, unknown>;
  return {
    ...(raw as unknown as CveDetail),
    publishedDate: new Date(raw.publishedDate as string),
    lastModifiedDate: new Date(raw.lastModifiedDate as string),
  };
}

// ── KEV catalog ───────────────────────────────────────────────────────────────

export function setKevCatalog(db: Database.Database, entries: KevEntry[]): void {
  const del = db.prepare('DELETE FROM kev_catalog');
  const ins = db.prepare(`
    INSERT OR REPLACE INTO kev_catalog (cve_id, vendor_project, product, vulnerability_name, date_added, due_date)
    VALUES (@cve_id, @vendor_project, @product, @vulnerability_name, @date_added, @due_date)
  `);
  db.transaction(() => {
    del.run();
    for (const e of entries) {
      ins.run({
        cve_id: e.cveId,
        vendor_project: e.vendorProject ?? null,
        product: e.product ?? null,
        vulnerability_name: e.vulnerabilityName ?? null,
        date_added: e.dateAdded ?? null,
        due_date: e.dueDate ?? null,
      });
    }
  })();
}

export function isInKev(db: Database.Database, cveId: string): boolean {
  const row = db.prepare('SELECT 1 FROM kev_catalog WHERE cve_id = ?').get(cveId);
  return row != null;
}

/** Seed the NVD client's in-memory KEV cache from the persisted catalog on startup. */
export function loadKevSet(db: Database.Database): Set<string> {
  const rows = db.prepare('SELECT cve_id FROM kev_catalog').all() as { cve_id: string }[];
  return new Set(rows.map((r) => r.cve_id));
}

// ── Trend snapshots ───────────────────────────────────────────────────────────

export function snapshotTrends(db: Database.Database): void {
  type CountRow = { severity: string; cnt: number };
  const counts = db.prepare(`
    SELECT severity, COUNT(*) as cnt
    FROM findings
    WHERE duplicate_of IS NULL AND state = 'open'
    GROUP BY severity
  `).all() as CountRow[];

  const byKey = Object.fromEntries(counts.map((r) => [r.severity, r.cnt]));

  const slaBreachedCount = (db.prepare(`
    SELECT COUNT(*) as cnt FROM findings
    WHERE duplicate_of IS NULL AND state = 'open' AND sla_breached = 1
  `).get() as { cnt: number }).cnt;

  const kevExposedCount = (db.prepare(`
    SELECT COUNT(*) as cnt FROM findings
    WHERE duplicate_of IS NULL AND state = 'open'
      AND cve_id IN (SELECT cve_id FROM kev_catalog)
  `).get() as { cnt: number }).cnt;

  db.prepare(`
    INSERT INTO trend_snapshots
      (snapshot_at, critical_count, high_count, medium_count, low_count, sla_breached_count, kev_exposed_count)
    VALUES (datetime('now'), @critical, @high, @medium, @low, @sla_breached, @kev_exposed)
  `).run({
    critical: byKey.critical ?? 0,
    high: byKey.high ?? 0,
    medium: byKey.medium ?? 0,
    low: (byKey.low ?? 0) + (byKey.info ?? 0),
    sla_breached: slaBreachedCount,
    kev_exposed: kevExposedCount,
  });
}

export function getTrends(db: Database.Database, days: number): TrendSnapshot[] {
  const rows = db.prepare(`
    SELECT * FROM trend_snapshots
    WHERE snapshot_at >= datetime('now', @offset)
    ORDER BY snapshot_at ASC
  `).all({ offset: `-${days} days` }) as Record<string, unknown>[];

  return rows.map((r) => ({
    snapshotAt: new Date(r.snapshot_at as string),
    criticalCount: r.critical_count as number,
    highCount: r.high_count as number,
    mediumCount: r.medium_count as number,
    lowCount: r.low_count as number,
    slaBreachedCount: r.sla_breached_count as number,
    kevExposedCount: r.kev_exposed_count as number,
  }));
}
