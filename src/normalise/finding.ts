import type { DependabotAlert, CodeScanningAlert, SecretScanningAlert } from '../clients/github.js';
import type { CveDetail } from '../clients/nvd.js';
import { normaliseSeverity, secretScanningTierSeverity } from './severity.js';
import { computeExploitabilityScore, computeSlaStatus, DEFAULT_SLA_GRACE_PERIOD_HOURS, DEFAULT_SLA_THRESHOLDS, type SlaThresholds } from './exploitability.js';

export type { SlaThresholds };

// ── Canonical type ───────────────────────────────────────────────────────────

export type CveStatus = 'published' | 'rejected' | 'disputed';

export function mapCveStatus(nvdVulnStatus?: string): CveStatus | undefined {
  if (!nvdVulnStatus) return undefined;
  const s = nvdVulnStatus.toLowerCase();
  if (s === 'rejected') return 'rejected';
  if (s === 'disputed') return 'disputed';
  if (s === 'published' || s === 'analyzed' || s === 'modified') return 'published';
  // Awaiting Analysis, Undergoing Analysis, etc. → published (real, just not fully processed)
  return 'published';
}

export function isRejectedCve(finding: NormalisedFinding): boolean {
  return finding.cveStatus === 'rejected';
}

export interface NormalisedFinding {
  id: string;
  source: 'dependabot' | 'code_scanning' | 'secret_scanning' | 'osv';
  sourceId: string;
  cveId?: string;
  ghsaId?: string;
  cveStatus?: CveStatus;
  duplicateOf?: string;   // id of the primary finding this record was suppressed in favour of
  repo: string;
  filePath?: string;
  lineNumber?: number;
  dependency?: {
    package: string;
    ecosystem: string;
    currentVersion: string;
    fixedVersion?: string;
    scope: 'runtime' | 'development';
  };
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore?: number;
  cvssVector?: string;
  epssScore?: number;
  epssPercentile?: number;
  inKevCatalog: boolean;
  cweIds: string[];
  state: 'open' | 'dismissed' | 'fixed' | 'auto_dismissed';
  dismissedReason?: string;
  firstDetectedAt: Date;
  lastUpdatedAt: Date;
  title: string;
  description: string;
  remediation?: string;
  fixAvailable: boolean;
  exploitabilityScore: number;
  slaDueDate?: Date;
  slaBreached: boolean;
  ageDays: number;
}

// ── Shared helpers ───────────────────────────────────────────────────────────

function stableId(source: NormalisedFinding['source'], repo: string, sourceId: string): string {
  return `${source}:${repo}:${sourceId}`;
}

function ageDays(firstDetectedAt: Date): number {
  return Math.floor((Date.now() - firstDetectedAt.getTime()) / 86_400_000);
}

function mapState(raw: string): NormalisedFinding['state'] {
  switch (raw) {
    case 'dismissed': return 'dismissed';
    case 'fixed': return 'fixed';
    case 'auto_dismissed': return 'auto_dismissed';
    default: return 'open';
  }
}

function finaliseFinding(
  partial: Omit<NormalisedFinding, 'exploitabilityScore' | 'slaDueDate' | 'slaBreached' | 'ageDays'>,
  thresholds: SlaThresholds,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
): NormalisedFinding {
  const age = ageDays(partial.firstDetectedAt);
  const exploitabilityScore = computeExploitabilityScore({ ...partial, ageDays: age });
  const { dueDate, breached } = computeSlaStatus(partial.firstDetectedAt, partial.severity, thresholds, gracePeriodHours);
  return {
    ...partial,
    exploitabilityScore,
    slaDueDate: dueDate,
    slaBreached: breached,
    ageDays: age,
  };
}

// ── Re-normalise (recompute computed fields from stored data) ─────────────────

/**
 * Re-run all computed fields (exploitabilityScore, slaDueDate, slaBreached, ageDays)
 * on a previously normalised finding. Used when the normalisation schema version
 * changes — avoids re-fetching from external APIs.
 */
export function reNormaliseFinding(
  f: NormalisedFinding,
  thresholds: SlaThresholds = DEFAULT_SLA_THRESHOLDS,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
): NormalisedFinding {
  return finaliseFinding(f, thresholds, gracePeriodHours);
}

// ── Normalise functions ──────────────────────────────────────────────────────

export function normaliseDependabotAlert(
  alert: DependabotAlert,
  repo: string,
  cveDetail?: CveDetail,
  thresholds: SlaThresholds = DEFAULT_SLA_THRESHOLDS,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
  osvFixedVersion?: string,
): NormalisedFinding {
  const sourceId = String(alert.number);
  const ghsaId = alert.security_advisory?.ghsa_id;
  const cveId = alert.security_advisory?.cve_id ?? cveDetail?.cveId;

  const rawSeverity = alert.security_advisory?.severity ?? 'low';
  const severity = normaliseSeverity('dependabot', rawSeverity, cveDetail?.cvssV3Score);

  const firstDetectedAt = new Date(alert.created_at);

  const pkg = alert.dependency?.package;
  const dependency: NormalisedFinding['dependency'] = pkg
    ? {
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        currentVersion: '',
        fixedVersion: osvFixedVersion,  // supplied by OSV batch enrichment in poller
        scope: 'runtime' as const,
      }
    : undefined;

  const title = alert.security_advisory
    ? `${alert.security_advisory.ghsa_id}: ${alert.security_advisory.summary}`
    : `Dependabot alert #${sourceId}`;

  const cveStatus = mapCveStatus(cveDetail?.status);

  const partial: Omit<NormalisedFinding, 'exploitabilityScore' | 'slaDueDate' | 'slaBreached' | 'ageDays'> = {
    id: stableId('dependabot', repo, sourceId),
    source: 'dependabot',
    sourceId,
    cveId,
    ghsaId,
    cveStatus,
    repo,
    dependency,
    severity,
    cvssScore: cveDetail?.cvssV3Score,
    cvssVector: cveDetail?.cvssV3Vector,
    epssScore: cveDetail?.epssScore,
    epssPercentile: cveDetail?.epssPercentile,
    inKevCatalog: cveDetail?.inKevCatalog ?? false,
    cweIds: cveDetail?.cweIds ?? [],
    state: alert.auto_dismissed_at ? 'auto_dismissed' : mapState(alert.state),
    firstDetectedAt,
    lastUpdatedAt: firstDetectedAt,
    title,
    description: alert.security_advisory?.summary ?? '',
    fixAvailable: !!(dependency?.fixedVersion),
  };

  return finaliseFinding(partial, thresholds, gracePeriodHours);
}

export function normaliseCodeScanningAlert(
  alert: CodeScanningAlert,
  repo: string,
  thresholds: SlaThresholds = DEFAULT_SLA_THRESHOLDS,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
): NormalisedFinding {
  const sourceId = String(alert.number);
  const rawSeverity = alert.rule?.severity ?? 'medium';
  const severity = normaliseSeverity('code_scanning', rawSeverity);

  const location = alert.most_recent_instance?.location;
  const firstDetectedAt = new Date(alert.created_at);

  const title = alert.rule?.description
    ? `${alert.rule.id ?? 'Rule'}: ${alert.rule.description}`
    : `Code scanning alert #${sourceId}`;

  const partial: Omit<NormalisedFinding, 'exploitabilityScore' | 'slaDueDate' | 'slaBreached' | 'ageDays'> = {
    id: stableId('code_scanning', repo, sourceId),
    source: 'code_scanning',
    sourceId,
    repo,
    filePath: location?.path,
    lineNumber: location?.start_line,
    severity,
    inKevCatalog: false,
    cweIds: [],
    state: mapState(alert.state),
    firstDetectedAt,
    lastUpdatedAt: firstDetectedAt,
    title,
    description: alert.rule?.description ?? '',
    fixAvailable: !!(alert.rule?.description),
  };

  return finaliseFinding(partial, thresholds, gracePeriodHours);
}

export function normaliseSecretScanningAlert(
  alert: SecretScanningAlert,
  repo: string,
  thresholds: SlaThresholds = DEFAULT_SLA_THRESHOLDS,
  gracePeriodHours: number = DEFAULT_SLA_GRACE_PERIOD_HOURS,
): NormalisedFinding {
  const sourceId = String(alert.number);
  const firstDetectedAt = new Date(alert.created_at);
  const severity = secretScanningTierSeverity(alert.secret_type, alert.validity);

  const partial: Omit<NormalisedFinding, 'exploitabilityScore' | 'slaDueDate' | 'slaBreached' | 'ageDays'> = {
    id: stableId('secret_scanning', repo, sourceId),
    source: 'secret_scanning',
    sourceId,
    repo,
    severity,
    inKevCatalog: false,
    cweIds: [],
    state: mapState(alert.state ?? 'open'),
    dismissedReason: alert.resolution ?? undefined,
    firstDetectedAt,
    lastUpdatedAt: firstDetectedAt,
    title: `Exposed secret: ${alert.secret_type ?? 'unknown'}`,
    description: `Secret type: ${alert.secret_type ?? 'unknown'}`,
    fixAvailable: false,
  };

  return finaliseFinding(partial, thresholds, gracePeriodHours);
}
