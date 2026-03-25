import type Database from 'better-sqlite3';
import type { Config } from './config.js';
import { createGitHubClient } from './clients/github.js';
import {
  fetchDependabotAlerts,
  fetchCodeScanningAlerts,
  fetchSecretScanningAlerts,
} from './clients/github.js';
import { createNvdClient } from './clients/nvd.js';
import { extractDependencyInventory, queryPackageBatch } from './clients/osv.js';
import type { OsvVulnerability } from './clients/osv.js';
import {
  normaliseDependabotAlert,
  normaliseCodeScanningAlert,
  normaliseSecretScanningAlert,
} from './normalise/finding.js';
import type { NormalisedFinding } from './normalise/finding.js';
import { deduplicateFindings } from './normalise/dedup.js';
import {
  upsertFindings,
  upsertCveDetail,
  snapshotTrends,
} from './cache/sqlite.js';
import { reNormaliseAll } from './normalise/renormalise.js';

// ── RefreshJob ────────────────────────────────────────────────────────────────

export class RefreshJob {
  private intervalHandle: ReturnType<typeof setInterval> | null = null;
  private refreshInProgress: Promise<void> | null = null;
  lastRefreshedAt: Date | null = null;

  constructor(
    private readonly db: Database.Database,
    private readonly config: Config,
  ) {}

  /** Start the poller: await the initial seed, then schedule recurring refreshes. */
  async start(): Promise<void> {
    if (this.intervalHandle !== null) return; // already running

    // Await the first refresh so the cache is warm before the MCP server opens
    await this.runRefresh();

    const intervalMs = this.config.refreshIntervalMinutes * 60_000;
    this.intervalHandle = setInterval(() => {
      this.refreshInProgress = this.runRefresh();
    }, intervalMs);
  }

  /** Stop the poller and wait for any in-progress refresh to complete. */
  async stop(): Promise<void> {
    if (this.intervalHandle !== null) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
    }
    if (this.refreshInProgress) {
      await this.refreshInProgress;
      this.refreshInProgress = null;
    }
  }

  // ── Core refresh ───────────────────────────────────────────────────────────

  async runRefresh(): Promise<void> {
    const startedAt = new Date();
    console.error(`[poller] refresh started at ${startedAt.toISOString()}`);

    const ghClient = createGitHubClient(this.config.githubToken);
    const nvd = createNvdClient(this.config.nvdApiKey);
    const slaThresholds = this.config.slaThresholds;
    const gracePeriodHours = this.config.slaGracePeriodHours;

    const targets = this.config.githubRepos.length > 0
      ? this.config.githubRepos
      : [undefined]; // undefined → org-level scan

    // ── Step 1: fetch GitHub alerts ──────────────────────────────────────────

    const [depResults, codeResults, secretResults] = await Promise.allSettled([
      Promise.all(
        targets.map((repo) =>
          fetchDependabotAlerts(ghClient, this.config.githubOrg, repo)
            .catch((err) => {
              console.error(`[poller] dependabot fetch failed (repo=${repo ?? 'org'}):`, err);
              return [];
            }),
        ),
      ),
      Promise.all(
        targets.map((repo) =>
          fetchCodeScanningAlerts(ghClient, this.config.githubOrg, repo)
            .catch((err) => {
              console.error(`[poller] code_scanning fetch failed (repo=${repo ?? 'org'}):`, err);
              return [];
            }),
        ),
      ),
      Promise.all(
        targets.map((repo) =>
          fetchSecretScanningAlerts(ghClient, this.config.githubOrg, repo)
            .catch((err) => {
              console.error(`[poller] secret_scanning fetch failed (repo=${repo ?? 'org'}):`, err);
              return [];
            }),
        ),
      ),
    ]);

    const depAlerts = depResults.status === 'fulfilled' ? depResults.value.flat() : [];
    const codeAlerts = codeResults.status === 'fulfilled' ? codeResults.value.flat() : [];
    const secretAlerts = secretResults.status === 'fulfilled' ? secretResults.value.flat() : [];

    if (depResults.status === 'rejected') {
      console.error('[poller] dependabot fetch failed entirely:', depResults.reason);
    }
    if (codeResults.status === 'rejected') {
      console.error('[poller] code_scanning fetch failed entirely:', codeResults.reason);
    }
    if (secretResults.status === 'rejected') {
      console.error('[poller] secret_scanning fetch failed entirely:', secretResults.reason);
    }

    // ── Step 2: OSV batch query for fixedVersion enrichment ──────────────────

    const depInventory = extractDependencyInventory(depAlerts);
    let osvMap = new Map<string, OsvVulnerability[]>();
    try {
      osvMap = await queryPackageBatch(depInventory);
    } catch (err) {
      console.error('[poller] OSV batch query failed, skipping fix-version enrichment:', err);
    }

    // ── Step 3: NVD CVE lookups for unique CVE IDs ───────────────────────────

    const cveIds = new Set<string>();
    for (const alert of depAlerts) {
      const cveId = alert.security_advisory?.cve_id;
      if (cveId) cveIds.add(cveId);
    }

    const cveDetailMap = new Map<string, import('./clients/nvd.js').CveDetail>();
    for (const cveId of cveIds) {
      try {
        const detail = await nvd.lookupCve(cveId);
        if (detail) {
          cveDetailMap.set(cveId, detail);
          upsertCveDetail(this.db, detail);
        }
      } catch (err) {
        console.error(`[poller] NVD lookup failed for ${cveId}:`, err);
      }
    }

    // ── Step 4: Normalise all findings ───────────────────────────────────────

    const allFindings: NormalisedFinding[] = [];

    // Dependabot alerts — enriched with NVD CVE detail + OSV fixedVersion
    for (const alert of depAlerts) {
      const repo = alert.repository?.full_name ?? this.config.githubOrg;
      const cveId = alert.security_advisory?.cve_id ?? undefined;
      const cveDetail = cveId ? cveDetailMap.get(cveId) : undefined;

      // Resolve OSV fixedVersion for this package (if OSV batch succeeded)
      const pkg = alert.dependency?.package;
      const osvFixedVersion = pkg && osvMap.size > 0
        ? osvMap.get(`${pkg.ecosystem}:${pkg.name}`)?.[0]?.affectedPackages?.[0]?.fixedVersion
        : undefined;

      allFindings.push(
        normaliseDependabotAlert(alert, repo, cveDetail, slaThresholds, gracePeriodHours, osvFixedVersion),
      );
    }

    // Code scanning alerts
    for (const alert of codeAlerts) {
      const repo = alert.repository?.full_name ?? this.config.githubOrg;
      allFindings.push(
        normaliseCodeScanningAlert(alert, repo, slaThresholds, gracePeriodHours),
      );
    }

    // Secret scanning alerts
    for (const alert of secretAlerts) {
      const repo = alert.repository?.full_name ?? this.config.githubOrg;
      allFindings.push(
        normaliseSecretScanningAlert(alert, repo, slaThresholds, gracePeriodHours),
      );
    }

    // ── Step 5: Deduplicate and persist ──────────────────────────────────────

    const dedupResult = deduplicateFindings(allFindings);
    upsertFindings(this.db, dedupResult);

    // Re-normalise any stale findings from previous cycles (schema version bump)
    reNormaliseAll(this.db, slaThresholds, gracePeriodHours);

    snapshotTrends(this.db);

    this.lastRefreshedAt = new Date();
    const durationMs = this.lastRefreshedAt.getTime() - startedAt.getTime();
    console.error(
      `[poller] refresh complete — ${dedupResult.findings.length} findings, ` +
      `${dedupResult.suppressed.length} suppressed, ${durationMs}ms`,
    );
  }
}
