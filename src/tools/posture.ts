import { z } from 'zod';
import { getFindings, getTrends } from '../cache/sqlite.js';
import { respond } from './types.js';
import type { ToolContext, Server } from './types.js';

export function registerPostureTools(server: Server, ctx: ToolContext): void {
  const { db, job } = ctx;

  server.tool(
    'get_security_posture',
    'Returns the overall application security risk picture: finding counts by severity, SLA breaches, KEV exposure, top risky repos, and 7-day trend. Always start here.',
    {},
    () => {
      const findings = getFindings(db, { state: 'open' });
      const lastRefreshedAt = job.lastRefreshedAt?.toISOString() ?? null;

      // Counts by severity
      const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;

      // SLA breaches
      const breached = findings.filter((f) => f.slaBreached);
      const oldestBreachDays = breached.length > 0
        ? Math.max(...breached.map((f) => f.ageDays))
        : null;

      // KEV exposure
      const kevExposed = findings.filter((f) => f.inKevCatalog);

      // Top 5 repos by total exploitability score
      const repoScores = new Map<string, number>();
      for (const f of findings) {
        repoScores.set(f.repo, (repoScores.get(f.repo) ?? 0) + f.exploitabilityScore);
      }
      const topRepos = [...repoScores.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([repo, totalScore]) => ({ repo, totalScore }));

      // 7-day trend
      const snapshots = getTrends(db, 7);
      const first = snapshots[0];
      const last = snapshots[snapshots.length - 1];
      const trend = first && last && snapshots.length > 1
        ? {
            criticalDelta: last.criticalCount - first.criticalCount,
            highDelta: last.highCount - first.highCount,
            mediumDelta: last.mediumCount - first.mediumCount,
            lowDelta: last.lowCount - first.lowCount,
            slaBreachedDelta: last.slaBreachedCount - first.slaBreachedCount,
            snapshotCount: snapshots.length,
          }
        : null;

      const data = {
        openFindings: bySeverity,
        totalOpen: findings.length,
        slaBreaches: { count: breached.length, oldestBreachDays },
        kevExposure: { count: kevExposed.length },
        topRiskyRepos: topRepos,
        trend7d: trend,
      };

      const breachWord = breached.length === 1 ? 'breach' : 'breaches';
      const summary =
        `${findings.length} open findings (${bySeverity.critical ?? 0} critical, ` +
        `${bySeverity.high ?? 0} high), ${breached.length} SLA ${breachWord}, ` +
        `${kevExposed.length} KEV-exposed.`;

      return respond(summary, data, { total: findings.length, lastRefreshedAt });
    },
  );
}
