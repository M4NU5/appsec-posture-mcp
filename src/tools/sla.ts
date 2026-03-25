import { z } from 'zod';
import { getFindings, getTrends } from '../cache/sqlite.js';
import { respond } from './types.js';
import type { ToolContext, Server } from './types.js';

export function registerSlaTools(server: Server, ctx: ToolContext): void {
  const { db, job } = ctx;
  const lastRefreshedAt = () => job.lastRefreshedAt?.toISOString() ?? null;

  // ── get_sla_breaches ───────────────────────────────────────────────────────

  server.tool(
    'get_sla_breaches',
    'Returns all open findings that have exceeded their SLA remediation deadline, sorted by oldest breach first. Use this to identify what is most overdue.',
    {
      repo: z.string().optional().describe('Limit to a specific repo'),
      severity: z.array(z.enum(['critical', 'high', 'medium', 'low'])).optional().describe('Filter by severity levels'),
    },
    ({ repo, severity }) => {
      const findings = getFindings(db, {
        slaBreached: true,
        state: 'open',
        repo,
        ...(severity?.length ? { severity } : {}),
      });

      // Sort oldest breach first (highest ageDays first)
      const sorted = [...findings].sort((a, b) => b.ageDays - a.ageDays);

      const data = sorted.map((f) => {
        const daysOverdue = f.slaDueDate
          ? Math.max(0, Math.floor((Date.now() - f.slaDueDate.getTime()) / 86_400_000))
          : null;
        return {
          id: f.id,
          repo: f.repo,
          source: f.source,
          cveId: f.cveId ?? null,
          severity: f.severity,
          exploitabilityScore: f.exploitabilityScore,
          ageDays: f.ageDays,
          slaDueDate: f.slaDueDate?.toISOString() ?? null,
          daysOverdue,
          fixAvailable: f.fixAvailable,
          fixedVersion: f.dependency?.fixedVersion ?? null,
          title: f.title,
        };
      });

      const worstDaysOverdue = data[0]?.daysOverdue ?? null;
      const summary = `${findings.length} SLA breach(es)${repo ? ` in ${repo}` : ''}. Oldest is ${worstDaysOverdue ?? 'unknown'} day(s) overdue.`;
      return respond(summary, data, {
        total: findings.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { repo, severity },
      });
    },
  );

  // ── get_finding_trends ─────────────────────────────────────────────────────

  server.tool(
    'get_finding_trends',
    'Returns the security posture trend over time — open finding counts by severity across historical snapshots. Use this to answer "are things getting better or worse?"',
    {
      period: z.enum(['7d', '30d', '90d']).default('30d').describe('Lookback window for the trend data'),
    },
    ({ period }) => {
      const days = period === '7d' ? 7 : period === '30d' ? 30 : 90;
      const snapshots = getTrends(db, days);

      const series = snapshots.map((s) => ({
        snapshotAt: s.snapshotAt.toISOString(),
        critical: s.criticalCount,
        high: s.highCount,
        medium: s.mediumCount,
        low: s.lowCount,
        slaBreached: s.slaBreachedCount,
        kevExposed: s.kevExposedCount,
      }));

      const first = snapshots[0];
      const last = snapshots[snapshots.length - 1];
      const delta = first && last && snapshots.length > 1
        ? {
            criticalDelta: last.criticalCount - first.criticalCount,
            highDelta: last.highCount - first.highCount,
            mediumDelta: last.mediumCount - first.mediumCount,
            lowDelta: last.lowCount - first.lowCount,
            slaBreachedDelta: last.slaBreachedCount - first.slaBreachedCount,
          }
        : null;

      const improving =
        delta != null &&
        delta.criticalDelta <= 0 &&
        delta.highDelta <= 0 &&
        (delta.criticalDelta + delta.highDelta) < 0;

      const summary = snapshots.length < 2
        ? `Only ${snapshots.length} snapshot(s) available — not enough data for a trend yet.`
        : improving
          ? `Posture is improving over the last ${period}: critical and high findings are decreasing.`
          : `Posture is ${delta?.criticalDelta === 0 && delta?.highDelta === 0 ? 'stable' : 'worsening'} over the last ${period}.`;

      return respond(summary, { snapshots: series, delta }, {
        total: snapshots.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { period },
      });
    },
  );
}
