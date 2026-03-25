import { z } from 'zod';
import { getFindingById, upsertFinding } from '../cache/sqlite.js';
import { createGitHubClient } from '../clients/github.js';
import { reNormaliseAll } from '../normalise/renormalise.js';
import { NORMALISATION_SCHEMA_VERSION } from '../normalise/version.js';
import { respond, respondError } from './types.js';
import type { ToolContext, Server } from './types.js';

export function registerActionsTools(server: Server, ctx: ToolContext): void {
  const { db, job, config } = ctx;
  const lastRefreshedAt = () => job.lastRefreshedAt?.toISOString() ?? null;

  // ── dismiss_finding ────────────────────────────────────────────────────────

  server.tool(
    'dismiss_finding',
    'Dismisses a security alert on GitHub and updates the local cache immediately. Use when a finding is a false positive, not applicable, or has an accepted risk.',
    {
      source: z.enum(['dependabot', 'code_scanning', 'secret_scanning']).describe('Alert source'),
      repo: z.string().describe('Repository slug, e.g. "org/repo"'),
      alertNumber: z.number().int().positive().describe('The alert number as shown in GitHub'),
      reason: z.string().min(1).describe(
        'Dismissal reason. For Dependabot use: tolerable_risk, no_bandwidth, not_used, inaccurate, fix_started. ' +
        'For code scanning use: false positive, won\'t fix, used in tests. ' +
        'For secret scanning use: used in tests, false_positive, revoked, pattern_deleted, pattern_edited, won\'t fix.',
      ),
    },
    async ({ source, repo, alertNumber, reason }) => {
      // Validate the finding exists in local cache
      const findingId = `${source}:${repo}:${alertNumber}`;
      const cached = getFindingById(db, findingId);

      if (!cached) {
        return respondError(`Finding ${findingId} not found in local cache. Verify source, repo, and alert number.`);
      }
      if (cached.state !== 'open') {
        return respondError(`Finding ${findingId} is already in state "${cached.state}", not open.`);
      }

      const [owner, repoName] = repo.split('/');
      if (!owner || !repoName) {
        return respondError(`Invalid repo format "${repo}". Expected "owner/repo".`);
      }

      const client = createGitHubClient(config.githubToken);

      try {
        if (source === 'dependabot') {
          await client.request('PATCH /repos/{owner}/{repo}/dependabot/alerts/{alert_number}', {
            owner, repo: repoName, alert_number: alertNumber,
            state: 'dismissed',
            dismissed_reason: reason as never,
            dismissed_comment: `Dismissed via AppSec Posture MCP`,
          });
        } else if (source === 'code_scanning') {
          await client.request('PATCH /repos/{owner}/{repo}/code-scanning/alerts/{alert_number}', {
            owner, repo: repoName, alert_number: alertNumber,
            state: 'dismissed',
            dismissed_reason: reason as never,
            dismissed_comment: `Dismissed via AppSec Posture MCP`,
          });
        } else {
          await client.request('PATCH /repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}', {
            owner, repo: repoName, alert_number: alertNumber,
            state: 'resolved' as const,
            resolution: reason as never,
          });
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return respondError(`GitHub API call failed: ${message}`);
      }

      // Update local cache immediately — don't wait for next poll
      upsertFinding(db, { ...cached, state: 'dismissed', dismissedReason: reason });

      return respond(
        `Finding ${findingId} dismissed successfully.`,
        { findingId, source, repo, alertNumber, reason, newState: 'dismissed' },
        { total: 1, lastRefreshedAt: lastRefreshedAt() },
      );
    },
  );

  // ── re_normalise ───────────────────────────────────────────────────────────

  server.tool(
    're_normalise',
    'Re-runs exploitability scores, SLA calculations, and age fields on all cached findings using the current formula. Useful after a schema version bump without waiting for the next poll cycle.',
    {},
    () => {
      const result = reNormaliseAll(db, config.slaThresholds, config.slaGracePeriodHours);
      const summary = result.updated > 0
        ? `Re-normalised ${result.updated} finding(s) to schema version ${NORMALISATION_SCHEMA_VERSION}.`
        : `All findings are already at schema version ${NORMALISATION_SCHEMA_VERSION}. Nothing to update.`;
      return respond(summary, { updated: result.updated, schemaVersion: NORMALISATION_SCHEMA_VERSION }, {
        total: result.updated,
        lastRefreshedAt: lastRefreshedAt(),
      });
    },
  );
}
