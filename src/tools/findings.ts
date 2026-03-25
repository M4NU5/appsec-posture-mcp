import { z } from 'zod';
import { getFindings } from '../cache/sqlite.js';
import { respond } from './types.js';
import type { ToolContext, Server } from './types.js';
import type { NormalisedFinding } from '../normalise/finding.js';

// ── Shared projection ─────────────────────────────────────────────────────────

function projectFinding(f: NormalisedFinding) {
  return {
    id: f.id,
    source: f.source,
    repo: f.repo,
    cveId: f.cveId,
    ghsaId: f.ghsaId,
    severity: f.severity,
    state: f.state,
    exploitabilityScore: f.exploitabilityScore,
    epssScore: f.epssScore,
    epssPercentile: f.epssPercentile,
    inKevCatalog: f.inKevCatalog,
    ageDays: f.ageDays,
    slaBreached: f.slaBreached,
    slaDueDate: f.slaDueDate?.toISOString() ?? null,
    fixAvailable: f.fixAvailable,
    fixedVersion: f.dependency?.fixedVersion ?? null,
    title: f.title,
    filePath: f.filePath ?? null,
    lineNumber: f.lineNumber ?? null,
    dependency: f.dependency
      ? { package: f.dependency.package, ecosystem: f.dependency.ecosystem, currentVersion: f.dependency.currentVersion, fixedVersion: f.dependency.fixedVersion ?? null }
      : null,
  };
}

// ── Tool registration ─────────────────────────────────────────────────────────

export function registerFindingsTools(server: Server, ctx: ToolContext): void {
  const { db, job } = ctx;
  const lastRefreshedAt = () => job.lastRefreshedAt?.toISOString() ?? null;

  // ── get_critical_findings ──────────────────────────────────────────────────

  server.tool(
    'get_critical_findings',
    'Returns critical and high severity open findings ranked by exploitability score. Use this to answer "what should we fix first?"',
    {
      repo: z.string().optional().describe('Limit to a specific repo (e.g. "org/repo")'),
      minExploitabilityScore: z.number().min(0).max(100).optional().describe('Only return findings with score >= this value'),
      kevOnly: z.boolean().optional().describe('If true, only return findings in the CISA KEV catalog'),
    },
    ({ repo, minExploitabilityScore, kevOnly }) => {
      let findings = getFindings(db, { severity: ['critical', 'high'], state: 'open', repo });
      if (minExploitabilityScore != null) {
        findings = findings.filter((f) => f.exploitabilityScore >= minExploitabilityScore);
      }
      if (kevOnly) {
        findings = findings.filter((f) => f.inKevCatalog);
      }
      // getFindings already orders by exploitabilityScore DESC
      const data = findings.map(projectFinding);
      const summary = `${findings.length} critical/high findings${repo ? ` in ${repo}` : ''}${kevOnly ? ', KEV only' : ''}.`;
      return respond(summary, data, {
        total: findings.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { repo, minExploitabilityScore, kevOnly },
      });
    },
  );

  // ── get_findings_by_repo ───────────────────────────────────────────────────

  server.tool(
    'get_findings_by_repo',
    'Returns all findings for a specific repository, grouped by source (Dependabot, code scanning, secret scanning, OSV).',
    {
      repo: z.string().describe('Repository slug, e.g. "org/repo"'),
      severity: z.array(z.enum(['critical', 'high', 'medium', 'low', 'info'])).optional().describe('Filter by severity levels'),
      state: z.enum(['open', 'all']).default('open').describe('Finding state filter'),
    },
    ({ repo, severity, state }) => {
      const filters = {
        repo,
        ...(severity?.length ? { severity } : {}),
        ...(state !== 'all' ? { state: 'open' } : {}),
      };
      const findings = getFindings(db, filters);

      const grouped: Record<string, ReturnType<typeof projectFinding>[]> = {};
      for (const f of findings) {
        (grouped[f.source] ??= []).push(projectFinding(f));
      }

      const summary = `${findings.length} findings in ${repo} across ${Object.keys(grouped).length} source(s).`;
      return respond(summary, { bySource: grouped }, {
        total: findings.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { repo, severity, state },
      });
    },
  );

  // ── get_findings_by_package ────────────────────────────────────────────────

  server.tool(
    'get_findings_by_package',
    'Returns all findings related to a specific package across all repos. Useful for "which repos are running a vulnerable version of X?"',
    {
      packageName: z.string().describe('Package name to search for, e.g. "express", "lodash"'),
      ecosystem: z.string().optional().describe('Ecosystem filter, e.g. "npm", "PyPI", "Go"'),
    },
    ({ packageName, ecosystem }) => {
      // Fetch dependency-source findings and post-filter by package name
      const depbot = getFindings(db, { state: 'open', source: 'dependabot' });
      const osv = getFindings(db, { state: 'open', source: 'osv' });
      const all = [...depbot, ...osv];

      const nameLower = packageName.toLowerCase();
      const ecosystemLower = ecosystem?.toLowerCase();

      const matches = all.filter((f) => {
        if (!f.dependency) return false;
        if (!f.dependency.package.toLowerCase().includes(nameLower)) return false;
        if (ecosystemLower && f.dependency.ecosystem.toLowerCase() !== ecosystemLower) return false;
        return true;
      });

      // Sort by exploitabilityScore desc (already sorted per-source, merge-sort isn't needed)
      matches.sort((a, b) => b.exploitabilityScore - a.exploitabilityScore);

      const repos = [...new Set(matches.map((f) => f.repo))];
      const summary = `${matches.length} finding(s) for package "${packageName}" across ${repos.length} repo(s).`;
      return respond(summary, matches.map(projectFinding), {
        total: matches.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { packageName, ecosystem },
      });
    },
  );

  // ── get_secret_exposures ───────────────────────────────────────────────────

  server.tool(
    'get_secret_exposures',
    'Returns secret scanning alerts. Active secrets are always high-priority regardless of EPSS score.',
    {
      repo: z.string().optional().describe('Limit to a specific repo'),
      state: z.enum(['open', 'all']).default('open').describe('Alert state filter'),
    },
    ({ repo, state }) => {
      const findings = getFindings(db, {
        source: 'secret_scanning',
        repo,
        ...(state !== 'all' ? { state: 'open' } : {}),
      });

      const data = findings.map((f) => ({
        id: f.id,
        repo: f.repo,
        title: f.title,
        severity: f.severity,
        state: f.state,
        ageDays: f.ageDays,
        slaBreached: f.slaBreached,
        exploitabilityScore: f.exploitabilityScore,
        dismissedReason: f.dismissedReason ?? null,
      }));

      const summary = `${findings.length} secret exposure(s)${repo ? ` in ${repo}` : ''}.`;
      return respond(summary, data, {
        total: findings.length,
        lastRefreshedAt: lastRefreshedAt(),
        queryParams: { repo, state },
      });
    },
  );
}
