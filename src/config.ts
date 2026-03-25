// Configuration loading and validation

export interface Config {
  /** GitHub personal access token or app token */
  githubToken: string;
  /** GitHub org slug to scan (required) */
  githubOrg: string;
  /** Comma-separated repo slugs to limit scope; if omitted, scans the whole org */
  githubRepos: string[];
  /** NVD API key (optional — increases rate limit from 5 to 50 req/30s) */
  nvdApiKey?: string;
  /** Path to the SQLite database file */
  sqlitePath: string;
  /** How often the background poller runs, in minutes */
  refreshIntervalMinutes: number;
  /** SLA thresholds in days per severity */
  slaThresholds: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  /** Grace period in hours before SLA clock starts (allows NVD enrichment lag) */
  slaGracePeriodHours: number;
  /** Transport mode: stdio for local dev, http for containerised deployment */
  transport: 'stdio' | 'http';
  /** HTTP port when transport === 'http' */
  port: number;
}

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function optionalInt(name: string, defaultValue: number): number {
  const raw = process.env[name];
  if (!raw) return defaultValue;
  const parsed = parseInt(raw, 10);
  if (isNaN(parsed) || parsed <= 0) {
    throw new Error(`Environment variable ${name} must be a positive integer, got: ${raw}`);
  }
  return parsed;
}

export function loadConfig(): Config {
  const githubToken = requiredEnv('GITHUB_TOKEN');
  const githubOrg = requiredEnv('GITHUB_ORG');

  const reposRaw = process.env.GITHUB_REPOS ?? '';
  const githubRepos = reposRaw
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);

  return {
    githubToken,
    githubOrg,
    githubRepos,
    nvdApiKey: process.env.NVD_API_KEY,
    sqlitePath: process.env.SQLITE_PATH ?? '/data/appsec.db',
    refreshIntervalMinutes: optionalInt('REFRESH_INTERVAL_MINUTES', 30),
    slaThresholds: {
      critical: optionalInt('SLA_CRITICAL_DAYS', 1),
      high: optionalInt('SLA_HIGH_DAYS', 7),
      medium: optionalInt('SLA_MEDIUM_DAYS', 30),
      low: optionalInt('SLA_LOW_DAYS', 90),
    },
    slaGracePeriodHours: optionalInt('SLA_GRACE_PERIOD_HOURS', 48),
    transport: (['stdio', 'http', 'sse'] as const).includes(
      (process.env.TRANSPORT ?? 'stdio') as 'stdio' | 'http' | 'sse',
    )
      ? ((process.env.TRANSPORT === 'sse' ? 'http' : process.env.TRANSPORT ?? 'stdio') as 'stdio' | 'http')
      : 'stdio',
    port: optionalInt('PORT', 3000),
  };
}
