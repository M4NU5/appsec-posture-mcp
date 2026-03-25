import { Octokit } from '@octokit/rest';
import { paginateRest } from '@octokit/plugin-paginate-rest';
import { z } from 'zod';

const PaginatingOctokit = Octokit.plugin(paginateRest);

export type GitHubClient = InstanceType<typeof PaginatingOctokit>;

export function createGitHubClient(token?: string): GitHubClient {
  const auth = token ?? process.env.GITHUB_TOKEN;
  if (!auth) {
    throw new Error('GITHUB_TOKEN environment variable is required');
  }
  return new PaginatingOctokit({ auth });
}

// ── Zod schemas ──────────────────────────────────────────────────────────────

const DependabotAlertSchema = z.object({
  number: z.number(),
  state: z.string(),
  created_at: z.string(),
  auto_dismissed_at: z.string().nullable().optional(),
  security_advisory: z.object({
    ghsa_id: z.string(),
    cve_id: z.string().nullable().optional(),
    summary: z.string(),
    severity: z.string(),
  }).optional(),
  dependency: z.object({
    package: z.object({ name: z.string(), ecosystem: z.string() }).optional(),
    manifest_path: z.string().optional(),
  }).optional(),
  repository: z.object({ full_name: z.string() }).optional(),
});

const CodeScanningAlertSchema = z.object({
  number: z.number(),
  state: z.string(),
  created_at: z.string(),
  rule: z.object({
    id: z.string().nullable().optional(),
    severity: z.string().nullable().optional(),
    description: z.string().optional(),
  }).optional(),
  most_recent_instance: z.object({
    location: z.object({
      path: z.string().optional(),
      start_line: z.number().optional(),
    }).optional(),
  }).optional(),
  repository: z.object({ full_name: z.string() }).optional(),
});

const SecretScanningAlertSchema = z.object({
  number: z.number(),
  state: z.string(),
  created_at: z.string(),
  secret_type: z.string().optional(),
  validity: z.enum(['active', 'inactive', 'unknown']).optional(),
  resolution: z.string().nullable().optional(),
  repository: z.object({ full_name: z.string() }).optional(),
});

export type DependabotAlert = z.infer<typeof DependabotAlertSchema>;
export type CodeScanningAlert = z.infer<typeof CodeScanningAlertSchema>;
export type SecretScanningAlert = z.infer<typeof SecretScanningAlertSchema>;

// ── Helpers ──────────────────────────────────────────────────────────────────

function isRateLimitError(err: unknown): boolean {
  if (typeof err === 'object' && err !== null && 'status' in err) {
    const status = (err as { status: number }).status;
    return status === 403 || status === 429;
  }
  return false;
}

async function wrapRateLimit<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err: unknown) {
    if (isRateLimitError(err)) {
      throw new Error(`GitHub API rate limit exceeded: ${String(err)}`);
    }
    throw err;
  }
}

// ── Public API ───────────────────────────────────────────────────────────────

export async function fetchDependabotAlerts(
  client: GitHubClient,
  org: string,
  repo?: string,
): Promise<DependabotAlert[]> {
  return wrapRateLimit(async () => {
    let raw: unknown[];
    if (repo) {
      raw = await client.paginate('GET /repos/{owner}/{repo}/dependabot/alerts', {
        owner: org,
        repo,
        state: 'open',
        per_page: 100,
      });
    } else {
      raw = await client.paginate('GET /orgs/{org}/dependabot/alerts', {
        org,
        state: 'open',
        per_page: 100,
      });
    }
    return raw.map((item) => DependabotAlertSchema.parse(item));
  });
}

export async function fetchCodeScanningAlerts(
  client: GitHubClient,
  org: string,
  repo?: string,
): Promise<CodeScanningAlert[]> {
  return wrapRateLimit(async () => {
    let raw: unknown[];
    if (repo) {
      raw = await client.paginate('GET /repos/{owner}/{repo}/code-scanning/alerts', {
        owner: org,
        repo,
        state: 'open',
        per_page: 100,
      });
    } else {
      raw = await client.paginate('GET /orgs/{org}/code-scanning/alerts', {
        org,
        state: 'open',
        per_page: 100,
      });
    }
    return raw.map((item) => CodeScanningAlertSchema.parse(item));
  });
}

export async function fetchSecretScanningAlerts(
  client: GitHubClient,
  org: string,
  repo?: string,
): Promise<SecretScanningAlert[]> {
  return wrapRateLimit(async () => {
    let raw: unknown[];
    if (repo) {
      raw = await client.paginate('GET /repos/{owner}/{repo}/secret-scanning/alerts', {
        owner: org,
        repo,
        state: 'open',
        per_page: 100,
      });
    } else {
      raw = await client.paginate('GET /orgs/{org}/secret-scanning/alerts', {
        org,
        state: 'open',
        per_page: 100,
      });
    }
    return raw.map((item) => SecretScanningAlertSchema.parse(item));
  });
}
