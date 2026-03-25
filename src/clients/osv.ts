import { z } from 'zod';
import type { DependabotAlert } from './github.js';

// ── Types ────────────────────────────────────────────────────────────────────

export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'Maven' | 'crates.io' | 'RubyGems';

export interface OsvVulnerability {
  id: string;
  aliases: string[];
  summary: string;
  severity?: string;
  affectedPackages: {
    ecosystem: Ecosystem;
    name: string;
    affectedVersionRanges: string[];
    fixedVersion?: string;
  }[];
  publishedAt: Date;
  modifiedAt: Date;
}

export interface PackageRef {
  name: string;
  ecosystem: Ecosystem;
  version?: string;
}

// ── Zod schemas ──────────────────────────────────────────────────────────────

const OsvAffectedRangeSchema = z.object({
  type: z.string(),
  events: z.array(z.object({
    introduced: z.string().optional(),
    fixed: z.string().optional(),
    last_affected: z.string().optional(),
  })).optional(),
});

const OsvAffectedSchema = z.object({
  package: z.object({
    name: z.string(),
    ecosystem: z.string(),
  }).optional(),
  ranges: z.array(OsvAffectedRangeSchema).optional(),
  versions: z.array(z.string()).optional(),
});

const OsvVulnSchema = z.object({
  id: z.string(),
  aliases: z.array(z.string()).optional(),
  summary: z.string().optional(),
  severity: z.array(z.object({
    type: z.string(),
    score: z.string(),
  })).optional(),
  affected: z.array(OsvAffectedSchema).optional(),
  published: z.string(),
  modified: z.string(),
});

const OsvQueryResponseSchema = z.object({
  vulns: z.array(OsvVulnSchema).optional(),
});

// ── Helpers ──────────────────────────────────────────────────────────────────

const OSV_BASE = 'https://api.osv.dev/v1';
const BATCH_SIZE = 20;
const MAX_RETRIES = 3;

async function fetchWithRetry(url: string, init?: RequestInit): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
    try {
      const res = await fetch(url, init);
      if (res.ok) return res;
      if (res.status >= 500) {
        lastErr = new Error(`OSV HTTP ${res.status}`);
        await new Promise((r) => setTimeout(r, 200 * 2 ** attempt));
        continue;
      }
      // 4xx — not retryable
      throw new Error(`OSV HTTP ${res.status}: ${await res.text()}`);
    } catch (err) {
      lastErr = err;
      if (attempt < MAX_RETRIES - 1) {
        await new Promise((r) => setTimeout(r, 200 * 2 ** attempt));
      }
    }
  }
  throw lastErr;
}

function mapOsvVuln(raw: z.infer<typeof OsvVulnSchema>): OsvVulnerability {
  const affectedPackages = (raw.affected ?? [])
    .filter((a) => a.package != null)
    .map((a) => {
      const ranges = (a.ranges ?? [])
        .filter((r) => r.type === 'SEMVER' || r.type === 'ECOSYSTEM')
        .map((r) => {
          const events = r.events ?? [];
          const intro = events.find((e) => e.introduced)?.introduced ?? '0';
          const fixed = events.find((e) => e.fixed)?.fixed;
          return fixed ? `>=${intro} <${fixed}` : `>=${intro}`;
        });

      const fixedVersion = (a.ranges ?? [])
        .flatMap((r) => r.events ?? [])
        .find((e) => e.fixed)?.fixed;

      return {
        ecosystem: (a.package!.ecosystem as Ecosystem),
        name: a.package!.name,
        affectedVersionRanges: ranges,
        fixedVersion,
      };
    });

  // Pick the highest-severity score string if present
  const severity = raw.severity?.[0]?.score;

  return {
    id: raw.id,
    aliases: raw.aliases ?? [],
    summary: raw.summary ?? '',
    severity,
    affectedPackages,
    publishedAt: new Date(raw.published),
    modifiedAt: new Date(raw.modified),
  };
}

// ── Public API ───────────────────────────────────────────────────────────────

export async function queryByPackage(
  name: string,
  ecosystem: Ecosystem,
  version?: string,
): Promise<OsvVulnerability[]> {
  const body: Record<string, unknown> = { package: { name, ecosystem } };
  if (version) body.version = version;

  const res = await fetchWithRetry(`${OSV_BASE}/query`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  const json = OsvQueryResponseSchema.parse(await res.json());
  return (json.vulns ?? []).map(mapOsvVuln);
}

export async function queryByCve(cveId: string): Promise<OsvVulnerability | null> {
  try {
    const res = await fetchWithRetry(`${OSV_BASE}/vulns/${encodeURIComponent(cveId)}`);
    const raw = OsvVulnSchema.parse(await res.json());
    return mapOsvVuln(raw);
  } catch (err) {
    if (err instanceof Error && err.message.includes('HTTP 404')) return null;
    throw err;
  }
}

export async function queryPackageBatch(packages: PackageRef[]): Promise<Map<string, OsvVulnerability[]>> {
  const results = new Map<string, OsvVulnerability[]>();

  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const batch = packages.slice(i, i + BATCH_SIZE);
    const settled = await Promise.allSettled(
      batch.map((p) => queryByPackage(p.name, p.ecosystem, p.version)),
    );

    for (let j = 0; j < batch.length; j++) {
      const pkg = batch[j];
      const key = `${pkg.ecosystem}:${pkg.name}@${pkg.version ?? '*'}`;
      const result = settled[j];
      if (result.status === 'fulfilled') {
        results.set(key, result.value);
      } else {
        console.warn(`OSV query failed for ${key}:`, result.reason);
        results.set(key, []);
      }
    }
  }

  return results;
}

export function extractDependencyInventory(alerts: DependabotAlert[]): PackageRef[] {
  const ECOSYSTEM_MAP: Record<string, Ecosystem> = {
    npm: 'npm',
    pip: 'PyPI',
    go: 'Go',
    maven: 'Maven',
    rubygems: 'RubyGems',
    cargo: 'crates.io',
  };

  const seen = new Set<string>();
  const inventory: PackageRef[] = [];

  for (const alert of alerts) {
    const pkg = alert.dependency?.package;
    if (!pkg) continue;

    const ecosystem = ECOSYSTEM_MAP[pkg.ecosystem.toLowerCase()];
    if (!ecosystem) continue;

    const key = `${ecosystem}:${pkg.name}`;
    if (seen.has(key)) continue;
    seen.add(key);

    inventory.push({ name: pkg.name, ecosystem });
  }

  return inventory;
}
