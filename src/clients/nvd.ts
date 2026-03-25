import { z } from 'zod';

// ── Types ────────────────────────────────────────────────────────────────────

export interface CveDetail {
  cveId: string;
  publishedDate: Date;
  lastModifiedDate: Date;
  status: string;
  description: string;
  cvssV3Score?: number;
  cvssV3Vector?: string;
  cvssV3Severity?: string;
  epssScore?: number;
  epssPercentile?: number;
  inKevCatalog: boolean;
  cweIds: string[];
  affectedPackages: string[];
}

// ── Zod schemas ──────────────────────────────────────────────────────────────

const NvdCveItemSchema = z.object({
  id: z.string(),
  published: z.string(),
  lastModified: z.string(),
  vulnStatus: z.string().optional(),
  descriptions: z.array(z.object({ lang: z.string(), value: z.string() })).optional(),
  metrics: z.object({
    cvssMetricV31: z.array(z.object({
      cvssData: z.object({
        vectorString: z.string(),
        baseScore: z.number(),
        baseSeverity: z.string(),
      }),
    })).optional(),
    cvssMetricV30: z.array(z.object({
      cvssData: z.object({
        vectorString: z.string(),
        baseScore: z.number(),
        baseSeverity: z.string(),
      }),
    })).optional(),
  }).optional(),
  weaknesses: z.array(z.object({
    description: z.array(z.object({ lang: z.string(), value: z.string() })),
  })).optional(),
  configurations: z.array(z.object({
    nodes: z.array(z.object({
      cpeMatch: z.array(z.object({ criteria: z.string() })).optional(),
    })).optional(),
  })).optional(),
});

const NvdResponseSchema = z.object({
  totalResults: z.number(),
  vulnerabilities: z.array(z.object({ cve: NvdCveItemSchema })),
});

const EpssResponseSchema = z.object({
  data: z.array(z.object({
    cve: z.string(),
    epss: z.string(),
    percentile: z.string(),
  })).optional(),
});

// ── Rate limiter (token bucket) ───────────────────────────────────────────────

class RateLimiter {
  private tokens: number;
  private lastRefill: number;
  private readonly maxTokens: number;
  private readonly refillMs: number;

  constructor(maxTokens: number, windowMs: number) {
    this.maxTokens = maxTokens;
    this.tokens = maxTokens;
    this.lastRefill = Date.now();
    this.refillMs = windowMs;
  }

  async acquire(): Promise<void> {
    const now = Date.now();
    const elapsed = now - this.lastRefill;
    if (elapsed >= this.refillMs) {
      this.tokens = this.maxTokens;
      this.lastRefill = now;
    }
    if (this.tokens > 0) {
      this.tokens--;
      return;
    }
    const waitMs = this.refillMs - elapsed;
    await new Promise((resolve) => setTimeout(resolve, waitMs));
    this.tokens = this.maxTokens - 1;
    this.lastRefill = Date.now();
  }
}

// ── KEV catalog (in-memory cache, refreshed every 24 h) ──────────────────────

interface KevCache {
  cveIds: Set<string>;
  fetchedAt: number;
}

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_TTL_MS = 24 * 60 * 60 * 1000;
const KevCatalogSchema = z.object({
  vulnerabilities: z.array(z.object({ cveID: z.string() })),
});

let kevCache: KevCache | null = null;

async function isInKev(cveId: string): Promise<boolean> {
  const now = Date.now();
  if (!kevCache || now - kevCache.fetchedAt > KEV_TTL_MS) {
    try {
      const res = await fetch(KEV_URL);
      if (!res.ok) throw new Error(`KEV fetch failed: ${res.status}`);
      const json = KevCatalogSchema.parse(await res.json());
      kevCache = {
        cveIds: new Set(json.vulnerabilities.map((v) => v.cveID)),
        fetchedAt: now,
      };
    } catch (err) {
      console.warn('Failed to refresh KEV catalog:', err);
      if (!kevCache) return false;
    }
  }
  return kevCache.cveIds.has(cveId);
}

// ── NVD client ───────────────────────────────────────────────────────────────

const NVD_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const EPSS_BASE = 'https://api.first.org/data/v1/epss';

export class NvdClient {
  private readonly apiKey?: string;
  private readonly rateLimiter: RateLimiter;

  constructor(apiKey?: string) {
    this.apiKey = apiKey ?? process.env.NVD_API_KEY;
    // 5 req/30s without key, 50 req/30s with key
    this.rateLimiter = new RateLimiter(this.apiKey ? 50 : 5, 30_000);
  }

  private headers(): Record<string, string> {
    return this.apiKey ? { 'apiKey': this.apiKey } : {};
  }

  private async fetchNvd(params: Record<string, string>): Promise<z.infer<typeof NvdResponseSchema>> {
    await this.rateLimiter.acquire();
    const url = new URL(NVD_BASE);
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    const res = await fetch(url.toString(), { headers: this.headers() });
    if (!res.ok) throw new Error(`NVD API error ${res.status}: ${await res.text()}`);
    return NvdResponseSchema.parse(await res.json());
  }

  private async fetchEpss(cveId: string): Promise<{ score?: number; percentile?: number }> {
    try {
      const res = await fetch(`${EPSS_BASE}?cve=${encodeURIComponent(cveId)}`);
      if (!res.ok) return {};
      const json = EpssResponseSchema.parse(await res.json());
      const entry = json.data?.[0];
      if (!entry) return {};
      return { score: parseFloat(entry.epss), percentile: parseFloat(entry.percentile) };
    } catch {
      return {};
    }
  }

  private mapCveItem(item: z.infer<typeof NvdCveItemSchema>): Omit<CveDetail, 'epssScore' | 'epssPercentile' | 'inKevCatalog'> {
    const description =
      item.descriptions?.find((d) => d.lang === 'en')?.value ?? '';

    const cvssMetrics =
      item.metrics?.cvssMetricV31?.[0]?.cvssData ??
      item.metrics?.cvssMetricV30?.[0]?.cvssData;

    const cweIds = (item.weaknesses ?? []).flatMap((w) =>
      w.description.filter((d) => d.lang === 'en').map((d) => d.value),
    );

    const affectedPackages = (item.configurations ?? []).flatMap((c) =>
      (c.nodes ?? []).flatMap((n) =>
        (n.cpeMatch ?? []).map((m) => m.criteria),
      ),
    );

    return {
      cveId: item.id,
      publishedDate: new Date(item.published),
      lastModifiedDate: new Date(item.lastModified),
      status: item.vulnStatus ?? 'Unknown',
      description,
      cvssV3Score: cvssMetrics?.baseScore,
      cvssV3Vector: cvssMetrics?.vectorString,
      cvssV3Severity: cvssMetrics?.baseSeverity,
      cweIds,
      affectedPackages,
    };
  }

  async lookupCve(cveId: string): Promise<CveDetail | null> {
    let nvdData: Omit<CveDetail, 'epssScore' | 'epssPercentile' | 'inKevCatalog'>;
    try {
      const res = await this.fetchNvd({ cveId });
      const item = res.vulnerabilities[0]?.cve;
      if (!item) return null;
      nvdData = this.mapCveItem(item);
    } catch (err) {
      console.warn(`NVD lookup failed for ${cveId}, returning null:`, err);
      return null;
    }

    const [epss, inKevCatalog] = await Promise.all([
      this.fetchEpss(cveId),
      isInKev(cveId),
    ]);

    return { ...nvdData, ...epss, inKevCatalog };
  }

  async getRecentCves(publishedAfter: Date): Promise<CveDetail[]> {
    const fmt = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, '');
    const params = {
      pubStartDate: fmt(publishedAfter),
      pubEndDate: fmt(new Date()),
    };

    const results: CveDetail[] = [];
    let startIndex = 0;
    const resultsPerPage = 2000;

    while (true) {
      let res: z.infer<typeof NvdResponseSchema>;
      try {
        res = await this.fetchNvd({ ...params, startIndex: String(startIndex), resultsPerPage: String(resultsPerPage) });
      } catch (err) {
        console.warn('NVD getRecentCves failed, returning partial results:', err);
        break;
      }

      const items = res.vulnerabilities.map((v) => v.cve);
      for (const item of items) {
        const base = this.mapCveItem(item);
        const inKevCatalog = await isInKev(base.cveId);
        results.push({ ...base, inKevCatalog });
      }

      startIndex += resultsPerPage;
      if (startIndex >= res.totalResults) break;
    }

    return results;
  }
}

export function createNvdClient(apiKey?: string): NvdClient {
  return new NvdClient(apiKey);
}
