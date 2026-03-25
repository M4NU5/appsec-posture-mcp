import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { loadConfig } from './config.js';
import { createDb, getFindings } from './cache/sqlite.js';
import { RefreshJob } from './poller.js';
import { registerAllTools } from './tools/index.js';
import type { ToolContext } from './tools/types.js';

// ── CLI argument parsing ───────────────────────────────────────────────────────

function parseCliArgs(): { transport?: string; port?: number; health?: boolean } {
  const args = process.argv.slice(2);
  const out: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        out[key] = next;
        i++;
      } else {
        out[key] = true;
      }
    }
  }
  return {
    transport: out['transport'] as string | undefined,
    port: out['port'] != null ? Number(out['port']) : undefined,
    health: out['health'] === true,
  };
}

// ── Health endpoint ────────────────────────────────────────────────────────────

function handleHealth(
  _req: IncomingMessage,
  res: ServerResponse,
  job: RefreshJob,
  db: ReturnType<typeof createDb>,
): void {
  const lastRefreshedAt = job.lastRefreshedAt?.toISOString() ?? null;
  const findingsCount = getFindings(db, { state: 'open' }).length;
  const cacheAgeMs = job.lastRefreshedAt ? Date.now() - job.lastRefreshedAt.getTime() : null;
  const cacheAge = cacheAgeMs != null
    ? cacheAgeMs < 60_000
      ? `${Math.floor(cacheAgeMs / 1000)} seconds`
      : `${Math.floor(cacheAgeMs / 60_000)} minutes`
    : 'not yet seeded';

  const body = JSON.stringify({ status: 'ok', lastRefreshedAt, findingsCount, cacheAge });
  res.writeHead(200, { 'Content-Type': 'application/json' }).end(body);
}

// ── HTTP / SSE mode ────────────────────────────────────────────────────────────

async function startHttpServer(
  server: McpServer,
  job: RefreshJob,
  db: ReturnType<typeof createDb>,
  port: number,
): Promise<() => Promise<void>> {
  // Stateless transport — no session management needed for K3s / mcp-remote usage
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);

  const httpServer = createServer(async (req, res) => {
    try {
      const pathname = new URL(req.url ?? '/', `http://localhost`).pathname;

      if (pathname === '/health') {
        handleHealth(req, res, job, db);
        return;
      }

      if (pathname === '/mcp') {
        await transport.handleRequest(req, res);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
    } catch (err) {
      console.error('[http] unhandled request error:', err);
      if (!res.headersSent) {
        res.writeHead(500).end('Internal server error');
      }
    }
  });

  await new Promise<void>((resolve) => httpServer.listen(port, resolve));
  console.log(`[startup] MCP server listening on http://0.0.0.0:${port}/mcp`);
  console.log(`[startup] health endpoint: http://0.0.0.0:${port}/health`);

  return async () => {
    await transport.close();
    await new Promise<void>((resolve, reject) =>
      httpServer.close((err) => (err ? reject(err) : resolve())),
    );
  };
}

// ── Stdio mode ─────────────────────────────────────────────────────────────────

async function startStdioServer(server: McpServer): Promise<() => Promise<void>> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // In stdio mode, all logging must go to stderr — stdout is reserved for MCP JSON-RPC
  console.error('[startup] MCP server running in stdio mode');
  return async () => { /* stdio has no explicit close */ };
}

// ── Entry point ────────────────────────────────────────────────────────────────

async function main() {
  const cli = parseCliArgs();
  const config = loadConfig();

  // CLI flags override env-derived config
  if (cli.transport === 'sse' || cli.transport === 'http') config.transport = 'http';
  if (cli.transport === 'stdio') config.transport = 'stdio';
  if (cli.port != null && !isNaN(cli.port)) config.port = cli.port;

  const db = createDb(config.sqlitePath);
  const job = new RefreshJob(db, config);

  // --health: print cache status and exit (K3s liveness probe)
  if (cli.health) {
    const lastRefreshedAt = job.lastRefreshedAt?.toISOString() ?? 'not yet seeded';
    const findingsCount = getFindings(db, { state: 'open' }).length;
    console.log(JSON.stringify({ status: 'ok', lastRefreshedAt, findingsCount }));
    process.exit(0);
  }

  const log = config.transport === 'stdio' ? console.error : console.log;

  log('[startup] seeding cache...');
  await job.start();
  log(`[startup] cache seeded — ${getFindings(db, { state: 'open' }).length} open findings`);

  const server = new McpServer({ name: 'appsec-posture', version: '1.0.0' });
  const ctx: ToolContext = { db, job, config };
  registerAllTools(server, ctx);

  const stopTransport = config.transport === 'http'
    ? await startHttpServer(server, job, db, config.port)
    : await startStdioServer(server);

  // Graceful shutdown
  const shutdown = async (signal: string) => {
    log(`[shutdown] ${signal} received — stopping poller, closing DB...`);
    await job.stop();
    await stopTransport();
    db.close();
    process.exit(0);
  };
  process.on('SIGINT', () => { void shutdown('SIGINT'); });
  process.on('SIGTERM', () => { void shutdown('SIGTERM'); });
}

main().catch((err) => {
  console.error('[fatal]', err);
  process.exit(1);
});
