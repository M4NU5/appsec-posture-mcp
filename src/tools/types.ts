import type Database from 'better-sqlite3';
import type { RefreshJob } from '../poller.js';
import type { Config } from '../config.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

export interface ToolContext {
  db: Database.Database;
  job: RefreshJob;
  config: Config;
}

export type Server = McpServer;

/** Wrap a result payload in the MCP content envelope. */
export function respond(
  summary: string,
  data: unknown,
  metadata: { total: number; lastRefreshedAt: string | null; queryParams?: Record<string, unknown> },
) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({ summary, data, metadata }),
      },
    ],
  };
}

/** Wrap an error in the MCP content envelope. */
export function respondError(message: string) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify({ error: message }) }],
    isError: true as const,
  };
}
