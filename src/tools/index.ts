import { registerPostureTools } from './posture.js';
import { registerFindingsTools } from './findings.js';
import { registerCveIntelTools } from './cve-intel.js';
import { registerSlaTools } from './sla.js';
import { registerActionsTools } from './actions.js';
import type { ToolContext, Server } from './types.js';

export function registerAllTools(server: Server, ctx: ToolContext): void {
  registerPostureTools(server, ctx);
  registerFindingsTools(server, ctx);
  registerCveIntelTools(server, ctx);
  registerSlaTools(server, ctx);
  registerActionsTools(server, ctx);
}
