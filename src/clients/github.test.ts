// Smoke test — hits real GitHub API. Requires GITHUB_TOKEN env var.
// Run with: tsx src/clients/github.test.ts
import {
  createGitHubClient,
  fetchDependabotAlerts,
  fetchCodeScanningAlerts,
  fetchSecretScanningAlerts,
} from './github.js';

const ORG = 'bongofett';
const REPO = 'appsec-posture-mcp';

async function main() {
  const client = createGitHubClient();

  const dependabot = await fetchDependabotAlerts(client, ORG, REPO);
  console.assert(Array.isArray(dependabot), 'fetchDependabotAlerts should return an array');
  console.log(`Dependabot alerts: ${dependabot.length}`);

  const codeScanning = await fetchCodeScanningAlerts(client, ORG, REPO);
  console.assert(Array.isArray(codeScanning), 'fetchCodeScanningAlerts should return an array');
  console.log(`Code scanning alerts: ${codeScanning.length}`);

  const secretScanning = await fetchSecretScanningAlerts(client, ORG, REPO);
  console.assert(Array.isArray(secretScanning), 'fetchSecretScanningAlerts should return an array');
  console.log(`Secret scanning alerts: ${secretScanning.length}`);

  console.log('All smoke tests passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
