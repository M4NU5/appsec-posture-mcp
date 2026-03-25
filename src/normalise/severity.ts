export type NormalisedSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

// ── Secret scanning tiering ───────────────────────────────────────────────────

export type SecretCategory = 'high_privilege' | 'medium_privilege' | 'dev_only';

/**
 * Maps GitHub secret_type values to a risk category.
 * Exported so consumers can extend it with org-specific secret types.
 * Types not in this map default to 'medium_privilege' behaviour.
 */
export const SECRET_TYPE_CATEGORIES: Record<string, SecretCategory> = {
  // High-privilege — cloud provider root/admin keys, private keys, DB credentials
  aws_access_key_id: 'high_privilege',
  amazon_aws_access_key_id: 'high_privilege',
  google_api_key: 'high_privilege',
  google_cloud_private_key_id: 'high_privilege',
  github_personal_access_token: 'high_privilege',
  github_oauth_access_token: 'high_privilege',
  github_app_installation_access_token: 'high_privilege',
  azure_storage_account_key: 'high_privilege',
  azure_ad_client_secret: 'high_privilege',
  private_key: 'high_privilege',
  ssh_private_key: 'high_privilege',
  stripe_live_secret_key: 'high_privilege',
  paypal_braintree_access_token: 'high_privilege',
  database_url: 'high_privilege',

  // Medium-privilege — service tokens, comms/email APIs
  slack_api_token: 'medium_privilege',
  slack_bot_token: 'medium_privilege',
  slack_webhook_url: 'medium_privilege',
  sendgrid_api_key: 'medium_privilege',
  twilio_account_sid: 'medium_privilege',
  mailchimp_api_key: 'medium_privilege',
  npm_access_token: 'medium_privilege',
  pypi_api_token: 'medium_privilege',
  docker_hub_personal_access_token: 'medium_privilege',
  heroku_api_key: 'medium_privilege',

  // Dev-only / low-risk — sandbox/test tokens
  stripe_test_secret_key: 'dev_only',
  stripe_test_api_key: 'dev_only',
};

/**
 * Tier severity for a secret scanning alert based on its type and validity.
 *
 * Rules:
 *   active  + high_privilege   → critical
 *   active  + medium_privilege → high
 *   active  + dev_only         → medium
 *   inactive | unknown | unset  → high  (regardless of category)
 */
export function secretScanningTierSeverity(
  secretType: string | undefined,
  validity: 'active' | 'inactive' | 'unknown' | undefined,
): NormalisedSeverity {
  // Any non-active validity (inactive, unknown, or missing) → high
  if (validity !== 'active') return 'high';

  const category: SecretCategory =
    (secretType && SECRET_TYPE_CATEGORIES[secretType]) || 'medium_privilege';

  switch (category) {
    case 'high_privilege': return 'critical';
    case 'medium_privilege': return 'high';
    case 'dev_only': return 'medium';
  }
}

export type SeveritySource = 'dependabot' | 'code_scanning' | 'secret_scanning' | 'cvss';

// Map CVSS v3 base score to severity bucket
export function cvssScoreToSeverity(score: number): NormalisedSeverity {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

export function normaliseSeverity(
  source: SeveritySource,
  rawSeverity: string,
  cvssScore?: number,
): NormalisedSeverity {
  // When CVSS score is available prefer it for consistency
  if (cvssScore != null && cvssScore > 0) {
    return cvssScoreToSeverity(cvssScore);
  }

  const s = rawSeverity.toLowerCase();

  switch (source) {
    case 'dependabot':
      // GitHub uses: critical, high, medium, low
      if (s === 'critical') return 'critical';
      if (s === 'high') return 'high';
      if (s === 'medium') return 'medium';
      if (s === 'low') return 'low';
      return 'info';

    case 'code_scanning':
      // GitHub uses: critical, high, medium, low, warning, note, error
      if (s === 'critical') return 'critical';
      if (s === 'high' || s === 'error') return 'high';
      if (s === 'medium' || s === 'warning') return 'medium';
      if (s === 'low' || s === 'note') return 'low';
      return 'info';

    case 'secret_scanning':
      // Secrets are always critical
      return 'critical';

    case 'cvss':
      return cvssScoreToSeverity(parseFloat(rawSeverity) || 0);
  }
}
