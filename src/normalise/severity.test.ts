// Unit tests for secret scanning severity tiering
// Run with: node --import tsx/esm --test src/normalise/severity.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secretScanningTierSeverity, SECRET_TYPE_CATEGORIES } from './severity.js';

// ── Active + high-privilege → critical ───────────────────────────────────────

test('active AWS key → critical', () => {
  assert.equal(secretScanningTierSeverity('aws_access_key_id', 'active'), 'critical');
});

test('active GitHub PAT → critical', () => {
  assert.equal(secretScanningTierSeverity('github_personal_access_token', 'active'), 'critical');
});

test('active private key → critical', () => {
  assert.equal(secretScanningTierSeverity('private_key', 'active'), 'critical');
});

test('active Stripe live key → critical', () => {
  assert.equal(secretScanningTierSeverity('stripe_live_secret_key', 'active'), 'critical');
});

// ── Active + medium-privilege → high ─────────────────────────────────────────

test('active Slack webhook → high', () => {
  assert.equal(secretScanningTierSeverity('slack_webhook_url', 'active'), 'high');
});

test('active SendGrid key → high', () => {
  assert.equal(secretScanningTierSeverity('sendgrid_api_key', 'active'), 'high');
});

test('active npm token → high', () => {
  assert.equal(secretScanningTierSeverity('npm_access_token', 'active'), 'high');
});

// ── Active + dev-only → medium ────────────────────────────────────────────────

test('active Stripe test key → medium', () => {
  assert.equal(secretScanningTierSeverity('stripe_test_secret_key', 'active'), 'medium');
});

// ── Inactive / unknown → high regardless of category ─────────────────────────

test('inactive AWS key → high (not critical)', () => {
  assert.equal(secretScanningTierSeverity('aws_access_key_id', 'inactive'), 'high');
});

test('unknown validity Slack webhook → high', () => {
  assert.equal(secretScanningTierSeverity('slack_webhook_url', 'unknown'), 'high');
});

test('missing validity (undefined) → high', () => {
  assert.equal(secretScanningTierSeverity('github_personal_access_token', undefined), 'high');
});

// ── Unknown secret type ───────────────────────────────────────────────────────

test('active unknown secret type → high (medium_privilege default)', () => {
  assert.equal(secretScanningTierSeverity('some_custom_token', 'active'), 'high');
});

test('inactive unknown secret type → high', () => {
  assert.equal(secretScanningTierSeverity('some_custom_token', 'inactive'), 'high');
});

test('undefined secret type with active validity → high', () => {
  assert.equal(secretScanningTierSeverity(undefined, 'active'), 'high');
});

// ── Lookup map is exported and extensible ─────────────────────────────────────

test('SECRET_TYPE_CATEGORIES is exported and covers aws_access_key_id', () => {
  assert.equal(SECRET_TYPE_CATEGORIES['aws_access_key_id'], 'high_privilege');
});

test('SECRET_TYPE_CATEGORIES can be extended at runtime', () => {
  SECRET_TYPE_CATEGORIES['my_org_internal_token'] = 'high_privilege';
  assert.equal(secretScanningTierSeverity('my_org_internal_token', 'active'), 'critical');
  delete SECRET_TYPE_CATEGORIES['my_org_internal_token'];
});
