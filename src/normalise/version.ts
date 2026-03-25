/**
 * Increment this constant whenever the normalisation formula or NormalisedFinding
 * output schema changes in a way that makes cached computed fields stale
 * (e.g. exploitability weights, SLA thresholds, new scored fields).
 *
 * On each polling cycle, any finding stored with a lower schema_version is
 * re-normalised in-place from its persisted raw_json — without re-fetching
 * from external APIs.
 */
export const NORMALISATION_SCHEMA_VERSION = 1;
