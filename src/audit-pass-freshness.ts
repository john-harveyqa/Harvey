// The pass freshness window, apart from audit-pass-artifact.ts so that semantic-corpus.ts, a registry module of the
// environment census, takes the value without that module's runtime imports.
export const MAX_PASS_AGE_MS = 30 * 24 * 60 * 60 * 1000;
