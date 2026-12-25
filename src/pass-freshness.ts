// Apart from audit-pass-artifact.ts because semantic-corpus.ts is read by the environment census, which follows every
// runtime import of a registry module and cannot read all of the report schema's.

// A pass older than this describes a prior state of the target, so it cannot prove the module ran
// for THIS audit. 30 days spans a normal engagement cycle; tighten per engagement if needed.
export const MAX_PASS_AGE_MS = 30 * 24 * 60 * 60 * 1000;
