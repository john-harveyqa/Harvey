// GitLab #3002 / #3022 — the M2 brief lists "rate-limit bypass across instances"; M2 stands up one instance of the application and no probe
// attempts more. Operator ruling 2026-12-15: that is a method note on a complete run, not a gap. This module imports nothing, so a pass writer
// that reaches it pulls no scan code into the source-text walk (src/evidence-source-text.test.ts).
export const M2_SINGLE_INSTANCE_NOTE = "M2 was tested against a single app instance, so a rate limit kept per instance was not exercised across instances.";
