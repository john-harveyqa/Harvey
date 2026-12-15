// GitLab #3002 / #3022 — an attack the M2 brief lists and no probe attempts. This module imports nothing, so a pass writer that reaches it
// pulls no scan code into the source-text walk (src/evidence-source-text.test.ts).
//
// briefs/audit-modules.md (M2) lists "rate-limit bypass across instances". M2 stands up one instance of the application and no probe
// attempts more. With no operator ruling yet, an attack the brief lists and no probe attempts is a named gap, so no run reads `ran`
// while this is true. Set it false to make the absence a method note on the row instead.
export const M2_CROSS_INSTANCE_RATE_LIMIT_IS_A_GAP = true;
