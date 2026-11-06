// Output formatting (GitLab #1120): typed calibration results rendered as the text the gates print.
// This module may import result types from the leaves it formats and nothing else — never the
// registry, never a scorer's logic, never a CLI — so wording changes stay separate from scoring
// changes in review. validate-calibration.ts remains the orchestration consumer and owns the rest of
// its own output.

import type { SelfMatchingKeyRow } from "./matching.js";

// #1388: the remediation text is HALF the gate. "Delete the `match` list" is correct for a NEGATIVE
// — a vacuous key there was already equivalent to no key — and is a silent regression on a POSITIVE,
// which becomes maximally vacuous and dodges both #1355 checks. The verifier on PR #1382 performed
// exactly that experiment and watched it pass, following this message's own advice.
export function formatSelfMatchingKeys(rows: SelfMatchingKeyRow[]): string {
  return rows
    .map(
      (r) =>
        `${r.id} (${r.kind}) — key(s) ${r.keys.map((k) => JSON.stringify(k)).join(", ")} are a substring of its own location "${r.location}", ` +
        `so every finding on that fixture satisfies the entry. ` +
        (r.kind === "positive"
          ? "Re-scope the key to vocabulary from the taxonomy/message of the finding this row exists to score. Do NOT delete the `match` list: on a positive that is strictly worse than a vacuous key (#1388), because the row then accepts every finding at its location with nothing left for a check to inspect."
          : "Delete the `match` list — for a negative the entry already means 'any finding here is a false positive'."),
    )
    .join("\n");
}
