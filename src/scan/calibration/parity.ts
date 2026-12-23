// Parity (GitLab #1120): the per-module fixture minimum, the exemptions that let a module sit below
// it on a named substitute gate, and the validation that holds those exemptions to the recorded-
// reasons registry. Owns the exemption DATA (PARITY_EXEMPTIONS) and the verdict; the gate shape
// and its cadence check live in cadence.ts, the census it reads in module-census.ts. Takes the
// corpus explicitly — only the facade supplies the gated answer key as a default.

import { validateRecordedReason, type ParsedReason } from "../../recorded-reasons.js";
import type { CorpusEntry } from "./types.js";
import { AUDIT_MODULES, MIN_NEGATIVES_PER_MODULE, MIN_POSITIVES_PER_MODULE } from "./constants.js";
import { moduleCensus } from "./module-census.js";
import { substituteGateErrors, type CadenceVenues, type SubstituteGate } from "./cadence.js";

// A module may sit below the minimum only with a NAMED substitute gate — the "disclosed exemption"
// half of #1314.
//
// #1454 — AN EXEMPTION IS A RECORDED REASON, AND UNTIL NOW IT WAS THE ONLY KIND NOTHING GATED. The
// shape used to be `{ module, reason }`: a free-text sentence with no KIND, no PROVENANCE, no OWNER,
// no FALSIFIER. Every `REASON:` block in this repo is held to exactly those fields by
// `pnpm validate-reasons`; the one structure whose whole job is to CLOSE A COVERAGE QUESTION was
// held to none of them, and `validate-calibration` printed all three possible provenances — a
// measured fact, an operator ruling, and one executor's untested guess — as the same `EXEMPT M6:`
// line. The operator read a product decision they had never made off that line.
//
// The M6 row is why. Its stated ground, written the same day by the executor of #1314, held that
// M6's indicators are whole-repo shape counts a planted single-file fixture could not express
// — impossibility's vocabulary on an untested claim. MEASURED 2026-07-28 by running
// detectHandrolledFindings over ONE planted file carrying three hand-rolled shapes: 3 of 3 fire, at
// their own line numbers. The claim was false when written.
//
// THAT ROW IS GONE, and its deletion is the point rather than a tidy-up. #1454 re-expressed it as
// decisional — OWNER operator, DECISION #1371 — and wrote the hand-off into the row itself: "when
// its entries land, M6 stops being thin and this row must be deleted". #1453 landed them (33 of 33
// indicator classes scored, src/scan/calibration/m6-handrolled.entries.ts, run by
// src/scan/m6-indicator-corpus.ts), so M6 now stands on its own fixtures and the `stale` check
// below is what would have fired had the row stayed. M6's two substitute gates still exist and
// still run; they are simply no longer what the module stands on.
//
// So an exemption now carries the registry's own fields and is validated by the registry's own
// function (validateRecordedReason), which buys three things at once: an ASSUMED provenance can no
// longer wear impossibility's vocabulary (#1319), an empirical exemption must carry the command that
// would falsify it (#1033), and a decisional one must name the OWNER and the venue where the
// operator was actually asked (#1319's relay rule). `substituteGate` is the exemption-specific
// field: the gate standing in for the missing fixtures, whose path tokens must EXIST in the
// checkout — a renamed or deleted gate is otherwise indistinguishable from a live one.
//
// An exemption for a module that is NOT thin is itself a failure (the `stale` list) — a substitute gate
// that has been overtaken by real fixtures must not keep standing in for them.
export interface ParityExemption {
  module: string;
  /** The gate(s) covering this module instead of corpus fixtures. */
  substituteGates: readonly SubstituteGate[];
  /**
   * The registry's fields (#1033/#1072/#1319), validated by validateRecordedReason. Lowercase keys
   * deliberately: recorded-reasons.ts's own file walk reads `REASON:` at the start of any line as a
   * block opener, so uppercase keys here would make this interface and these literals parse as five
   * malformed reason blocks. They are mapped to the registry's keys in parityExemptionReasons.
   */
  reason: {
    claim: string;
    kind: "empirical" | "decisional";
    provenance: string;
    falsifier?: string;
    owner?: string;
    decision?: string;
  };
}

const PARITY_EXEMPTIONS: readonly ParityExemption[] = [
  {
    module: "M2",
    substituteGates: [
      {
        plain: "A check that fails loudly when any target the pen-test listed was not tested.",
        what: "`src/cli/pentest.ts --mode=coverage` reaches assertComplete (src/pentest/targets.ts) and fails loud on any enumerated target `--tested` did not list (#352)",
        invokes: "src/cli/pentest.ts",
        // WIRED 2026-07-31 (#1483) in GitHub's ci.yml; since #1480 the venue is the GitLab job that
        // runs ci/gitlab/run-scored-source-gates.sh. The disclosure that used to sit here — "wiring
        // it into a venue is a supervised .github/workflows/ edit, so it is DISCLOSED here and
        // relayed on #1483 rather than done" — was the #1545 family: true about an executor's edit
        // permission, false about whether the work could be done. Both directions MEASURED
        // 2026-07-31: exit 0 on `--tested app:root`, exit 1 on `--tested bogus-id`.
        cadence: {
          kind: "workflow",
          file: ".gitlab-ci.yml",
          job: "heavy:calibration-and-recall",
          when: "on demand only — a Maintainer starts a web or API pipeline with HARVEY_RUN_JOB=calibration-recall; no automatic pipeline runs it",
          plainWhen: "It runs only when a Harvey maintainer starts it by hand; no automatic schedule runs it.",
        },
      },
      {
        plain: "A planted defect is followed through the pen-test to confirm it is not lost.",
        what: "the M2 conservation plant in src/audit-conservation.ts, asserted by src/cli/validate-conservation.ts (#1155)",
        invokes: "src/cli/validate-conservation.ts",
        cadence: {
          kind: "workflow",
          file: ".gitlab-ci.yml",
          job: "heavy:conservation",
          when: "on demand only — a Maintainer starts a web or API pipeline with HARVEY_RUN_JOB=conservation; no automatic pipeline runs it",
          plainWhen: "It runs only when a Harvey maintainer starts it by hand; no automatic schedule runs it.",
        },
      },
    ],
    reason: {
      claim:
        "M2's findings are produced only by HTTP probes against a running two-tenant stack, so the offline scan of a planted source tree emits no M2 finding for a CorpusEntry to score — the corpus scores findings against planted file locations, and M2 never produces one",
      kind: "empirical",
      // Re-measured for #1454 rather than inherited from the row this replaces. The falsifier's
      // bound is stated here because the registry has no field for it: it reads the COMMITTED
      // offline-scan artifact, so an offline M2 detector that targets/calibration plants no defect
      // for would not turn it green.
      provenance:
        "MEASURED 2026-07-28 — `grep -c '\"taxonomy\": \"M2' dry-run/findings.json` (the committed offline scan of targets/calibration) is 0; the substitute gate fires in BOTH directions: `tsx src/cli/pentest.ts --mode=coverage --repo targets/vuln-seam-app --tested bogus-id` exits 1 naming the real gap `app:root`, and `--tested app:root` exits 0; CALIBRATION_PLANTS carries the M2 row (src/audit-conservation.ts). The falsifier below was exercised in all three directions the same day: 1 as committed (blocker holds), 0 against a copy of the artifact carrying an M2 taxonomy (blocker gone), 127 when the artifact is absent — a bare `grep` exits 2 there, which would read as \"still blocked\"",
      falsifier: `test -f dry-run/findings.json || exit 127; grep -q '"taxonomy": "M2' dry-run/findings.json`,
    },
  },
];

// Mapped rather than written inline, for the same reason the keys above are lowercase: a literal
// `REASON:` at the start of a line in this file is read by recorded-reasons.ts's own walk as a
// malformed reason block. Keeping the uppercase names on the RIGHT of a lowercase key keeps them out
// of column zero. (`pnpm validate-reasons` catches a regression here loudly, which is how this was
// found — twice.)
const REGISTRY_KEY = { claim: "REASON", kind: "KIND", provenance: "PROVENANCE", falsifier: "FALSIFIER", owner: "OWNER", decision: "DECISION" } as const;

/**
 * An exemption rendered as the registry's own block shape, so it is held to `validateRecordedReason`
 * and re-tested by `validate-reasons --revalidate` exactly like a `REASON:` block in a source
 * comment. `line: 0` marks it as data rather than a text span — no comment line owns it.
 */
export function parityExemptionReasons(exemptions: readonly ParityExemption[] = PARITY_EXEMPTIONS): ParsedReason[] {
  return exemptions.map((e) => ({
    file: `src/scan/calibration/parity.ts (PARITY_EXEMPTIONS ${e.module})`,
    line: 0,
    endLine: 0,
    fields: Object.fromEntries(
      Object.entries(e.reason)
        .filter(([, value]) => value !== undefined)
        .map(([key, value]) => [REGISTRY_KEY[key as keyof ParityExemption["reason"]], value]),
    ),
    parseErrors: [],
  }));
}

interface ExemptionErrors {
  module: string;
  errors: string[];
}

/**
 * Every committed exemption, held to the recorded-reasons registry plus the substitute-gate rules.
 * `exists` answers "is this a path in the checkout"; it defaults to accepting everything so a caller
 * with no filesystem still gets the structural half (same contract as validateRecordedReason).
 * `venues` adds the #1483 cadence check; omitted, the cadence half is not scored.
 */
export function validateParityExemptions(
  exemptions: readonly ParityExemption[] = PARITY_EXEMPTIONS,
  exists: (path: string) => boolean = () => true,
  venues?: CadenceVenues,
): ExemptionErrors[] {
  const reasons = parityExemptionReasons(exemptions);
  return exemptions
    .map((e, i) => {
      const errors = validateRecordedReason(reasons[i] as ParsedReason, exists);
      if (!AUDIT_MODULES.includes(e.module as (typeof AUDIT_MODULES)[number])) {
        errors.push(`module: "${e.module}" is not one of the ten audited modules (${AUDIT_MODULES.join(", ")}) — an exemption for a module the census never renders exempts nothing and is invisible`);
      }
      if (e.substituteGates.length === 0) {
        errors.push("substituteGates: empty — an exemption's whole content is the gate standing in for the missing fixtures");
      }
      for (const gate of e.substituteGates) errors.push(...substituteGateErrors(gate, exists, venues));
      return { module: e.module, errors };
    })
    .filter((x) => x.errors.length > 0);
}

export interface ParityVerdict {
  thin: { module: string; positives: number; negatives: number; missing: string }[];
  exempt: { module: string; positives: number; negatives: number; exemption: ParityExemption }[];
  stale: string[]; // modules carrying an exemption they no longer need
}

export function parityVerdict(corpus: readonly CorpusEntry[], exemptions: readonly ParityExemption[] = PARITY_EXEMPTIONS): ParityVerdict {
  const byModule = new Map(exemptions.map((e) => [e.module, e]));
  const verdict: ParityVerdict = { thin: [], exempt: [], stale: [] };
  for (const c of moduleCensus(corpus)) {
    const positives = c.positivesStatic + c.positivesConnected;
    const missing = [
      positives < MIN_POSITIVES_PER_MODULE ? `${positives}/${MIN_POSITIVES_PER_MODULE} positives` : undefined,
      c.negatives < MIN_NEGATIVES_PER_MODULE ? `${c.negatives}/${MIN_NEGATIVES_PER_MODULE} negatives` : undefined,
    ].filter((s) => s !== undefined).join(" and ");
    const exemption = byModule.get(c.module);
    if (exemption === undefined) {
      if (missing) verdict.thin.push({ module: c.module, positives, negatives: c.negatives, missing });
    } else if (missing) {
      verdict.exempt.push({ module: c.module, positives, negatives: c.negatives, exemption });
    } else {
      verdict.stale.push(c.module);
    }
  }
  return verdict;
}
