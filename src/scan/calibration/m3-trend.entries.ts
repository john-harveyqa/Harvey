// GitLab #3447: the health-trend finding needs two analyses of one repository, so these rows are not
// scored against the capture that m3.entries.ts reads. `recording` names the second analysis each row
// reads (src/scan/module-corpora.ts#scoreM3TrendCorpus); `seed.py --trend <recording>` captures both.
// The twin's location is the directory the further commits land in, so a trend finding naming a file
// there fails it. A finding naming no file, or a file elsewhere, does not. The two rows key on
// different words to keep the positive's stand-in finding out of the twin.

import type { CorpusEntry } from "./types.js";

export const M3_TREND_RECORDINGS = {
  degrading: "src/__fixtures__/vitals-report-trend-degrading.json",
  steady: "src/__fixtures__/vitals-report-trend-steady.json",
} as const;

export const m3TrendEntries: (CorpusEntry & { recording: keyof typeof M3_TREND_RECORDINGS })[] = [
  {
    module: "M3",
    id: "M3-P-TREND-DEGRADING",
    kind: "positive",
    cls: "Codebase health trending down since the previous analysis",
    location: "core/a.ts",
    match: ["trending down"],
    expectedTier: "high",
    recording: "degrading",
    note: "Between the two analyses core/a.ts gets a much more deeply nested, longer body, and vitals lists it in trends.degrading (health 5.7 -> 4.3, MEASURED in the capture). trendFindings emits M3-TREND-00 naming it.",
  },
  {
    module: "M3",
    id: "M3-N-TREND-STEADY",
    kind: "negative",
    cls: "A slip below vitals' degrading threshold after ordinary further commits must NOT be reported as a trend",
    location: "core/",
    match: ["health trend"],
    recording: "steady",
    note: "Harmless shape: further commits move core/reporting.ts and core/billing.ts across one of vitals' churn steps, so each health score slips by less than the 0.5 vitals counts as degrading, and the codebase score falls by 0.1. vitals saves a previous analysis, reports the fall, and lists no degrading file.",
  },
];
