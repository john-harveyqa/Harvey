import { describe, expect, it } from "vitest";
import { checkAlertPaths, checkDisclosureTracking, expectedLabels, retrying, seedClosedTrackingPopulation, staleProofs, SYNTHETIC_HATCH, workflowFacts, type AlertPathRegistry, type WorkflowFacts } from "./alert-paths.js";

const PROVEN = { run: "https://github.com/o/r/actions/runs/1", issue: 7, at: "2026-07-27" };

function registry(over: Partial<AlertPathRegistry> = {}): AlertPathRegistry {
  return { paths: [{ workflow: "wf.yml", marker: "m-alert", provenBy: PROVEN }], unconverted: [], scheduledWithoutAlertPath: [], ...over };
}

function facts(over: Partial<WorkflowFacts> = {}): WorkflowFacts {
  return {
    workflow: "wf.yml",
    scheduled: true,
    hasDrillInput: true,
    hasDrillStep: true,
    alertSteps: [{ marker: "m-alert", condition: "failure() && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')" }],
    ...over,
  };
}

describe("workflowFacts — parses YAML because `on:` is the trap (#1287)", () => {
  // Under YAML 1.1 the bare key `on` is the boolean true. A reader that gets this wrong finds no
  // triggers at all, so every workflow reads as "not scheduled" and the scheduled-without-alert
  // check silently covers nothing — a false pass inside a gate built against false passes.
  it("resolves the `on:` key as a mapping, not as boolean true", () => {
    const f = workflowFacts("wf.yml", "name: x\non:\n  schedule:\n    - cron: '0 7 * * *'\njobs: {}\n");
    expect(f.scheduled).toBe(true);
  });

  it("reads the drill input, the drill step and each alert step's marker and condition", () => {
    const f = workflowFacts(
      "wf.yml",
      [
        "on:",
        "  workflow_dispatch:",
        "    inputs:",
        "      alert_drill:",
        "        type: boolean",
        "jobs:",
        "  j:",
        "    steps:",
        "      - if: inputs.alert_drill",
        "        run: exit 1",
        "      - if: failure() && github.event_name == 'workflow_dispatch'",
        "        uses: ./.github/actions/alert-issue",
        "        with:",
        "          marker: m-alert",
        "",
      ].join("\n"),
    );
    expect(f.hasDrillInput).toBe(true);
    expect(f.hasDrillStep).toBe(true);
    expect(f.alertSteps).toEqual([{ marker: "m-alert", condition: "failure() && github.event_name == 'workflow_dispatch'" }]);
  });
});

describe("checkAlertPaths — the seeded states main was actually in before #1287", () => {
  it("passes a dispatch-provable path with a recorded proof run", () => {
    expect(checkAlertPaths([facts()], registry())).toEqual([]);
  });

  // This is verbatim what all five alert steps said before #1287, and all five were unfired.
  it("rejects a schedule-only alert condition — an alert nobody can fire cannot be shown to work", () => {
    const v = checkAlertPaths([facts({ alertSteps: [{ marker: "m-alert", condition: "failure() && github.event_name == 'schedule'" }] })], registry());
    expect(v).toHaveLength(1);
    expect(v[0]?.detail).toContain("cannot be reached by workflow_dispatch");
  });

  it("rejects a path whose proof run is still PENDING", () => {
    const v = checkAlertPaths([facts()], registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", provenBy: { run: "PENDING", issue: 0 } }] }));
    expect(v[0]?.detail).toContain("no recorded proof run");
  });

  it("rejects an alert path missing from the registry, and a registry entry missing from the workflows", () => {
    expect(checkAlertPaths([facts()], registry({ paths: [] }))[0]?.detail).toContain("not in .github/alert-paths.json");
    expect(checkAlertPaths([facts({ scheduled: false, alertSteps: [] })], registry())[0]?.detail).toContain("no workflow uses it");
  });

  // Without this the drill input is decorative: dispatching it runs a green job and "proves" a path
  // that never executed.
  it("rejects an alert path whose workflow has no drill input or no step gated on it", () => {
    expect(checkAlertPaths([facts({ hasDrillInput: false })], registry())[0]?.detail).toContain("not re-provable");
    expect(checkAlertPaths([facts({ hasDrillStep: false })], registry())[0]?.detail).toContain("prove nothing");
  });

  it("rejects a scheduled workflow that raises nothing, unless it is disclosed with a tracking issue", () => {
    const silent = facts({ workflow: "quiet.yml", alertSteps: [] });
    expect(checkAlertPaths([facts(), silent], registry())[0]?.detail).toContain("raises no alert on failure");
    expect(checkAlertPaths([facts(), silent], registry({ scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }] }))).toEqual([]);
  });

  it("does not demand an alert path from a workflow that never runs on a schedule", () => {
    expect(checkAlertPaths([facts({ workflow: "pr-only.yml", scheduled: false, alertSteps: [] })], registry({ paths: [] }))).toEqual([]);
  });
});

// #1288's hatch. A drill only dispatches against a workflow already on the default branch, so a new
// alerting workflow is unprovable until it merges — the requirement above would otherwise forbid
// adding one at all. The tests that matter here are the ones proving the hatch closes rather than
// parking a path unproven forever.
describe("pendingProof — the one disclosed way an alert path lands unproven (#1288)", () => {
  const pending = { why: "cannot dispatch a drill until the workflow is on main", tracking: 1288, since: "2026-07-28" };
  const withPending = (over: Record<string, unknown> = {}) =>
    registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", pendingProof: { ...pending, ...over } }] });

  it("accepts a path with a complete pendingProof and no recorded run", () => {
    expect(checkAlertPaths([facts()], withPending())).toEqual([]);
  });

  it("rejects a pendingProof missing its reason, its tracker or its date", () => {
    expect(checkAlertPaths([facts()], withPending({ why: "  " }))[0]?.detail).toContain("not all of why/tracking/since");
    expect(checkAlertPaths([facts()], withPending({ tracking: 0 }))[0]?.detail).toContain("not all of why/tracking/since");
    expect(checkAlertPaths([facts()], withPending({ since: "" }))[0]?.detail).toContain("not all of why/tracking/since");
  });

  // The hatch is for a path that has not been drilled. Once it has, leaving the hatch open would
  // re-authorise skipping the proof on any later change to the same path.
  it("rejects a path carrying both a proof run and the hatch", () => {
    const both = registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", provenBy: PROVEN, pendingProof: pending }] });
    expect(checkAlertPaths([facts()], both)[0]?.detail).toContain("BOTH a recorded proof run and a pendingProof");
  });

  // The load-bearing one. A pending marker's label does NOT exist — its step has never run — and
  // the only way to satisfy a label check on it is to create the label by hand, which forges the
  // exact evidence #1287 rests on.
  it("does not demand a marker label for a path that has never fired", () => {
    expect(expectedLabels(withPending())).not.toContain("m-alert");
  });

  // How the hatch closes rather than fails open: same treatment as scheduledWithoutAlertPath.
  it("fails once the tracking issue closes with the proof still unrecorded", () => {
    expect(checkDisclosureTracking(withPending(), () => "OPEN")).toEqual([]);
    expect(checkDisclosureTracking(withPending(), () => "CLOSED")[0]?.detail).toContain("UNPROVEN alert path 'm-alert'");
  });
});

describe("checkDisclosureTracking — the no-alarm hatch must not fail open", () => {
  const disclosed = registry({ paths: [], scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }] });

  it("accepts a disclosure whose tracking issue is open", () => {
    expect(checkDisclosureTracking(disclosed, () => "OPEN")).toEqual([]);
  });

  // The negative control, and the only way this hatch fails: #1333 closes, and four workflows with
  // no alarm at all go back to passing silently on a disclosure that now points at nothing.
  it("fails when the tracking issue has been closed", () => {
    expect(checkDisclosureTracking(disclosed, () => "CLOSED").map((v) => v.workflow)).toEqual(["quiet.yml"]);
  });

  // Unreadable is not clean. Reported separately so the caller can exit 127 rather than 1 (#1246).
  it("fails distinctly when the tracking issue could not be read at all", () => {
    expect(checkDisclosureTracking(disclosed, () => undefined)[0]?.detail).toContain("could not be read");
  });
});

// #1333. The control above is only a control while it has something to check, and the registry it
// reads is designed to empty out. MEASURED 2026-07-31 against the pre-fix CLI with the hatch
// population driven to zero: `--seed-closed-tracking` contributed 0 violations, so the gate exited 0
// and alert-paths.yml's step would have reported "the control failed to fail" — about a control with
// nothing to fail on.
describe("seedClosedTrackingPopulation — a negative control with no population is not a control", () => {
  it("leaves a registry that already has a hatch alone, so the control tests the REAL row", () => {
    const live = registry({ scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }] });
    expect(seedClosedTrackingPopulation(live)).toBe(live);
    expect(seedClosedTrackingPopulation(live).scheduledWithoutAlertPath.map((w) => w.workflow)).toEqual(["quiet.yml"]);
  });

  it("counts a pendingProof as population too — it is the same hatch under a different key", () => {
    const pending = registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", pendingProof: { why: "w", tracking: 9, since: "2026-07-31" } }] });
    expect(seedClosedTrackingPopulation(pending)).toBe(pending);
  });

  it("supplies a labelled synthetic row when nothing is left to seed, so the control still fails", () => {
    const empty = registry();
    const seeded = seedClosedTrackingPopulation(empty);
    expect(seeded).not.toBe(empty);
    expect(seeded.scheduledWithoutAlertPath.map((w) => w.workflow)).toEqual([SYNTHETIC_HATCH]);
    // The point of the whole exercise: CLOSED must still produce a violation at zero population.
    expect(checkDisclosureTracking(seeded, () => "CLOSED")).toHaveLength(1);
    expect(checkDisclosureTracking(seeded, () => "OPEN")).toEqual([]);
  });

  it("does not touch the real registry's own hatch count", () => {
    expect(seedClosedTrackingPopulation(registry()).paths).toEqual(registry().paths);
  });
});

describe("retrying — a required check must not fail on one API blip", () => {
  const attempt = (statuses: (number | null)[]) => {
    let i = 0;
    return () => ({ status: statuses[i++] ?? null });
  };

  it("returns the first success and stops calling", () => {
    const paused: number[] = [];
    expect(retrying(attempt([1, 0, 0]), 3, (ms) => paused.push(ms)).status).toBe(0);
    expect(paused).toEqual([1000]);
  });

  // The control: retrying must not turn a real "the label is gone" into a pass. It hands back the
  // last failure and the caller still exits 127.
  it("gives up and returns the failure when every attempt fails", () => {
    const paused: number[] = [];
    expect(retrying(attempt([1, 1, 1]), 3, (ms) => paused.push(ms)).status).toBe(1);
    expect(paused).toEqual([1000, 2000]);
  });
});

// #1604: six provenBy entries cited shas that predated two later changes to the ONE shared
// find-or-update.sh every alert step invokes — an argument that the old and new logic were
// equivalent in the drills' single-open-issue namespace, not a re-measurement. sourceSha makes
// that class of drift detectable rather than something a reviewer has to notice by hand.
describe("staleProofs — a shared-script change invalidates every OTHER marker's provenBy, not just the one that touched it (#1604)", () => {
  const withShas = (a: string | undefined, b: string | undefined) =>
    registry({
      paths: [
        { workflow: "a.yml", marker: "m-a", provenBy: { ...PROVEN, sourceSha: a } },
        { workflow: "b.yml", marker: "m-b", provenBy: { ...PROVEN, sourceSha: b } },
      ],
    });

  it("reports nothing when every recorded sourceSha matches the current one", () => {
    expect(staleProofs(withShas("abc123", "abc123"), "abc123")).toEqual([]);
  });

  it("flags a marker whose recorded sourceSha no longer matches the current file", () => {
    expect(staleProofs(withShas("abc123", "def456"), "abc123")).toEqual([{ marker: "m-b", recordedSha: "def456" }]);
  });

  // An entry with no sourceSha predates the field (or is inlined, not routed through the shared
  // script) — reporting it stale would be a false positive, not a stricter check.
  it("silently skips a path with no recorded sourceSha at all", () => {
    expect(staleProofs(withShas("abc123", undefined), "zzz999")).toEqual([{ marker: "m-a", recordedSha: "abc123" }]);
  });
});

// #1237: the guard census measured these decisions as unkilled. Each case asserts the WHOLE
// violation list, so a branch that stops firing, fires for the wrong reason, or throws on a
// malformed registry shape gets no cover from a `[0]?.detail` that happens to match.
describe("checkAlertPaths — verdicts the census found nothing watching (#1237)", () => {
  const one = (v: { workflow: string; detail: string }[]) => {
    expect(v).toHaveLength(1);
    return v[0]!;
  };

  it("rejects a path registered against a DIFFERENT workflow, naming that workflow", () => {
    const v = one(checkAlertPaths([facts()], registry({ paths: [{ workflow: "other.yml", marker: "m-alert", provenBy: PROVEN }] })));
    expect(v.workflow).toBe("wf.yml");
    expect(v.detail).toBe("alert path 'm-alert' is registered against other.yml.");
  });

  it("says the condition was absent, rather than printing an empty `if:`", () => {
    const v = one(checkAlertPaths([facts({ alertSteps: [{ marker: "m-alert", condition: "" }] })], registry()));
    expect(v.detail).toContain("(if: none)");
    const shown = one(checkAlertPaths([facts({ alertSteps: [{ marker: "m-alert", condition: "failure()" }] })], registry()));
    expect(shown.detail).toContain("(if: failure())");
    expect(shown.detail).not.toContain("none");
  });

  it("rejects an entry with neither a proof run nor the hatch, without throwing on the missing provenBy", () => {
    const v = one(checkAlertPaths([facts()], registry({ paths: [{ workflow: "wf.yml", marker: "m-alert" }] })));
    expect(v.detail).toContain("has no recorded proof run");
  });

  it.each([
    ["a PENDING placeholder run", { run: "PENDING", issue: 7 }],
    ["a run with no issue number", { run: "https://github.com/o/r/actions/runs/1", issue: 0 }],
    ["an empty run", { run: "", issue: 7 }],
  ])("rejects %s as a recorded proof", (_name, provenBy) => {
    expect(one(checkAlertPaths([facts()], registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", provenBy }] }))).detail).toContain("has no recorded proof run");
  });

  it("accepts a genuine proof run, so the three refusals above are not blanket rejection", () => {
    expect(checkAlertPaths([facts()], registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", provenBy: PROVEN }] }))).toEqual([]);
  });

  // JSON read from disk can omit a field the type says is required; the verdict must be a violation,
  // not a TypeError that aborts the whole gate.
  it.each([
    ["missing why", { tracking: 1288, since: "2026-07-28" }],
    ["missing since", { why: "waiting for main", tracking: 1288 }],
    ["whitespace-only since", { why: "waiting for main", tracking: 1288, since: "   " }],
    ["whitespace-only why", { why: "   ", tracking: 1288, since: "2026-07-28" }],
    ["a non-positive tracker", { why: "waiting for main", tracking: -1, since: "2026-07-28" }],
  ])("rejects a pendingProof with %s as a violation rather than throwing", (_name, pendingProof) => {
    const reg = registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", pendingProof: pendingProof as never }] });
    expect(one(checkAlertPaths([facts()], reg)).detail).toContain("not all of why/tracking/since");
  });

  it("attributes a retired registry marker to the workflow the registry filed it under", () => {
    const v = one(checkAlertPaths([facts({ scheduled: false, alertSteps: [] })], registry()));
    expect(v.workflow).toBe("wf.yml");
    expect(v.detail).toContain("registry lists 'm-alert' but no workflow uses it");
  });

  // loadRegistry is an unvalidated JSON.parse cast, so a hand-edited entry can omit `workflow`. The
  // violation must still be attributed to something a maintainer can read, not an empty string.
  it("attributes a retired registry marker whose entry omits `workflow` to `(registry)`", () => {
    const reg = registry({ paths: [{ marker: "retired-alert", provenBy: PROVEN } as never] });
    const v = one(checkAlertPaths([facts({ scheduled: false, alertSteps: [] })], reg));
    expect(v.workflow).toBe("(registry)");
    expect(v.detail).toContain("registry lists 'retired-alert' but no workflow uses it");
  });

  it("flags a marker listed as unconverted that a workflow now routes through the shared action", () => {
    const reg = registry({
      unconverted: [{ workflow: "wf.yml", marker: "m-alert", why: "inlined", provenBy: PROVEN }],
    });
    const v = checkAlertPaths([facts()], reg);
    expect(v).toEqual([{ workflow: "(registry)", detail: "'m-alert' is listed as unconverted but a workflow now routes it through the shared action — move it into paths." }]);
  });

  it("does not flag an unconverted marker no workflow uses through the shared action", () => {
    const reg = registry({ unconverted: [{ workflow: "legacy.yml", marker: "legacy-alert", why: "inlined", provenBy: PROVEN }] });
    expect(checkAlertPaths([facts()], reg)).toEqual([]);
  });
});

describe("workflowFacts — shapes a real workflow file takes (#1237)", () => {
  it("reads an empty or comment-only file as a workflow with nothing in it, not as an error", () => {
    for (const text of ["", "# nothing here\n"]) {
      expect(workflowFacts("wf.yml", text)).toEqual({ workflow: "wf.yml", scheduled: false, hasDrillInput: false, hasDrillStep: false, alertSteps: [] });
    }
  });

  it("reads a bare `workflow_dispatch:` (null value) as dispatchable with no inputs", () => {
    const f = workflowFacts("wf.yml", "on:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 7 * * *'\njobs: {}\n");
    expect(f.hasDrillInput).toBe(false);
    expect(f.scheduled).toBe(true);
  });

  it("skips jobs with no steps, or a null job body, and still finds a later job's alert step", () => {
    const f = workflowFacts(
      "wf.yml",
      [
        "on: { workflow_dispatch: { inputs: { alert_drill: { type: boolean } } } }",
        "jobs:",
        "  nothing:",
        "  not-steps:",
        "    steps: nope",
        "  real:",
        "    steps:",
        "      - if: failure() && inputs.alert_drill",
        "        uses: ./.github/actions/alert-issue",
        "        with: { marker: m-alert }",
        "",
      ].join("\n"),
    );
    expect(f.alertSteps).toEqual([{ marker: "m-alert", condition: "failure() && inputs.alert_drill" }]);
    expect(f.hasDrillInput).toBe(true);
    expect(f.hasDrillStep).toBe(true);
  });

  it("reads an alert step with no `with:` and no `if:` as an empty marker and empty condition", () => {
    const f = workflowFacts("wf.yml", "jobs:\n  j:\n    steps:\n      - uses: ./.github/actions/alert-issue\n");
    expect(f.alertSteps).toEqual([{ marker: "", condition: "" }]);
  });

  it("does not take a step that merely mentions the drill input elsewhere than its `if:` as the drill step", () => {
    const f = workflowFacts("wf.yml", "jobs:\n  j:\n    steps:\n      - run: echo inputs.alert_drill\n      - if: inputs.other\n        run: x\n");
    expect(f.hasDrillStep).toBe(false);
  });

  it("does not take a different workflow_dispatch input for the drill input", () => {
    const f = workflowFacts("wf.yml", "on:\n  workflow_dispatch:\n    inputs:\n      liveness_drill:\n        type: boolean\njobs: {}\n");
    expect(f.hasDrillInput).toBe(false);
  });
});

describe("expectedLabels — the label set the live gate demands (#1237)", () => {
  it("is the sorted union of the proven paths and the inlined ones, with the hatch excluded", () => {
    const reg = registry({
      paths: [
        { workflow: "a.yml", marker: "z-alert", provenBy: PROVEN },
        { workflow: "b.yml", marker: "m-pending", pendingProof: { why: "w", tracking: 1, since: "2026-07-31" } },
        { workflow: "c.yml", marker: "b-alert", provenBy: PROVEN },
      ],
      unconverted: [{ workflow: "d.yml", marker: "a-inline", why: "inlined", provenBy: PROVEN }],
    });
    expect(expectedLabels(reg)).toEqual(["a-inline", "b-alert", "z-alert"]);
  });
});

describe("checkDisclosureTracking — what the violation says (#1237)", () => {
  it("names a closed no-alarm disclosure and the state the tracker is actually in", () => {
    const reg = registry({ paths: [], scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }] });
    const [v] = checkDisclosureTracking(reg, () => "CLOSED");
    expect(v?.workflow).toBe("quiet.yml");
    expect(v?.detail).toContain("is disclosed as having no alert path, tracked by #1333 — which is CLOSED");
    expect(v?.detail).not.toContain("could not be read");
  });

  it("reports an unreadable tracker without claiming a state", () => {
    const reg = registry({ paths: [], scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }] });
    const [v] = checkDisclosureTracking(reg, () => undefined);
    expect(v?.detail).toContain("tracked by #1333 — which could not be read");
    expect(v?.detail).not.toContain("which is undefined");
  });

  it("reports one violation per closed hatch, covering both hatch kinds in one registry", () => {
    const reg = registry({
      paths: [{ workflow: "wf.yml", marker: "m-alert", pendingProof: { why: "w", tracking: 7, since: "2026-07-31" } }],
      scheduledWithoutAlertPath: [{ workflow: "quiet.yml", tracking: 1333 }],
    });
    const v = checkDisclosureTracking(reg, (n) => (n === 7 ? "CLOSED" : "OPEN"));
    expect(v).toHaveLength(1);
    expect(v[0]?.workflow).toBe("wf.yml");
  });
});

describe("the synthetic hatch row and staleProofs edges (#1237)", () => {
  it("labels the synthetic row so a reader never mistakes it for a real workflow", () => {
    expect(SYNTHETIC_HATCH).toBe("(synthetic — no live hatch to seed)");
    const [v] = checkDisclosureTracking(seedClosedTrackingPopulation(registry()), () => "CLOSED");
    expect(v?.workflow).toBe("(synthetic — no live hatch to seed)");
  });

  it("skips a path carrying no provenBy at all rather than throwing", () => {
    const reg = registry({ paths: [{ workflow: "wf.yml", marker: "m-alert", pendingProof: { why: "w", tracking: 1, since: "2026-07-31" } }] });
    expect(staleProofs(reg, "abc123")).toEqual([]);
  });
});
