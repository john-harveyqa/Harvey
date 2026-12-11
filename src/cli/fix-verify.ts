// Fix-verification gate CLI (#883) — the findings → tickets → re-audit loop, runnable per change
// (locally or in the client's CI on a PR checkout) with zero operator time.
//
//   tools/harvey-tsx src/cli/fix-verify.ts <findings.json> --target <client-checkout> \
//     [--prior <prior fix-verify.json>] [--out <file>] [--engagement <label>] \
//     [--tracker github|gitlab|jira|linear|azure] [--paid] [--confirm] \
//     [--semgrep-registry-dir <snapshot> --semgrep-registry-identity <sha256> --baseline <pre-fix-checkout>]
//
// The three registry flags (#1365) bind `p/*` registry-rule findings to the rule bytes that produced
// them; without all three those rows are `unverifiable`, never resolved by a live rule fetch.
//
// Scope: ONLY the engagement's delivered findings — the gate re-runs the detectors that produced
// them and never scans beyond what was already reported. Read-only against the target checkout;
// the sole outbound write is the ticket write-back, and only with --confirm AND the tracker's
// token in the environment (mirroring file-findings' guardrail — the default run is a preview
// that provably cannot touch the network, and never needs a token).
//
// #1357 PAID-RESCAN GATE (operator decision, #1013): the base engagement includes ONE re-audit
// pass at no extra charge; additional rescans are a paid add-on (50% of the original audit price),
// both within 30 days of the original audit. `--prior` is what makes a run an ADDITIONAL rescan —
// the accumulated report chain IS the self-serve re-audit (see the module doc above), so a run
// supplying `--prior` is, by construction, at least the second verification pass. Mirrors #824's
// file-findings gate: the report itself (local, harmless) is always produced and printed; what's
// withheld without --paid is the ticket write-back, the chargeable action, always disclosed rather
// than silently skipped.
//
// Exit codes: 1 when any finding REGRESSED (a verified fix was reintroduced — the red-gate signal
// for CI) or any ticket write-back failed; 0 otherwise. `unverifiable` rows do not fail the gate,
// but they are always printed with their reason and their tickets are never closed — a detector
// that could not re-run is not a clean detector.

import "./sync-stdio.js";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { admitStoredFindings, type FindingsDocument } from "../findings.js";
import { runGate, type GateReport } from "../fix/gate.js";
import { registryReplayFromFlags } from "../fix/detector-rerun.js";
import { resolveTrackerFromEnv } from "../trackers/from-env.js";
import { planWriteback, writeBackVerification } from "../trackers/verify-writeback.js";

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required for ticket write-back (omit --confirm to preview without it)`);
  return v;
}

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

const STATUS_MARK: Record<string, string> = { resolved: "✓", persistent: "·", regressed: "✗", unverifiable: "?" };

// #1357: whether ticket write-back may proceed for this run. A free function (no CLI parsing, no
// I/O) so it has a direct unit test rather than needing a child-process spawn of this CLI — mirrors
// how #824's paid-tier gate is tested at the library level (findings-to-tickets.test.ts), not through
// file-findings.ts's own CLI wrapper.
export function writebackGate(isAdditionalRescan: boolean, paid: boolean, actionableCount: number): { allowed: boolean; message?: string } {
  if (!isAdditionalRescan || paid || actionableCount === 0) return { allowed: true };
  return {
    allowed: false,
    message: `${actionableCount} ticket write-back action(s) not applied: this is an ADDITIONAL rescan (a --prior report was supplied) beyond the one rescan included in the base engagement. Additional rescans are a paid add-on (50% of the original audit price, within 30 days of the original audit — #1013). Re-run with --paid once purchased.`,
  };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const VALUE_FLAGS = new Set(["--target", "--prior", "--out", "--engagement", "--tracker", "--semgrep-registry-dir", "--semgrep-registry-identity", "--baseline"]);
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (VALUE_FLAGS.has(a)) i++;
    else if (!a.startsWith("--")) positional.push(a);
  }
  const [findingsPath] = positional;
  const targetArg = flag(args, "--target");
  if (!findingsPath || !targetArg) {
    throw new Error(
      "usage: fix-verify <findings.json> --target <client-checkout> [--prior <fix-verify.json>] [--out <file>] [--engagement <label>] [--tracker github|gitlab|jira|linear|azure] [--paid] [--confirm] [--semgrep-registry-dir <snapshot> --semgrep-registry-identity <sha256> --baseline <pre-fix-checkout>]",
    );
  }

  const admission = admitStoredFindings(JSON.parse(readFileSync(findingsPath, "utf8")));
  if (admission.notice) console.error(admission.notice);
  const doc = admission.document as FindingsDocument;
  const { ok, errors } = admission;
  if (!ok) {
    console.error(`✗ ${findingsPath} is not a valid findings document:`);
    for (const e of errors) console.error(`  ${e}`);
    process.exit(1);
  }

  const priorPath = flag(args, "--prior");
  const prior = priorPath ? (JSON.parse(readFileSync(priorPath, "utf8")) as GateReport) : undefined;
  const targetDir = resolve(targetArg);
  const outPath = resolve(flag(args, "--out") ?? "fix-verify.json");

  // #1357: a run chaining --prior is, by construction, at least the second verification pass — the
  // accumulated report chain IS the self-serve re-audit (module doc above). The base engagement
  // includes the first one; every one after that needs --paid, mirroring #824's file-findings gate.
  const isAdditionalRescan = prior !== undefined;
  const paid = args.includes("--paid");

  const registry = registryReplayFromFlags(flag(args, "--semgrep-registry-dir"), flag(args, "--semgrep-registry-identity"), flag(args, "--baseline"));
  const report = await runGate(doc.findings, targetDir, { engagement: flag(args, "--engagement"), prior, registry });
  writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);

  const c = report.counts;
  console.log(`Fix-verification gate — ${doc.meta.client} · ${report.results.length} delivered finding(s) re-verified against ${targetDir} @ ${report.commit}`);
  console.log(`  resolved ${c.resolved} · persistent ${c.persistent} · regressed ${c.regressed} · unverifiable ${c.unverifiable}   →  ${outPath}\n`);
  for (const r of report.results) {
    const delta = r.previousStatus && r.previousStatus !== r.status ? `  (was ${r.previousStatus})` : "";
    console.log(`  ${STATUS_MARK[r.status]} ${r.findingId}  [${r.status}]${delta}  ${r.taxonomy} @ ${r.location} — ${r.detail}`);
  }
  if (c.unverifiable > 0) {
    console.log(`\n${c.unverifiable} finding(s) UNVERIFIABLE — fix-verify could not decide here whether they are fixed (each row above states why), so their tickets stay open; verify them via a re-audit of that tier.`);
  }

  // Ticket write-back: plan is always shown; writes need --confirm + --tracker + env token.
  const plan = planWriteback(report);
  const actionable = plan.filter((p) => p.intent !== "none");
  const trackerKind = flag(args, "--tracker");
  const gate = writebackGate(isAdditionalRescan, paid, actionable.length);
  if (!gate.allowed) {
    // #1357: the report above still ran in full — only the chargeable write-back is withheld, and
    // disclosed rather than silently skipped, matching #824's "N below the paid-tier threshold" posture.
    console.log(`\n${gate.message}`);
  } else if (actionable.length === 0) {
    console.log("\nNo ticket write-back needed: nothing newly resolved or regressed.");
  } else if (!args.includes("--confirm")) {
    console.log(`\n[dry-run] ticket write-back plan (${actionable.length} action(s)) — re-run with --tracker <kind> --confirm and the tracker's token in the environment to apply:`);
    for (const p of actionable) console.log(`  ${p.intent === "closed" ? "close " : "reopen"} ticket of ${p.findingId} — ${p.reason}`);
  } else {
    if (!trackerKind) throw new Error("--tracker is required with --confirm (github|gitlab|jira|linear|azure)");
    // Same env contract as file-findings (GitLab #1826): tokens only from env, never a flag.
    const { tracker, endpoint } = resolveTrackerFromEnv(trackerKind, requireEnv);
    // GitLab #1827: say where the token is about to go (scheme and host only) before the first request.
    console.log(`\nFiling to ${endpoint}`);
    const res = await writeBackVerification(tracker, report);
    writeFileSync(`${outPath}.writeback.json`, `${JSON.stringify(res, null, 2)}\n`);
    console.log(`\nWrite-back: closed ${res.closed}, reopened ${res.reopened}, failed ${res.failed}.`);
    for (const rec of res.records) {
      if (rec.error) console.error(`  ✗ ${rec.findingId}: ${rec.reason} — write-back FAILED: ${rec.error}`);
      else if (rec.action !== "none") console.log(`  ✓ ${rec.findingId}: ${rec.action} ${rec.ticket?.url ?? ""}`);
      else if (rec.reason.includes("no ticket found")) console.log(`  · ${rec.findingId}: ${rec.reason}`);
    }
    if (res.failed > 0) process.exitCode = 1;
  }

  // A reintroduced finding is the gate's red signal — a delivered, verified fix is gone.
  if (c.regressed > 0) {
    console.error(`\n✗ ${c.regressed} previously-verified finding(s) REINTRODUCED.`);
    process.exitCode = 1;
  }
}

// #1357: guarded so importing writebackGate for a direct unit test (fix-verify.test.ts) doesn't also
// run the CLI (main() would otherwise fire on import with no argv, throwing the usage error).
//
// #1546: the guard's comment claimed parity with src/cli/scan.ts while using the weaker
// `file://${argv[1]}` string form, which is not a correct file URL for any path needing percent-
// encoding (a space, a `#`, most non-ASCII). A mismatch here makes the CLI exit 0 having done
// nothing — the quietest possible failure, and one a client reads as "my rescan ran". Now the same
// `fileURLToPath` form scan.ts actually uses, and src/cli/fix-verify-cli.test.ts fails if the
// process ever produces no output.
if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
