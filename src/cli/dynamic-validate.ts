// #450 — dynamic validation harness CLI: assess whether a public repo can be stood up locally for
// M2, and (with --execute) stand it up, pen-test it, and emit the M2 pass artifact (#448).
//
//   pnpm dynamic-validate <target-dir | repo-url> [--pin <commit>] [--out <artifacts-dir>] [--execute]
//                         [--upstream-findings <ActiveExploitInputV1.json>]  (#1158 — seeds active-exploit)
//                         [--webhook-contracts <{webhookContracts:[...]}.json>]  (#1177 — seeds webhook replay)
//                         [--service-credential-contract <{version:1, serviceCredentialContracts:[...]}.json>]  (GitLab #3014 — the
//                          reviewed service-credential paths the stand-up seeds and probes; absent ⇒ none is seeded or probed)
//                         [--retain-probe-outputs <dir>]  (GitLab #1582 — keep each probe's seeds/results, redacted)
//                         [--request-timeout-ms <n>]  (GitLab #2164 — bound each request every probe sends; default 30000)
//                         [--checkout-root <dir>]  (GitLab #2449 — the client checkout holding the target; the install copy's limit)
//
// Default is ASSESS-ONLY: clone (if a URL) + report a go/no-go verdict with its coverage and any
// limitations — useful for triaging which public repos are dynamic-validation candidates at all.
// --execute runs the AUTONOMOUS live pipeline (createLiveStandUp: supabase start → apply the client
// migrations → create two auth users → seed two tenants → live PostgREST cross-tenant matrix → app
// build) and, on success, writes <out>/M2.pass.json. No operator step — Harvey provisions its own
// stack (#159/#161). It needs Docker + the Supabase CLI on PATH; without them each step returns a
// reasoned failure and NO artifact is written (never a silent clean run). The stack is always torn
// down (supabase stop) in a finally.
//
// The decision logic and emission are the tested pure functions in src/dynamic-validate.ts; this
// wrapper is the untested I/O per the repo convention.
import "./sync-stdio.js";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { realFolder } from "../audit-pass-artifact.js";
import { cloneAtPin } from "../scan/corpus-clone.js";
import {
  assessStandUpAbility,
  detectClientSecuritySuite,
  readRepoLayout,
  recordM2NotAssessed,
  runMultiProjectDynamicValidation,
  splitLayoutByProject,
} from "../dynamic-validate.js";
import { checkoutRootProblem } from "../client-install.js";
import { createLiveStandUp } from "../pentest/live-standup.js";
import { loadUpstreamFindings, upstreamProvenanceReceipt } from "../pentest/active-exploit-input.js";
import { readWebhookContracts, type WebhookContract } from "../pentest/webhook-replay.js";
import { readServiceCredentialContract, type ServiceCredentialContract } from "../pentest/service-credential.js";
import { detectOrm } from "../scan/framework-detect.js";
import { assessPrismaStandUp, readPrismaLayout, runPrismaDynamicValidation, selectPrismaMigrateCommand } from "../prisma-dynamic.js";
import { assertKnownFlags, positionalArgs } from "./args.js";
import { createPrismaLiveStandUp } from "../pentest/prisma-standup.js";
import { heldCredentials, redactSecrets } from "../secret-redact.js";
import { heldRedactor, redactTerminalLine, redactTerminalText } from "../terminal-controls.js";

// GitLab #3943: what is printed below is built from names the client chose (folders, tables, constraints, files), so each line is
// cleaned where it is printed and the parsed names stay exact for matching. Only a text holding a character that could break or
// control a line is rewritten: the redaction reads some of Harvey's own sentences ("token tampering") as a credential.
const UNSAFE = /(?!\t)[\p{C}\p{Zl}\p{Zp}]/u;
const line = (raw: string): string => (UNSAFE.test(raw) ? redactTerminalLine(raw) : raw);
// A reason can quote a log of several lines: it keeps them, each after the first indented further than any line this CLI starts.
const block = (raw: string): string => {
  if (!UNSAFE.test(raw)) return raw;
  const held = heldCredentials();
  const redacted = redactTerminalText(raw, heldRedactor(held, redactSecrets));
  return redacted.split("\n").map((part) => redactTerminalLine(part, held)).join("\n    ");
};

const args = process.argv.slice(2);
// Refuse a typo'd, `=`-joined or repeated flag before any clone or stand-up: this CLI used to ignore
// them, so `--webhook-contracts=<file>` ran with no contracts and exit 0 (GitLab #1644).
const FLAGS = ["--pin", "--out", "--execute", "--upstream-findings", "--webhook-contracts", "--service-credential-contract", "--retain-probe-outputs", "--request-timeout-ms", "--checkout-root"];
assertKnownFlags(FLAGS, args, { positionals: 1 });
const targetArg = positionalArgs(FLAGS, args)[0];
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

if (!targetArg) {
  console.error("usage: pnpm dynamic-validate <target-dir | repo-url> [--pin <commit>] [--out <artifacts-dir>] [--execute] [--checkout-root <dir>]");
  process.exit(2);
}

// #1446 — operator-supplied seed files are admitted HERE, before any clone or stand-up work, and a bad
// one is refused the same way (message naming the flag + file, exit 2, no stack): a URL target would
// otherwise cost a clone first, and a malformed contracts file used to surface as an uncaught throw.
// A flag given without a value is refused too — `flag()` would otherwise read it as absent.
const refuseFlag = (name: string, detail: string): never => {
  console.error(`refusing ${name}: ${detail}`);
  process.exit(2);
};
const fileFlag = (name: string): string | undefined => {
  if (!args.includes(name)) return undefined;
  const value = flag(name);
  if (!value || value.startsWith("--")) return refuseFlag(name, "expects a file path but none was given");
  return value;
};

// #1158 — the reviewed, digest-pinned upstream static/semantic findings artifact that seeds active
// exploitation: version/provenance/digest admitted before the first exploit request, so a swapped or
// incomplete artifact is refused. Absent => active-exploit runs with no seeds and records
// requires-live-run. Seeds never come from the dynamic explore pass.
const upstreamFindingsPath = fileFlag("--upstream-findings");
let upstreamFindings: { path: string; receipt: string } | undefined;
if (upstreamFindingsPath) {
  const admission = loadUpstreamFindings(upstreamFindingsPath);
  if (!admission.admitted) refuseFlag(`--upstream-findings ${upstreamFindingsPath}`, admission.reasons.join("; "));
  else upstreamFindings = { path: resolve(upstreamFindingsPath), receipt: upstreamProvenanceReceipt(admission.input) };
}

// #1177 — reviewed webhook contracts the engagement supplies for this target (the production path for
// a live-audit webhook replay). Absent => only discovered route-only receivers run, staying NotAssessed.
const webhookContractsPath = fileFlag("--webhook-contracts");
let webhookContracts: WebhookContract[] | undefined;
if (webhookContractsPath) {
  try {
    webhookContracts = readWebhookContracts(webhookContractsPath);
  } catch (error) {
    refuseFlag(`--webhook-contracts ${webhookContractsPath}`, error instanceof Error ? error.message : String(error));
  }
}

// GitLab #3014 — the reviewed service-credential contract: the only source of the credential paths the stand-up seeds and probes. Refused
// whole when it does not read, parse or validate; absent ⇒ no service credential is written or probed.
const serviceCredentialContractPath = fileFlag("--service-credential-contract");
let serviceCredentialContract: ServiceCredentialContract | undefined;
if (serviceCredentialContractPath) {
  try {
    serviceCredentialContract = readServiceCredentialContract(serviceCredentialContractPath, readFileSync(serviceCredentialContractPath, "utf8"));
  } catch (error) {
    refuseFlag(`--service-credential-contract ${serviceCredentialContractPath}`, error instanceof Error ? error.message : String(error));
  }
}

// GitLab #1582 — the per-probe temp directories are removed at teardown either way; with this flag
// they are first copied here with apikey/Authorization/Cookie values and the run's own credentials
// redacted, so a probe-to-pentest.ts hop can be traced after the stack is gone.
let retainProbeOutputs: string | undefined;
if (args.includes("--retain-probe-outputs")) {
  const value = flag("--retain-probe-outputs");
  if (!value || value.startsWith("--")) refuseFlag("--retain-probe-outputs", "expects a directory path but none was given");
  else retainProbeOutputs = resolve(value);
}
// GitLab #2164 — the bound on each request a probe subprocess sends (pentest.ts --request-timeout-ms).
// A request that hits it is that probe's NOT ASSESSED row naming the bound, so a slow target that needs
// more time is told here, once, before any stand-up work.
let requestTimeoutMs: number | undefined;
if (args.includes("--request-timeout-ms")) {
  const value = flag("--request-timeout-ms");
  if (!value || value.startsWith("--")) refuseFlag("--request-timeout-ms", "expects a positive whole number of milliseconds but none was given");
  else if (!/^[1-9]\d*$/.test(value)) refuseFlag(`--request-timeout-ms ${value}`, "expects a positive whole number of milliseconds");
  else requestTimeoutMs = Number(value);
}
const retainedNote = (): void => {
  if (retainProbeOutputs) console.log(`  probe outputs retained (credentials redacted) under ${retainProbeOutputs}`);
};

const isUrl = /^(https?:\/\/|git@)/.test(targetArg);
// GitLab #2449 (438-R5-1, quality-scan's --checkout-root): the client checkout that holds a target which is one app of it.
// A sandboxed install copies the target's install root, never above this folder, or above the target when it is not
// given, so a monorepo member installs against its root's lockfile only when the operator names the monorepo here.
let checkoutRoot: string | undefined;
if (args.includes("--checkout-root")) {
  const value = flag("--checkout-root");
  if (!value || value.startsWith("--")) refuseFlag("--checkout-root", "requires the folder of the client checkout that holds the target");
  else if (isUrl) refuseFlag("--checkout-root", "names a local checkout; a repository URL is cloned on its own, so there is none above it");
  else {
    const problem = checkoutRootProblem(resolve(targetArg), resolve(value));
    if (problem) refuseFlag(`--checkout-root ${value}`, problem);
    checkoutRoot = realFolder(resolve(value));
  }
}
const targetDir = isUrl ? mkdtempSync(join(tmpdir(), "harvey-dynval-clone-")) : realFolder(resolve(targetArg));
if (isUrl) {
  const pin = flag("--pin");
  if (!pin) {
    console.error("cloning a repo URL requires --pin <commit> (validation runs against a fixed commit)");
    process.exit(2);
  }
  // #1385 — cloneAtPin always builds `https://github.com/${repo}` itself (every other caller passes
  // a bare "owner/repo"); passing the full URL this CLI's own usage string invites double-prefixed
  // it into a nonexistent remote (`https://github.com/https://github.com/owner/repo`). Found live
  // while re-testing #1385's boxyhq stand-up — strip the URL down to the slug cloneAtPin expects.
  const repoSlug = targetArg.replace(/^https?:\/\/github\.com\//, "").replace(/^git@github\.com:/, "").replace(/\.git$/, "").replace(/\/$/, "");
  cloneAtPin(repoSlug, pin, targetDir);
}

// #759 — route by ORM. A Prisma/Postgres app has no PostgREST/RLS surface, so the Supabase
// migrations/PostgREST path does not apply: stand up plain Postgres + `prisma migrate` + drive the
// app's HTTP routes (the only tenancy gate). Supabase (and `unknown`) take the unchanged path below.
if (detectOrm(targetDir) === "prisma") {
  // #1446 — the Prisma stand-up has no active-exploit seeding and no webhook-contract replay wired in
  // (the scope ledger carries a client-legible "[not probed]" row for each on this path, GitLab #1675:
  // prismaPathRows in src/pentest/scope-ledger.ts). A supplied file is therefore not
  // consumed there: refuse it by name rather than accept it and drop it on the floor.
  for (const [name, path] of [["--upstream-findings", upstreamFindingsPath], ["--webhook-contracts", webhookContractsPath], ["--service-credential-contract", serviceCredentialContractPath]] as const) {
    if (path) refuseFlag(`${name} ${path}`, "not supported on the Prisma path (the Prisma stand-up does not consume it, so it would be silently ignored); remove the flag or audit a Supabase target");
  }
  const prismaLayout = readPrismaLayout(targetDir);
  const prismaVerdict = assessPrismaStandUp(prismaLayout);
  console.log(`Dynamic-validation assessment (Prisma path) — ${line(targetDir)}`);
  console.log(`  verdict:  ${prismaVerdict.canStandUp ? "GO" : "NO-GO"} (${prismaVerdict.coverage})`);
  console.log(`  reason:   ${line(prismaVerdict.reason)}`);
  for (const l of prismaVerdict.limitations) console.log(`  limitation: ${line(l)}`);
  if (!prismaVerdict.canStandUp) process.exit(1);

  if (!args.includes("--execute")) {
    console.log("\nassess-only (pass --execute to stand up + probe). Live pipeline needs Docker + the target's prisma.");
    process.exit(0);
  }
  const prismaOut = flag("--out");
  if (!prismaOut) {
    console.error("--execute requires --out <artifacts-dir> to write M2.pass.json");
    process.exit(2);
  }
  const migrateCommand = selectPrismaMigrateCommand(prismaLayout);
  console.log(`  apply: \`prisma ${migrateCommand.join(" ")}\` against a Harvey-owned plain Postgres container`);
  const { runner, container, port, customAuth, stop } = createPrismaLiveStandUp({
    targetDir,
    checkoutRoot,
    layout: prismaLayout,
    migrateCommand,
    safeScope: { allowDestructive: true, allowNonLocal: false },
    retainProbeOutputs,
    requestTimeoutMs,
  });
  console.log(`  isolation: container ${container} on host port ${port} (teardown scoped to this container only)`);
  console.log(`  app auth: ${line(customAuth.reason)}`);
  let prismaResult;
  try {
    prismaResult = runPrismaDynamicValidation({ targetDir, layout: prismaLayout, artifactsDir: resolve(prismaOut), now: () => new Date().toISOString(), runner });
  } finally {
    stop();
  }
  retainedNote();
  console.log(`\n${block(prismaResult.reason)}`);
  for (const l of prismaResult.limitations) console.log(`  limitation: ${line(l)}`);
  for (const n of prismaResult.notes) console.log(`  note: ${line(n)}`);
  console.log(`  findings: ${prismaResult.findings.length}`);
  if (prismaResult.artifactPath) {
    console.log(`M2 pass artifact → ${prismaResult.artifactPath} (run-audit --artifacts-dir ${resolve(prismaOut)} reads it as a partial M2: this path's pass carries no scope receipt, GitLab #3002)`);
    process.exit(0);
  }
  console.error("no M2 artifact written — the target could not be validated dynamically (see reason above)");
  if (prismaResult.notAssessedPath) console.error(`M2 not-assessed record → ${prismaResult.notAssessedPath} (run-audit --artifacts-dir ${resolve(prismaOut)} carries this reason on the M2 row; M2 stays Not assessed)`);
  process.exit(1);
}

// GitLab #2954: the audited tree every schema read is held to: the checkout root when given, else the target. The same root
// the stand-up holds its own reads to (createLiveStandUp's installBound).
const tree = checkoutRoot ?? targetDir;
const layout = readRepoLayout(targetDir, tree);
// GitLab #3014 (165-R3-2): one contract describes one app. On a target with several Supabase projects each project's stand-up would be
// handed it, and a project it does not describe would read as a step that did not run; per-project contracts are GitLab #3106's.
if (serviceCredentialContractPath && splitLayoutByProject(targetDir, layout).length > 1) {
  refuseFlag(`--service-credential-contract ${serviceCredentialContractPath}`, `${line(targetDir)} holds ${layout.migrationDirs.length} Supabase projects, and a service-credential contract describes one app; it is not supported on a multi-project target yet, so remove the flag or audit one project's folder`);
}
const verdict = assessStandUpAbility(layout, tree);
console.log(`Dynamic-validation assessment — ${line(targetDir)}`);
console.log(`  verdict:  ${verdict.canStandUp ? "GO" : "NO-GO"} (${verdict.coverage})`);
console.log(`  reason:   ${line(verdict.reason)}`);
for (const l of verdict.limitations) console.log(`  limitation: ${line(l)}`);
for (const r of layout.refusedSources ?? []) console.log(`  not read: ${line(r)}`);

if (!verdict.canStandUp) {
  // GitLab #2954: an --execute run that does not stand up says why in the record run-audit's M2 row reads (GitLab #1583),
  // so a refused migrations folder reaches the deliverable as not assessed, not only this console.
  const noGoOut = flag("--out");
  if (args.includes("--execute") && noGoOut) {
    const recorded = recordM2NotAssessed({ artifactsDir: resolve(noGoOut), targetDir, now: () => new Date().toISOString(), path: "Supabase", reason: `could not stand up ${targetDir}: ${verdict.reason}` });
    console.error(`M2 not-assessed record → ${recorded} (run-audit --artifacts-dir ${resolve(noGoOut)} carries this reason on the M2 row; M2 stays Not assessed)`);
  }
  process.exit(1);
}

if (!args.includes("--execute")) {
  console.log("\nassess-only (pass --execute to stand up + pen-test). Live pipeline needs Docker + the Supabase CLI.");
  process.exit(0);
}

const out = flag("--out");
if (!out) {
  console.error("--execute requires --out <artifacts-dir> to write M2.pass.json");
  process.exit(2);
}

if (upstreamFindings) console.log(`  ${upstreamFindings.receipt}`);
if (webhookContracts) console.log(`  webhook contracts supplied: ${webhookContracts.length}`);
if (serviceCredentialContract) console.log(`  service-credential contract supplied: ${serviceCredentialContract.paths.length} path(s), ${serviceCredentialContract.name} sha256 ${serviceCredentialContract.sha256}`);

// #610 — a monorepo ships >1 Supabase project (apps/*/supabase/migrations). Stand up + probe EACH in
// turn, each on its own isolated stack (project-id/ports), and roll the per-DB outcomes into one M2
// deliverable. A single-project target is exactly one project here.
const projects = splitLayoutByProject(targetDir, layout);
if (projects.length > 1) {
  console.log(`  monorepo: ${projects.length} Supabase project(s) — standing up + probing each in turn: ${line(projects.map((p) => p.label).join(", "))}`);
}

// The real autonomous live runner: supabase start → apply client migrations → create two auth users
// → apply the generic two-tenant seed → run the live PostgREST matrix. --allow-destructive is safe
// here: every probe hits the disposable local seed inside the stand-up boundary. One per project, on
// its own project-id/ports; the orchestrator tears each stack down before the next binds its ports.
const result = runMultiProjectDynamicValidation({
  targetDir,
  layout,
  tree,
  artifactsDir: resolve(out),
  now: () => new Date().toISOString(),
  makeProject: (project, plan) => {
    const tag = projects.length > 1 ? `[${line(project.label)}] ` : "";
    console.log(`  ${tag}seed: two ${plan.seed.dataModel === "user" ? "users" : "tenants"} (${plan.seed.dataModel} model) across ${plan.seed.scopedTables.length} scoped table(s)${plan.tables ? ` (HARVEY_TABLES=${line(plan.tables)})` : ""}`);
    for (const w of plan.seed.warnings) console.log(`  ${tag}seed-warning: ${line(w)}`);
    const clientSuite = detectClientSecuritySuite(project.appDir);
    if (clientSuite.present) console.log(`  ${tag}client suite (bonus): ${line(clientSuite.detail)}`);
    const { runner, workdir, projectId, ports, customAuth, stop } = createLiveStandUp({
      plan,
      installBound: { target: targetDir, checkoutRoot },
      safeScope: { allowDestructive: true, allowNonLocal: false },
      upstreamFindings,
      webhookContracts,
      serviceCredentialContract,
      retainProbeOutputs,
      requestTimeoutMs,
    });
    console.log(`  ${tag}live stand-up workdir: ${workdir}`);
    console.log(`  ${tag}isolation: project-id ${projectId} on ports api=${ports.api} db=${ports.db} (#604 — teardown scoped to this project only)`);
    console.log(`  ${tag}app auth: ${line(customAuth.reason)}`);
    return { runner, clientSuite, stop };
  },
});

retainedNote();
console.log(`\n${(projects.length > 1 ? line : block)(result.reason)}`);
for (const l of result.limitations) console.log(`  limitation: ${line(l)}`);
for (const n of result.notes) console.log(`  note: ${line(n)}`);
console.log(`  findings: ${result.findings.length}`);
if (result.artifactPath) {
  console.log(`M2 pass artifact → ${result.artifactPath} (run-audit --artifacts-dir ${resolve(out)} reads M2 as ran only when the pass's scope receipt shows every surface was exercised; otherwise partial, naming each one that was not)`);
} else {
  console.error("no M2 artifact written — the target could not be validated dynamically (see reason above)");
  process.exitCode = 1;
}
