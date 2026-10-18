// pnpm doctrine <command> [flags]
//
// The supervised-write queue: an agent PROPOSES, the operator APPROVES exact wording, the agent
// APPLIES. The operator never edits the file. Rationale and the limits of what this enforces are in
// src/doctrine.ts; the short version is that CLAUDE.md's "approval gate covers" sentence was prose
// nothing re-tested, and this is that sentence with a gate under it. The wider "sole writer"
// sentence is a different rule (no delegated writer) over a wider set; see src/doctrine.ts.
//
//   check                      the gate. Supervised content must match its approved baseline.
//   scan                       staleness report: checkout drift, aged dated claims (>180d), dead `gh`.
//   propose --file --anchor --recommended --claim --provenance
//                              (--anchor-file / --recommended-file read the text from a file instead)
//   list [--status S]
//   approve <id> --by <who>    pins the exact wording that was approved
//   reject  <id> --reason R
//   apply   <id>               refuses unless approved AND wording still matches
//   adopt   --file F --reason R   records current content as approved (the visible escape hatch)
//   --selftest                 negative control: the gate MUST fail on a seeded unapproved edit
//
// Exit codes, three-valued like the other gates here: 0 clean, 1 a violation, 2 could not run.
// A control that accepted "non-zero" would go green on exit 2 (#1246).

import "./sync-stdio.js";
import { readFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { recordMeasured } from "../ci-liveness.js";
import {
  applyRefusal,
  applyToContent,
  auditSupervised,
  agedClaims,
  checkoutDrift,
  declaredDeadHost,
  nextEntryId,
  undeclaredDeadHost,
  readBaseline,
  readQueue,
  sha256,
  supervisedFiles,
  writeBaseline,
  writeQueue,
  type DoctrineEntry,
  type Staleness,
} from "../doctrine.js";

const argv = process.argv.slice(2);
const command = argv[0] ?? "check";
const base = process.cwd();

function flag(name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i === -1 ? undefined : argv[i + 1];
}

function die(message: string): never {
  console.error(`✗ ${message}`);
  process.exit(2);
}

function today(): string {
  return new Date().toISOString().slice(0, 10);
}

function loadSupervised(): { path: string; content: string }[] {
  return supervisedFiles(base).map((path) => ({ path, content: readFileSync(join(base, path), "utf8") }));
}

function claudeMd(): string | undefined {
  const p = join(base, "CLAUDE.md");
  return existsSync(p) ? readFileSync(p, "utf8") : undefined;
}

function ensureStateDir(): void {
  mkdirSync(join(base, "doctrine"), { recursive: true });
}

function report(violations: ReturnType<typeof auditSupervised>): number {
  if (violations.length === 0) return 0;
  console.error(`\n✗ SUPERVISED EDIT WITHOUT APPROVAL — ${violations.length} violation${violations.length === 1 ? "" : "s"}\n`);
  for (const v of violations) {
    console.error(`  [${v.kind}] ${v.file}`);
    console.error(`    ${v.detail}\n`);
  }
  console.error("  These files are operator-owned. The flow is propose → approve → apply:");
  console.error("    pnpm doctrine propose --file <f> --anchor <exact text> --recommended <new text> \\");
  console.error("                          --claim <what is wrong> --provenance 'MEASURED <date> — <cmd>'");
  console.error("  then ask the operator to approve it by id. Refusing to pass.\n");
  return 1;
}

function cmdCheck(): number {
  const files = loadSupervised();
  const violations = auditSupervised(files, readBaseline(base), readQueue(base), claudeMd());
  recordMeasured("doctrine-supervised-writes", files.length, "git-tracked files matching DECLARED_SUPERVISED");
  const code = report(violations);
  if (code === 0) console.log(`✓ doctrine: ${files.length} supervised files match their approved baseline`);
  return code;
}

function cmdScan(): number {
  const maxAge = Number(flag("max-age-days") ?? 180);
  const findings: Staleness[] = [...checkoutDrift(base, flag("ref") ?? "origin/main")];
  const now = new Date();
  const declared: { file: string; era: string; hits: number }[] = [];
  const supervised = loadSupervised();
  for (const { path, content } of supervised) {
    findings.push(...agedClaims(path, content, now, maxAge));
    findings.push(...undeclaredDeadHost(path, content));
    const d = declaredDeadHost(path, content);
    if (d) declared.push(d);
  }
  // units = what was EXAMINED, never what was found: zero findings is a clean run, and the liveness
  // guard (#1509) is right to refuse the other reading.
  recordMeasured("doctrine-staleness", supervised.length, `supervised files, max-age ${maxAge}d`);

  // Counted, never silent: a `gh` reference an era declaration accounts for is still reported, so
  // "zero findings" never quietly means "a declaration is hiding a live instruction".
  const declaredNote = (): void => {
    if (declared.length === 0) return;
    const total = declared.reduce((n, d) => n + d.hits, 0);
    console.log(`  declared and therefore not flagged: ${total} \`gh\` references across ${declared.length} files`);
    for (const d of declared) console.log(`    ${d.file}  host-era: ${d.era}  (${d.hits})`);
    console.log("");
  };

  if (findings.length === 0) {
    console.log(`✓ doctrine scan: no checkout drift, no dated claim older than ${maxAge}d, no undeclared dead-host commands`);
    declaredNote();
    return 0;
  }
  const byKind = new Map<string, Staleness[]>();
  for (const f of findings) byKind.set(f.kind, [...(byKind.get(f.kind) ?? []), f]);
  console.log(`\ndoctrine scan — ${findings.length} finding${findings.length === 1 ? "" : "s"}\n`);
  for (const [kind, rows] of [...byKind].sort()) {
    console.log(`  ${kind} (${rows.length})`);
    for (const r of rows.slice(0, 20)) console.log(`    ${r.file}${r.line ? `:${r.line}` : ""}  ${r.detail}`);
    if (rows.length > 20) console.log(`    … and ${rows.length - 20} more`);
    console.log("");
  }
  declaredNote();
  if (byKind.has("checkout-drift")) {
    console.log("  checkout-drift is the one to act on first: the instructions in this tree are not");
    console.log("  the instructions on the tracking branch, so anything measured here describes a");
    console.log("  file the repository may have already replaced.\n");
  }
  // Reports, never blocks: a dated claim going stale is information, and a gate that reddens on the
  // passage of time trains people to ignore it.
  return 0;
}

// A prose edit of any size does not fit on a command line, and quoting it through a shell is how a
// proposal silently differs from what the operator reads. Both halves accept a file instead.
function textArg(name: string): string | undefined {
  const inline = flag(name);
  const fromFile = flag(`${name}-file`);
  if (inline !== undefined && fromFile !== undefined) die(`pass --${name} or --${name}-file, not both`);
  if (fromFile === undefined) return inline;
  return readFileSync(isAbsolute(fromFile) ? fromFile : join(base, fromFile), "utf8");
}

function cmdPropose(): number {
  const file = flag("file") ?? die("--file is required");
  const recommended = textArg("recommended") ?? die("--recommended or --recommended-file is required");
  const claim = flag("claim") ?? die("--claim is required — name the sentence that is wrong");
  const provenance = flag("provenance") ?? die("--provenance is required — MEASURED/TRIED/ASSUMED, with the command and date");
  const anchor = textArg("anchor") ?? "";

  if (!existsSync(join(base, file))) die(`${file} is absent from this tree`);
  if (!supervisedFiles(base).includes(file)) die(`${file} is not a supervised path — edit it normally`);
  if (/^ASSUMED/i.test(provenance) && anchor === "") die("an ASSUMED provenance on an append needs a measurement first");

  const entries = readQueue(base);
  const id = nextEntryId(entries);
  const entry: DoctrineEntry = {
    id,
    file,
    anchor,
    recommended,
    claim,
    provenance,
    reportedBy: flag("by") ?? "claude-code",
    reportedAt: today(),
    status: "proposed",
  };
  const refusal = applyRefusal({ ...entry, status: "approved", approvedWording: recommended }, readFileSync(join(base, file), "utf8"));
  if (refusal) die(`this proposal would not apply cleanly — ${refusal}`);

  ensureStateDir();
  writeQueue(base, [...entries, entry]);
  console.log(`✓ ${id} proposed against ${file}`);
  console.log(`    claim:       ${claim}`);
  console.log(`    provenance:  ${provenance}`);
  console.log(`\n  Ask the operator to approve it. Nothing changes in ${file} until they do.`);
  return 0;
}

function cmdList(): number {
  const wanted = flag("status");
  const entries = readQueue(base).filter((e) => !wanted || e.status === wanted);
  if (entries.length === 0) {
    console.log(wanted ? `(no entries with status "${wanted}")` : "(queue is empty)");
    return 0;
  }
  for (const e of entries) {
    console.log(`\n${e.id}  [${e.status}]  ${e.file}`);
    console.log(`  claim:       ${e.claim}`);
    console.log(`  provenance:  ${e.provenance}`);
    if (e.anchor) console.log(`  replacing:   ${JSON.stringify(e.anchor.slice(0, 160))}`);
    console.log(`  with:        ${JSON.stringify(e.recommended.slice(0, 160))}`);
    if (e.approvedBy) console.log(`  approved by ${e.approvedBy} on ${e.approvedAt}`);
    if (e.rejectedReason) console.log(`  rejected: ${e.rejectedReason}`);
  }
  console.log("");
  return 0;
}

function mutate(id: string, fn: (e: DoctrineEntry) => DoctrineEntry): DoctrineEntry {
  const entries = readQueue(base);
  const found = entries.find((e) => e.id === id) ?? die(`${id} is not in the queue`);
  const updated = fn(found);
  writeQueue(
    base,
    entries.map((e) => (e.id === id ? updated : e)),
  );
  return updated;
}

function cmdApprove(id: string): number {
  const by = flag("by") ?? die("--by is required — record who approved it");
  const entry = readQueue(base).find((e) => e.id === id) ?? die(`${id} is not in the queue`);
  if (entry.status !== "proposed") die(`${id} is "${entry.status}", not "proposed"`);
  mutate(id, (e) => ({ ...e, status: "approved", approvedWording: e.recommended, approvedBy: by, approvedAt: today() }));
  console.log(`✓ ${id} approved by ${by}, pinned to this exact wording:`);
  console.log(`    ${JSON.stringify(entry.recommended)}`);
  console.log(`\n  Apply it with:  pnpm doctrine apply ${id}`);
  return 0;
}

function cmdReject(id: string): number {
  const reason = flag("reason") ?? die("--reason is required");
  mutate(id, (e) => ({ ...e, status: "rejected", rejectedReason: reason }));
  console.log(`✓ ${id} rejected: ${reason}`);
  return 0;
}

function cmdApply(id: string): number {
  const entry = readQueue(base).find((e) => e.id === id) ?? die(`${id} is not in the queue`);
  const path = join(base, entry.file);
  const content = readFileSync(path, "utf8");
  const refusal = applyRefusal(entry, content);
  if (refusal) {
    console.error(`✗ REFUSED — ${refusal}`);
    return 1;
  }
  const updated = applyToContent(entry, content);
  writeFileSync(path, updated);
  const hash = sha256(updated);
  mutate(id, (e) => ({ ...e, status: "applied", appliedAt: today(), appliedHash: hash }));
  const baseline = readBaseline(base);
  baseline[entry.file] = { sha: hash, entryId: id, at: today() };
  writeBaseline(base, baseline);
  console.log(`✓ ${id} applied to ${entry.file} (sha ${hash.slice(0, 8)}), baseline updated`);
  return 0;
}

function cmdAdopt(): number {
  const reason = flag("reason") ?? die("--reason is required — adopting records content nobody approved line by line");
  const only = flag("file");
  const entries = readQueue(base);
  const baseline = readBaseline(base);
  const files = loadSupervised().filter((f) => !only || f.path === only);
  if (files.length === 0) die(only ? `${only} is not a supervised path` : "no supervised files found");

  let id = nextEntryId(entries);
  const added: DoctrineEntry[] = [];
  for (const { path, content } of files) {
    const hash = sha256(content);
    if (baseline[path]?.sha === hash) continue;
    const entry: DoctrineEntry = {
      id,
      file: path,
      anchor: "",
      recommended: "",
      claim: `adopted existing content as the approved baseline: ${reason}`,
      provenance: `MEASURED ${today()} — sha256 of ${path} as committed`,
      reportedBy: flag("by") ?? "claude-code",
      reportedAt: today(),
      status: "adopted",
      approvedBy: flag("by") ?? "operator",
      approvedAt: today(),
      appliedAt: today(),
      appliedHash: hash,
    };
    added.push(entry);
    baseline[path] = { sha: hash, entryId: id, at: today() };
    id = nextEntryId([...entries, ...added]);
  }
  if (added.length === 0) {
    console.log("✓ nothing to adopt — every supervised file already matches its baseline");
    return 0;
  }
  ensureStateDir();
  writeQueue(base, [...entries, ...added]);
  writeBaseline(base, baseline);
  console.log(`✓ adopted ${added.length} file${added.length === 1 ? "" : "s"} into the baseline:`);
  for (const e of added) console.log(`    ${e.id}  ${e.file}  ${e.appliedHash?.slice(0, 8)}`);
  return 0;
}

/**
 * The negative control. A gate only ever seen passing is indistinguishable from one that does not
 * fire (#350/#1065), so this runs the REAL `auditSupervised` over a tree seeded with an unapproved
 * edit and insists it fails — then over the clean tree and insists it passes. Both directions, on
 * the shipping function, in memory: it writes nothing.
 */
function cmdSelftest(): number {
  const files = loadSupervised();
  const baseline = readBaseline(base);
  const queue = readQueue(base);
  if (files.length === 0) die("no supervised files to test against");

  const clean = auditSupervised(files, baseline, queue, claudeMd());
  const target = files[0] as { path: string; content: string };
  const seeded = auditSupervised(
    files.map((f) => (f.path === target.path ? { ...f, content: `${f.content}\n<!-- seeded unapproved edit -->\n` } : f)),
    baseline,
    queue,
    claudeMd(),
  );
  const caught = seeded.filter((v) => v.kind === "unapproved" && v.file === target.path);

  console.log(`clean tree:   ${clean.length} violation${clean.length === 1 ? "" : "s"}`);
  console.log(`seeded edit:  ${seeded.length} violation${seeded.length === 1 ? "" : "s"} (${caught.length} naming ${target.path})`);
  if (clean.length !== 0) {
    console.error("✗ SELFTEST FAIL — the clean tree already violates; fix that before trusting the seeded direction");
    return 1;
  }
  if (caught.length !== 1) {
    console.error(`✗ SELFTEST FAIL — a seeded unapproved edit to ${target.path} produced no 'unapproved' violation`);
    return 1;
  }
  console.log(`✓ selftest: the gate passes clean and fails on a seeded unapproved edit to ${target.path}`);
  return 0;
}

function main(): number {
  switch (command) {
    case "check":
      return cmdCheck();
    case "scan":
      return cmdScan();
    case "propose":
      return cmdPropose();
    case "list":
      return cmdList();
    case "approve":
      return cmdApprove(argv[1] ?? die("approve needs an id"));
    case "reject":
      return cmdReject(argv[1] ?? die("reject needs an id"));
    case "apply":
      return cmdApply(argv[1] ?? die("apply needs an id"));
    case "adopt":
      return cmdAdopt();
    case "--selftest":
    case "selftest":
      return cmdSelftest();
    default:
      die(`unknown command "${command}" — try: check scan propose list approve reject apply adopt selftest`);
  }
}

process.exit(main());
