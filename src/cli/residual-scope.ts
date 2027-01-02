import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildResidualScopeInventory } from "../residual-scope.js";
import { admitStoredFindings, validateFindings, type FindingsDocument } from "../findings.js";
import { maskedMentions, priorMaskedNames, priorNameEntries, recordMaskedNames, treeSecretNames } from "../scan/evidence-label.js";
import { holdsUnjudgedPriorNames, nameListingDisclosure, priorNamesDisclosure } from "../scan/path-identity-coverage.js";
import { redactTerminalLine } from "../terminal-controls.js";

try {
  const args = process.argv.slice(2);
  const value = (name: string): string | undefined => { const i = args.indexOf(name); return i < 0 ? undefined : args[i + 1]; };
  const target = value("--target");
  const revision = value("--revision");
  const out = value("--out");
  if (!target || !revision || !out) throw new Error("usage: residual-scope --target <dir> --revision <sha> --out <json> [--findings <json>] [--vitals <json>] [--label <name>]");
  const readJson = (name: string): unknown => { const path = value(name); return path ? JSON.parse(readFileSync(resolve(path), "utf8")) : undefined; };
  const supplied = readJson("--findings") as object | undefined;
  // The previous inventory is replaced by this invocation, while findings and source metadata stay intact.
  const validation = supplied === undefined ? undefined : admitStoredFindings({ ...supplied, residualScope: undefined });
  if (validation?.notice) console.error(validation.notice);
  const findingsInput = validation?.document as { meta?: { commit?: unknown }; findings?: unknown[] } | undefined;
  if (validation) {
    if (!validation.ok) throw new Error(`Supplied findings document is invalid: ${validation.errors.map((e) => redactTerminalLine(e)).join("; ")}`);
    if (findingsInput?.meta?.commit !== revision) throw new Error("Findings document revision does not match the requested residual target revision; retain separate evidence for different source states.");
  }
  // GitLab#4202: the inventory adds file names, which nothing here can check against names the document does not hold.
  if (holdsUnjudgedPriorNames((findingsInput?.findings ?? []) as never[])) throw new Error("Residual inventory not added: the findings document says that entries of a prior audit's name list were not used because each is under 4 characters or reads as ordinary words or numbers. This step does not check the file names it adds against those names, so one could print readable. Run the re-audit again in a process holding the engagement credentials the earlier runs held, with the prior findings document unedited, and add the inventory to that document; or run this command without --findings for a separate inventory.");
  const vitalsPath = value("--vitals");
  const vitalsBytes = vitalsPath ? readFileSync(resolve(vitalsPath)) : undefined;
  const inventory = buildResidualScopeInventory(resolve(target), { revision, label: value("--label"), priorFindings: findingsInput?.findings as never[] | undefined, vitalsArtifact: vitalsBytes ? JSON.parse(vitalsBytes.toString("utf8")) : undefined, vitalsArtifactSha256: vitalsBytes ? createHash("sha256").update(vitalsBytes).digest("hex") : undefined });
  const attached = findingsInput ? { ...findingsInput, residualScope: inventory } : inventory;
  if (findingsInput) {
    // GitLab#4095: the rows added here name the target's paths, so the names the report masks are read again from that tree.
    const held = attached as FindingsDocument;
    const tree = treeSecretNames([resolve(target)]);
    // GitLab#4216: a name this document carries without printing it can be a file the inventory adds.
    const own = priorNameEntries(held);
    const carried = priorMaskedNames(own, tree, held.findings, { ownRecord: true });
    for (const row of [nameListingDisclosure(tree), priorNamesDisclosure(carried)]) if (row) console.error(`${row.title}. ${row.evidence}`);
    recordMaskedNames(held, carried.names, carried.priorRowsOnly, own, maskedMentions(held, carried, tree, own));
    const validation = validateFindings(attached);
    if (!validation.ok) throw new Error(`Residual findings document is invalid: ${validation.errors.map((e) => redactTerminalLine(e)).join("; ")}`);
  }
  writeFileSync(resolve(out), `${JSON.stringify(attached, null, 2)}\n`);
  console.log(`Residual scope: ${inventory.summary.rows} rows, ${inventory.summary.unresolved} unresolved population unit(s), ${inventory.summary.filesExamined} target file paths inventoried.`);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
