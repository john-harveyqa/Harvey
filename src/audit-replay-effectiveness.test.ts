// GitLab #3336: a bundle retains the effectiveness section of the run that produced it, and replay delivers that section unchanged.
// No scanner, target command or browser runs: the bundle is written directly and delivery renders HTML.
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { bundleAuditEvidenceRecipe } from "./audit-evidence-import.js";
import { createAuditReplayBinding, effectivenessCarrier, effectivenessCarrierSha256, readAuditReplayBundle, writeAuditReplayBundle, type AuditEvidenceInput } from "./audit-replay.js";
import { deliverAuditReplay } from "./audit-replay-delivery.js";
import { engagementEffectiveness } from "./effectiveness-engagement.js";
import { effectivenessHeadline, effectivenessModuleTitle, effectivenessWithheldText, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import type { Finding, FindingsDocument, ReportMeta } from "./findings.js";
import { esc } from "../report-template/sections.mjs";

const meta: ReportMeta = { client: "Replay", subtitle: "evidence", date: "2026-09-24", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 5, tenantIsolation: "Unverified", authModel: "fixture", headline: "Scoped receipts", scope: "ten modules", methodology: "replay", outOfScope: "missing surfaces" };
const hash = (value: string | Buffer): string => createHash("sha256").update(value).digest("hex");
const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value !== null && typeof value === "object" ? `{${Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`
  : JSON.stringify(value) ?? "null";

let root: string, target: string, section: Extract<EffectivenessSectionV1, { state: "delivered" }>, carrier: string;
let passes: AuditEvidenceInput[];

function retain(name: string, effectiveness: string | undefined): string {
  const out = join(root, name);
  const binding = createAuditReplayBinding(target, { fixture: "effectiveness" });
  writeAuditReplayBundle(out, {
    binding: effectiveness === undefined ? binding : { ...binding, effectivenessSha256: effectivenessCarrierSha256(effectiveness) },
    scopes: passes.map((pass) => pass.scope), passes, meta, ...(effectiveness === undefined ? {} : { effectiveness }),
  });
  return out;
}

async function deliver(bundle: string, name: string): Promise<{ document: FindingsDocument; html: string }> {
  const findingsOut = join(root, `${name}.json`), htmlOut = join(root, `${name}.html`);
  await deliverAuditReplay({ target, bundle, findingsOut, htmlOut });
  return { document: JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument, html: readFileSync(htmlOut, "utf8") };
}

/** A copy of the retained bundle with its manifest changed and its self-digest made good again. */
type Manifest = Record<string, unknown> & { binding: Record<string, unknown> };
function reseal(from: string, name: string, change: (manifest: Manifest, dir: string) => void): string {
  const dir = join(root, name);
  cpSync(from, dir, { recursive: true });
  const path = join(dir, "audit-replay.json");
  const body = JSON.parse(readFileSync(path, "utf8")) as Manifest;
  delete body.sha256;
  change(body, dir);
  writeFileSync(path, `${JSON.stringify({ ...body, sha256: hash(canonical(body)) }, null, 2)}\n`);
  return dir;
}

/** The section with one row's state changed, as someone who wants a better report would write it. */
function edited(): string {
  const copy = structuredClone(section);
  copy.rows[0]!.observation = "Every planted defect was caught.";
  return effectivenessCarrier(copy);
}

describe("replay delivery of the retained effectiveness section", () => {
  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "harvey-replay-effectiveness-"));
    target = join(root, "source");
    mkdirSync(target);
    writeFileSync(join(target, "sample.ts"), "export const value = 1;\n");
    const raw = join(root, "raw.json");
    writeFileSync(raw, '{"owningRun":"unchanged"}\n');
    passes = AUDIT_MODULES.map((module) => {
      const finding: Finding = { id: `${module}-EFF`, title: `${module} delivery`, severity: "Medium", confidence: "Confirmed", category: "Maintainability", taxonomy: `${module} — replay`, location: "sample.ts:1", status: "Open", evidence: "Retained producer evidence", impact: "Measured issue", fix: "Repair", value: 2, ease: 2, safety: 2 };
      return { scope: { module, workspace: ".", tier: "source", surface: "module", wholeModule: true }, generatedAt: new Date().toISOString(), producer: { name: module, version: "fixture" }, rawArtifacts: [raw], result: { kind: "examined", unitsExamined: 1, scope: "files", detail: "Retained scope", findings: [finding], ...(module === "M10" ? { dataMap: {} } : {}) } };
    });
    const built = engagementEffectiveness();
    if (built.state !== "delivered") throw new Error(`this checkout produced no section: ${built.reasonCode}`);
    section = built;
    carrier = effectivenessCarrier(section);
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("delivers the run's section unchanged, with every module, state and reason in the written report", async () => {
    const { document, html } = await deliver(retain("with", carrier), "with");
    expect(document.effectiveness).toEqual(JSON.parse(JSON.stringify(section)));
    for (const module of AUDIT_MODULES) expect(html).toContain(`data-effectiveness-module="${module}">${esc(effectivenessModuleTitle(module))}`);
    for (const row of section.rows) expect(html).toContain(`data-effectiveness-headline="${row.id}">${esc(effectivenessHeadline(row))}`);
    // The client view, not the document's technical fields: no command of Harvey's reaches the reader.
    const rendered = [...html.matchAll(/<section class="effectiveness[^"]*"[^>]*>([\s\S]*?)<\/section>/g)].map((match) => match[1]).join(" ");
    expect(rendered).not.toMatch(/harvey-tsx|pnpm |\.ts\b/);
  });

  it("states the gap for all ten modules for a bundle retained without a section", async () => {
    const { document, html } = await deliver(retain("without", undefined), "without");
    expect(document.effectiveness).toBeUndefined();
    expect(html).toContain(esc(effectivenessWithheldText("effectiveness-field-absent")));
    for (const module of AUDIT_MODULES) expect(html).toContain(esc(`${effectivenessModuleTitle(module)}: not assessed at any tier in this section.`));
    expect(html).not.toContain("data-effectiveness-headline=");
  });

  it("refuses a section edited in place", async () => {
    const bundle = retain("edited-bytes", carrier);
    writeFileSync(join(bundle, "raw", effectivenessCarrierSha256(carrier)), edited());
    await expect(deliver(bundle, "edited-bytes")).rejects.toThrow(/typed artifact/);
  });

  it("refuses an edited section that was given a new reference in a resealed manifest", async () => {
    const changed = edited();
    const bundle = reseal(retain("edited-base", carrier), "edited-resealed", (manifest, dir) => {
      writeFileSync(join(dir, "raw", effectivenessCarrierSha256(changed)), changed);
      manifest.effectiveness = { path: `raw/${effectivenessCarrierSha256(changed)}`, sha256: effectivenessCarrierSha256(changed), bytes: Buffer.byteLength(changed) };
    });
    await expect(deliver(bundle, "edited-resealed")).rejects.toThrow("The retained effectiveness section was edited");
  });

  it("refuses a dropped file, a dropped member, and a member and declaration both dropped", async () => {
    const base = retain("drop-base", carrier);
    const noFile = reseal(base, "drop-file", (_manifest, dir) => rmSync(join(dir, "raw", effectivenessCarrierSha256(carrier))));
    await expect(deliver(noFile, "drop-file")).rejects.toThrow(/ENOENT|typed artifact/);
    const noMember = reseal(base, "drop-member", (manifest) => { delete manifest.effectiveness; });
    await expect(deliver(noMember, "drop-member")).rejects.toThrow("The retained effectiveness section was dropped");
    const neither = reseal(base, "drop-both", (manifest) => { delete manifest.effectiveness; delete manifest.binding.effectivenessSha256; });
    await expect(deliver(neither, "drop-both")).rejects.toThrow("Misbound or tampered pass receipt");
  });

  it("refuses to write a bundle whose binding and section disagree, and an inadmissible section", () => {
    const binding = createAuditReplayBinding(target, {});
    const base = { scopes: passes.map((pass) => pass.scope), passes };
    expect(() => writeAuditReplayBundle(join(root, "w1"), { ...base, binding: { ...binding, effectivenessSha256: effectivenessCarrierSha256(carrier) } })).toThrow("was dropped");
    expect(() => writeAuditReplayBundle(join(root, "w2"), { ...base, binding, effectiveness: carrier })).toThrow("declares none");
    const partial = effectivenessCarrier({ ...section, rows: section.rows.slice(1) });
    expect(() => writeAuditReplayBundle(join(root, "w3"), { ...base, binding: { ...binding, effectivenessSha256: effectivenessCarrierSha256(partial) }, effectiveness: partial })).toThrow("Retained effectiveness section is invalid");
  });

  // Each rebundle reads both sources whole, so the cases are separate tests under the suite's one budget.
  async function rebundled(name: string, sources: [string, string]): Promise<string | undefined> {
    const recipePath = join(root, `${name}.recipe.json`);
    // M1 from the first source and M2 from the second, so one new bundle mixes two retained runs.
    const rows = sources.map((bundle, index) => ({ bundle, receiptId: readAuditReplayBundle(bundle, target).receipts.find((receipt) => receipt.scope.module === AUDIT_MODULES[index])!.id }));
    writeFileSync(recipePath, JSON.stringify({ target, effectiveConfig: { fixture: "effectiveness" }, expectedRevision: "unversioned", scopes: passes.slice(0, 2).map((pass) => pass.scope), passes: rows }));
    const out = join(root, name);
    await bundleAuditEvidenceRecipe(recipePath, out);
    return readAuditReplayBundle(out, target).effectivenessCarrierJson;
  }

  it("carries the section through a rebundle when every selected source holds the same one", async () => {
    expect(await rebundled("same", [retain("source-with", carrier), retain("source-with-2", carrier)])).toBe(carrier);
  });

  it("carries none through a rebundle when one source holds none, in either order", async () => {
    const holding = retain("mixed-with", carrier), bare = retain("mixed-without", undefined);
    expect(await rebundled("mixed", [holding, bare])).toBeUndefined();
    expect(await rebundled("mixed-reversed", [bare, holding])).toBeUndefined();
  });

  it("carries none through a rebundle when the sources hold different sections", async () => {
    expect(await rebundled("differing", [retain("differing-a", carrier), retain("differing-b", edited())])).toBeUndefined();
  });
});
