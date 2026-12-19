// GitLab #3102 (PR 171 round 1, 171-R1-1): Compose findings are not graded, like CI pipeline findings, and the free text
// report gives them the same treatment: their own section, their real severity, and the reason they are not graded.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildQuickScanReport } from "../quick-scan.js";
import { checkComposeFiles } from "../scan/compose-config.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { render } from "./quick-scan.js";

const roots: string[] = [];
const contexts: MechanicalScanContext[] = [];
afterEach(() => {
  for (const context of contexts.splice(0)) context.dispose();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function composeFindings(text: string) {
  const root = mkdtempSync(join(tmpdir(), "harvey-compose-report-"));
  roots.push(root);
  mkdirSync(join(root, "deploy"));
  writeFileSync(join(root, "deploy", "docker-compose.yml"), text);
  const context = new MechanicalScanContext(root);
  contexts.push(context);
  return checkComposeFiles(context);
}

const flat = (text: string) => text.replace(/\s+/g, " ");

describe("the free text report's Compose section (171-R1-1)", () => {
  const findings = composeFindings("services:\n  web:\n    image: postgres:16.4\n    user: \"999:999\"\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n");
  const report = buildQuickScanReport(findings);
  const text = render(report);
  const section = text.slice(text.indexOf("Container orchestration (Compose) — reported, not graded"));

  it("prints each Compose finding under its own section with its real severity, not as [Info]", () => {
    expect(findings.filter((f) => f.severity === "High").length).toBe(2);
    expect(text).toContain("── Container orchestration (Compose) — reported, not graded");
    expect(section).toContain("[High] Compose service runs privileged (deploy/docker-compose.yml:5)");
    expect(section).toContain("[High] Compose service mounts the container engine socket (deploy/docker-compose.yml:7)");
    expect(text).not.toContain("[Info] Compose service");
  });

  it("states why the section is not graded, and why each finding matters, instead of the finding's evidence", () => {
    expect(flat(section)).toContain("a Compose file does not say whether it is a production deployment or a developer's local stack");
    expect(flat(section)).toContain("Not counted in the grade.");
    expect(flat(section)).toContain("Why it matters:");
    expect(text).not.toContain("Why not graded: `privileged`");
  });

  it("keeps the findings out of the grade", () => {
    expect(report.grade).toBe("A");
  });
});
