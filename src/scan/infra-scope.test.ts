import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { checkInfrastructureScope } from "./infra-scope.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTarget(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-infra-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  return dir;
}

describe("checkInfrastructureScope (#886)", () => {
  it("names every infrastructure class it found, with counts and an example path", () => {
    const dir = makeTarget({
      Dockerfile: "FROM node:20\n",
      "docker-compose.yml": "services:\n  web:\n    build: .\n",
      "terraform/main.tf": 'resource "aws_s3_bucket" "b" {}\n',
      "terraform/variables.tf": 'variable "region" {}\n',
      "k8s/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
      "app/page.tsx": "export default function Page() { return null; }\n",
    });
    const [finding] = checkInfrastructureScope(dir);
    expect(finding).toMatchObject({ id: "INFRA-SCOPE-00", severity: "Info", confidence: "N/A" });
    expect(finding?.evidence).toContain("Terraform / OpenTofu: 2 files");
    expect(finding?.evidence).toContain("Container image (Dockerfile): 1 file");
    expect(finding?.evidence).toContain("Container orchestration (Compose): 1 file");
    expect(finding?.evidence).toContain("Kubernetes manifest: 1 file");
    // The row's job is to say what was NOT assessed, and to point somewhere useful.
    expect(finding?.evidence).toContain("None of these files was analysed");
    expect(finding?.fix).toContain("Trivy, Checkov");
  });

  it("keeps the row exactly as before for a target with no Compose file (GitLab #3102)", () => {
    const dir = makeTarget({ "terraform/main.tf": 'resource "aws_s3_bucket" "b" {}\n', "app/page.tsx": "export default 1;\n" });
    expect(checkInfrastructureScope(dir)).toEqual([expect.objectContaining({
      title: "Infrastructure code found and NOT assessed — out of scope for this audit",
      taxonomy: "Coverage — infrastructure/IaC out of scope",
      coverageClass: "optional-scope",
      evidence: "The target contains infrastructure definitions that no Harvey module reads: Terraform / OpenTofu: 1 file (e.g. terraform/main.tf). None of these files was analysed — not for exposed ports or privileged containers, not for public storage buckets or over-broad IAM, not for missing network policies.",
      impact: "Container and IaC misconfiguration is a whole risk class this report says nothing about. It is excluded by design (see docs/design/infrastructure-out-of-scope.md), not by oversight — recorded here so its absence cannot be read as 'assessed and clean'.",
    })]);
  });

  it("names Compose files as checked and the other kinds as not assessed, and keeps the not-assessed class (GitLab #3102)", () => {
    const dir = makeTarget({ "deploy/compose.yaml": "services:\n  web:\n    image: nginx:1.27\n", Dockerfile: "FROM node:20\n" });
    const [finding] = checkInfrastructureScope(dir);
    expect(finding).toMatchObject({ id: "INFRA-SCOPE-00", coverageClass: "optional-scope", taxonomy: "Coverage — infrastructure/IaC out of scope" });
    expect(finding?.evidence).toContain("Checked for container and orchestration misconfiguration: Container orchestration (Compose): 1 file (e.g. deploy/compose.yaml)");
    expect(finding?.evidence).toContain("Found and NOT assessed: Container image (Dockerfile): 1 file (e.g. Dockerfile).");
    expect(finding?.evidence).not.toMatch(/Found and NOT assessed:[^.]*Compose/);
    expect(finding?.evidence).toContain("Live infrastructure");
  });

  it("reads a target whose only infrastructure is Compose as checked, a method note that leaves M1 assessed (GitLab #3102)", () => {
    const targets: Record<string, string>[] = [{ "compose.yaml": "services: {}\n" }, { "a/docker-compose.yml": "services: {}\n", "b/docker-compose.override.yml": "services: {}\n" }];
    for (const files of targets) {
      const [finding, ...rest] = checkInfrastructureScope(makeTarget(files));
      expect(rest).toEqual([]);
      expect(finding).toMatchObject({ id: "INFRA-SCOPE-00", coverageClass: "method-limit", taxonomy: "Coverage — infrastructure as code checked; live infrastructure not probed", title: "Infrastructure code checked; live infrastructure not probed" });
      expect(finding?.evidence).not.toContain("NOT assessed");
      expect(finding?.evidence).toContain(`Container orchestration (Compose): ${Object.keys(files).length} file`);
    }
  });

  it("emits nothing for an application repo with no infrastructure files", () => {
    const dir = makeTarget({
      "app/page.tsx": "export default function Page() { return null; }\n",
      "package.json": `{"name":"app"}`,
    });
    expect(checkInfrastructureScope(dir)).toEqual([]);
  });

  it("does not mistake an ordinary YAML for a Kubernetes manifest", () => {
    const dir = makeTarget({
      ".github/workflows/ci.yml": "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
      "config/settings.yaml": "featureFlags:\n  beta: true\n",
    });
    expect(checkInfrastructureScope(dir)).toEqual([]);
  });
});
