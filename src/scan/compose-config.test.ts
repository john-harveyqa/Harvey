import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding, type ReportMeta } from "../findings.js";
import { checkInfrastructureScope } from "./infra-scope.js";
import { checkComposeFiles, composeFilePaths, COMPOSE_CATEGORY, foldComposeCredentialsIntoSecretFindings, isComposeFileName } from "./compose-config.js";
import { enrichFindingsCwe } from "../cwe-map.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { attachSourceExcerpts } from "./source-excerpt.js";
import { MechanicalScanContext } from "./mechanical-context.js";

// GitLab #3102: every rule has a row that fires and a row of the safe shape beside it, in the same run, so a rule
// that fired on everything (or on nothing) fails here.

const roots: string[] = [];
const contexts: MechanicalScanContext[] = [];
afterEach(() => {
  for (const context of contexts.splice(0)) context.dispose();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-compose-"));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

function context(root: string): MechanicalScanContext {
  const made = new MechanicalScanContext(root);
  contexts.push(made);
  return made;
}

const scan = (files: Record<string, string>): Finding[] => checkComposeFiles(context(tree(files)));
const ofKind = (findings: Finding[], kind: string): Finding[] => findings.filter((f) => f.id.startsWith(`COMPOSE-${kind}-`));
const services = (body: string): string => `services:\n${body}`;
// A service that trips no rule: pinned image, unprivileged user, nothing published.
const SAFE = "    image: postgres:16.4\n    user: \"999:999\"\n";

describe("Compose discovery", () => {
  it("names the standard files, their overrides and variants, and nothing else", () => {
    for (const name of ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml", "compose.override.yaml", "docker-compose.override.yml", "docker-compose.prod.yml", "docker-compose-dev.yml", "Docker-Compose.YML"]) expect(isComposeFileName(name), name).toBe(true);
    for (const name of ["composer.json", "compose.json", "my-compose.yml", "docker-compose.yml.bak", "values.yaml", "compose"]) expect(isComposeFileName(name), name).toBe(false);
  });

  it("skips build and vendored directories, as the infrastructure scope row does", () => {
    const root = tree({ "deploy/compose.yaml": services(`  a:\n${SAFE}`), "node_modules/x/docker-compose.yml": "services: {}\n", "vendor/y/compose.yaml": "services: {}\n", "dist/compose.yaml": "services: {}\n" });
    expect(composeFilePaths(context(root))).toEqual(["deploy/compose.yaml"]);
  });

  it("emits nothing for a target with no Compose file", () => {
    expect(scan({ "app/page.tsx": "export default 1;\n", ".github/workflows/ci.yml": "on: push\njobs: {}\n" })).toEqual([]);
  });
});

describe("each rule fires on its shape and not on the safe shape beside it", () => {
  it("privileged: true, and not false, absent or interpolated", () => {
    const findings = scan({ "compose.yaml": services(`  bad:\n${SAFE}    privileged: true\n  off:\n${SAFE}    privileged: false\n  none:\n${SAFE}  env:\n${SAFE}    privileged: \${PRIV}\n`) });
    const hits = ofKind(findings, "PRIVILEGED");
    expect(hits.map((f) => [f.title, f.location, f.severity, f.precisionTier, f.category])).toEqual([["Compose service runs privileged (compose.yaml:5)", "compose.yaml:5", "High", "high", COMPOSE_CATEGORY]]);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence).toContain("compose.yaml:16 (`privileged`)");
  });

  it("cap_add of ALL / SYS_ADMIN / NET_ADMIN, one finding per service, and not a harmless capability", () => {
    const findings = scan({ "compose.yaml": services(`  admin:\n${SAFE}    cap_add: [SYS_ADMIN, CAP_NET_ADMIN, CHOWN]\n  net:\n${SAFE}    cap_add:\n      - NET_ADMIN\n  fine:\n${SAFE}    cap_add: [NET_BIND_SERVICE, CHOWN]\n    cap_drop: [ALL]\n`) });
    expect(ofKind(findings, "CAP-ADD").map((f) => [f.title, f.severity, f.location])).toEqual([
      ["Compose service adds SYS_ADMIN, NET_ADMIN (compose.yaml:5)", "High", "compose.yaml:5"],
      ["Compose service adds NET_ADMIN (compose.yaml:10)", "Medium", "compose.yaml:10"],
    ]);
  });

  it("security_opt that disables confinement, and not no-new-privileges", () => {
    const findings = scan({ "compose.yaml": services(`  loose:\n${SAFE}    security_opt:\n      - seccomp:unconfined\n      - apparmor=unconfined\n  tight:\n${SAFE}    security_opt: ["no-new-privileges:true", "seccomp:./profile.json"]\n`) });
    expect(ofKind(findings, "CONFINEMENT").map((f) => [f.title, f.location])).toEqual([["Compose service disables seccomp:unconfined, apparmor:unconfined (compose.yaml:6)", "compose.yaml:6"]]);
  });

  it("host network, pid and ipc namespaces, and not a bridge network or another service's namespace", () => {
    const findings = scan({ "compose.yaml": services(`  hostnet:\n${SAFE}    network_mode: host\n  hostpid:\n${SAFE}    pid: host\n    ipc: host\n  bridged:\n${SAFE}    network_mode: bridge\n    pid: "service:hostnet"\n`) });
    expect(ofKind(findings, "HOST-NAMESPACE").map((f) => [f.title, f.severity])).toEqual([
      ["Compose service shares the host's network namespace (compose.yaml:5)", "Medium"],
      ["Compose service shares the host's pid, ipc namespace (compose.yaml:9)", "High"],
    ]);
  });

  it("the engine socket, read-only included, and not into a socket proxy", () => {
    const findings = scan({ "compose.yaml": services(`  proxy:\n    image: traefik:v3.1\n    user: "1000"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n  long:\n${SAFE}    volumes:\n      - type: bind\n        source: /run/docker.sock\n        target: /sock\n  guard:\n    image: tecnativa/docker-socket-proxy:0.2.0\n    user: "1000"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n`) });
    expect(ofKind(findings, "ENGINE-SOCKET").map((f) => [f.title, f.location, f.severity])).toEqual([
      ["Compose service mounts the container engine socket (compose.yaml:6)", "compose.yaml:6", "High"],
      ["Compose service mounts the container engine socket (compose.yaml:12)", "compose.yaml:12", "High"],
    ]);
  });

  it("sensitive host paths, writable above read-only, and not a project directory, a named volume or the host clock", () => {
    const findings = scan({ "compose.yaml": services(`  root:\n${SAFE}    volumes:\n      - /:/host\n      - ~/.ssh:/root/.ssh:ro\n  monitor:\n${SAFE}    volumes:\n      - /proc:/host/proc:ro\n  app:\n${SAFE}    volumes:\n      - ./src:/app/src\n      - data:/var/lib/postgresql/data\n      - /etc/localtime:/etc/localtime:ro\n`) });
    expect(ofKind(findings, "HOST-PATH").map((f) => [f.title, f.severity, f.location])).toEqual([
      ["Compose service mounts sensitive host paths / (the host root), a home-directory credential folder (~/.ssh, ~/.aws, ~/.kube, ~/.docker or ~/.gnupg) (compose.yaml:6)", "High", "compose.yaml:6"],
      ["Compose service mounts sensitive host path /proc (compose.yaml:12)", "Medium", "compose.yaml:12"],
    ]);
  });

  it("a data store published on every interface, in short and long form, and not on loopback or an app port", () => {
    const findings = scan({ "compose.yaml": services(`  db:\n${SAFE}    ports:\n      - "5432:5432"\n      - "6379"\n  admin:\n${SAFE}    ports:\n      - target: 15672\n        published: 8080\n  local:\n${SAFE}    ports:\n      - "127.0.0.1:5432:5432"\n      - "[::1]:6379:6379"\n      - target: 3306\n        host_ip: 127.0.0.1\n  web:\n${SAFE}    ports:\n      - "3000:3000"\n  engine:\n${SAFE}    ports:\n      - "0.0.0.0:2375:2375/tcp"\n`) });
    expect(ofKind(findings, "DATA-PORT").map((f) => [f.title, f.severity, f.location])).toEqual([
      ["Compose service publishes PostgreSQL (5432), Redis (6379) on all interfaces (compose.yaml:6)", "Medium", "compose.yaml:6"],
      ["Compose service publishes RabbitMQ management (15672) on all interfaces (compose.yaml:12)", "Medium", "compose.yaml:12"],
      ["Compose service publishes Docker engine API (no TLS) (2375) on all interfaces (compose.yaml:31)", "High", "compose.yaml:31"],
    ]);
  });

  it("root, where `user:` or an official base image decides it, and nothing where neither does", () => {
    const findings = scan({ "compose.yaml": services(`  explicit:\n    image: postgres:16.4\n    user: root\n  numeric:\n    image: postgres:16.4\n    user: "0:0"\n  base:\n    image: node:24.22.1-slim\n  named:\n    image: node:24.22.1-slim\n    user: node\n  built:\n    image: node:24.22.1-slim\n    build: .\n  other:\n    image: postgres:16.4\n`) });
    expect(ofKind(findings, "ROOT-USER").map((f) => [f.title, f.precisionTier, f.location])).toEqual([
      ["Compose service runs as root (compose.yaml:4)", "high", "compose.yaml:4"],
      ["Compose service runs as root (compose.yaml:7)", "high", "compose.yaml:7"],
      ["Compose service runs as root (node image, no user set; compose.yaml:9)", "review", "compose.yaml:9"],
    ]);
    // `built` (a Dockerfile decides) and `other` (an image this check does not know) are counted, not guessed.
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence).toContain("2 services with no `user:` whose image or Dockerfile decides the user");
  });

  it("an inline credential per key, its value never shown, and not a reference, a secret file or a non-credential key", () => {
    const findings = scan({ "compose.yaml": services(`  db:\n${SAFE}    environment:\n      POSTGRES_PASSWORD: s3cret-Value-42\n      POSTGRES_USER: app\n      JWT_SECRET: \${JWT_SECRET}\n      API_TOKEN: \${API_TOKEN:-fallback-token-9}\n      ADMIN_PASSWORD_FILE: /run/secrets/admin\n      PWD: /app\n      TOKEN_TTL: 3600\n  api:\n${SAFE}    environment:\n      - DATABASE_URL=postgres://app:url-pass-77@db:5432/app\n      - REDIS_PASSWORD\n      - SESSION_SECRET=\n`) });
    const hits = ofKind(findings, "ENV-CREDENTIAL");
    expect(hits.map((f) => [f.title, f.location, f.precisionTier])).toEqual([
      ["Compose service sets a credential inline in environment (compose.yaml:6)", "compose.yaml:6", "review"],
      ["Compose service sets a credential inline in environment (compose.yaml:9)", "compose.yaml:9", "review"],
      ["Compose service sets a credential inline in environment (compose.yaml:17)", "compose.yaml:17", "review"],
    ]);
    expect(hits[1]!.evidence).toContain("a literal default used whenever the variable is unset");
    expect(hits[0]!.evidence).toContain("A variable whose name ends in PASSWORD");
    expect(hits[2]!.evidence).toContain("a URL with a password in its user-info part");
    // Neither a value nor a variable name the file writes is printed (GitLab #1959): the line points at it.
    for (const written of ["s3cret-Value-42", "fallback-token-9", "url-pass-77", "POSTGRES_PASSWORD", "API_TOKEN", "DATABASE_URL"]) expect(JSON.stringify(findings)).not.toContain(written);
  });

  it("an image with no tag or `latest`, and not a version tag, a digest or the name of a built image", () => {
    const findings = scan({ "compose.yaml": services(`  bare:\n    image: redis\n    user: "999"\n  latest:\n    image: registry.example.com:5000/team/api:latest\n    user: "999"\n  tagged:\n${SAFE}  digest:\n    image: redis@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n    user: "999"\n  built:\n    image: team/api\n    build: ./api\n    user: "999"\n`) });
    expect(ofKind(findings, "MUTABLE-IMAGE").map((f) => [f.title, f.location])).toEqual([
      ["Compose service image is not pinned (compose.yaml:3)", "compose.yaml:3"],
      ["Compose service image is not pinned (compose.yaml:6)", "compose.yaml:6"],
    ]);
  });
});

describe("several files and services in one run", () => {
  const files = {
    "a/compose.yaml": services(`  one:\n${SAFE}    privileged: true\n  two:\n${SAFE}`),
    "b/docker-compose.yml": services(`  three:\n${SAFE}    privileged: true\n    network_mode: host\n`),
  };

  it("reports each service's own findings whichever file is read first, and no finding for the clean service", () => {
    const forward = scan(files);
    const reversed = scan(Object.fromEntries(Object.entries(files).reverse()));
    const shape = (findings: Finding[]) => findings.map((f) => [f.id, f.location]).sort();
    expect(shape(forward)).toEqual(shape(reversed));
    expect(forward.filter((f) => f.id.startsWith("COMPOSE-PRIVILEGED-")).map((f) => f.location).sort()).toEqual(["a/compose.yaml:5", "b/docker-compose.yml:5"]);
    expect(forward.filter((f) => /^a\/compose\.yaml:[678]$/.test(f.location))).toEqual([]);
    expect(new Set(forward.map((f) => f.id)).size).toBe(forward.length);
  });
});

describe("what the parser does not resolve is disclosed with a class and a count", () => {
  it("a file that does not parse, one over the size bound, and an alias bomb are named, core-not-run", () => {
    const bomb = ["a: &a [x, x, x, x, x, x, x, x, x, x]", ...Array.from({ length: 8 }, (_, i) => `${String.fromCharCode(98 + i)}: &${String.fromCharCode(98 + i)} [${Array(10).fill(`*${String.fromCharCode(97 + i)}`).join(", ")}]`), "services:\n  s:\n    image: redis:7\n    labels: *i"].join("\n");
    const findings = scan({
      "ok/compose.yaml": services(`  fine:\n${SAFE}`),
      "broken/compose.yaml": "services:\n  web:\n    image: [unclosed\n",
      "big/compose.yaml": `# ${"x".repeat(1024 * 1024)}\nservices: {}\n`,
      "bomb/compose.yaml": `${bomb}\n`,
    });
    const row = findings.find((f) => f.id === "COMPOSE-PARSE-00")!;
    expect(row).toMatchObject({ coverageClass: "core-not-run", confidence: "N/A", taxonomy: "Coverage — Compose file not parsed" });
    expect(row.title).toBe("3 Compose files found and NOT checked — not parsed, or refused by a bound on the work this check does");
    expect(row.evidence).toContain("3 of 4 Compose files");
    expect(row.evidence).toContain("broken/compose.yaml (a YAML syntax error at line 4)");
    expect(row.evidence).toContain("big/compose.yaml (1048592 bytes, over the 1048576-byte bound)");
    expect(row.evidence).toContain("bomb/compose.yaml (refused: more than 1000 alias expansions)");
  });

  it("states the files and services examined, and each construct it did not evaluate, as a method limit", () => {
    const findings = scan({
      "compose.yaml": `include:\n  - ../outside/compose.yaml\n  - https://example.com/compose.yaml\n  - path: ./db/db.yml\nservices:\n  web:\n${SAFE}    profiles: [debug]\n    env_file: .env\n    extends:\n      file: /etc/compose/base.yml\n      service: web\n`,
      "db/db.yml": services(`  db:\n    image: postgres:16.4\n    user: "999"\n    ports: ["\${DB_BIND}:5432:5432"]\n`),
      "compose.override.yaml": services(`  web:\n    privileged: true\n`),
    });
    const row = findings.find((f) => f.id === "COMPOSE-SCOPE-00")!;
    expect(row).toMatchObject({ coverageClass: "method-limit", confidence: "N/A", taxonomy: "Coverage — Compose construct not evaluated" });
    expect(row.evidence).toContain("3 Compose files and 3 services were checked");
    expect(row.evidence).toContain("db/db.yml:5 (`ports`)");
    expect(row.evidence).toContain("2 `include` entries that do not resolve to a readable file inside the audited tree (compose.yaml:2, compose.yaml:3)");
    expect(row.evidence).toContain("1 `extends` that could not be followed to a service inside the audited tree (compose.yaml:12)");
    expect(row.evidence).toContain("1 service behind a `profiles:` entry");
    expect(row.evidence).toContain("1 service with an `env_file`");
    expect(row.evidence).toContain("1 directory holding more than one Compose file (.)");
    // The included file was followed and checked: its own interpolated port is the evidence above.
    expect(findings.some((f) => f.location === "compose.override.yaml:3" && f.id.startsWith("COMPOSE-PRIVILEGED-"))).toBe(true);
  });

  it("follows an in-tree extends and a `<<` merge key, and reports the value where it is written", () => {
    const findings = scan({
      "compose.yaml": `x-base: &base\n  image: postgres:16.4\n  user: "999"\n  cap_add: [SYS_ADMIN]\nservices:\n  merged:\n    <<: *base\n  child:\n    extends:\n      file: common/base.yml\n      service: parent\n`,
      "common/base.yml": services(`  parent:\n${SAFE}    privileged: true\n`),
    });
    expect(ofKind(findings, "CAP-ADD").map((f) => f.location)).toEqual(["compose.yaml:4"]);
    expect(ofKind(findings, "PRIVILEGED").map((f) => [f.title, f.location])).toEqual([["Compose service runs privileged (common/base.yml:5)", "common/base.yml:5"]]);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")).toBeUndefined();
  });

  it("does not follow an include through a link that leaves the audited tree", () => {
    const outside = tree({ "secret/compose.yaml": services(`  x:\n${SAFE}    privileged: true\n`) });
    const root = tree({ "compose.yaml": `include:\n  - linked/compose.yaml\nservices:\n  a:\n${SAFE}` });
    symlinkSync(join(outside, "secret"), join(root, "linked"));
    const findings = checkComposeFiles(context(root));
    expect(findings.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-"))).toBe(false);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence).toContain("1 `include` entry that do not resolve");
  });
});

describe("an inline credential the secret scan also reported is delivered once", () => {
  const compose = (id: string, location: string): Finding => ({ id, title: "Compose service `db` in compose.yaml sets POSTGRES_PASSWORD inline", severity: "Medium", confidence: "Review", category: COMPOSE_CATEGORY, taxonomy: "Compose service sets a credential inline in environment", location, status: "Open", evidence: "", impact: "", fix: "", value: 3, ease: 4, safety: 4 });
  const secret = (id: string, location: string): Finding => ({ id, title: "Committed credential", severity: "Critical", confidence: "Confirmed", category: "Secret exposure", taxonomy: "Committed credential", location, status: "Open", evidence: "", impact: "", fix: "", value: 5, ease: 3, safety: 4 });

  it("folds the Compose row into the secret row at the same line, declared deduped, and keeps a Compose row no scanner reported", () => {
    const input = [secret("SEC-GL-source-1", "[source] deploy/compose.yaml:6"), compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "deploy/compose.yaml:6"), compose("COMPOSE-ENV-CREDENTIAL-BBBBBBBB", "deploy/compose.yaml:7"), secret("SEC-GL-source-2", "[source] other/compose.yaml:7")];
    for (const order of [input, [...input].reverse()]) {
      const out = foldComposeCredentialsIntoSecretFindings(order);
      expect(out.map((f) => f.id).sort()).toEqual(["COMPOSE-ENV-CREDENTIAL-BBBBBBBB", "SEC-GL-source-1", "SEC-GL-source-2"]);
      expect(out.find((f) => f.id === "SEC-GL-source-1")!.absorbed).toEqual([expect.objectContaining({ ruleId: "compose-misconfiguration:inline-credential", disposition: "deduped", by: "compose-misconfiguration (src/scan/compose-config.ts)" })]);
      expect(out.find((f) => f.id === "SEC-GL-source-2")!.absorbed).toBeUndefined();
    }
    expect(input[0]!.absorbed).toBeUndefined();
  });

  it("reads a gitleaks line range as covering the Compose line inside it", () => {
    const out = foldComposeCredentialsIntoSecretFindings([secret("SEC-GL-source-1", "[source] compose.yaml:5-8"), compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "compose.yaml:7")]);
    expect(out.map((f) => f.id)).toEqual(["SEC-GL-source-1"]);
  });
});

describe("the rows reach the assembled document with the class they declare", () => {
  const meta: ReportMeta = { client: "C", subtitle: "s", date: "2026-12-18", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
  const document = (findings: Finding[]) => assembleEngagementDocument(AUDIT_MODULES.map((module): ModuleCoverage => ({ module, status: "ran", detail: `ran ${module}` })), { connected: false, dynamic: false, llm: false }, findings, meta);
  const m1 = (findings: Finding[]) => document(findings).coverage!.find((row) => row.module === "M1")!;

  it("a Compose-only target keeps M1 assessed with findings, a method note and no not-assessed infrastructure row", () => {
    const root = tree({ "deploy/docker-compose.yml": services(`  web:\n    image: node:24.22.1-slim\n    ports: ["3000:3000"]\n  db:\n    image: postgres:16.4\n    ports: ["5432:5432"]\n`) });
    const findings = [...checkComposeFiles(context(root)), ...checkInfrastructureScope(root)];
    expect(findings.map((f) => [f.id.replace(/-[0-9A-F]{8}$/, ""), f.coverageClass])).toEqual([
      ["COMPOSE-ROOT-USER", undefined], ["COMPOSE-DATA-PORT", undefined], ["COMPOSE-SCOPE-00", "method-limit"], ["INFRA-SCOPE-00", "method-limit"],
    ]);
    const doc = document(findings);
    expect(validateFindings(doc).ok).toBe(true);
    const row = m1(findings);
    expect(row.status).toBe("ran");
    expect(JSON.stringify(row.notices ?? [])).not.toContain("optional-scope");
    expect(JSON.stringify(doc)).not.toContain("NOT assessed");
  });

  it("a Compose file that does not parse makes M1 partial, naming the row", () => {
    const root = tree({ "compose.yaml": "services: [\n" });
    const row = m1(checkComposeFiles(context(root)));
    expect(row.status).toBe("partial");
    expect(row.reason).toContain("COMPOSE-PARSE-00");
  });
});

describe("the producer through its live phase registry", () => {
  it("records the Compose files it examined, owns every taxonomy it and the narrowed infrastructure row emit, and records none for a target without one", () => {
    const withCompose = runRegisteredConfigurationDetectors({ context: context(tree({ "deploy/compose.yaml": services(`  db:\n    image: postgres:16.4\n    privileged: true\n`), "docker-compose.yml": services(`  web:\n${SAFE}`), "package.json": "{}\n" })) });
    const receipt = withCompose.records.find((record) => record.detector === "compose-misconfiguration")!;
    expect(receipt).toMatchObject({ status: "ran", unitsExamined: 2 });
    expect(receipt.examinedUnitIdentities.map((unit) => unit.identity)).toEqual(["deploy/compose.yaml", "docker-compose.yml"]);
    expect(withCompose.findings.filter((f) => f.id.startsWith("COMPOSE-PRIVILEGED-") || f.id === "INFRA-SCOPE-00").map((f) => [f.id.replace(/-[0-9A-F]{8}$/, ""), f.coverageClass])).toEqual([["INFRA-SCOPE-00", "method-limit"], ["COMPOSE-PRIVILEGED", undefined]]);
    const without = runRegisteredConfigurationDetectors({ context: context(tree({ "package.json": "{}\n", "app/page.tsx": "export default 1;\n" })) });
    expect(without.records.find((record) => record.detector === "compose-misconfiguration")).toMatchObject({ status: "not-applicable", unitsExamined: 0, findings: 0 });
    expect(without.findings.filter((f) => f.id.startsWith("COMPOSE-") || f.id === "INFRA-SCOPE-00")).toEqual([]);
  });
});

// Round 1 of PR 171 (GitLab #3102): the reviews' findings, each with a test that fails with the fix reverted.

/** A letters-only fragment built at run time, so no credential-shaped literal sits in this file. */
const fragment = (seed: number): string => Array.from({ length: 10 }, (_, i) => String.fromCharCode(97 + ((seed * 7 + i * 11) % 26))).join("");

describe("a credential folded over several lines is withheld from every excerpt (171-S1-1)", () => {
  const styles: [string, (key: string, parts: string[]) => string][] = [
    ["single-quoted", (key, [a, b, c]) => `      ${key}: '${a}\n        ${b}\n        ${c}'\n`],
    ["double-quoted", (key, [a, b, c]) => `      ${key}: "${a}\n        ${b}\n        ${c}"\n`],
    ["plain multi-line", (key, [a, b, c]) => `      ${key}: ${a}\n        ${b}\n        ${c}\n`],
    ["literal block |", (key, [a, b, c]) => `      ${key}: |\n        ${a}\n        ${b}\n        ${c}\n`],
    ["folded block >-", (key, [a, b, c]) => `      ${key}: >-\n        ${a}\n        ${b}\n        ${c}\n`],
  ];

  it.each(styles.map(([name, write], index) => [name, write, index] as const))("%s: no fragment of the value reaches any delivered finding, excerpt included", (_name, write, index) => {
    const parts = [fragment(index * 3 + 1), fragment(index * 3 + 2), fragment(index * 3 + 3)];
    const listParts = [fragment(index * 3 + 40), fragment(index * 3 + 41)];
    const text = `services:\n  db:\n    image: postgres:16.4\n    user: "999:999"\n    privileged: true\n    environment:\n${write("DB_PASSWORD", parts)}      DB_USER: app\n  api:\n    image: postgres:16.4\n    user: "999:999"\n    privileged: true\n    environment:\n      - "API_PASSWORD=${listParts[0]}\n        ${listParts[1]}"\n      - API_USER=app\n`;
    const root = tree({ "docker-compose.yml": text });
    const scan = context(root);
    // The order of src/scan/mechanical-normalization-registry.ts and src/scan/mechanical.ts: fold, CWE, then the excerpts.
    const delivered = attachSourceExcerpts(enrichFindingsCwe(foldComposeCredentialsIntoSecretFindings(checkComposeFiles(scan))), (path) => scan.readAdmittedText(path), root);
    const credentials = delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-"));
    expect(credentials.map((f) => f.location)).toEqual(index >= 3 ? ["docker-compose.yml:7-10", "docker-compose.yml:17-18"] : ["docker-compose.yml:7-9", "docker-compose.yml:16-17"]);
    expect(delivered.some((f) => f.sourceSnippet !== undefined)).toBe(true);
    const all = JSON.stringify(delivered);
    for (const part of [...parts, ...listParts]) expect(all, part).not.toContain(part);
  });
});

describe("expansion through extends is bounded for the whole run (171-S1-2)", () => {
  it("refuses the 6000 x 6000 file that ran the audit out of memory, names it, and checks nothing in it", () => {
    const ports = Array.from({ length: 6000 }, (_, i) => `      - "\${P${i}}:5432"`).join("\n");
    const services = Array.from({ length: 6000 }, (_, i) => `  s${i}:\n    extends: base`).join("\n");
    const text = `services:\n  base:\n    image: postgres:16.4\n    user: "999:999"\n    ports:\n${ports}\n${services}\n`;
    expect(text.length).toBeGreaterThan(160_000);
    const findings = scan({ "docker-compose.yml": text, "ok/compose.yaml": services_ok() });
    const row = findings.find((f) => f.id === "COMPOSE-PARSE-00")!;
    expect(row).toMatchObject({ coverageClass: "core-not-run" });
    expect(row.evidence).toContain("docker-compose.yml (refused: its services copy (through `extends`) more than 200000 values from base services)");
    expect(row.title).toBe("1 Compose file found and NOT checked — refused by a bound on the work this check does");
    expect(findings.filter((f) => f.location.startsWith("docker-compose.yml"))).toEqual([]);
    // The other file of the run is still checked, and the undecided values it counts are kept as five places and a count.
    expect(findings.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-") && f.location.startsWith("ok/compose.yaml"))).toBe(true);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toMatch(/7 deciding values written with a variable that has no default[^;]*, and 2 more\)/);
  });
  function services_ok(): string {
    return `services:\n  web:\n${SAFE}    privileged: true\n    ports:\n${Array.from({ length: 7 }, (_, i) => `      - "\${H${i}}:5432:5432"`).join("\n")}\n`;
  }
});

describe("short-syntax ports and volumes are read the way Compose reads them (171-R1-2)", () => {
  const entries = (ports: string[]): Finding[] => scan({ "compose.yaml": services(ports.map((port, i) => `  s${i}:\n${SAFE}    ports:\n      - ${port}\n`).join("")) });
  it.each([
    ['"127.0.0.1:${PG_PORT:-5432}:5432"', "clean", ""],
    ['"${BIND_IP:-127.0.0.1}:5432:5432"', "clean", "default"],
    ['"${BIND_IP}:5432:5432"', "clean", "undecided"],
    ['"::1:5432:5432"', "clean", ""],
    ['"[::1]:5432:5432"', "clean", ""],
    ['"127.0.0.2:5432:5432"', "clean", ""],
    ['"${BIND_IP:-0.0.0.0}:5432:5432"', "flagged", "default"],
    ['"5430-5435:5430-5435"', "flagged", ""],
    ['"6379:6379/udp"', "flagged", ""],
    ['"0.0.0.0:${PG_PORT:-15432}:5432"', "flagged", ""],
    ['"${PG_PORT:-5432}:${PG_TARGET}"', "clean", "undecided"],
  ])("%s is %s", (port, expected, note) => {
    const findings = entries([port]);
    expect(findings.some((f) => f.id.startsWith("COMPOSE-DATA-PORT-"))).toBe(expected === "flagged");
    const scope = findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence ?? "";
    expect(scope.includes("judged by the default")).toBe(note === "default");
    expect(scope.includes("no default")).toBe(note === "undecided");
  });

  it("reads the long syntax's host_ip, a variable default in it, and a loopback address as not every interface", () => {
    const findings = scan({ "compose.yaml": services(`  a:\n${SAFE}    ports:\n      - target: 5432\n        host_ip: 127.0.0.1\n  b:\n${SAFE}    ports:\n      - target: 6379\n        host_ip: "\${BIND:-0.0.0.0}"\n  c:\n${SAFE}    ports:\n      - target: 3306\n        host_ip: "::"\n`) });
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-DATA-PORT-")).map((f) => f.title)).toEqual([
      "Compose service publishes Redis (6379) on all interfaces (compose.yaml:12)",
      "Compose service publishes MySQL/MariaDB (3306) on all interfaces (compose.yaml:18)",
    ]);
  });

  it.each([
    ['"/etc/nginx:/etc/nginx:${MOUNT_MODE:-ro}"', "Medium", "default"],
    ['"/etc/nginx:/etc/nginx:${MOUNT_MODE}"', "none", "undecided"],
    ['"${CONF_DIR:-/etc}:/conf"', "High", "default"],
    ['"${CONF_DIR}:/conf"', "none", "undecided"],
    ['"/etc:/host/etc:ro,z"', "Medium", ""],
    ['"./etc:/conf"', "none", ""],
  ])("volume %s reads as %s", (volume, severity, note) => {
    const findings = scan({ "compose.yaml": services(`  a:\n${SAFE}    volumes:\n      - ${volume}\n`) });
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-HOST-PATH-")).map((f) => f.severity)).toEqual(severity === "none" ? [] : [severity]);
    const scope = findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence ?? "";
    expect(scope.includes("judged by the default")).toBe(note === "default");
    expect(scope.includes("no default")).toBe(note === "undecided");
  });
});

describe("a password-named switch is not an inline credential (171-R1-3)", () => {
  it("reports the real credential and counts the switches as not judged", () => {
    const findings = scan({ "compose.yaml": services(`  db:\n${SAFE}    environment:\n      MYSQL_ALLOW_EMPTY_PASSWORD: "yes"\n      MYSQL_RANDOM_ROOT_PASSWORD: "1"\n      MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: "true"\n      ALLOW_EMPTY_PASSWORD: "yes"\n      DB_PASSWORD: "on"\n      MYSQL_PASSWORD: example-only\n`) });
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual(["compose.yaml:11"]);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toContain("5 password-named variables holding a yes/no value");
  });
});

describe("the fold drops a Compose credential only where it matches one secret finding (171-R1-4)", () => {
  const compose = (id: string, location: string): Finding => ({ id, title: "t", severity: "Medium", confidence: "Review", category: COMPOSE_CATEGORY, taxonomy: "Compose service sets a credential inline in environment", location, status: "Open", evidence: "", impact: "", fix: "", value: 3, ease: 4, safety: 4 });
  const secret = (id: string, location: string): Finding => ({ id, title: "Committed credential", severity: "Critical", confidence: "Confirmed", category: "Secret exposure", taxonomy: "Committed credential", location, status: "Open", evidence: "", impact: "", fix: "", value: 5, ease: 3, safety: 4 });

  it("delivers both Compose rows when two credentials share a line the secret scan reported once, in either order", () => {
    const input = [compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "compose.yaml:6"), compose("COMPOSE-ENV-CREDENTIAL-BBBBBBBB", "compose.yaml:6"), secret("SEC-GL-source-1", "[source] compose.yaml:6")];
    for (const order of [input, [...input].reverse()]) {
      const out = foldComposeCredentialsIntoSecretFindings(order);
      expect(out.map((f) => f.id).sort()).toEqual(["COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "COMPOSE-ENV-CREDENTIAL-BBBBBBBB", "SEC-GL-source-1"]);
      expect(out.find((f) => f.id === "SEC-GL-source-1")!.absorbed).toBeUndefined();
    }
  });

  it("delivers a multi-line Compose row the secret row covers only in part, and folds one it covers whole (171-S2-1)", () => {
    const partly = foldComposeCredentialsIntoSecretFindings([compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "compose.yaml:7-9"), secret("SEC-GL-source-1", "[source] compose.yaml:7")]);
    expect(partly.map((f) => [f.id, f.absorbed?.length])).toEqual([["COMPOSE-ENV-CREDENTIAL-AAAAAAAA", undefined], ["SEC-GL-source-1", undefined]]);
    const whole = foldComposeCredentialsIntoSecretFindings([compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "compose.yaml:7-9"), secret("SEC-GL-source-1", "[source] compose.yaml:7-9")]);
    expect(whole.map((f) => [f.id, f.absorbed?.length])).toEqual([["SEC-GL-source-1", 1]]);
  });

  it("never folds a credential that shares its line with other entries (171-R1-4)", () => {
    const out = foldComposeCredentialsIntoSecretFindings([compose("COMPOSE-ENV-CREDENTIAL-SHARED-AAAAAAAA", "compose.yaml:6"), secret("SEC-GL-source-1", "[source] compose.yaml:6")]);
    expect(out.map((f) => f.id).sort()).toEqual(["COMPOSE-ENV-CREDENTIAL-SHARED-AAAAAAAA", "SEC-GL-source-1"]);
  });

  it("is applied by the normalization registry, so a discarded result fails here", () => {
    const { findings } = runRegisteredNormalizationEngines({ findings: [secret("SEC-GL-source-1", "[source] compose.yaml:6"), compose("COMPOSE-ENV-CREDENTIAL-AAAAAAAA", "compose.yaml:6")], readLockfile: () => undefined, sources: [], directDeps: new Set() });
    expect(findings.map((f) => f.id)).toEqual(["SEC-GL-source-1"]);
    expect(findings[0]!.absorbed).toEqual([expect.objectContaining({ disposition: "deduped", by: "compose-misconfiguration (src/scan/compose-config.ts)" })]);
  });
});

describe("a top-level services key written as an alias is read, not skipped (security note, round 1)", () => {
  it.each([
    ["an aliased key", "x-name: &svc services\n*svc :\n  web:\n    image: postgres:16.4\n    user: \"999:999\"\n    privileged: true\n"],
    ["an aliased value", "x-all: &all\n  web:\n    image: postgres:16.4\n    user: \"999:999\"\n    privileged: true\nservices: *all\n"],
  ])("%s", (_name, text) => {
    const findings = scan({ "compose.yaml": text });
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-PRIVILEGED-")).length).toBe(1);
  });
});

// Round 2 of PR 171 (GitLab #3102).

describe("the fold through the normalization registry and the excerpt builder (171-R1-4, 171-S2-1)", () => {
  const secretAt = (location: string): Finding => ({ id: "SEC-GL-source-1", title: "Committed credential", severity: "Critical", confidence: "Confirmed", category: "Secret exposure", taxonomy: "Committed credential", location, status: "Open", evidence: "", impact: "", fix: "", value: 5, ease: 3, safety: 4 });
  const deliver = (root: string, scan: MechanicalScanContext, secret: Finding): Finding[] => {
    const { findings } = runRegisteredNormalizationEngines({ findings: [secret, ...checkComposeFiles(scan)], readLockfile: () => undefined, sources: [], directDeps: new Set() });
    return attachSourceExcerpts(findings, (path) => scan.readAdmittedText(path), root);
  };

  it("(a) delivers a credential in a one-line flow environment beside an unrelated key the secret scan reported", () => {
    const value = fragment(70);
    const root = tree({ "compose.yaml": services(`  db:\n${SAFE}    privileged: true\n    environment: { DB_PASSWORD: ${value}, ACCESS_KEY_ID: AKIA${fragment(71).toUpperCase()} }\n`) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] compose.yaml:6"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-SHARED-")).map((f) => f.location)).toEqual(["compose.yaml:6"]);
    expect(delivered.find((f) => f.id === "SEC-GL-source-1")!.absorbed).toBeUndefined();
    expect(JSON.stringify(delivered)).not.toContain(value);
  });

  it("(b) keeps a multi-line credential masked when the secret scan reports only its first line", () => {
    const parts = [fragment(80), fragment(81), fragment(82)];
    const root = tree({ "compose.yaml": services(`  db:\n${SAFE}    privileged: true\n    environment:\n      DB_PASSWORD: '${parts[0]}\n        ${parts[1]}\n        ${parts[2]}'\n      DB_USER: app\n`) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] compose.yaml:7"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual(["compose.yaml:7-9"]);
    expect(delivered.some((f) => f.sourceSnippet !== undefined)).toBe(true);
    const all = JSON.stringify(delivered);
    for (const part of parts) expect(all, part).not.toContain(part);
  });

  it("(c) still folds a one-line block credential into the secret row on its line, conservation declared", () => {
    const root = tree({ "compose.yaml": services(`  db:\n${SAFE}    environment:\n      DB_PASSWORD: ${fragment(90)}\n      DB_USER: app\n`) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] compose.yaml:6"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-"))).toEqual([]);
    expect(delivered.find((f) => f.id === "SEC-GL-source-1")!.absorbed).toEqual([expect.objectContaining({ disposition: "deduped" })]);
  });
});

describe("a password-named key is a switch only when its value is a yes/no word (171-R2-2)", () => {
  it("reports a long literal under a name holding allow-empty, random, skip, disable, enable, insecure or require", () => {
    const keys = ["INSECURE_REGISTRY_PASSWORD", "APP_RANDOM_SECRET", "SKIPPER_TOKEN", "RANDOMUSER_API_KEY", "DISABLE_AUTH_PASSWORD", "ENABLE_SSO_SECRET", "REQUIRE_TLS_PASSWORD"];
    const findings = scan({ "compose.yaml": services(`  db:\n${SAFE}    environment:\n${keys.map((key, i) => `      ${key}: ${fragment(100 + i)}${fragment(110 + i)}`).join("\n")}\n      MYSQL_ALLOW_EMPTY_PASSWORD: "yes"\n`) });
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).length).toBe(keys.length);
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toContain("1 password-named variable holding a yes/no value (such as a database image's allow-empty or random-password switch), which this check does not judge (compose.yaml:13)");
  });
});

describe("a deciding value written with a variable is judged by its default, or counted as having none (171-R2-1)", () => {
  const cases: [string, string, string, string, string][] = [
    ["privileged", "privileged: \"${PRIV:-true}\"", "privileged: \"${PRIV:-false}\"", "privileged: \"${PRIV}\"", "PRIVILEGED"],
    ["cap_add", "cap_add: [\"${CAP:-SYS_ADMIN}\"]", "cap_add: [\"${CAP:-CHOWN}\"]", "cap_add: [\"${CAP}\"]", "CAP-ADD"],
    ["security_opt", "security_opt: [\"${SEC:-seccomp:unconfined}\"]", "security_opt: [\"${SEC:-no-new-privileges:true}\"]", "security_opt: [\"${SEC}\"]", "CONFINEMENT"],
    ["network_mode", "network_mode: \"${NET:-host}\"", "network_mode: \"${NET:-bridge}\"", "network_mode: \"${NET}\"", "HOST-NAMESPACE"],
    ["pid", "pid: \"${PID_MODE:-host}\"", "pid: \"${PID_MODE:-}\"", "pid: \"${PID_MODE}\"", "HOST-NAMESPACE"],
    ["user", "user: \"${UID:-0}\"", "user: \"${UID:-1000}\"", "user: \"${UID}\"", "ROOT-USER"],
  ];
  const one = (line: string): Finding[] => scan({ "compose.yaml": services(`  s:\n    image: postgres:16.4\n${line.startsWith("user:") ? "" : "    user: \"999:999\"\n"}    ${line}\n`) });
  it.each(cases)("%s: a risky default is flagged, a safe default is clean, and no default is undecided", (_key, risky, safe, none, kind) => {
    const flagged = one(risky);
    expect(flagged.some((f) => f.id.startsWith(`COMPOSE-${kind}-`))).toBe(true);
    expect(flagged.find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toContain("1 deciding value written with a variable and a default, judged by the default");
    const clean = one(safe);
    expect(clean.some((f) => f.id.startsWith(`COMPOSE-${kind}-`))).toBe(false);
    const undecided = one(none);
    expect(undecided.some((f) => f.id.startsWith(`COMPOSE-${kind}-`))).toBe(false);
    expect(undecided.find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toContain("1 deciding value written with a variable that has no default");
  });

  it("judges an image tag by its default and counts a tag with no default as undecided", () => {
    const image = (spec: string) => scan({ "compose.yaml": services(`  s:\n    image: ${spec}\n    user: "999:999"\n`) });
    expect(image("\"nginx:${TAG:-latest}\"").some((f) => f.id.startsWith("COMPOSE-MUTABLE-IMAGE-"))).toBe(true);
    expect(image("\"nginx:${TAG:-1.27}\"").some((f) => f.id.startsWith("COMPOSE-MUTABLE-IMAGE-"))).toBe(false);
    expect(image("\"nginx:${TAG}\"").find((f) => f.id === "COMPOSE-SCOPE-00")!.evidence).toContain("written with a variable that has no default, whose value is only known when Compose runs (compose.yaml:3 (`image`))");
  });

  it("says in the row's impact what each group means for the findings", () => {
    const impact = one("privileged: \"${PRIV:-false}\"").find((f) => f.id === "COMPOSE-SCOPE-00")!.impact;
    expect(impact).toContain("A value judged by the default the file writes is reported or cleared on that default");
    expect(impact).toContain("a value with no default, and a password-named switch, is neither reported nor cleared");
  });
});

describe("the expansion budget is per file and charges only what extends copies (171-R2-3)", () => {
  it("refuses no file of a large repository of plain Compose files, and reports the privileged service in the last one", () => {
    const files: Record<string, string> = {};
    const ports = Array.from({ length: 200 }, (_, i) => `      - "127.0.0.1:${10000 + i}:${10000 + i}"`).join("\n");
    for (let f = 0; f < 120; f += 1) files[`app${String(f).padStart(3, "0")}/compose.yaml`] = services(Array.from({ length: 10 }, (_, s) => `  s${s}:\n${SAFE}    ports:\n${ports}\n`).join(""));
    files["zzz/compose.yaml"] = services(`  last:\n${SAFE}    privileged: true\n`);
    const findings = scan(files);
    expect(findings.find((f) => f.id === "COMPOSE-PARSE-00")).toBeUndefined();
    expect(findings.filter((f) => f.id.startsWith("COMPOSE-PRIVILEGED-")).map((f) => f.location)).toEqual(["zzz/compose.yaml:5"]);
  });
});
