import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding, type ReportMeta } from "../findings.js";
import { checkInfrastructureScope } from "./infra-scope.js";
import { checkComposeFiles, composeFilePaths, COMPOSE_CATEGORY, foldComposeCredentialsIntoSecretFindings, isComposeFileName } from "./compose-config.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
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
    expect(row.title).toBe("3 Compose files found and NOT checked — the file could not be parsed");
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
