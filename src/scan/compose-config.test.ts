import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type Finding, type ReportMeta } from "../findings.js";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { parseDocument } from "yaml";
import { checkInfrastructureScope } from "./infra-scope.js";
import { checkComposeFiles, composeFilePaths, COMPOSE_CATEGORY, isComposeFileName } from "./compose-config.js";
import { enrichFindingsCwe } from "../cwe-map.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { attachSourceExcerpts } from "./source-excerpt.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { resolveScanScope } from "./scan-scope.js";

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
      "compose.yaml": `include:\n  - ../outside/compose.yaml\n  - https://example.com/repo.git\n  - path: ./db/db.yml\nservices:\n  web:\n${SAFE}    profiles: [debug]\n    env_file: .env\n    extends:\n      file: /etc/compose/base.yml\n      service: web\n`,
      "db/db.yml": services(`  db:\n    image: postgres:16.4\n    user: "999"\n    ports: ["\${DB_BIND}:5432:5432"]\n`),
      "compose.override.yaml": services(`  web:\n    privileged: true\n`),
    });
    const row = findings.find((f) => f.id === "COMPOSE-SCOPE-00")!;
    expect(row).toMatchObject({ coverageClass: "method-limit", confidence: "N/A", taxonomy: "Coverage — Compose construct not evaluated" });
    expect(row.evidence).toContain("3 Compose files and 3 services were checked");
    expect(row.evidence).toContain("db/db.yml:5 (`ports`)");
    // The unresolved targets are classed by cause in their own rows (GitLab#3175); the method note keeps the method's limits only.
    expect(row.evidence).not.toMatch(/include|extends|not checked/);
    expect(findings.find((f) => f.id === "COMPOSE-OUTSIDE-00")).toMatchObject({ coverageClass: "optional-scope" });
    expect(findings.find((f) => f.id === "COMPOSE-UNREAD-00")).toBeUndefined();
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
    expect(findings.find((f) => f.id === "COMPOSE-SCOPE-00")).toBeUndefined();
    expect(findings.find((f) => f.id === "COMPOSE-OUTSIDE-00")?.evidence).toContain("a link that leads out of the audited folder");
  });
});

// 522-S4-1: a base file inside the project behind a link too long to follow is not one outside it.
describe("a base file behind a link too long to follow", () => {
  it("is classed inside, with that reason", () => {
    const root = tree({ "compose.yaml": `include:\n  - ./linked/base.yml\nservices:\n  a:\n${SAFE}`, "shared/base.yml": "services: {}\n" });
    symlinkSync(`${"./".repeat(300)}shared`, join(root, "linked"));
    const scope = resolveScanScope(root);
    try {
      const made = new MechanicalScanContext(scope.scanDir, scope);
      contexts.push(made);
      const findings = checkComposeFiles(made);
      expect(findings.find((f) => f.id === "COMPOSE-OUTSIDE-00")).toBeUndefined();
      expect(findings.find((f) => f.id === "COMPOSE-UNREAD-00")?.evidence).toContain("runs through a link whose chain is longer than 256 path steps");
    } finally {
      scope.cleanup();
    }
  });
});

// GitLab #3175 (operator ruling 2026-12-19, split by cause): each unread include or extends target is classed by why.
describe("an unread include or extends target is classed by cause", () => {
  const rowOf = (findings: Finding[], id: string): Finding | undefined => findings.find((f) => f.id === id);
  const head = (body: string): string => `${body}services:\n  web:\n${SAFE}`;

  it("a target outside the project is optional scope, with its count and reason per file", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - ../outside/compose.yaml\n  - /etc/compose/base.yml\n  - https://deploy:hunter2@example.com/repo.git\n") });
    const row = rowOf(findings, "COMPOSE-OUTSIDE-00")!;
    expect(row).toMatchObject({ coverageClass: "optional-scope", confidence: "N/A", taxonomy: "Coverage — Compose include or extends outside the project" });
    expect(row.title).toBe("3 Compose `include` targets outside the audited project — not assessed in this run");
    expect(row.evidence).toContain("compose.yaml:2 (include: a path that leaves the audited folder)");
    expect(row.evidence).toContain("compose.yaml:3 (include: an absolute path, outside the audited project)");
    expect(row.evidence).toContain("compose.yaml:4 (include: a remote location, outside the audited project)");
    // The path as written is the project's own text, and a remote location can carry a credential: the row names the entry by place only.
    expect(JSON.stringify(row)).not.toMatch(/hunter2|example\.com|etc\/compose|outside\/compose/);
    expect(row.fix).toContain("place them inside the audited folder");
    expect(rowOf(findings, "COMPOSE-UNREAD-00")).toBeUndefined();
    expect(rowOf(findings, "COMPOSE-SCOPE-00")).toBeUndefined();
  });

  it("a missing file and a directory inside the project are a step that did not run", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - missing.yaml\n  - sub\n  - path: db/db.yml\n"), "sub/db.yml": services(`  db:\n${SAFE}`), "db/db.yml": "services: [\n" });
    const row = rowOf(findings, "COMPOSE-UNREAD-00")!;
    expect(row).toMatchObject({ coverageClass: "core-not-run", confidence: "N/A", taxonomy: "Coverage — Compose include or extends inside the project not read" });
    expect(row.title).toBe("2 Compose `include` targets inside the audited project NOT read — the files they name were not checked");
    expect(row.evidence).toContain("compose.yaml:2 (include: inside the audited project, but no such file is there)");
    expect(row.evidence).toContain("compose.yaml:3 (include: inside the audited project, but it is a directory, not a file)");
    // The third resolved to a file that exists and does not parse: COMPOSE-PARSE-00 names it, not this row.
    expect(rowOf(findings, "COMPOSE-PARSE-00")?.evidence).toContain("db/db.yml");
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
  });

  it("a path written with a variable is a cause the check cannot tell: it says so and counts as not run", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - ${STACK_DIR}/db.yml\n") });
    const row = rowOf(findings, "COMPOSE-UNREAD-00")!;
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).toContain("the path is written with a variable, so which file it names is not known to this check");
    expect(row.evidence).toContain("location or cause this check cannot tell");
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
  });

  // GitLab #3207: only a documented remote form is outside; a colon alone is not a remote.
  it("a colon-named file inside the project is read as a file, not taken for a remote", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - db:prod.yml\n"), "db:prod.yml": `services:\n  db:\n    image: postgres:16.4\n    user: "999"\n    privileged: true\n` });
    expect(findings.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-") && f.location === "db:prod.yml:5")).toBe(true);
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    expect(rowOf(findings, "COMPOSE-UNREAD-00")).toBeUndefined();
  });

  it("a missing colon-named file is a cause this check cannot tell, counted as not run, and its title claims no location", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - db:prod.yml\n") });
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    const row = rowOf(findings, "COMPOSE-UNREAD-00")!;
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.title).toBe("1 Compose `include` target NOT read — the file it names was not checked");
    expect(row.evidence).toContain("whether it names a remote location of a kind this check does not know or a file is not known to this check");
    expect(row.evidence).not.toContain("inside the audited project");
  });

  it("an scp-style remote and the documented schemes are outside, whichever order they come in", () => {
    const remotes = ["git@github.com:org/repo.git", "https://example.com/org/c.git", "oci://registry.example/stack:1", "ssh://git@host/repo.git", "git://host/repo.git"];
    for (const order of [remotes, [...remotes].reverse()]) {
      const findings = scan({ "compose.yaml": head(`include:\n${order.map((remote) => `  - ${remote}\n`).join("")}`) });
      const row = rowOf(findings, "COMPOSE-OUTSIDE-00")!;
      expect(row.title).toBe("5 Compose `include` targets outside the audited project — not assessed in this run");
      expect(row.evidence.match(/a remote location, outside the audited project/g)).toHaveLength(5);
      expect(rowOf(findings, "COMPOSE-UNREAD-00")).toBeUndefined();
    }
  });

  it("a variable path, with or without a default, is unknown and its title claims no location", () => {
    for (const path of ["${STACK_DIR}/db.yml", "$STACK_DIR/db.yml", "${STACK_DIR:-./db.yml}"]) {
      const findings = scan({ "compose.yaml": head(`include:\n  - ${path}\n`) });
      const row = rowOf(findings, "COMPOSE-UNREAD-00")!;
      expect(row.title).toBe("1 Compose `include` target NOT read — the file it names was not checked");
      expect(row.evidence).toContain("written with a variable");
      expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    }
  });

  it("a row with an unknown and an inside target claims no location; a row of inside targets only still says inside", () => {
    const mixed = rowOf(scan({ "compose.yaml": head("include:\n  - gone.yml\n  - ${X}/db.yml\n") }), "COMPOSE-UNREAD-00")!;
    expect(mixed.title).toBe("2 Compose `include` targets NOT read — the files they name were not checked");
    expect(rowOf(scan({ "compose.yaml": head("include:\n  - gone.yml\n") }), "COMPOSE-UNREAD-00")!.title).toContain("inside the audited project NOT read");
  });

  it("the unknown and the outside class reach the assembled document: unknown makes M1 partial, a remote leaves it ran", () => {
    const m1Of = (include: string) => {
      const findings = checkComposeFiles(context(tree({ "compose.yaml": `include:\n  - ${include}\nservices:\n  a:\n${SAFE}` })));
      const doc = assembleEngagementDocument(AUDIT_MODULES.map((module): ModuleCoverage => ({ module, status: "ran", detail: `ran ${module}` })), { connected: false, dynamic: false, llm: false }, findings, { client: "C", subtitle: "s", date: "2026-12-18", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" });
      return doc.coverage!.find((row) => row.module === "M1")!;
    };
    expect(m1Of("db:prod.yml").status).toBe("partial");
    expect(m1Of("db:prod.yml").reason).toContain("COMPOSE-UNREAD-00");
    expect(m1Of("${DIR}/db.yml").status).toBe("partial");
    expect(m1Of("git@github.com:org/repo.git").status).toBe("ran");
    expect(m1Of("git@github.com:org/repo.git").notices?.map((n) => n.id)).toEqual(["COMPOSE-OUTSIDE-00"]);
  });

  // 208-R1-2 and 208-S1-1: the scp form is Compose's own, `user@host:` with no `.` in the user (moby/buildkit util/sshutil/scpurl.go).
  it("a dotted-user scp-looking name is a local file to Compose: read when present, not run when missing; a plain user stays remote even beside a file of that name", () => {
    const privileged = `services:\n  db:\n    image: postgres:16.4\n    user: "999"\n    privileged: true\n`;
    const present = scan({ "compose.yaml": head("include:\n  - first.last@host:db.yml\n"), "first.last@host:db.yml": privileged });
    expect(present.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-"))).toBe(true);
    expect(rowOf(present, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    const missing = scan({ "compose.yaml": head("include:\n  - first.last@host:db.yml\n") });
    expect(rowOf(missing, "COMPOSE-UNREAD-00")?.coverageClass).toBe("core-not-run");
    expect(rowOf(missing, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    const remote = scan({ "compose.yaml": head("include:\n  - git@host:db.yml\n"), "git@host:db.yml": privileged });
    expect(rowOf(remote, "COMPOSE-OUTSIDE-00")?.coverageClass).toBe("optional-scope");
    expect(remote.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-"))).toBe(false);
  });

  // 208-S2-1: remote only where Compose v2.32.4 loads a remote (see isRemoteLocation); the rest is a local path.
  describe.each([
    // [written, a local file that exists in the tree ("" for none), expected]
    ["https://example.com/org/repo.git", "", "outside"],
    ["https://example.com/org/repo.git#main:sub", "", "outside"],
    ["HTTPS://h/r.git", "", "outside"],
    ["oci://x", "", "outside"],
    ["git://h/x", "", "outside"],
    ["ssh://h/x", "", "outside"],
    ["git@h:x.yml", "git@h:x.yml", "outside"],
    ["https://example.com/c.yml", "https:/example.com/c.yml", "read"],
    ["https://example.com/c.yml", "", "unread"],
    ["OCI://x.yml", "OCI:/x.yml", "read"],
    ["OCI://x.yml", "", "unread"],
    ["git+ssh://h/r.git", "", "unread"],
    ["ssh:/x", "", "unread"],
    ["file://x", "", "unread"],
    ["s3://x", "", "unread"],
    ["first.last@host:db.yml", "first.last@host:db.yml", "read"],
    ["first.last@host:db.yml", "", "unread"],
    ['"git@h:x\\n.yml"', "", "unread"],
  ] as const)("the written path %s with local file %j", (written, local, expected) => {
    it(`is ${expected}`, () => {
      const privileged = `services:\n  db:\n    image: postgres:16.4\n    user: "999"\n    privileged: true\n`;
      const findings = scan({ "compose.yaml": head(`include:\n  - ${written}\n`), ...(local === "" ? {} : { [local]: privileged }) });
      expect(findings.some((f) => f.id.startsWith("COMPOSE-PRIVILEGED-"))).toBe(expected === "read");
      expect(rowOf(findings, "COMPOSE-OUTSIDE-00") !== undefined).toBe(expected === "outside");
      expect(rowOf(findings, "COMPOSE-UNREAD-00") !== undefined).toBe(expected === "unread");
    });
  });

  // 208-R2-1: an anchored declaration expanded for several services is one target.
  it("one extends declaration reached through an anchor, an alias or a merge key is counted once", () => {
    const gone = "  extends:\n    file: gone.yml\n    service: x\n";
    const texts = [
      `x-ext: &ext\n  file: gone.yml\n  service: x\nservices:\n  a:\n${SAFE}    extends: *ext\n  b:\n${SAFE}    extends: *ext\n  c:\n${SAFE}    extends: *ext\n`,
      `x-svc: &svc\n  image: postgres:16.4\n  user: "999"\n${gone}services:\n  a: *svc\n  b: *svc\n  c: *svc\n`,
      `x-svc: &svc\n  image: postgres:16.4\n  user: "999"\n${gone}services:\n  a:\n    <<: *svc\n  b:\n    <<: *svc\n  c:\n    <<: *svc\n`,
    ];
    for (const text of texts) {
      const row = rowOf(scan({ "compose.yaml": text }), "COMPOSE-UNREAD-00")!;
      expect(row.title).toMatch(/^1 Compose `extends` target/);
      // Services written as one alias share the anchor's line, so their places can coincide; the count of three is what is kept.
      expect(row.evidence).toMatch(/reached from the services at (compose\.yaml:\d+(, )?){3}\)/);
    }
  });

  // 208-R1-1: two targets on one YAML line share a printed place; they are two targets.
  it("different unread targets written on one line stay separate, in either order, and a remote never hides a missing local", () => {
    const remote = "https://example.com/org/repo.git";
    for (const list of [`["${remote}", missing.yml]`, `[missing.yml, "${remote}"]`]) {
      const findings = scan({ "compose.yaml": head(`include: ${list}\n`) });
      expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.title).toMatch(/^1 Compose/);
      expect(rowOf(findings, "COMPOSE-UNREAD-00")!.title).toMatch(/^1 Compose/);
    }
    expect(rowOf(scan({ "compose.yaml": head("include: [one.yml, two.yml]\n") }), "COMPOSE-UNREAD-00")!.title).toMatch(/^2 Compose/);
    const long = scan({ "compose.yaml": `include:\n  - path: [git@github.com:o/r.git, missing.yml]\nservices:\n  web:\n${SAFE}` });
    expect(rowOf(long, "COMPOSE-OUTSIDE-00")).toBeDefined();
    expect(rowOf(long, "COMPOSE-UNREAD-00")).toBeDefined();
  });

  it("flow-style services on one line, one with a remote extends and one with a missing file, keep both rows", () => {
    const text = `services: {a: {image: "postgres:16.4", user: "999", extends: {file: "ssh://h/r.git", service: x}}, b: {image: "postgres:16.4", user: "999", extends: {file: missing.yml, service: y}}}\n`;
    const findings = scan({ "compose.yaml": text });
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.title).toMatch(/^1 Compose/);
    expect(rowOf(findings, "COMPOSE-UNREAD-00")!.title).toMatch(/^1 Compose/);
  });

  // 208-S1-2: the reaching-services list is bounded and the lookup is by declaration.
  it("many services reaching one unread target print a few and the full count, and many targets stay linear", () => {
    const count = 400;
    const body = Array.from({ length: count }, (_, i) => `  s${i}:\n${SAFE}    extends:\n      service: base\n`).join("");
    const row = rowOf(scan({ "compose.yaml": `services:\n  base:\n${SAFE}    extends:\n      file: gone.yml\n      service: x\n${body}` }), "COMPOSE-UNREAD-00")!;
    expect(row.title).toMatch(/^1 Compose/);
    expect(row.evidence).toContain(`and ${count + 1 - 5} more`);
    expect(row.evidence.length).toBeLessThan(1200);
    const includes = Array.from({ length: 3000 }, (_, i) => `  - missing${i}.yml\n`).join("");
    expect(rowOf(scan({ "compose.yaml": `include:\n${includes}services:\n  web:\n${SAFE}` }), "COMPOSE-UNREAD-00")!.title).toMatch(/^3000 Compose/);
  });

  // 208-S1-3
  it("an include naming a FIFO inside the project is inside and not read, not a link that leaves the folder", () => {
    // The tree's own record of a special file is stood in here, as for an unreadable path above; the scan context builds the same entry for a real FIFO.
    const real = context(tree({ "compose.yaml": head("include:\n  - pipe.yml\n") }));
    const target = { paths: real.paths, readAdmittedText: (path: string) => real.readAdmittedText(path), admittedFileSize: (path: string) => real.admittedFileSize(path), unassessedAliases: [{ path: "pipe.yml", reason: "not a regular file (a FIFO, socket or device)", kind: "special-file" as const }] };
    const findings = checkComposeFiles(target);
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")).toBeUndefined();
    expect(rowOf(findings, "COMPOSE-UNREAD-00")!.evidence).toContain("a FIFO, socket or device");
  });

  // GitLab #3208: a target is counted once however many services reach it.
  it("one unread extends target reached by several services is counted and listed once, with each service that reaches it", () => {
    const base = `    extends:\n      file: gone.yml\n      service: x\n`;
    const chain = (name: string, to: string): string => `  ${name}:\n${SAFE}    extends:\n      service: ${to}\n`;
    const forward = `services:\n  b:\n${SAFE}${base}${chain("a", "b")}${chain("c", "b")}`;
    const backward = `services:\n${chain("c", "b")}${chain("a", "b")}  b:\n${SAFE}${base}`;
    for (const text of [forward, backward]) {
      const row = rowOf(scan({ "compose.yaml": text }), "COMPOSE-UNREAD-00")!;
      expect(row.title).toBe("1 Compose `extends` target inside the audited project NOT read — the file it names was not checked");
      expect(row.evidence.match(/extends: inside the audited project, but no such file is there/g)).toHaveLength(1);
      expect(row.evidence).toMatch(/reached from the services at compose\.yaml:\d+, compose\.yaml:\d+, compose\.yaml:\d+\)/);
    }
  });

  it("each cause of extends, several in one run and in either order, gets its own class", () => {
    const outside = "    extends:\n      file: ../shared/base.yml\n      service: base\n";
    const missing = "    extends:\n      service: nowhere\n";
    for (const order of [[outside, missing], [missing, outside]]) {
      const findings = scan({ "compose.yaml": `services:\n  a:\n${SAFE}${order[0]}  b:\n${SAFE}${order[1]}` });
      expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.evidence).toContain("extends: a path that leaves the audited folder");
      expect(rowOf(findings, "COMPOSE-UNREAD-00")!.evidence).toContain("extends: compose.yaml is read, but it defines no service of the name this `extends` gives");
      expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.title).toContain("1 Compose `extends` target ");
      expect(rowOf(findings, "COMPOSE-UNREAD-00")!.title).toContain("1 Compose `extends` target ");
    }
  });

  it("both causes in one run give both rows, and a resolved target gives neither", () => {
    const findings = scan({ "compose.yaml": head("include:\n  - sub/ok.yml\n  - ../outside.yml\n  - gone.yml\n"), "sub/ok.yml": services(`  db:\n${SAFE}`) });
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.title).toMatch(/^1 Compose/);
    expect(rowOf(findings, "COMPOSE-UNREAD-00")!.title).toMatch(/^1 Compose/);
    expect(scan({ "compose.yaml": head("include:\n  - sub/ok.yml\n"), "sub/ok.yml": services(`  db:\n${SAFE}`) }).filter((f) => f.id.endsWith("-00"))).toEqual([]);
  });

  it("a file the tree names as unreadable is inside the project and a step that did not run", () => {
    const real = context(tree({ "compose.yaml": head("include:\n  - locked/db.yml\n  - locked.yml\n") }));
    const target = { paths: real.paths, readAdmittedText: (path: string) => real.readAdmittedText(path), admittedFileSize: (path: string) => real.admittedFileSize(path), unreadablePaths: ["locked", "locked.yml"] };
    const row = rowOf(checkComposeFiles(target), "COMPOSE-UNREAD-00")!;
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.title).toBe("2 Compose `include` targets inside the audited project NOT read — the files they name were not checked");
    expect(row.evidence).toContain("compose.yaml:2 (include: inside the audited project, but the process could not read it (listed in M1-UNREAD-00))");
    expect(row.evidence).toContain("compose.yaml:3 (include: inside the audited project, but the process could not read it (listed in M1-UNREAD-00))");
  });

  it("a link that leaves the tree is outside, even for a name the tree also lists as missing", () => {
    const outside = tree({ "real.yml": services(`  x:\n${SAFE}`) });
    const root = tree({ "compose.yaml": head("include:\n  - link.yml\n  - nolink.yml\n") });
    symlinkSync(join(outside, "real.yml"), join(root, "link.yml"));
    const findings = checkComposeFiles(context(root));
    expect(rowOf(findings, "COMPOSE-OUTSIDE-00")!.evidence).toContain("compose.yaml:2 (include: a link that leads out of the audited folder");
    expect(rowOf(findings, "COMPOSE-UNREAD-00")!.evidence).toContain("compose.yaml:3 (include: inside the audited project, but no such file is there");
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

  it("an unread include inside the project makes M1 partial; one outside it is listed as not assessed and leaves M1 ran (GitLab #3175)", () => {
    const body = (include: string) => tree({ "compose.yaml": `include:\n  - ${include}\nservices:\n  a:\n${SAFE}` });
    const inside = m1(checkComposeFiles(context(body("missing.yaml"))));
    expect(inside.status).toBe("partial");
    expect(inside.reason).toContain("COMPOSE-UNREAD-00");
    const outsideFindings = checkComposeFiles(context(body("../outside.yaml")));
    const outside = m1(outsideFindings);
    expect(outside.status).toBe("ran");
    expect(outside.notices?.map((n) => [n.id, n.class])).toEqual([["COMPOSE-OUTSIDE-00", "optional-scope"]]);
    expect(JSON.stringify(document(outsideFindings))).toContain("not assessed in this run");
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
    const delivered = attachSourceExcerpts(enrichFindingsCwe(checkComposeFiles(scan)), (path) => scan.readAdmittedText(path), root);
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

// Round 3 of PR 171 (GitLab #3102): the fold with the secret scan is removed; every Compose credential is delivered.

describe("every Compose inline credential is delivered, whatever the secret scan reports (171-R1-4, 171-S3-2)", () => {
  const secretAt = (location: string): Finding => ({ id: "SEC-GL-source-1", title: "Committed credential", severity: "Critical", confidence: "Confirmed", category: "Secret exposure", taxonomy: "Committed credential", location, status: "Open", evidence: "", impact: "", fix: "", value: 5, ease: 3, safety: 4 });
  // The registered normalization, then the excerpts, as src/scan/mechanical.ts runs them.
  const deliver = (root: string, scan: MechanicalScanContext, secret: Finding): Finding[] => {
    const { findings } = runRegisteredNormalizationEngines({ findings: [secret, ...checkComposeFiles(scan)], readLockfile: () => undefined, sources: [], directDeps: new Set() });
    return attachSourceExcerpts(findings, (path) => scan.readAdmittedText(path), root);
  };
  const keyId = () => `ACCESS_KEY_ID: AKIA${fragment(71).toUpperCase()}`;

  it.each([
    ["a one-line flow anchor merged with <<: into a block environment", (v: string) => `x-env: &env { DB_PASSWORD: ${v}, ${keyId()} }\nservices:\n  db:\n${SAFE}    environment:\n      <<: *env\n      DB_USER: app\n`, "compose.yaml:1"],
    ["a credential beside an unrelated key on one flow line", (v: string) => services(`  db:\n${SAFE}    environment: { DB_PASSWORD: ${v}, ${keyId()} }\n`), "compose.yaml:5"],
    ["a block entry whose trailing comment carries another key", (v: string) => services(`  db:\n${SAFE}    environment:\n      DB_PASSWORD: ${v} # ${keyId()}\n`), "compose.yaml:6"],
  ])("%s: the Compose credential is delivered beside the secret finding, nothing absorbed, no value in any excerpt", (_name, write, line) => {
    const value = fragment(70);
    const root = tree({ "compose.yaml": write(value) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt(`[source] ${line}`));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual([line]);
    expect(delivered.some((f) => f.id === "SEC-GL-source-1")).toBe(true);
    expect(delivered.every((f) => f.absorbed === undefined)).toBe(true);
    expect(JSON.stringify(delivered)).not.toContain(value);
  });

  it("an extends child with its own block environment: its credential is delivered", () => {
    const value = fragment(72);
    const root = tree({
      "compose.yaml": services(`  child:\n    extends:\n      file: common/base.yml\n      service: base\n    environment:\n      APP_USER: app\n`),
      "common/base.yml": services(`  base:\n${SAFE}    environment: { DB_PASSWORD: ${value}, ${keyId()} }\n`),
    });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] common/base.yml:5"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual(["common/base.yml:5"]);
    expect(delivered.every((f) => f.absorbed === undefined)).toBe(true);
  });

  it("a plain one-line block credential the secret scan reports on its line: both findings are delivered", () => {
    const root = tree({ "compose.yaml": services(`  db:\n${SAFE}    environment:\n      DB_PASSWORD: ${fragment(90)}\n      DB_USER: app\n`) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] compose.yaml:6"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual(["compose.yaml:6"]);
    expect(delivered.find((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-"))!.evidence).toContain("The secret scan may also report the same line; this finding is delivered either way");
    expect(delivered.every((f) => f.absorbed === undefined)).toBe(true);
  });

  it("a multi-line credential with a secret finding on its first line only: the Compose finding stays, and every line stays masked", () => {
    const parts = [fragment(80), fragment(81), fragment(82)];
    const root = tree({ "compose.yaml": services(`  db:\n${SAFE}    privileged: true\n    environment:\n      DB_PASSWORD: '${parts[0]}\n        ${parts[1]}\n        ${parts[2]}'\n      DB_USER: app\n`) });
    const scan = context(root);
    const delivered = deliver(root, scan, secretAt("[source] compose.yaml:7"));
    expect(delivered.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).map((f) => f.location)).toEqual(["compose.yaml:7-9"]);
    expect(delivered.some((f) => f.sourceSnippet !== undefined)).toBe(true);
    const all = JSON.stringify(delivered);
    for (const part of parts) expect(all, part).not.toContain(part);
  });
});

describe("two credentials on one line are two findings (171-R3-n1)", () => {
  it("gives same-suffix keys on one flow line distinct ids that survive assembly", () => {
    const findings = scan({ "compose.yaml": services(`  db:\n${SAFE}    environment: { APP_PASSWORD: ${fragment(120)}, DB_PASSWORD: ${fragment(121)} }\n`) });
    const credentials = findings.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-"));
    expect(credentials.length).toBe(2);
    expect(new Set(credentials.map((f) => f.id)).size).toBe(2);
    const meta: ReportMeta = { client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
    const doc = assembleEngagementDocument(AUDIT_MODULES.map((module): ModuleCoverage => ({ module, status: "ran", detail: `ran ${module}` })), { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(doc.findings.filter((f) => f.id.startsWith("COMPOSE-ENV-CREDENTIAL-")).length).toBe(2);
  });
});

describe("the run-wide budget counts what extends copies, not only what is parsed (171-S3-1)", () => {
  it("names later files of many small inheriting files as not read, and checks the first ones", () => {
    // Each file: a base of 630 keys and 316 services that extend it, about 199000 copies, just under the per-file bound.
    const baseKeys = Array.from({ length: 630 }, (_, i) => `    x-k${i}: v`).join("\n");
    const extenders = Array.from({ length: 316 }, (_, i) => `  s${i}:\n    extends: base`).join("\n");
    const one = `services:\n  base:\n    image: postgres:16.4\n    user: "999:999"\n${baseKeys}\n${extenders}\n`;
    const files = Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`f${String(i).padStart(2, "0")}/compose.yaml`, one]));
    const findings = scan(files);
    const row = findings.find((f) => f.id === "COMPOSE-PARSE-00")!;
    expect(row.evidence).toContain("not read: the run's Compose budget of 2000000 values (parsed, and copied through `extends`) was reached");
    const notRead = (row.evidence.match(/compose\.yaml \(not read/g) ?? []).length;
    expect(notRead).toBeGreaterThan(0);
    expect(notRead).toBeLessThan(16);
    expect(row.evidence).not.toContain("f00/compose.yaml");
  });
});

describe("an image under build is the build's tag, not a deciding value (171-R3-n2)", () => {
  it("does not count a built service's image variable as undecided or as judged by a default", () => {
    const findings = scan({ "compose.yaml": services(`  app:\n    build: .\n    image: "registry.example/app:\${TAG}"\n    user: "1000"\n  web:\n    build: .\n    image: "registry.example/web:\${TAG:-latest}"\n    user: "1000"\n`) });
    const scope = findings.find((f) => f.id === "COMPOSE-SCOPE-00")?.evidence ?? "";
    expect(scope).not.toContain("`image`");
    expect(findings.some((f) => f.id.startsWith("COMPOSE-MUTABLE-IMAGE-"))).toBe(false);
  });
});

// GitLab #3147: the yaml library's own duplicate-key check compares every key with every earlier one, so one 1 MB file of
// 80,000 keys took about 22 s to parse. The check here reads each key once and refuses the same files.
describe("a repeated key is refused without comparing every key with every other", () => {
  it.each([
    ["at the top", "services: {}\nname: a\nname: b\n", 3],
    ["in a nested mapping", "services:\n  web:\n    image: a:1\n    image: a:2\n", 4],
    ["in a flow mapping", "services: {}\nx-a: {k: 1, k: 2}\n", 2],
    ["in a mapping inside a sequence", "services: {}\nx-a:\n  - k: 1\n    j: 1\n    k: 2\n", 5],
    ["a quoted key and the same plain key", "services: {}\nx-a:\n  k: 1\n  \"k\": 2\n", 4],
    ["two merge keys", "x-b: &b {k: 1}\nservices: {}\nx-a:\n  <<: *b\n  <<: *b\n", 5],
    ["in a mapping used as a key", "services: {}\nx-a:\n  ? {k: 1, k: 2}\n  : v\n", 3],
    ["an inner one before an outer one", "x-a:\n  k: 1\n  k: 2\nservices: {}\nservices: {}\n", 3],
    ["one before a syntax error", "name: a\nname: b\nservices: [unclosed\n", 2],
    ["in an ordered map", "services: {}\nx-a: !!omap\n  - k: 1\n  - j: 1\n  - k: 2\n", 2],
    ["in a YAML 1.1 ordered map", "%YAML 1.1\n---\nservices: {}\nx-a: !!omap\n  - k: 1\n  - k: 2\n", 4],
    ["below a key of a !!pairs item", "services: {}\nx-a: !!pairs\n  - a: {k: 1, k: 2}\n", 3],
    ["below a block mapping of a !!pairs item", "services: {}\nx-a: !!pairs\n  - a:\n      k: 1\n      k: 2\n", 5],
    ["below a YAML 1.1 !!pairs item", "%YAML 1.1\n---\nservices: {}\nx-a: !!pairs [a: {k: 1, k: 2}]\n", 4],
    ["in a service written as !!pairs", "services:\n  w: !!pairs\n    - a: {k: 1, k: 2}\n    - privileged: true\n", 3],
    ["in the key of a !!pairs item", "services: {}\nx-a: !!pairs\n  - ? {k: 1, k: 2}\n    : v\n", 3],
    ["a !!pairs item of two keys", "services: {}\nx-a: !!pairs\n  - k: 1\n    j: 2\n", 2],
    ["an ordered-map item of two keys", "services: {}\nx-a: !!omap\n  - k: 1\n    j: 2\n", 2],
    ["a repeated scalar item of an ordered map", "services: {}\nx-a: !!omap\n  - k\n  - k\n", 2],
    ["two empty items of an ordered map", "services: {}\nx-a: !!omap\n  -\n  -\n", 2],
    ["two empty mappings in an ordered map", "services: {}\nx-a: !!omap\n  - {}\n  - {}\n", 2],
    ["an empty item and a null key in an ordered map", "services: {}\nx-a: !!omap\n  -\n  - ~: 1\n", 2],
    ["a scalar item and a mapping of one name in an ordered map", "services: {}\nx-a: !!omap\n  - k\n  - k: 1\n", 2],
    ["two not-a-number keys in an ordered map", "services: {}\nx-a: !!omap\n  - .nan: 1\n  - .nan: 2\n", 2],
    ["two not-a-number keys in a mapping", "services: {}\nx-a: {.nan: 1, .nan: 2}\n", undefined],
    ["!!pairs items of one name", "services: {}\nx-a: !!pairs\n  - k: 1\n  - k: 2\n", undefined],
    ["an ordered map of distinct scalar items", "services: {}\nx-a: !!omap\n  - k\n  - j\n", undefined],
    ["repeated sequence items in an ordered map", "services: {}\nx-a: !!omap\n  - [k]\n  - [k]\n", undefined],
    ["an ordered map of distinct keys", "services: {}\nx-a: !!omap\n  - k: 1\n  - j: 2\n", undefined],
    ["the same name in two mappings", "services: {}\nx-a: {k: 1}\nx-b: {k: 1}\n", undefined],
    ["a number and its text", "services: {}\nx-a:\n  1: a\n  \"1\": b\n", undefined],
  ])("%s", (_label, text, line) => {
    // The library's verdict is the reference: this check must refuse what it refuses and nothing else.
    expect(parseDocument(text).errors.length > 0).toBe(line !== undefined);
    const evidence = scan({ "compose.yaml": text }).find((f) => f.id === "COMPOSE-PARSE-00")?.evidence;
    if (line === undefined) expect(evidence).toBeUndefined();
    else expect(evidence).toContain(`compose.yaml (a YAML syntax error at line ${line})`);
  });

  it.each([
    ["a mapping", 2_500, "", "k"],
    ["an ordered map", 8_000, "x-a: !!omap\n", " - k"],
  ])("does work in proportion to the number of keys of %s", (_label, count, header, item) => {
    const keysFile = (keys: number): MechanicalScanContext => context(tree({ "compose.yaml": `services: {}\n${header}${Array.from({ length: keys }, (_, i) => `${item}${i}: v\n`).join("")}` }));
    const [small, large] = [keysFile(count), keysFile(count * 8)];
    const base = cpuMsPerPass(() => checkComposeFiles(small));
    const grown = cpuMsPerPass(() => checkComposeFiles(large));
    // Eight times the keys: about 8 when linear; the library's checks made it 30 or more.
    expect(grown).toBeLessThan(base * 18 + 20);
  });
});
