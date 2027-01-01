// GitLab #3102: Docker Compose files in the audited repository, checked for container and orchestration
// misconfiguration. Operator ruling 2026-12-17: a client's LIVE infrastructure is not probed, but infrastructure
// as code committed to the audited repository is in scope. Compose is the first kind; Dockerfiles, Terraform,
// Kubernetes and Helm are GitLab #3103 and are still listed as found and not assessed by INFRA-SCOPE-00.
//
// The file is hostile input. It is read only through the scan context (admitted paths, under the audited tree
// root, never through a link out of it), refused above a size bound before it is read, parsed with the `yaml`
// library the repo already uses, and walked by a resolver here that bounds alias expansion (a billion-laughs
// file stops at the bound and is disclosed, not expanded). An `include` or `extends` file is followed only when
// it resolves to an admitted file inside the tree; nothing is fetched, executed or handed to `docker`, and
// `env_file` targets are never read (the secret scan reads files in the tree).
//
// A rule whose answer the file alone does not give is disclosed, never guessed: a deciding value written with variable
// interpolation and a container whose user depends on an image or Dockerfile it does not read are counted in
// COMPOSE-SCOPE-00 (a method limit), and a Compose file it could not parse is named in COMPOSE-PARSE-00 (a step that did
// not run, so M1 reads partial). An `include` or `extends` this check could not follow is classed by why (GitLab #3175,
// operator ruling 2026-12-19): a target outside the audited project is COMPOSE-OUTSIDE-00 (optional scope, not assessed in
// this run); one inside it that could not be read, or whose cause is not known, is COMPOSE-UNREAD-00 (a step that did not
// run, so M1 reads partial). A cause the code does not distinguish is stated as unknown and treated as a step that did not run, never guessed.
//
// Where the file runs is not in the file: a Compose file is as often a developer's local stack as a production
// deployment. So the findings are reported in full in their own non-grading category (src/quick-scan.ts), the way
// CI pipeline hygiene is, and each one says what changes if the file only starts a local stack.

import { LINK_STEP_LIMIT } from "../fs-walk.js";
import { createHash } from "node:crypto";
import { posix } from "node:path";
import { isAlias, isMap, isPair, isScalar, isSeq, LineCounter, parseDocument, Scalar, type CollectionTag, type Document, type Node as YamlNode } from "yaml";
import type { Finding } from "../findings.js";
import type { AdmittedFiles, MechanicalScanContext } from "./mechanical-context.js";

/** The category every Compose finding is reported under; non-grading (src/quick-scan.ts). */
export const COMPOSE_CATEGORY = "Container orchestration (Compose)";

const TAXONOMY_PRIVILEGED = "Compose service runs a privileged container";
const TAXONOMY_CAPABILITY = "Compose service adds a dangerous Linux capability";
const TAXONOMY_CONFINEMENT = "Compose service disables container confinement";
const TAXONOMY_HOST_NAMESPACE = "Compose service shares a host namespace";
const TAXONOMY_DOCKER_SOCKET = "Compose service mounts the container engine socket";
const TAXONOMY_HOST_PATH = "Compose service mounts a sensitive host path";
const TAXONOMY_DATA_PORT = "Compose service publishes a data-store or admin port on all interfaces";
const TAXONOMY_ROOT = "Compose service runs as root";
const TAXONOMY_CREDENTIAL = "Compose service sets a credential inline in environment";
const TAXONOMY_MUTABLE_IMAGE = "Compose service image uses a mutable tag";
const TAXONOMY_NOT_PARSED = "Coverage — Compose file not parsed";
const TAXONOMY_NOT_EVALUATED = "Coverage — Compose construct not evaluated";
const TAXONOMY_UNREAD = "Coverage — Compose include or extends inside the project not read";
const TAXONOMY_OUTSIDE = "Coverage — Compose include or extends outside the project";

// The same build and vendored directories src/scan/infra-scope.ts leaves out.
const EXCLUDED_DIR = /^(node_modules|\.git|\.next|dist|build|coverage|out|vendor|venv|\.venv|__pycache__)$/;
// compose.yaml / compose.yml / docker-compose.yml and every override or variant of them
// (compose.override.yaml, docker-compose.prod.yml, docker-compose-dev.yml).
const COMPOSE_NAME = /^(docker-)?compose([.-][^/]*)?\.ya?ml$/i;

/** Whether a file name is a Compose file name: the standard names, their overrides and their variants. */
export function isComposeFileName(name: string): boolean {
  return COMPOSE_NAME.test(name);
}

/** The admitted Compose files of a scan, by name, outside build and vendored directories; sorted. */
export function composeFilePaths(target: AdmittedFiles): string[] {
  return target.paths
    .filter((path) => {
      const segments = path.split("/");
      return isComposeFileName(segments.at(-1)!) && !segments.slice(0, -1).some((segment) => EXCLUDED_DIR.test(segment)) && target.admittedFileSize(path) !== undefined;
    })
    .sort();
}

// A Compose file is a few kilobytes; a megabyte is not one written by hand.
const MAX_COMPOSE_BYTES = 1024 * 1024;
// Bounds on the resolver: alias dereferences, nodes built and depth. A file past any of them is not checked.
const MAX_ALIASES = 1000;
const MAX_NODES = 100_000;
const MAX_DEPTH = 64;
const MAX_EXTENDS_DEPTH = 10;
// Values `extends` may copy from base services into the services of one file. A file's own values are bounded by
// MAX_NODES; this bounds what inheritance multiplies, per file.
const MAX_EXPANDED_VALUES = 200_000;
// Values parsed, plus values `extends` copies, across every Compose file of one run: past it, the file being read and the
// remaining files are named as not read. The copies of a file are released once its services are judged.
const MAX_RUN_PARSED_VALUES = 2_000_000;
const RUN_BUDGET_REASON = `not read: the run's Compose budget of ${MAX_RUN_PARSED_VALUES} values (parsed, and copied through \`extends\`) was reached`;

interface Located { file: string; line: number; endLine: number; offset: number }
type Value =
  | (Located & { kind: "map"; entries: Map<string, Value>; flow?: boolean })
  | (Located & { kind: "seq"; items: Value[]; flow?: boolean })
  | (Located & { kind: "scalar"; value: unknown });

class ResolveBound extends Error {}
/** The run-wide budget, not one file's, was reached: the file is named as not read, like every file after it. */
class RunBound extends ResolveBound {}

function resolveDocument(doc: Document, file: string, lines: LineCounter, budget: { aliases: number; nodes: number }): Value | undefined {
  const lineOf = (node: YamlNode | null | undefined): number => (node?.range ? lines.linePos(node.range[0]).line : 1);
  // The last line the node's value occupies: a quoted or plain scalar folded over several lines, or a block scalar.
  const endOf = (node: YamlNode | null | undefined): number => (node?.range ? Math.max(lineOf(node), lines.linePos(Math.max(node.range[0], node.range[1] - 1)).line) : 1);
  // Where the node is written, kept through alias expansion: every expansion of an anchor is a new object at the same offset.
  const offsetOf = (node: YamlNode | null | undefined): number => node?.range?.[0] ?? 0;
  const convert = (node: unknown, depth: number, active: Set<unknown>): Value => {
    if (++budget.nodes > MAX_NODES) throw new ResolveBound(`more than ${MAX_NODES} nodes after alias expansion`);
    if (depth > MAX_DEPTH) throw new ResolveBound(`nesting deeper than ${MAX_DEPTH}`);
    if (isAlias(node)) {
      if (++budget.aliases > MAX_ALIASES) throw new ResolveBound(`more than ${MAX_ALIASES} alias expansions`);
      const target = node.resolve(doc);
      if (target === undefined || active.has(target)) throw new ResolveBound("an alias that does not resolve to a finite value");
      return convert(target, depth + 1, new Set([...active, target]));
    }
    if (isMap(node)) {
      const entries = new Map<string, Value>();
      const merged: Value[] = [];
      for (const pair of node.items) {
        // A key written as an alias (`*name :`) is read as the value it names, within the same alias bound.
        let keyNode: unknown = pair.key;
        if (isAlias(keyNode)) {
          if (++budget.aliases > MAX_ALIASES) throw new ResolveBound(`more than ${MAX_ALIASES} alias expansions`);
          keyNode = keyNode.resolve(doc);
        }
        const key = isScalar(keyNode) ? String(keyNode.value) : String(pair.key);
        const value = pair.value === null ? { kind: "scalar" as const, value: null, file, line: lineOf(pair.key as YamlNode), endLine: lineOf(pair.key as YamlNode), offset: offsetOf(pair.key as YamlNode) } : convert(pair.value, depth + 1, active);
        if (key === "<<") merged.push(value);
        else entries.set(key, value);
      }
      // A `<<` merge key fills in only the keys the mapping does not set itself.
      for (const source of merged.flatMap((value) => (value.kind === "seq" ? value.items : [value]))) {
        if (source.kind !== "map") continue;
        for (const [key, value] of source.entries) if (!entries.has(key)) entries.set(key, value);
      }
      return { kind: "map", entries, file, line: lineOf(node), endLine: endOf(node), flow: node.flow === true, offset: offsetOf(node) };
    }
    if (isSeq(node)) return { kind: "seq", items: node.items.map((item) => convert(item, depth + 1, active)), file, line: lineOf(node), endLine: endOf(node), flow: node.flow === true, offset: offsetOf(node) };
    if (isScalar(node)) return { kind: "scalar", value: node.value, file, line: lineOf(node), endLine: endOf(node), offset: offsetOf(node) };
    return { kind: "scalar", value: null, file, line: 1, endLine: 1, offset: 0 };
  };
  return doc.contents === null ? undefined : convert(doc.contents, 0, new Set());
}

// Where a mapping repeats a key, by the comparison the yaml library's own uniqueKeys check makes. That check compares each
// key with every earlier one (GitLab #3147: about 22 s for one 1 MB file of 80,000 keys); this reads each key once.
function firstRepeatedKey(doc: Document): number | undefined {
  let first: number | undefined;
  const stack: unknown[] = [doc.contents];
  while (stack.length > 0) {
    const node = stack.pop();
    if (isSeq(node)) for (const item of node.items) stack.push(item);
    // The library turns each item of a `!!pairs` sequence into a pair.
    if (isPair(node)) stack.push(node.key, node.value);
    if (!isMap(node)) continue;
    const seen = new Set<unknown>();
    for (const { key, value } of node.items) {
      stack.push(key, value);
      // A Set holds one NaN; the library compares with ===, by which no NaN repeats another.
      if (!isScalar(key) || Number.isNaN(key.value)) continue;
      const at = key.range?.[0] ?? 0;
      if (seen.has(key.value) && at < (first ?? Infinity)) first = at;
      seen.add(key.value);
    }
  }
  return first;
}

// The library's own `!!omap` compares its keys the same way (15 s for 70,000), so an ordered map is kept as the sequence
// it is written as, and what the library refuses in one is still an error: an item of several pairs, and a repeated key,
// where an item that is no mapping is its own key and an empty mapping has the key null.
const ORDERED_MAP: CollectionTag = {
  tag: "tag:yaml.org,2002:omap",
  collection: "seq",
  resolve: (value, onError) => {
    const seen = new Set<unknown>();
    for (const item of value.items) {
      if (isMap(item) && item.items.length > 1) onError("Each pair must have its own sequence indicator");
      const key = isMap(item) ? item.items[0]?.key ?? new Scalar(null) : item;
      if (!isScalar(key)) continue;
      if (seen.has(key.value)) onError("Ordered maps must not include duplicate keys");
      seen.add(key.value);
    }
    return value;
  },
};

type Parsed = { ok: true; root: Value | undefined; nodes: number } | { ok: false; reason: string };

function parseComposeText(text: string, file: string): Parsed {
  const lines = new LineCounter();
  const doc = parseDocument(text, { lineCounter: lines, prettyErrors: false, uniqueKeys: false, customTags: (tags) => [ORDERED_MAP, ...tags] });
  const wrongAt = [...doc.errors.slice(0, 1).map((error) => error.pos[0]), firstRepeatedKey(doc)].filter((at) => at !== undefined);
  if (wrongAt.length > 0) return { ok: false, reason: `a YAML syntax error at line ${lines.linePos(Math.min(...wrongAt)).line}` };
  const budget = { aliases: 0, nodes: 0 };
  try {
    return { ok: true, root: resolveDocument(doc, file, lines, budget), nodes: budget.nodes };
  } catch (error) {
    if (error instanceof ResolveBound) return { ok: false, reason: `refused: ${error.message}` };
    throw error;
  }
}

const scalarText = (value: Value | undefined): string | undefined =>
  value?.kind === "scalar" && value.value !== null && value.value !== undefined && typeof value.value !== "object" ? String(value.value) : undefined;
const mapOf = (value: Value | undefined): Map<string, Value> | undefined => (value?.kind === "map" ? value.entries : undefined);
const itemsOf = (value: Value | undefined): Value[] => (value?.kind === "seq" ? value.items : value === undefined ? [] : [value]);
// `$$` is a literal dollar sign in Compose; any other `$NAME` or `${...}` is replaced from the environment.
// Whether Compose loads an `include` or `extends` path as a remote, from what Compose v2.32.4 itself accepts (read from the
// installed plugin, 2026-12-20): `ociRemoteLoader.Accept` takes the exact lower-case prefix `oci://`; the git loader takes what
// buildkit's `gitutil.ParseGitRef` takes, which is a `git` or `ssh` URL, an `http` or `https` URL whose path ends in `.git`
// (the scheme is lower-cased first), or the scp form of `sshutil`'s `gitSSHRegex`, `user@host:` with no `.` in the user. Every
// other path, however much it looks like a URL, is a local path to Compose. Where this reading is uncertain (a control
// character in a URL, a form not listed) the answer is no, so the path falls through to the tree and is read or counted as not run.
function isRemoteLocation(path: string): boolean {
  if (path.startsWith("oci://")) return true;
  if (/^[A-Za-z0-9_-]+@[A-Za-z0-9.-]+:[^\n]*$/.test(path)) return true;
  const scheme = /^([a-zA-Z0-9]+):\/\//.exec(path)?.[1]?.toLowerCase();
  // eslint-disable-next-line no-control-regex
  if (scheme === undefined || /[\u0000-\u001f\u007f]/.test(path)) return false;
  if (scheme === "git" || scheme === "ssh") return true;
  return (scheme === "http" || scheme === "https") && path.split("#", 1)[0]!.endsWith(".git");
}
const COLON_PREFIX = /^[a-z][a-z0-9+.-]*:/i;
const interpolated = (text: string): boolean => /\$(\{|[A-Za-z_])/.test(text.replaceAll("$$", ""));
const truthy = (text: string): boolean => /^(true|yes|y|on|1)$/i.test(text.trim());

/** What a run could not evaluate, counted for COMPOSE-SCOPE-00. */
/** A count, and the first few places it was seen: the row prints five, so no more are kept. */
interface Tally {
  count: number;
  first: string[];
}
const tally = (): Tally => ({ count: 0, first: [] });
const note = (list: Tally, place: string): void => {
  list.count += 1;
  if (list.first.length < 5) list.first.push(place);
};

/**
 * An `include` or `extends` target this run did not read, and why. `outside` is a target that lies outside the audited
 * project (optional scope); `inside` is one inside it that could not be read or does not exist; `unknown` is a path whose
 * location or cause is not known (a variable, a value that is not plain text, or a colon with no file behind it). Both `inside` and `unknown` are a step that did not run.
 */
interface UnreadTarget {
  kind: "include" | "extends";
  cause: "outside" | "inside" | "unknown";
  place: string;
  reason: string;
  /** The parsed declaration (an include item or an `extends` value): two targets are one only when they are written at the same file and offset, never by a printed place two items on one YAML line share. */
  declaration?: string;
  /** For an `extends`, the first few services (by place) whose chain reaches this one unread target, and how many reach it in all; the target is counted once. */
  via?: string[];
  viaCount?: number;
}

/** The audited tree's own record of what it left out, when the caller passes the scan context (a link out of the tree, a path the process may not read). */
type ComposeTarget = AdmittedFiles & Partial<Pick<MechanicalScanContext, "unassessedAliases" | "unfollowedLinks" | "unreadablePaths">>;

/** How many reaching services an unread `extends` target names in the evidence; the count of all of them is kept. */
const MAX_REACHED_FROM = 5;

interface Limits {
  interpolated: Tally;
  defaulted: Tally;
  unread: UnreadTarget[];
  switches: Tally;
  userUndecided: number;
  profiled: number;
  envFile: number;
  overrideDirectories: Set<string>;
}

interface ServiceUnit {
  file: string;
  service: Map<string, Value>;
  line: number;
}

const hash = (...parts: string[]): string => createHash("sha256").update(parts.join("\0")).digest("hex").slice(0, 8).toUpperCase();
const at = (value: Located): string => `${value.file}:${value.line}`;
// The whole line range a value occupies, the form the excerpt mask reads (src/scan/source-excerpt.ts), so every line of a
// credential folded over several lines is withheld from every excerpt, not only its first.
const span = (value: Located): string => (value.endLine > value.line ? `${value.file}:${value.line}-${value.endLine}` : at(value));
const LOCAL_STACK = "If this file only starts a local development stack, the exposure is limited to the machine and network it runs on; it is reported because nothing in the file says where it runs.";

/** Images whose official build sets no USER, so a container started from one runs as root unless `user:` says otherwise. */
const ROOT_DEFAULT_IMAGES = new Set(["node", "python", "ruby", "golang", "debian", "ubuntu", "alpine", "busybox"]);
/** Images whose purpose is to stand between a container and the engine socket; mounting the socket into one is the mitigation. */
const SOCKET_PROXY_IMAGES = new Set(["tecnativa/docker-socket-proxy", "linuxserver/socket-proxy", "lscr.io/linuxserver/socket-proxy", "ghcr.io/linuxserver/socket-proxy", "wollomatic/socket-proxy"]);
const ENGINE_SOCKET = /(^|\/)(docker|podman|containerd)\.sock$/;
const SENSITIVE_HOST_PATHS = ["/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/lib/docker", "/var/run", "/run", "/usr", "/bin", "/sbin", "/lib"];
const BENIGN_HOST_FILES = new Set(["/etc/localtime", "/etc/timezone"]);
const HOME_SECRETS = /^(~|\$HOME|\$\{HOME\})\/\.(ssh|aws|kube|docker|gnupg)(\/|$)/;
const DANGEROUS_CAPABILITIES = new Map<string, "High" | "Medium">([["ALL", "High"], ["SYS_ADMIN", "High"], ["SYS_MODULE", "High"], ["SYS_PTRACE", "High"], ["DAC_READ_SEARCH", "High"], ["NET_ADMIN", "Medium"]]);
const CONFINEMENT_OFF = /^(seccomp|apparmor|systempaths)[:=]unconfined$|^label[:=]disable$/i;
const CONFINEMENT_LABELS: readonly (readonly [string, string])[] = [["seccomp", "seccomp:unconfined"], ["apparmor", "apparmor:unconfined"], ["systempaths", "systempaths:unconfined"], ["label", "label:disable"]];
const HOST_ROOT = "/ (the host root)";
const HOME_CREDENTIALS = "a home-directory credential folder (~/.ssh, ~/.aws, ~/.kube, ~/.docker or ~/.gnupg)";
const CREDENTIAL_WORDS = ["PASSWORD", "PASSWD", "PASS", "PWD", "SECRET", "TOKEN", "APIKEY", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "SECRET_KEY", "MASTER_KEY", "AUTH_KEY"];
const DATA_PORTS = new Map<number, string>([
  [5432, "PostgreSQL"], [3306, "MySQL/MariaDB"], [1433, "SQL Server"], [1521, "Oracle"], [27017, "MongoDB"], [27018, "MongoDB"], [6379, "Redis"],
  [11211, "Memcached"], [9200, "Elasticsearch/OpenSearch"], [9300, "Elasticsearch/OpenSearch transport"], [5984, "CouchDB"], [9042, "Cassandra"],
  [7474, "Neo4j browser"], [7687, "Neo4j Bolt"], [8086, "InfluxDB"], [5672, "RabbitMQ"], [15672, "RabbitMQ management"], [26257, "CockroachDB"],
  [8529, "ArangoDB"], [28015, "RethinkDB"], [2379, "etcd"], [8500, "Consul"], [9092, "Kafka"], [2181, "ZooKeeper"], [2375, "Docker engine API (no TLS)"], [2376, "Docker engine API"],
]);
const ENGINE_PORTS = new Set([2375, 2376]);
// The last `_`-separated part of an environment key that names a credential; a bare PWD is the working directory.
const CREDENTIAL_KEY = /(^|_)(PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY|SECRET_KEY|MASTER_KEY|AUTH_KEY)$/i;
const URL_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]*:([^@\s/]+)@/i;

/** The image name without registry host, tag or digest, and the tag and digest it names. */
function imageParts(image: string): { name: string; tag?: string; digest: boolean } {
  const [withoutDigest, digest] = image.split("@", 2);
  const slash = withoutDigest!.lastIndexOf("/");
  const colon = withoutDigest!.lastIndexOf(":");
  const tag = colon > slash ? withoutDigest!.slice(colon + 1) : undefined;
  const name = (colon > slash ? withoutDigest!.slice(0, colon) : withoutDigest!).replace(/^docker\.io\//, "").replace(/^library\//, "");
  return { name, tag, digest: digest !== undefined };
}

/** Splits a short-syntax entry on `:` outside `${...}`, so an interpolation with a default (`${PORT:-5432}`) stays one part. */
function splitParts(text: string): string[] {
  const parts: string[] = [];
  let current = "";
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]!;
    if (char === "$" && text[i + 1] === "{") {
      depth += 1;
      current += "${";
      i += 1;
      continue;
    }
    if (char === "}" && depth > 0) depth -= 1;
    if (char === ":" && depth === 0) {
      parts.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

/**
 * What one part of an entry resolves to from the file alone: the part as written; the default it writes for a variable
 * (`${NAME:-default}`, `${NAME-default}`), marked as a default; or undecided (a variable with no default, or text around one).
 */
type Part = { decided: true; text: string; defaulted: boolean } | { decided: false };
function resolvePart(raw: string): Part {
  let defaulted = false;
  const text = raw.replace(/\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^{}$]*)\}/g, (_whole, fallback: string) => {
    defaulted = true;
    return fallback;
  });
  return interpolated(text) ? { decided: false } : { decided: true, text: text.replaceAll("$$", "$"), defaulted };
}

// Any other host address (a loopback address such as 127.0.0.1 or ::1, or one interface) does not publish to every interface.
const ALL_INTERFACES = new Set(["", "0.0.0.0", "::"]);

/** One volume entry, short or long form: its host source (undefined for a named volume or tmpfs), whether it is read-only, and whether the file alone decides that. */
interface VolumeEntry {
  source?: string;
  readOnly: boolean;
  written: Value;
  undecided?: boolean;
  defaulted?: boolean;
}
function volumeOf(value: Value): VolumeEntry | undefined {
  const long = mapOf(value);
  if (long) {
    const type = scalarText(long.get("type"));
    const rawSource = scalarText(long.get("source"));
    if (type !== "bind" || rawSource === undefined) return { readOnly: true, written: value };
    const written = long.get("source") ?? value;
    const source = HOME_SECRETS.test(rawSource) ? { decided: true as const, text: rawSource, defaulted: false } : resolvePart(rawSource);
    const readOnly = resolvePart(scalarText(long.get("read_only")) ?? "false");
    if (!source.decided || !readOnly.decided) return { readOnly: true, written, undecided: true };
    return { source: source.text, readOnly: truthy(readOnly.text), written, defaulted: source.defaulted || readOnly.defaulted };
  }
  const text = scalarText(value);
  if (text === undefined) return undefined;
  const parts = splitParts(text);
  if (parts.length < 2) return { readOnly: true, written: value };
  const rawSource = parts[0]!;
  const source = HOME_SECRETS.test(rawSource) ? { decided: true as const, text: rawSource, defaulted: false } : resolvePart(rawSource);
  if (!source.decided) return /^[./~$]/.test(rawSource) ? { readOnly: true, written: value, undecided: true } : { readOnly: true, written: value };
  // A named volume is a bare name; a bind mount is a path (absolute, relative, or from the home directory).
  if (!/^[./~]/.test(source.text) && !HOME_SECRETS.test(source.text)) return { readOnly: true, written: value };
  const mode = resolvePart(parts[2] ?? "");
  if (!mode.decided) return { source: source.text, readOnly: true, written: value, undecided: true };
  return { source: source.text, readOnly: mode.text.split(",").includes("ro"), written: value, defaulted: source.defaulted || mode.defaulted };
}

/**
 * Container ports a `ports:` entry publishes on every interface, read the way Compose reads the short syntax (the last
 * part is the container port, the one before it the published port, everything before that the host address, brackets
 * removed), or undefined when a variable with no default decides the host address or the container port.
 */
function publishedOnAllInterfaces(value: Value): { ports: number[]; defaulted: boolean } | undefined {
  const long = mapOf(value);
  let containerRaw: string;
  let hostRaw: string;
  if (long) {
    const target = scalarText(long.get("target"));
    if (target === undefined) return { ports: [], defaulted: false };
    containerRaw = target;
    hostRaw = scalarText(long.get("host_ip")) ?? "";
  } else {
    const text = scalarText(value);
    if (text === undefined) return { ports: [], defaulted: false };
    const parts = splitParts(text.trim());
    containerRaw = parts.at(-1)!;
    hostRaw = parts.length >= 3 ? parts.slice(0, -2).join(":") : "";
  }
  const container = resolvePart(containerRaw.replace(/\/(tcp|udp|sctp)$/i, ""));
  const host = resolvePart(hostRaw.trim().replace(/^\[(.*)\]$/, "$1"));
  if (!container.decided || !host.decided) return undefined;
  const defaulted = container.defaulted || host.defaulted;
  const address = host.text.replace(/^\[(.*)\]$/, "$1");
  if (!ALL_INTERFACES.has(address)) return { ports: [], defaulted };
  const range = /^(\d+)(?:-(\d+))?$/.exec(container.text.trim());
  if (!range) return { ports: [], defaulted };
  const from = Number(range[1]);
  const to = Number(range[2] ?? range[1]);
  if (to - from > 1000) return { ports: [], defaulted };
  return { ports: Array.from({ length: to - from + 1 }, (_, i) => from + i), defaulted };
}

// A yes/no value under a password-named key (a database image's allow-empty or random-password switch): a flag, not a
// credential. Decided by the value alone: a name never hides a literal that is not one of these words.
const SWITCH_VALUE = /^(yes|no|true|false|on|off|y|n|1|0)$/i;

/** The literal credential an environment entry writes, or undefined: the key, where the value is written, and how. */
function literalCredential(key: string, value: Value | undefined): { how: string; what: string } | "switch" | undefined {
  const text = scalarText(value);
  if (text === undefined || text === "" || (value?.kind === "scalar" && typeof value.value === "boolean")) return undefined;
  if (CREDENTIAL_KEY.test(key) && SWITCH_VALUE.test(text.trim())) return "switch";
  const url = URL_PASSWORD.exec(text);
  if (url && !interpolated(url[1]!)) return { how: "a URL with a password in its user-info part", what: "A variable" };
  if (!CREDENTIAL_KEY.test(key) || /^(OLD)?PWD$/i.test(key) || /_FILE$/i.test(key) || text.startsWith("/run/secrets/")) return undefined;
  const upper = key.toUpperCase();
  const word = CREDENTIAL_WORDS.filter((candidate) => upper === candidate || upper.endsWith(`_${candidate}`)).sort((a, b) => b.length - a.length)[0] ?? "a credential word";
  const what = `A variable whose name ends in ${word}`;
  if (!interpolated(text)) return { how: "a literal value", what };
  // `${NAME:-default}` / `${NAME-default}`: the default is written in the file and used whenever NAME is unset.
  const fallback = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]+)\}$/.exec(text);
  return fallback && !interpolated(fallback[1]!) ? { how: "a literal default used whenever the variable is unset", what } : undefined;
}

/** Each `environment` entry, with its position in the service's `environment`, which tells apart two entries on one line. */
function environmentEntries(service: Map<string, Value>): { key: string; value: Value | undefined; written: Value; index: number }[] {
  const env = service.get("environment");
  const map = mapOf(env);
  if (map) return [...map].map(([key, value], index) => ({ key, value, written: value, index }));
  return itemsOf(env).flatMap((item, index) => {
    const text = scalarText(item);
    if (text === undefined || !text.includes("=")) return [];
    const eq = text.indexOf("=");
    const literal: Value = { kind: "scalar", value: text.slice(eq + 1), file: item.file, line: item.line, endLine: item.endLine, offset: item.offset };
    return [{ key: text.slice(0, eq), value: literal, written: item, index }];
  });
}

// Compose findings are built here rather than through the shared mechanicalFinding helper (src/scan/common.ts): the
// source-text check (src/evidence-source-text.test.ts, GitLab #1959) follows that helper's parameters to every caller,
// so routing parsed Compose values through it widened the reading of every other producer that calls it. The fields,
// their order and the per-severity value/ease/safety are mechanicalFinding's.
type ComposeSeverity = "High" | "Medium" | "Low";
const PRIORITY: Record<ComposeSeverity, { value: number; ease: number; safety: number }> = {
  High: { value: 4, ease: 3, safety: 4 },
  Medium: { value: 3, ease: 4, safety: 4 },
  Low: { value: 2, ease: 4, safety: 5 },
};

function composeFinding(input: { id: string; title: string; severity: ComposeSeverity; taxonomy: string; location: string; precisionTier: "high" | "review"; evidence: string; impact: string; fix: string }): Finding {
  return {
    id: input.id,
    title: input.title,
    severity: input.severity,
    confidence: input.precisionTier === "high" ? "Confirmed" : "Review",
    category: COMPOSE_CATEGORY,
    taxonomy: input.taxonomy,
    location: input.location,
    status: "Open",
    evidence: input.evidence,
    impact: input.impact,
    fix: input.fix,
    ...PRIORITY[input.severity],
    mechanical: true,
    precisionTier: input.precisionTier,
  };
}

// Finding text prints only what does not come from the file's own text (GitLab #1959): the path from the scan's
// listing, line and port numbers, and Harvey's own vocabulary picked out of the constant tables above. A service
// name, a variable name, an image reference or a host path the file writes is not printed; the line points at it.
function checkService(unit: ServiceUnit, limits: Limits): Finding[] {
  const { file, service } = unit;
  const out: Finding[] = [];
  const where = `the service at ${file}:${unit.line}`;
  const id = (kind: string, line = unit.line): string => `COMPOSE-${kind}-${hash(file, String(unit.line), String(line))}`;
  const undecided = (key: string, value: Value): void => {
    note(limits.interpolated, `${value.file}:${value.line} (\`${key}\`)`);
  };
  // The value a deciding key holds as the file alone gives it: written out, or a variable's default (judged by it, and
  // counted as judged by a default); undefined, and counted as undecided, for a variable with no default.
  const decide = (key: string, value: Value | undefined): string | undefined => {
    const text = scalarText(value);
    if (value === undefined || text === undefined) return undefined;
    const part = resolvePart(text);
    if (!part.decided) {
      undecided(key, value);
      return undefined;
    }
    if (part.defaulted) note(limits.defaulted, `${value.file}:${value.line} (\`${key}\`)`);
    return part.text;
  };
  const built = service.has("build");
  // Under `build:` an `image:` names the image the build produces, not a base image to pin or judge, so it is not read.
  const image = built ? undefined : decide("image", service.get("image"));

  const privileged = service.get("privileged");
  const privilegedText = decide("privileged", privileged);
  if (privileged && privilegedText !== undefined) {
    if (truthy(privilegedText)) {
      out.push(composeFinding({
        id: id("PRIVILEGED"), title: `Compose service runs privileged (${at(privileged)})`, severity: "High", taxonomy: TAXONOMY_PRIVILEGED, location: at(privileged), precisionTier: "high",
        evidence: `\`privileged\` is switched on for ${where}. A privileged container gets every Linux capability, every host device and no seccomp or AppArmor confinement.`,
        impact: `Code running in this container (the service itself, a dependency, or an attacker who reaches it) can load kernel modules, mount the host's disks and take over the host. ${LOCAL_STACK}`,
        fix: "Remove `privileged: true`. If the service needs one specific kernel feature, grant only that capability with `cap_add` (and a device with `devices:`), and add `security_opt: [no-new-privileges:true]`.",
      }));
    }
  }

  const requested = new Set<string>();
  const capLines: number[] = [];
  for (const value of itemsOf(service.get("cap_add"))) {
    const text = decide("cap_add", value);
    if (text === undefined) continue;
    const cap = text.toUpperCase().replace(/^CAP_/, "");
    if (DANGEROUS_CAPABILITIES.has(cap)) {
      requested.add(cap);
      capLines.push(value.line);
    }
  }
  const caps = [...DANGEROUS_CAPABILITIES.keys()].filter((cap) => requested.has(cap));
  if (caps.length > 0) {
    const high = caps.some((cap) => DANGEROUS_CAPABILITIES.get(cap) === "High");
    const location = `${file}:${Math.min(...capLines)}`;
    out.push(composeFinding({
      id: id("CAP-ADD"), title: `Compose service adds ${caps.join(", ")} (${location})`, severity: high ? "High" : "Medium", taxonomy: TAXONOMY_CAPABILITY, location, precisionTier: "high",
      evidence: `${where} adds ${caps.join(", ")} with \`cap_add\` (line${capLines.length === 1 ? "" : "s"} ${capLines.join(", ")}). ${high ? "ALL, SYS_ADMIN, SYS_MODULE, SYS_PTRACE and DAC_READ_SEARCH each give a container a documented route out to the host." : "NET_ADMIN lets the container reconfigure the network it shares, including its interfaces, routes and firewall rules."}`,
      impact: `A compromise of this service is no longer contained by the default capability set. ${LOCAL_STACK}`,
      fix: "Remove the capability, or replace it with the narrowest one the service actually uses. Start from `cap_drop: [ALL]` and add back only what a failing start names.",
    }));
  }

  const disabled = new Set<string>();
  const confinementLines: number[] = [];
  for (const value of itemsOf(service.get("security_opt"))) {
    const text = decide("security_opt", value);
    if (text === undefined) continue;
    const kind = CONFINEMENT_OFF.exec(text.trim());
    if (kind) {
      disabled.add((kind[1] ?? "label").toLowerCase());
      confinementLines.push(value.line);
    }
  }
  const confinement = CONFINEMENT_LABELS.filter(([kind]) => disabled.has(kind)).map(([, label]) => label);
  if (confinement.length > 0) {
    const location = `${file}:${Math.min(...confinementLines)}`;
    out.push(composeFinding({
      id: id("CONFINEMENT"), title: `Compose service disables ${confinement.join(", ")} (${location})`, severity: "Medium", taxonomy: TAXONOMY_CONFINEMENT, location, precisionTier: "high",
      evidence: `${where} sets \`security_opt\` ${confinement.map((label) => `\`${label}\``).join(", ")} (line${confinementLines.length === 1 ? "" : "s"} ${confinementLines.join(", ")}), which turns off a kernel confinement layer the engine applies by default (the seccomp system-call filter, the AppArmor profile, SELinux labelling or the masked /proc and /sys paths).`,
      impact: `An exploit inside the container meets one fewer barrier on its way to the host kernel. ${LOCAL_STACK}`,
      fix: "Remove the option. If one system call or path is genuinely needed, write a custom seccomp or AppArmor profile that allows only it.",
    }));
  }

  const namespaces = (["network_mode", "pid", "ipc"] as const).flatMap((key) => {
    const value = service.get(key);
    const text = decide(key, value);
    if (value === undefined || text === undefined) return [];
    return text.trim() === "host" ? [{ key, line: value.line }] : [];
  });
  if (namespaces.length > 0) {
    const pid = namespaces.some(({ key }) => key === "pid");
    const location = `${file}:${namespaces[0]!.line}`;
    out.push(composeFinding({
      id: id("HOST-NAMESPACE"), title: `Compose service shares the host's ${namespaces.map(({ key }) => (key === "network_mode" ? "network" : key)).join(", ")} namespace (${location})`, severity: pid ? "High" : "Medium", taxonomy: TAXONOMY_HOST_NAMESPACE, location, precisionTier: "high",
      evidence: `${where} sets ${namespaces.map(({ key, line }) => `\`${key}: host\` (line ${line})`).join(", ")}. ${pid ? "With the host PID namespace the container sees every host process and, as root, can signal or trace them." : ""}${namespaces.some(({ key }) => key === "network_mode") ? " With the host network namespace every port the service opens is opened on the host itself, outside any published-port rule." : ""}${namespaces.some(({ key }) => key === "ipc") ? " With the host IPC namespace the container shares host shared memory and semaphores." : ""}`.replace(/\s+/g, " ").trim(),
      impact: `The container's isolation from the host is removed for that namespace. ${LOCAL_STACK}`,
      fix: "Remove the `host` setting and publish only the ports the service needs with `ports:`; a service that must observe other containers should join their namespace (`pid: service:<name>`) rather than the host's.",
    }));
  }

  const imageName = image === undefined ? undefined : imageParts(image).name;
  const socketProxy = imageName !== undefined && SOCKET_PROXY_IMAGES.has(imageName);
  const socketLines: number[] = [];
  const mounted = new Set<string>();
  const hostLines: number[] = [];
  let writable = false;
  for (const entry of itemsOf(service.get("volumes"))) {
    const volume = volumeOf(entry);
    if (volume?.undecided) {
      undecided("volumes", volume.written);
      continue;
    }
    if (volume?.source === undefined) continue;
    if (volume.defaulted) note(limits.defaulted, `${volume.written.file}:${volume.written.line} (\`volumes\`)`);
    const source = volume.source;
    const normalised = source.startsWith("/") ? posix.normalize(source).replace(/\/$/, "") || "/" : source;
    if (ENGINE_SOCKET.test(normalised)) {
      if (!socketProxy) socketLines.push(volume.written.line);
      continue;
    }
    if (BENIGN_HOST_FILES.has(normalised) && volume.readOnly) continue;
    const prefix = normalised === "/" ? HOST_ROOT : HOME_SECRETS.test(source) ? HOME_CREDENTIALS : SENSITIVE_HOST_PATHS.find((path) => normalised === path || normalised.startsWith(`${path}/`));
    if (prefix === undefined) continue;
    mounted.add(prefix);
    hostLines.push(volume.written.line);
    writable ||= !volume.readOnly;
  }
  if (socketLines.length > 0) {
    const location = `${file}:${socketLines[0]}`;
    out.push(composeFinding({
      id: id("ENGINE-SOCKET"), title: `Compose service mounts the container engine socket (${location})`, severity: "High", taxonomy: TAXONOMY_DOCKER_SOCKET, location, precisionTier: "high",
      evidence: `${where} bind-mounts the container engine's control socket (line${socketLines.length === 1 ? "" : "s"} ${socketLines.join(", ")}). A read-only mount (\`:ro\`) does not narrow it: the socket is an API, and a read-only file mode still lets the container send every API request.`,
      impact: `Whoever controls this container can start a new privileged container with the host's root filesystem mounted, which is root on the host. ${LOCAL_STACK}`,
      fix: "Remove the mount. If the service needs engine events (a reverse proxy or a monitoring agent), put a socket proxy that allows only the read-only endpoints it uses between it and the socket, and mount the socket into the proxy alone.",
    }));
  }
  if (mounted.size > 0) {
    const paths = [HOST_ROOT, ...SENSITIVE_HOST_PATHS, HOME_CREDENTIALS].filter((path) => mounted.has(path));
    const location = `${file}:${hostLines[0]}`;
    out.push(composeFinding({
      id: id("HOST-PATH"), title: `Compose service mounts sensitive host path${paths.length === 1 ? "" : "s"} ${paths.join(", ")} (${location})`, severity: writable ? "High" : "Medium", taxonomy: TAXONOMY_HOST_PATH, location, precisionTier: "high",
      evidence: `${where} bind-mounts ${paths.join(", ")} from the host, ${writable ? "at least one of them writable" : "read-only"} (line${hostLines.length === 1 ? "" : "s"} ${hostLines.join(", ")}). These hold the host's system configuration, kernel interfaces, devices or credentials.`,
      impact: `${writable ? "A writable mount of a host system path lets the container change the host's configuration or binaries, which is a route to root on the host." : "A read-only mount still discloses host credentials, configuration and process details to anything running in the container."} ${LOCAL_STACK}`,
      fix: "Mount only the specific file or directory the service needs, read-only (`:ro`), or copy the data into a named volume.",
    }));
  }

  const exposed: { port: number; line: number }[] = [];
  for (const entry of itemsOf(service.get("ports"))) {
    const published = publishedOnAllInterfaces(entry);
    if (published === undefined) {
      undecided("ports", entry);
      continue;
    }
    if (published.defaulted) note(limits.defaulted, `${entry.file}:${entry.line} (\`ports\`)`);
    for (const port of published.ports) if (DATA_PORTS.has(port) && !exposed.some((e) => e.port === port)) exposed.push({ port, line: entry.line });
  }
  if (exposed.length > 0) {
    const engine = exposed.some(({ port }) => ENGINE_PORTS.has(port));
    const location = `${file}:${exposed[0]!.line}`;
    out.push(composeFinding({
      id: id("DATA-PORT"), title: `Compose service publishes ${exposed.map(({ port }) => `${DATA_PORTS.get(port)} (${port})`).join(", ")} on all interfaces (${location})`, severity: engine ? "High" : "Medium", taxonomy: TAXONOMY_DATA_PORT, location, precisionTier: "high",
      evidence: `${where} publishes ${exposed.map(({ port, line }) => `container port ${port} (${DATA_PORTS.get(port)}, line ${line})`).join(", ")} with no host address, so the engine binds it on every interface of the host (0.0.0.0). The engine writes its own firewall rules for a published port, so a host firewall such as ufw does not close it.`,
      impact: `The ${engine ? "engine API" : "data store or admin interface"} is reachable by anything that can reach the host, and its own authentication is the only control left. ${LOCAL_STACK}`,
      fix: "Bind it to the loopback address (`\"127.0.0.1:5432:5432\"`), or drop the `ports:` entry and let the other services reach it over the Compose network by service name.",
    }));
  }

  const user = service.get("user");
  const userText = scalarText(user);
  const rootImage = !built && imageName !== undefined ? [...ROOT_DEFAULT_IMAGES].find((name) => name === imageName) : undefined;
  if (user && userText !== undefined) {
    const decided = decide("user", user);
    if (decided !== undefined && /^(root|0)(:.*)?$/.test(decided.trim())) {
      out.push(composeFinding({
        id: id("ROOT-USER"), title: `Compose service runs as root (${at(user)})`, severity: "Low", taxonomy: TAXONOMY_ROOT, location: at(user), precisionTier: "high",
        evidence: `\`user:\` sets ${where} to run as root (UID 0).`,
        impact: `A process that breaks out of the application inside this container is root in it, one step from the host if another isolation layer fails. ${LOCAL_STACK}`,
        fix: "Run the service as an unprivileged user (`user: \"1000:1000\"`, or the named user the image provides) and give that user only the files it writes.",
      }));
    }
  } else if (rootImage !== undefined) {
    const imageValue = service.get("image")!;
    out.push(composeFinding({
      id: id("ROOT-USER"), title: `Compose service runs as root (${rootImage} image, no user set; ${at(imageValue)})`, severity: "Low", taxonomy: TAXONOMY_ROOT, location: at(imageValue), precisionTier: "review",
      evidence: `${where} starts the official \`${rootImage}\` image and sets no \`user:\`. That image's build sets no USER, so the container runs as root (UID 0).`,
      impact: `A process that breaks out of the application inside this container is root in it, one step from the host if another isolation layer fails. ${LOCAL_STACK}`,
      fix: `Set \`user:\` to an unprivileged user${rootImage === "node" ? " (the node image provides `node`, UID 1000)" : " (`\"1000:1000\"` or a user created in a derived image)"}.`,
    }));
  } else limits.userUndecided += 1;

  for (const { key, value, written, index } of environmentEntries(service)) {
    const credential = literalCredential(key, value);
    if (credential === "switch") note(limits.switches, `${written.file}:${written.line}`);
    if (!credential || credential === "switch") continue;
    out.push(composeFinding({
      // One id per entry: the value's line range and the entry's position, so two credentials on one line stay two findings.
      id: `COMPOSE-ENV-CREDENTIAL-${hash(file, String(unit.line), String(written.line), String(written.endLine), String(index))}`, title: `Compose service sets a credential inline in environment (${span(written)})`, severity: "Medium", taxonomy: TAXONOMY_CREDENTIAL, location: span(written), precisionTier: "review",
      evidence: `${credential.what} in the \`environment\` of ${where} is set to ${credential.how} in the file (line${written.endLine > written.line ? `s ${written.line}-${written.endLine}` : ` ${written.line}`}; neither the variable's name nor its value is shown here). Anyone who can read the repository has it, and every copy and fork of the history keeps it. The secret scan may also report the same line; this finding is delivered either way, so a credential the scan does not match is never left unreported.`,
      impact: `A credential committed to the repository cannot be withdrawn by editing the file; it stays in history until it is rotated. ${LOCAL_STACK}`,
      fix: "Rotate the credential if it was ever used outside a throwaway local stack, then pass it in at run time instead: reference the variable (`NAME: ${NAME}`) with the value in an untracked .env file or the deployment's secret store, or use Compose `secrets:` (with the image's `NAME_FILE` variable where it supports one).",
    }));
  }

  const imageValue = service.get("image");
  if (image !== undefined && imageValue && !built) {
    const parts = imageParts(image);
    if (!parts.digest && (parts.tag === undefined || parts.tag === "latest")) {
      out.push(composeFinding({
        id: id("MUTABLE-IMAGE"), title: `Compose service image is not pinned (${at(imageValue)})`, severity: "Low", taxonomy: TAXONOMY_MUTABLE_IMAGE, location: at(imageValue), precisionTier: "high",
        evidence: `The \`image:\` of ${where} names ${parts.tag === undefined ? "no tag, so the engine pulls `latest`" : "the `latest` tag"}. That tag is moved by the publisher at every release, so two pulls of this file can run different software.`,
        impact: "A deployment can change its running code without any change to the repository: an unreviewed major upgrade, or a compromised publish, arrives on the next pull.",
        fix: "Pin a version tag (`image: <name>:<version>`), or a digest (`image: <name>@sha256:<digest>`) where the exact build must not change, and update it deliberately.",
      }));
    }
  }
  return out;
}

/**
 * GitLab #3102: Compose files under the audited tree, checked for privileged containers, dangerous capabilities and
 * disabled confinement, host namespaces, the engine socket and sensitive host paths, data-store ports on all
 * interfaces, root users, inline credentials and unpinned images; with one row for files it could not parse and one
 * for what it could not evaluate.
 */
export function checkComposeFiles(target: ComposeTarget): Finding[] {
  const named = composeFilePaths(target);
  if (named.length === 0) return [];
  const limits: Limits = { interpolated: tally(), defaulted: tally(), unread: [], switches: tally(), userUndecided: 0, profiled: 0, envFile: 0, overrideDirectories: new Set() };
  const work = { used: 0, parsed: 0 };
  const notParsed: { file: string; reason: string }[] = [];
  const parsed = new Map<string, Value | undefined | null>();
  const parseFile = (file: string): Value | undefined | null => {
    if (parsed.has(file)) return parsed.get(file)!;
    const size = target.admittedFileSize(file);
    let result: Parsed;
    if (work.parsed >= MAX_RUN_PARSED_VALUES) result = { ok: false, reason: RUN_BUDGET_REASON };
    else if (size === undefined) result = { ok: false, reason: "not readable" };
    else if (size > MAX_COMPOSE_BYTES) result = { ok: false, reason: `${size} bytes, over the ${MAX_COMPOSE_BYTES}-byte bound` };
    else {
      const text = target.readAdmittedText(file);
      result = text === undefined ? { ok: false, reason: "not readable" } : parseComposeText(text, file);
    }
    if (!result.ok) {
      notParsed.push({ file, reason: result.reason });
      parsed.set(file, null);
      return null;
    }
    work.parsed += result.nodes;
    parsed.set(file, result.root);
    return result.root;
  };
  // An `include` or `extends` file path, resolved against the including file, only when it stays inside the tree.
  const inTree = (from: string, path: string): string | undefined => {
    if (interpolated(path) || path.startsWith("/") || isRemoteLocation(path)) return undefined;
    const resolved = posix.normalize(posix.join(posix.dirname(from), path));
    // The scan's own listing entry is what is kept, so the path a finding prints is the listing's, not the file's text.
    return resolved.startsWith("../") || resolved === ".." || target.admittedFileSize(resolved) === undefined ? undefined : target.paths.find((listed) => listed === resolved);
  };

  // Why a path was not followed, from what the audited tree itself recorded: lexical escape, a link out of the tree and an
  // absolute or remote location are outside the project; a path the tree holds but could not read, or does not hold, is inside.
  const outsideOrInside = (from: string, path: string): Pick<UnreadTarget, "cause" | "reason"> => {
    if (interpolated(path)) return { cause: "unknown", reason: "the path is written with a variable, so which file it names is not known to this check" };
    if (path.startsWith("/")) return { cause: "outside", reason: "an absolute path, outside the audited project" };
    if (isRemoteLocation(path)) return { cause: "outside", reason: "a remote location, outside the audited project" };
    const resolved = posix.normalize(posix.join(posix.dirname(from), path));
    if (resolved.startsWith("../") || resolved === "..") return { cause: "outside", reason: "a path that leaves the audited folder" };
    const within = (entry: string): boolean => {
      const base = entry.replace(/\/+$/, "");
      return resolved === base || resolved.startsWith(`${base}/`);
    };
    // GitLab#4079: where an over-long link leads was not asked, so nothing is said to be outside.
    if (target.unfollowedLinks?.at(resolved)?.costly) return { cause: "inside", reason: `the path as written is inside the audited project, but it runs through a link whose chain is longer than ${LINK_STEP_LIMIT} path steps, the most Harvey follows, so where it leads was not asked (listed in M1-ALIAS-00)` };
    const special = target.unassessedAliases?.find((alias) => alias.kind === "special-file" && within(alias.path));
    if (special) return { cause: "inside", reason: "inside the audited project, but it is a FIFO, socket or device the scan did not open (listed in M1-ALIAS-00)" };
    if (target.unassessedAliases?.some((alias) => alias.kind === "left-out" && within(alias.path))) return { cause: "inside", reason: "inside the audited project, but the scan left out the link on that path for what it names (listed in M1-ALIAS-00)" };
    if (target.unassessedAliases?.some((alias) => within(alias.path)) || target.unfollowedLinks?.at(resolved)) return { cause: "outside", reason: "a link that leads out of the audited folder (listed in M1-ALIAS-00)" };
    if (target.unreadablePaths?.some(within)) return { cause: "inside", reason: "inside the audited project, but the process could not read it (listed in M1-UNREAD-00)" };
    if (target.paths.some((listed) => listed.startsWith(`${resolved}/`))) return { cause: "inside", reason: "inside the audited project, but it is a directory, not a file" };
    if (target.paths.includes(resolved)) return { cause: "inside", reason: "inside the audited project, but it is not a regular file the scan could read" };
    // A colon in the name is a remote form this check does not know or a local file name that holds one; no such file is in the tree, so which it is is not known.
    if (COLON_PREFIX.test(path)) return { cause: "unknown", reason: "the path has a colon in it and no such file is in the audited project, so whether it names a remote location of a kind this check does not know or a file is not known to this check" };
    return { cause: "inside", reason: "inside the audited project, but no such file is there" };
  };
  // The path as the file writes it is the project's own text and is not printed (GitLab #1959): the place names the entry.
  // One target is one row entry however many services reach it (GitLab #3208); each service that does is kept in `via`.
  let reachedFrom: string | undefined;
  const byDeclaration = new Map<string, UnreadTarget[]>();
  // The declaring file and the offset it is written at: one anchored declaration expanded for several services is one.
  const declarationKey = (value: Value): string => `${value.file}\0${value.offset}`;
  const unread = (kind: UnreadTarget["kind"], place: string, declaration: Value, why: Pick<UnreadTarget, "cause" | "reason">): void => {
    // Merged only for the same declaration and the same class; where the class differs both stay.
    const known = byDeclaration.get(declarationKey(declaration))?.find((entry) => entry.kind === kind && entry.cause === why.cause);
    if (known) {
      if (reachedFrom !== undefined) {
        known.viaCount = (known.viaCount ?? 0) + 1;
        if ((known.via ??= []).length < MAX_REACHED_FROM) known.via.push(reachedFrom);
      }
      return;
    }
    const entry: UnreadTarget = { kind, place, declaration: declarationKey(declaration), ...why, ...(reachedFrom === undefined ? {} : { via: [reachedFrom], viaCount: 1 }) };
    limits.unread.push(entry);
    byDeclaration.set(entry.declaration!, [...(byDeclaration.get(entry.declaration!) ?? []), entry]);
  };

  const queue = [...named];
  const examined = new Set<string>();
  const findings: Finding[] = [];
  let servicesChecked = 0;
  const byDirectory = new Map<string, number>();
  while (queue.length > 0) {
    const file = queue.shift()!;
    if (examined.has(file)) continue;
    examined.add(file);
    const root = parseFile(file);
    if (root === null) continue;
    const top = mapOf(root);
    if (root !== undefined && !top) {
      notParsed.push({ file, reason: "not a YAML mapping" });
      continue;
    }
    const directory = posix.dirname(file);
    byDirectory.set(directory, (byDirectory.get(directory) ?? 0) + 1);
    for (const entry of itemsOf(top?.get("include"))) {
      const paths = mapOf(entry) ? itemsOf(mapOf(entry)!.get("path")) : [entry];
      for (const pathValue of paths) {
        const path = scalarText(pathValue);
        const resolved = path === undefined ? undefined : inTree(file, path);
        if (resolved === undefined) unread("include", `${file}:${pathValue.line}`, pathValue, path === undefined ? { cause: "unknown", reason: "the entry's path is not a plain text value, so which file it names is not known to this check" } : outsideOrInside(file, path));
        else if (!examined.has(resolved)) queue.push(resolved);
      }
    }
    const services = mapOf(top?.get("services"));
    if (!services) {
      // A Compose v1 file puts services at the top level, with no `services:` key; this check reads v2 and v3 only.
      if (top && [...top.values()].some((value) => mapOf(value)?.has("image") || mapOf(value)?.has("build"))) notParsed.push({ file, reason: "a Compose v1 file (services at the top level), which this check does not read" });
      continue;
    }
    // One budget per file for what `extends` copies from base services, charged before any check runs (a file's own
    // values are already bounded by MAX_NODES). A file past it is named as not checked, and none of its services is.
    work.used = 0;
    const own: ServiceUnit[] = [];
    try {
      for (const value of services.values()) {
        const service = mapOf(value);
        if (!service) continue;
        reachedFrom = `${file}:${value.line}`;
        own.push({ file, service: resolveExtends(file, service, 0), line: value.line });
      }
    } catch (error) {
      reachedFrom = undefined;
      if (!(error instanceof ResolveBound)) throw error;
      notParsed.push({ file, reason: error instanceof RunBound ? RUN_BUDGET_REASON : `refused: ${error.message}` });
      continue;
    }
    reachedFrom = undefined;
    // Judged now, so the copies `extends` made for this file are not held while later files are read.
    for (const unit of own) {
      if (unit.service.has("profiles")) limits.profiled += 1;
      if (unit.service.has("env_file")) limits.envFile += 1;
      findings.push(...checkService(unit, limits));
      servicesChecked += 1;
    }
  }
  for (const [directory, count] of byDirectory) if (count > 1) limits.overrideDirectories.add(directory);

  function charge(values: number): void {
    work.used += values;
    work.parsed += values;
    if (work.parsed > MAX_RUN_PARSED_VALUES) throw new RunBound("the run's Compose budget was reached");
    if (work.used > MAX_EXPANDED_VALUES) throw new ResolveBound(`its services copy (through \`extends\`) more than ${MAX_EXPANDED_VALUES} values from base services`);
  }

  function resolveExtends(file: string, service: Map<string, Value>, depth: number): Map<string, Value> {
    const ext = service.get("extends");
    if (ext === undefined) return service;
    const spec = mapOf(ext);
    const baseName = spec ? scalarText(spec.get("service")) : scalarText(ext);
    const fileText = spec?.has("file") ? scalarText(spec.get("file")) : undefined;
    const baseFile = spec?.has("file") ? (fileText === undefined ? undefined : inTree(file, fileText)) : file;
    const base = depth < MAX_EXTENDS_DEPTH && baseName !== undefined && baseFile !== undefined ? mapOf(mapOf(mapOf(parseFile(baseFile) ?? undefined)?.get("services"))?.get(baseName)) : undefined;
    if (!base) {
      const place = `${file}:${ext.line}`;
      if (baseFile === undefined) unread("extends", place, ext, fileText === undefined ? { cause: "unknown", reason: "the `file` value is not a plain text value, so which file it names is not known to this check" } : outsideOrInside(file, fileText));
      else if (baseName === undefined) unread("extends", place, ext, { cause: "inside", reason: "inside the audited project, but the `extends` names no service" });
      else if (depth >= MAX_EXTENDS_DEPTH) unread("extends", place, ext, { cause: "inside", reason: `inside the audited project, but the \`extends\` chain is deeper than the ${MAX_EXTENDS_DEPTH} levels this check follows` });
      else if (parsed.get(baseFile) === null) unread("extends", place, ext, { cause: "inside", reason: `${baseFile} could not be read or parsed (listed in COMPOSE-PARSE-00)` });
      else unread("extends", place, ext, { cause: "inside", reason: `${baseFile} is read, but it defines no service of the name this \`extends\` gives` });
      return service;
    }
    const resolvedBase = resolveExtends(baseFile!, base, depth + 1);
    // Every value the base hands on is copied into this service, whether or not the service names its key.
    charge([...resolvedBase.values()].reduce((sum, entry) => sum + (entry.kind === "seq" ? entry.items.length : entry.kind === "map" ? entry.entries.size : 1), 0));
    const merged = new Map(resolvedBase);
    for (const [key, value] of service) {
      if (key === "extends") continue;
      const inherited = merged.get(key);
      // Sequences such as cap_add, volumes and ports are combined by Compose; a mapping is merged key by key.
      if (inherited?.kind === "seq" && value.kind === "seq") merged.set(key, { ...value, items: [...inherited.items, ...value.items] });
      else if (inherited?.kind === "map" && value.kind === "map") merged.set(key, { ...value, entries: new Map([...inherited.entries, ...value.entries]) });
      else merged.set(key, value);
    }
    return merged;
  }

  const found = new Set([...examined, ...notParsed.map((row) => row.file)]);
  const parsedFiles = [...found].filter((file) => !notParsed.some((row) => row.file === file));
  // A file over the size bound, past a resolver or expansion bound, or past the run's parse budget was refused, not unparsable.
  const refusedCount = notParsed.filter(({ reason }) => /^(refused|not read):|-byte bound$/.test(reason)).length;
  if (notParsed.length > 0) {
    findings.push({
      id: "COMPOSE-PARSE-00",
      title: `${notParsed.length} Compose file${notParsed.length === 1 ? "" : "s"} found and NOT checked — ${refusedCount === 0 ? "the file could not be parsed" : refusedCount === notParsed.length ? "refused by a bound on the work this check does" : "not parsed, or refused by a bound on the work this check does"}`,
      severity: "Info",
      confidence: "N/A",
      category: "Infrastructure",
      taxonomy: TAXONOMY_NOT_PARSED,
      // A Compose file in the target that this run did not check: a population that was not assessed.
      coverageClass: "core-not-run",
      location: "(repo-wide)",
      status: "Open",
      evidence: `${notParsed.length} of ${found.size} Compose file${found.size === 1 ? "" : "s"} found could not be checked for container and orchestration misconfiguration: ${notParsed.map(({ file, reason }) => `${file} (${reason})`).join("; ")}.`,
      impact: "Nothing in these files was checked — not for privileged containers, mounted host paths or the engine socket, published data-store ports, inline credentials or unpinned images — so their absence from the findings is not a clean result.",
      fix: "Validate each file with `docker compose config`; a file that is valid Compose and still listed here is a gap in this check to report to the auditor.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    });
  }
  // GitLab #3175: one row per cause. Outside the project is a population the run was not given (optional scope); inside the
  // project, unreadable or of unknown cause, is a step that did not run (core).
  const unreadRow = (cause: "outside" | "core"): Finding | undefined => {
    const mine = limits.unread.filter((entry) => (cause === "outside" ? entry.cause === "outside" : entry.cause !== "outside"));
    if (mine.length === 0) return undefined;
    const n = mine.length;
    const kinds = [...new Set(mine.map((entry) => entry.kind))].map((kind) => `\`${kind}\``).join(" and ");
    const reached = (entry: UnreadTarget): string => (entry.via === undefined || entry.viaCount === undefined ? "" : `; reached from the service${entry.viaCount === 1 ? "" : "s"} at ${entry.via.join(", ")}${entry.viaCount > entry.via.length ? `, and ${entry.viaCount - entry.via.length} more` : ""}`);
    const list = mine.slice(0, 10).map((entry) => `${entry.place} (${entry.kind}: ${entry.reason}${reached(entry)})`).join("; ") + (n > 10 ? `; and ${n - 10} more` : "");
    const common = { severity: "Info" as const, category: "Infrastructure", location: "(repo-wide)", status: "Open" as const, value: 1, ease: 4, safety: 5, mechanical: true };
    if (cause === "outside") {
      return {
        ...common, confidence: "N/A", id: "COMPOSE-OUTSIDE-00", taxonomy: TAXONOMY_OUTSIDE, coverageClass: "optional-scope",
        title: `${n} Compose ${kinds} target${n === 1 ? "" : "s"} outside the audited project — not assessed in this run`,
        evidence: `${n} ${kinds} target${n === 1 ? " lies" : "s lie"} outside the audited project, so ${n === 1 ? "it was" : "they were"} not read: ${list}.`,
        impact: "The services these files define, and the values an `extends` copies from them, were not checked for privileged containers, mounted host paths or the engine socket, published data-store ports, inline credentials or unpinned images; the Compose files inside the project were checked.",
        fix: "Supply the files to the audit: place them inside the audited folder, or audit the folder that holds them, and run again; that adds the same checks over the services they define.",
      };
    }
    return {
      ...common, confidence: "N/A", id: "COMPOSE-UNREAD-00", taxonomy: TAXONOMY_UNREAD, coverageClass: "core-not-run",
      // Only a row whose every target is known to lie inside the project says so; a target of unknown location claims none.
      title: `${n} Compose ${kinds} target${n === 1 ? "" : "s"}${mine.every((entry) => entry.cause === "inside") ? " inside the audited project" : ""} NOT read — the ${n === 1 ? "file it names was" : "files they name were"} not checked`,
      evidence: `${n} ${kinds} target${n === 1 ? "" : "s"} could not be read: ${list}.${mine.some((entry) => entry.cause === "unknown") ? " A target whose reason says its path is written with a variable, is not plain text, or has a colon this check cannot place is one whose location or cause this check cannot tell, and is counted here rather than guessed to be optional." : ""}`,
      impact: "The services these targets define, and the values an `extends` copies from them, were not checked for privileged containers, mounted host paths or the engine socket, published data-store ports, inline credentials or unpinned images, so their absence from the findings is not a clean result.",
      fix: "Check that each path names a file that exists in the repository and can be read, or write the path without a variable; then run again.",
    };
  };
  findings.push(...[unreadRow("core"), unreadRow("outside")].filter((row): row is Finding => row !== undefined));
  const gaps = [
    limits.interpolated.count > 0 ? `${limits.interpolated.count} deciding value${limits.interpolated.count === 1 ? "" : "s"} written with a variable that has no default, whose value is only known when Compose runs (${limits.interpolated.first.join(", ")}${limits.interpolated.count > 5 ? `, and ${limits.interpolated.count - 5} more` : ""})` : "",
    limits.defaulted.count > 0 ? `${limits.defaulted.count} deciding value${limits.defaulted.count === 1 ? "" : "s"} written with a variable and a default, judged by the default the file writes; a deployment that sets the variable can differ (${limits.defaulted.first.join(", ")}${limits.defaulted.count > 5 ? `, and ${limits.defaulted.count - 5} more` : ""})` : "",
    limits.switches.count > 0 ? `${limits.switches.count} password-named variable${limits.switches.count === 1 ? "" : "s"} holding a yes/no value (such as a database image's allow-empty or random-password switch), which this check does not judge (${limits.switches.first.join(", ")}${limits.switches.count > 5 ? `, and ${limits.switches.count - 5} more` : ""})` : "",
    limits.userUndecided > 0 ? `${limits.userUndecided} service${limits.userUndecided === 1 ? "" : "s"} with no \`user:\` whose image or Dockerfile decides the user, which this check does not read, so whether ${limits.userUndecided === 1 ? "it runs" : "they run"} as root is not stated` : "",
    limits.profiled > 0 ? `${limits.profiled} service${limits.profiled === 1 ? "" : "s"} behind a \`profiles:\` entry, checked as if the profile were active` : "",
    limits.envFile > 0 ? `${limits.envFile} service${limits.envFile === 1 ? "" : "s"} with an \`env_file\`, whose values this check does not read (the secret scan reads files in the tree)` : "",
    limits.overrideDirectories.size > 0 ? `${limits.overrideDirectories.size} director${limits.overrideDirectories.size === 1 ? "y" : "ies"} holding more than one Compose file (${[...limits.overrideDirectories].sort().slice(0, 5).join(", ")}${limits.overrideDirectories.size > 5 ? `, and ${limits.overrideDirectories.size - 5} more` : ""}), each file checked as written: where files are combined at run time (an override file, or \`-f\`), a value one file sets and another replaces is reported where it is written` : "",
  ].filter((gap) => gap !== "");
  if (gaps.length > 0) {
    findings.push({
      id: "COMPOSE-SCOPE-00",
      title: "Compose check: what the file alone does not decide",
      severity: "Info",
      confidence: "N/A",
      category: "Infrastructure",
      taxonomy: TAXONOMY_NOT_EVALUATED,
      // What a fully executed static read of a Compose file does not establish: a method note, no status effect.
      coverageClass: "method-limit",
      location: "(repo-wide)",
      status: "Open",
      evidence: `${parsedFiles.length} Compose file${parsedFiles.length === 1 ? "" : "s"} and ${servicesChecked} service${servicesChecked === 1 ? "" : "s"} were checked. What the file alone does not decide: ${gaps.join("; ")}.`,
      impact: "A value judged by the default the file writes is reported or cleared on that default, which a deployment that sets the variable can change; a value with no default, and a password-named switch, is neither reported nor cleared; the rest of the file was checked.",
      fix: "Run `docker compose config` with the deployment's own environment and review the resolved file for the shapes this report lists, or commit the deciding values where they are not secret.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    });
  }
  return findings;
}
