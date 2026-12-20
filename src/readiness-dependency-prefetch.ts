// GitLab#3155 (operator ruling 2026-12-19): a readiness install runs OFFLINE from packages Harvey fetched before
// containment. Stages keep no network. Before the install stage starts, the controller reads the target's lockfile from
// the disposable copy (no client code has run there yet), turns it into the exact list of registry tarballs it pins,
// fetches each one from the public npm registry, checks its bytes against the lockfile's sha512 integrity, and only then
// stores it in the disposable root's npm cache, content-addressed by that integrity (npm's cacache content-v2 layout).
// The contained stage then runs `npm ci --offline` with that cache, so npm installs exactly what the lockfile pins and
// any entry the store lacks or holds with other bytes stops the install (ENOTCACHED) instead of reaching a network.
//
// Nothing the client controls chooses where Harvey connects: only the lockfile is read, never a project .npmrc, so no
// client registry, scoped registry, proxy or credential setting is used, and Harvey sends no credentials. Every fetched
// URL must be an https registry.npmjs.org tarball URL that names the entry's own package and version; a lockfile that
// pins anything else (a git, file or tarball-URL entry, another registry host, an entry with no sha512 integrity)
// refuses the whole prefetch, and the install stage reads not assessed with that cause. No child process is
// started: the fetch is this process's own `fetch`, which carries the URL and two fixed headers and no environment.
import { createHash, randomBytes } from "node:crypto";
import { createReadStream } from "node:fs";
import { type FileHandle, lstat, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import type { ReadinessPlanV1 } from "./audit-readiness.js";
import type { ReadinessDependencyPrefetchV1, ReadinessStagePlatform } from "./audit-readiness-receipts.js";

const REGISTRY_HOST = "registry.npmjs.org";
// Budgets for one prefetch, chosen for the run's time and disk, not measured capabilities of the registry.
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const MAX_PACKAGES = 20_000;
const MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 120_000;
const DEADLINE_MS = 1_800_000;
const IN_FLIGHT = 8;

interface PlannedTarball { name: string; version: string; url: string; sha512: string }

type FetchList =
  | { status: "ready"; tarballs: PlannedTarball[]; counts: Omit<ReadinessDependencyPrefetchV1["packages"], "verified"> }
  | { status: "refused"; reasonCode: string; reason: string; falsifier: string; entries: number };

class PrefetchFailure extends Error {
  constructor(readonly reasonCode: string, readonly detail: string) { super(reasonCode); }
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** npm-install-checks' rule for an `os`/`cpu` list: `any`, `!value` negations, otherwise one listed value. */
function platformAllows(value: string, list: unknown): boolean {
  const entries = typeof list === "string" ? [list] : Array.isArray(list) ? list.filter((entry): entry is string => typeof entry === "string") : [];
  if (entries.length === 0 || (entries.length === 1 && entries[0] === "any")) return true;
  let negated = 0;
  let match = false;
  for (const entry of entries) {
    if (entry.startsWith("!")) { negated++; if (entry.slice(1) === value) return false; } else if (entry === value) match = true;
  }
  return match || negated === entries.length;
}

/** A C0/C1 control character or a Unicode line separator, none of which may reach a reason or a report. */
function hasControl(value: string): boolean {
  for (const char of value) { const code = char.codePointAt(0)!; if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) return true; }
  return false;
}
/** A client-controlled string as it may appear in a reason: quoted, with no raw control character. */
function shown(value: string): string { return JSON.stringify(value.length > 200 ? `${value.slice(0, 200)}…` : value); }

function sha512Of(integrity: unknown): string | undefined {
  if (typeof integrity !== "string") return undefined;
  for (const token of integrity.trim().split(/\s+/)) {
    const match = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(token);
    if (match) return match[1];
  }
  return undefined;
}

/** The one URL shape Harvey fetches: https://registry.npmjs.org/<name>/-/<basename>-<version>.tgz, nothing else. */
function registryTarball(resolved: unknown, name: string, version: string): string | undefined {
  if (typeof resolved !== "string") return undefined;
  let url: URL;
  try { url = new URL(resolved); } catch { return undefined; }
  const basename = name.split("/").at(-1);
  if (url.protocol !== "https:" || url.hostname !== REGISTRY_HOST || url.port !== "" || url.username !== "" || url.password !== ""
    || url.search !== "" || url.hash !== "" || url.pathname !== `/${name}/-/${basename}-${version}.tgz`) return undefined;
  return url.href;
}

function describeSource(resolved: unknown): string {
  if (typeof resolved !== "string" || resolved === "") return "no resolved source";
  if (/^(?:git[+:]|github:|gitlab:|bitbucket:)/.test(resolved)) return "a git source";
  if (resolved.startsWith("file:")) return "a local file";
  try {
    const url = new URL(resolved);
    return url.protocol === "https:" && url.hostname === REGISTRY_HOST ? `a ${REGISTRY_HOST} URL other than the entry's own plain tarball URL` : `${url.protocol}//${url.hostname}`;
  } catch { return "a source Harvey does not recognise"; }
}

/** package-lock.json / npm-shrinkwrap.json v2 and v3 to the unique tarballs to fetch, or the first entry that refuses it. */
function npmFetchList(lockfile: string, text: string, platform: ReadinessStagePlatform): FetchList {
  const refuse = (reasonCode: string, reason: string, falsifier: string, entries = 0): FetchList => ({ status: "refused", reasonCode, reason, falsifier, entries });
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return refuse("prefetch-lockfile-unreadable", `${lockfile} is not valid JSON, so no fetch list was made.`, `Commit a valid ${lockfile} and rediscover the plan.`); }
  if (!record(raw) || !record(raw.packages) || typeof raw.lockfileVersion !== "number" || raw.lockfileVersion < 2) {
    return refuse("prefetch-lockfile-version-unsupported", `${lockfile} has no lockfileVersion 2 or 3 "packages" map; an older lockfile does not record each installed package's tarball and integrity, so Harvey would have to ask the registry what to install.`, `Regenerate ${lockfile} with npm 7 or later (lockfileVersion 2 or 3) and rediscover the plan.`);
  }
  const counts = { entries: 0, planned: 0, duplicates: 0, otherPlatform: 0, local: 0 };
  const tarballs = new Map<string, PlannedTarball>();
  for (const [path, meta] of Object.entries(raw.packages)) {
    if (!path.includes("node_modules/")) continue;
    counts.entries++;
    if (hasControl(path)) return refuse("prefetch-lockfile-unreadable", `${lockfile} has an entry whose key contains a control character; the key is not shown, no fetch list was made and the install was not run.`, `Regenerate ${lockfile} so no entry key contains a control character, and rediscover the plan.`, counts.entries);
    if (!record(meta)) return refuse("prefetch-lockfile-unreadable", `${lockfile} entry ${shown(path)} is not an object.`, `Commit a valid ${lockfile} and rediscover the plan.`, counts.entries);
    if (meta.link === true || meta.inBundle === true) { counts.local++; continue; }
    if (meta.optional === true && (!platformAllows(platform.os, meta.os) || (platform.cpu !== null && !platformAllows(platform.cpu, meta.cpu)))) { counts.otherPlatform++; continue; }
    const name = typeof meta.name === "string" && meta.name ? meta.name : path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    const version = typeof meta.version === "string" ? meta.version : "";
    const url = registryTarball(meta.resolved, name, version);
    if (!url) {
      return refuse("prefetch-entry-not-registry", `${lockfile} entry ${shown(path)} resolves from ${describeSource(meta.resolved)}, not a ${REGISTRY_HOST} tarball. Harvey fetches only https ${REGISTRY_HOST} tarballs named by the lockfile, so a git, file or tarball-URL entry, or a package from another registry (which may need the client's credentials), is not fetched and the install is not run.`,
        `Pin every installed package to a ${REGISTRY_HOST} tarball with its sha512 integrity in ${lockfile}, or extend the readiness prefetch to that source, and rerun.`, counts.entries);
    }
    const sha512 = sha512Of(meta.integrity);
    if (!sha512) {
      return refuse("prefetch-entry-integrity-missing", `${lockfile} entry ${shown(path)} records no sha512 integrity, so a fetched tarball could not be checked against the lockfile before it entered the store.`,
        `Regenerate ${lockfile} so every registry entry carries its sha512 integrity, and rerun.`, counts.entries);
    }
    if (tarballs.has(sha512)) { counts.duplicates++; continue; }
    if (tarballs.size >= MAX_PACKAGES) {
      return refuse("prefetch-package-budget", `${lockfile} pins more than ${MAX_PACKAGES} distinct tarballs, the readiness prefetch's budget for one run.`, "Raise the readiness prefetch package budget after measuring a run of this size, and rerun.", counts.entries);
    }
    tarballs.set(sha512, { name, version, url, sha512 });
  }
  counts.planned = tarballs.size;
  return { status: "ready", tarballs: [...tarballs.values()], counts };
}

/** cacache's content-v2 path for a sha512 digest, which npm reads by the lockfile's integrity. */
function contentPath(storeDir: string, sha512: string): string {
  const hex = Buffer.from(sha512, "base64").toString("hex");
  return join(storeDir, "_cacache", "content-v2", "sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
}

/** Writes `chunk` in full: one `FileHandle.write` call may write less than asked, and a failed write must not pass silently. */
async function writeFully(file: FileHandle, chunk: Uint8Array): Promise<void> {
  for (let offset = 0; offset < chunk.byteLength;) {
    const { bytesWritten } = await file.write(chunk, offset, chunk.byteLength - offset);
    if (bytesWritten <= 0) throw new Error("no progress");
    offset += bytesWritten;
  }
}

async function sha512OfFile(path: string): Promise<{ digest: string; size: number }> {
  const hash = createHash("sha512");
  let size = 0;
  for await (const chunk of createReadStream(path)) { hash.update(chunk as Buffer); size += (chunk as Buffer).byteLength; }
  return { digest: hash.digest("base64"), size };
}

async function fetchVerified(tarball: PlannedTarball, storeDir: string, fetchImpl: typeof fetch, signal: AbortSignal, spend: (bytes: number) => void): Promise<number> {
  const label = `${tarball.name}@${tarball.version}`;
  const storeFailure = (step: string): PrefetchFailure => new PrefetchFailure("prefetch-store-write-failed", `Harvey could not ${step} ${label} in its own disposable store (a full disk, a quota or a file-size limit, not the registry or the lockfile)`);
  let response: Response;
  try {
    response = await fetchImpl(tarball.url, { redirect: "error", headers: { accept: "application/octet-stream", "user-agent": "harvey-readiness-prefetch" }, signal: AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]) });
  } catch {
    throw new PrefetchFailure("prefetch-fetch-failed", `the request for ${label} failed before a response (network, timeout or redirect)`);
  }
  if (!response.ok || !response.body) throw new PrefetchFailure("prefetch-fetch-failed", `${REGISTRY_HOST} answered HTTP ${response.status} for ${label}`);
  const staging = join(storeDir, "_cacache", "tmp", `harvey-prefetch-${randomBytes(12).toString("hex")}`);
  const hash = createHash("sha512");
  let bytes = 0;
  let file: FileHandle;
  try { file = await open(staging, "wx", 0o600); } catch { throw storeFailure("create a staging file for"); }
  let bodyFailure: unknown;
  try {
    try {
      for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
        bytes += chunk.byteLength;
        spend(chunk.byteLength);
        hash.update(chunk);
        try { await writeFully(file, chunk); } catch { throw storeFailure("write"); }
      }
    } catch (error) {
      if (error instanceof PrefetchFailure) throw error;
      throw new PrefetchFailure("prefetch-fetch-failed", `the body of ${label} was interrupted`);
    }
  } catch (error) { bodyFailure = error; }
  const closed = await file.close().then(() => true, () => false);
  if (bodyFailure) { await rm(staging, { force: true }).catch(() => undefined); throw bodyFailure; }
  if (!closed) throw storeFailure("close the staged file of");
  if (hash.digest("base64") !== tarball.sha512) {
    await rm(staging, { force: true });
    throw new PrefetchFailure("prefetch-integrity-mismatch", `the bytes ${REGISTRY_HOST} served for ${label} do not match the sha512 integrity ${tarball.sha512.slice(0, 16)}… the lockfile records; the tarball was discarded before it entered the store`);
  }
  // The digest above covers what arrived; only bytes read back from disk that match it may enter the store.
  const staged = await sha512OfFile(staging).catch(() => undefined);
  if (!staged || staged.size !== bytes || staged.digest !== tarball.sha512) {
    await rm(staging, { force: true }).catch(() => undefined);
    throw storeFailure("keep an intact copy of");
  }
  const destination = contentPath(storeDir, tarball.sha512);
  try {
    await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
    await rename(staging, destination);
  } catch { throw storeFailure("move into place"); }
  return bytes;
}

/**
 * The install stage's dependency prefetch: never throws, and returns a record whose status says whether the install
 * may run. `sourceRoot` is the disposable copy (the lockfile is read there), `storeDir` the npm cache directory the
 * install stage's environment names; only verified tarballs are written to it.
 */
export async function prefetchReadinessDependencies(input: {
  plan: ReadinessPlanV1;
  stageId: string;
  sourceRoot: string;
  storeDir: string;
  platform: ReadinessStagePlatform;
  fetchImpl?: typeof fetch;
}): Promise<ReadinessDependencyPrefetchV1> {
  const started = performance.now();
  const startedAt = new Date().toISOString();
  const platform = input.platform;
  const manager = input.plan.packageManager.status === "selected" ? input.plan.packageManager.manager : "unselected";
  const lockfile = input.plan.packageManager.status === "selected" ? input.plan.packageManager.lockfile ?? null : null;
  const counts = { entries: 0, planned: 0, duplicates: 0, otherPlatform: 0, local: 0, verified: 0 };
  let bytes = 0;
  let registryHost: string | null = null;
  const close = (status: ReadinessDependencyPrefetchV1["status"], reasonCode: string, reason: string, falsifier: string): ReadinessDependencyPrefetchV1 => ({
    stageId: input.stageId, manager, status, reasonCode, reason, falsifier, lockfile, registryHost, platform: { ...platform }, packages: { ...counts }, bytes,
    startedAt, endedAt: new Date().toISOString(), durationMs: Math.max(0, Math.round(performance.now() - started)),
  });
  if (manager !== "npm") {
    return close("not-assessed", "prefetch-manager-unsupported", `The readiness install runs with no network from packages Harvey fetches first, and that prefetch is built for npm lockfiles only; this target's package manager is ${manager}, so nothing was fetched and the install was not run.`,
      "Extend the readiness dependency prefetch to this package manager's lockfile, then rerun the install stage.");
  }
  if (!lockfile) {
    return close("not-assessed", "prefetch-lockfile-missing", "The target has no npm lockfile, so there is no exact package list to fetch before containment and the install was not run.",
      "Commit package-lock.json (lockfileVersion 2 or 3) and rediscover the plan.");
  }
  let text: string;
  try {
    const path = join(input.sourceRoot, ...lockfile.split(posix.sep));
    const info = await lstat(path);
    if (!info.isFile() || info.size > MAX_LOCKFILE_BYTES) throw new Error("not a bounded regular file");
    text = await readFile(path, "utf8");
  } catch {
    return close("not-assessed", "prefetch-lockfile-unreadable", `${lockfile} in the disposable copy is not a regular file of at most ${MAX_LOCKFILE_BYTES} bytes that Harvey could read, so nothing was fetched and the install was not run.`,
      `Commit a readable ${lockfile} and rediscover the plan.`);
  }
  const list = npmFetchList(lockfile, text, platform);
  if (list.status === "refused") {
    counts.entries = list.entries;
    return close("not-assessed", list.reasonCode, list.reason, list.falsifier);
  }
  Object.assign(counts, list.counts);
  if (list.tarballs.length > 0) registryHost = REGISTRY_HOST;
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), DEADLINE_MS);
  let failure: PrefetchFailure | undefined;
  try {
    await mkdir(join(input.storeDir, "_cacache", "tmp"), { recursive: true, mode: 0o700 });
    const queue = [...list.tarballs];
    const spend = (chunk: number): void => {
      bytes += chunk;
      if (bytes > MAX_TOTAL_BYTES) throw new PrefetchFailure("prefetch-byte-budget", `the tarballs ${lockfile} pins exceed ${MAX_TOTAL_BYTES} bytes, the readiness prefetch's budget for one run`);
    };
    const worker = async (): Promise<void> => {
      for (let next = queue.shift(); next && !failure; next = queue.shift()) {
        try {
          await fetchVerified(next, input.storeDir, input.fetchImpl ?? fetch, controller.signal, spend);
          counts.verified++;
        } catch (error) {
          failure ??= error instanceof PrefetchFailure ? error : new PrefetchFailure("prefetch-store-write-failed", `writing ${next.name}@${next.version} into the store failed`);
          controller.abort();
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(IN_FLIGHT, queue.length) }, worker));
  } catch {
    failure ??= new PrefetchFailure("prefetch-store-write-failed", "the store directory could not be prepared");
  } finally {
    clearTimeout(deadline);
    // Staged bytes never became store content; only renamed, verified tarballs remain.
    await rm(join(input.storeDir, "_cacache", "tmp"), { recursive: true, force: true }).catch(() => undefined);
  }
  if (failure) {
    const deadlinePassed = failure.reasonCode === "prefetch-fetch-failed" && performance.now() - started >= DEADLINE_MS;
    return close("failed", deadlinePassed ? "prefetch-deadline" : failure.reasonCode,
      `Harvey's dependency fetch before containment stopped: ${deadlinePassed ? `the ${DEADLINE_MS / 1000} s prefetch deadline passed` : failure.detail}. ${counts.verified} of ${counts.planned} tarballs were verified; the install was not run, because an offline install from an incomplete store would fail on the missing packages.`,
      failure.reasonCode === "prefetch-store-write-failed"
        ? "Free space under the disposable temp parent (and lift any quota or file-size limit on the controller process), then rerun; the registry and the lockfile were not shown to be at fault."
        : `Rerun with ${REGISTRY_HOST} reachable from the controller (not from the stage); a tarball whose bytes differ from the lockfile's integrity stays refused until the lockfile or the registry content is corrected.`);
  }
  const platformText = `${platform.os}${platform.cpu ? `/${platform.cpu}` : ""}`;
  return close("passed", "prefetch-verified",
    `Harvey fetched the ${counts.planned} package tarballs ${lockfile} pins for ${platformText} from ${REGISTRY_HOST} before containment, outside any stage, and checked each against the lockfile's sha512 integrity before storing it (${bytes} bytes; ${counts.otherPlatform} optional packages for other platforms left out), for the install stage to read offline. Only the lockfile was read for the fetch: no project .npmrc registry or credential setting was used.`,
    "An install that needed a package the store lacks, or whose stored bytes differ from the lockfile, stops with ENOTCACHED rather than reaching the network; such a stop in the install receipt shows the store was incomplete.");
}
