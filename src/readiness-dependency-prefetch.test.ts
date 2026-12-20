// GitLab#3155: the readiness install's dependency prefetch, with a stand-in fetch, so no row reaches a network. Each row
// reads the lockfile from a temporary copy and the store the install stage's npm would read (content-v2 by sha512).
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
import { prefetchReadinessDependencies } from "./readiness-dependency-prefetch.js";
import type { ReadinessStagePlatform } from "./audit-readiness-receipts.js";

// 187-R1-1: a stand-in for the store's file handle, so a short, silently truncating or failing write is reachable without a full disk.
const storeFaults = vi.hoisted(() => ({ mode: "none" as "none" | "short" | "truncate" | "throw" }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...real,
    open: (async (...args: Parameters<typeof real.open>) => {
      const handle = await real.open(...args);
      if (storeFaults.mode === "none" || !String(args[0]).includes("harvey-prefetch-")) return handle;
      const write = handle.write.bind(handle) as (buffer: Uint8Array, offset: number, length: number) => Promise<{ bytesWritten: number }>;
      handle.write = (async (buffer: Uint8Array, offset: number, length: number) => {
        if (storeFaults.mode === "throw") throw Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
        // "short": an honest partial write, which a correct caller continues. "truncate": claims all, stores half.
        if (storeFaults.mode === "short") return write(buffer, offset, Math.max(1, Math.floor(length / 2)));
        await write(buffer, offset, Math.floor(length / 2));
        return { bytesWritten: length };
      }) as unknown as typeof handle.write;
      return handle;
    }) as typeof real.open,
  };
});

const roots: string[] = [];
afterEach(async () => { storeFaults.mode = "none"; for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

const ARM64: ReadinessStagePlatform = { os: "linux", cpu: "arm64" };
const tarballBytes = (name: string): Buffer => Buffer.from(`tarball bytes of ${name}`);
const sri = (bytes: Buffer): string => `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
const registryUrl = (name: string, version: string): string => `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
/** One lockfile entry served by the registry stand-in, unless `meta` overrides a field. */
const entry = (name: string, version = "1.0.0", meta: Record<string, unknown> = {}): Record<string, unknown> => ({ version, resolved: registryUrl(name, version), integrity: sri(tarballBytes(`${name}@${version}`)), ...meta });

/** The stand-in registry: serves each tarball's bytes by URL (or `override`), and records every request. */
function registry(override: Record<string, Buffer | number> = {}) {
  const requests: { url: string; init: RequestInit | undefined }[] = [];
  const served = new Map<string, Buffer>();
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    requests.push({ url, init });
    const answer = override[url] ?? served.get(url);
    if (typeof answer === "number") return new Response("no", { status: answer });
    if (!answer) return new Response("missing", { status: 404 });
    return new Response(answer, { status: 200 });
  }) as typeof fetch;
  return { requests, fetchImpl, serve: (name: string, version = "1.0.0") => served.set(registryUrl(name, version), tarballBytes(`${name}@${version}`)) };
}

async function target(lockfile: unknown, options: { manager?: "npm" | "pnpm"; lockText?: string } = {}) {
  const root = await mkdtemp(join(tmpdir(), "harvey-prefetch-test-"));
  roots.push(root);
  const source = join(root, "copy");
  const store = join(root, "cache", "npm");
  await mkdir(source, { recursive: true });
  await writeFile(join(source, "package.json"), JSON.stringify({ name: "prefetch-fixture", version: "1.0.0", scripts: { build: "node build.js" } }));
  if (options.manager === "pnpm") await writeFile(join(source, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
  else await writeFile(join(source, "package-lock.json"), options.lockText ?? JSON.stringify(lockfile));
  const plan = discoverReadinessPlan(source);
  const stageId = plan.stages.find((stage) => stage.kind === "install")!.id;
  return { source, store, plan, stageId };
}

const lock = (packages: Record<string, unknown>, lockfileVersion = 3) => ({ name: "prefetch-fixture", version: "1.0.0", lockfileVersion, packages: { "": { name: "prefetch-fixture", version: "1.0.0" }, ...packages } });

/** Every tarball in the store, as the integrity its content-v2 path spells (`sha512/<aa>/<bb>/<rest>` of the digest's hex). */
async function storedDigests(store: string): Promise<string[]> {
  const root = join(store, "_cacache", "content-v2", "sha512");
  if (!existsSync(root)) return [];
  return readRecursiveSafe(root).filter((path) => path.split("/").length === 3).map((path) => `sha512-${Buffer.from(path.split("/").join(""), "hex").toString("base64")}`).sort();
}

describe("readiness dependency prefetch (GitLab#3155)", () => {
  it("fetches exactly the registry tarballs the lockfile pins for the stage's platform, verifies each, and stores it by its integrity", async () => {
    const t = await target(lock({
      "node_modules/zod": entry("zod", "3.25.76"),
      "node_modules/@scope/pkg": entry("@scope/pkg", "2.0.0"),
      // The same tarball at a nested path is fetched once.
      "node_modules/a/node_modules/zod": entry("zod", "3.25.76"),
      "node_modules/@esbuild/linux-arm64": entry("@esbuild/linux-arm64", "0.21.5", { optional: true, os: ["linux"], cpu: ["arm64"] }),
      "node_modules/@esbuild/linux-x64": entry("@esbuild/linux-x64", "0.21.5", { optional: true, os: ["linux"], cpu: ["x64"] }),
      "node_modules/fsevents": entry("fsevents", "2.3.3", { optional: true, os: ["darwin"] }),
      "node_modules/not-windows": entry("not-windows", "1.0.0", { optional: true, os: ["!win32"] }),
      "node_modules/linked": { resolved: "packages/linked", link: true },
      "node_modules/a": entry("a", "1.0.0", { dependencies: { inner: "1" } }),
      "node_modules/a/node_modules/inner": { version: "1.0.0", inBundle: true },
      "packages/linked": { name: "linked", version: "0.0.0" },
    }));
    const r = registry();
    for (const [name, version] of [["zod", "3.25.76"], ["@scope/pkg", "2.0.0"], ["@esbuild/linux-arm64", "0.21.5"], ["not-windows", "1.0.0"], ["a", "1.0.0"]] as const) r.serve(name, version);
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({
      status: "passed", reasonCode: "prefetch-verified", manager: "npm", lockfile: "package-lock.json", registryHost: "registry.npmjs.org", platform: ARM64,
      packages: { entries: 10, planned: 5, duplicates: 1, otherPlatform: 2, local: 2, verified: 5 },
    });
    expect(r.requests.map((request) => request.url).sort()).toEqual([
      registryUrl("@esbuild/linux-arm64", "0.21.5"), registryUrl("@scope/pkg", "2.0.0"), registryUrl("a", "1.0.0"), registryUrl("not-windows", "1.0.0"), registryUrl("zod", "3.25.76"),
    ].sort());
    // A redirect to another host is never followed, and no credential header is sent.
    for (const request of r.requests) {
      expect(request.init?.redirect).toBe("error");
      expect(Object.keys(request.init?.headers ?? {}).sort()).toEqual(["accept", "user-agent"]);
    }
    expect(await storedDigests(t.store)).toEqual(["zod@3.25.76", "@scope/pkg@2.0.0", "@esbuild/linux-arm64@0.21.5", "not-windows@1.0.0", "a@1.0.0"].map((id) => sri(tarballBytes(id))).sort());
    const zod = Buffer.from(sri(tarballBytes("zod@3.25.76")).slice(7), "base64").toString("hex");
    expect(await readFile(join(t.store, "_cacache", "content-v2", "sha512", zod.slice(0, 2), zod.slice(2, 4), zod.slice(4)))).toEqual(tarballBytes("zod@3.25.76"));
    expect(record.bytes).toBe(["zod@3.25.76", "@scope/pkg@2.0.0", "@esbuild/linux-arm64@0.21.5", "not-windows@1.0.0", "a@1.0.0"].reduce((sum, id) => sum + tarballBytes(id).length, 0));
    expect(record.reason).toContain("from registry.npmjs.org before containment, outside any stage");
    // 187-S1-1: the record is written before the install's container exists, so it says nothing of the install having run.
    expect(record.reason).toContain("for the install stage to read offline");
    expect(record.reason).not.toMatch(/install stage then ran|ran npm ci/);
    expect(record.reason).toContain("no project .npmrc registry or credential setting was used");
    // Staging never remains in the store.
    expect(readNamesSafe(join(t.store, "_cacache"))).toEqual(["content-v2"]);
  });

  it("applies no cpu filter when the image architecture has no Node name, and fetches nothing for a lockfile with no packages", async () => {
    const t = await target(lock({
      "node_modules/@esbuild/linux-arm64": entry("@esbuild/linux-arm64", "0.21.5", { optional: true, os: ["linux"], cpu: ["arm64"] }),
      "node_modules/@esbuild/linux-x64": entry("@esbuild/linux-x64", "0.21.5", { optional: true, os: ["linux"], cpu: ["x64"] }),
    }));
    const r = registry();
    r.serve("@esbuild/linux-arm64", "0.21.5"); r.serve("@esbuild/linux-x64", "0.21.5");
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: { os: "linux", cpu: null }, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "passed", packages: { entries: 2, planned: 2, otherPlatform: 0, verified: 2 } });
    const empty = await target(lock({}));
    const none = registry();
    expect(await prefetchReadinessDependencies({ plan: empty.plan, stageId: empty.stageId, sourceRoot: empty.source, storeDir: empty.store, platform: ARM64, fetchImpl: none.fetchImpl }))
      .toMatchObject({ status: "passed", registryHost: null, packages: { entries: 0, planned: 0, verified: 0 }, bytes: 0 });
    expect(none.requests).toEqual([]);
  });

  // Every row refuses before any request: a refused lockfile is never partly fetched, and nothing enters the store.
  it.each([
    ["a git dependency", { "node_modules/ok": entry("ok"), "node_modules/g": entry("g", "1.0.0", { resolved: "git+ssh://git@github.com/acme/g.git#0123456789abcdef0123456789abcdef01234567" }) }, "prefetch-entry-not-registry", "a git source"],
    ["a local file dependency", { "node_modules/f": entry("f", "1.0.0", { resolved: "file:../f-1.0.0.tgz" }) }, "prefetch-entry-not-registry", "a local file"],
    ["a tarball URL on another host", { "node_modules/t": entry("t", "1.0.0", { resolved: "https://example.com/t-1.0.0.tgz" }) }, "prefetch-entry-not-registry", "https://example.com"],
    ["a private registry host", { "node_modules/p": entry("p", "1.0.0", { resolved: "https://npm.internal.example/p/-/p-1.0.0.tgz" }) }, "prefetch-entry-not-registry", "https://npm.internal.example"],
    ["plain http to the registry", { "node_modules/h": entry("h", "1.0.0", { resolved: "http://registry.npmjs.org/h/-/h-1.0.0.tgz" }) }, "prefetch-entry-not-registry", "http://registry.npmjs.org"],
    ["credentials in the URL", { "node_modules/c": entry("c", "1.0.0", { resolved: "https://user:token@registry.npmjs.org/c/-/c-1.0.0.tgz" }) }, "prefetch-entry-not-registry", "URL other than the entry's own plain tarball URL"],
    ["a registry URL naming another package", { "node_modules/n": entry("n", "1.0.0", { resolved: registryUrl("other", "1.0.0") }) }, "prefetch-entry-not-registry", "URL other than the entry's own plain tarball URL"],
    ["a registry URL with a query", { "node_modules/q": entry("q", "1.0.0", { resolved: `${registryUrl("q", "1.0.0")}?x=1` }) }, "prefetch-entry-not-registry", "URL other than the entry's own plain tarball URL"],
    ["no resolved source", { "node_modules/r": { version: "1.0.0", integrity: sri(Buffer.from("r")) } }, "prefetch-entry-not-registry", "no resolved source"],
    ["no integrity", { "node_modules/i": entry("i", "1.0.0", { integrity: undefined }) }, "prefetch-entry-integrity-missing", "no sha512 integrity"],
    ["a sha1-only integrity", { "node_modules/s": entry("s", "1.0.0", { integrity: "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=" }) }, "prefetch-entry-integrity-missing", "no sha512 integrity"],
  ])("refuses a lockfile with %s and fetches nothing", async (_label, packages, reasonCode, named) => {
    const t = await target(lock(packages as Record<string, unknown>));
    const r = registry();
    for (const name of ["ok", "g", "f", "t", "p", "h", "c", "n", "q", "r", "i", "s", "other"]) r.serve(name);
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "not-assessed", reasonCode, registryHost: null, packages: { verified: 0 } });
    expect(record.reason).toContain(named);
    expect(r.requests).toEqual([]);
    expect(await storedDigests(t.store)).toEqual([]);
  });

  it.each([
    ["a lockfileVersion 1 lockfile", { lockfileVersion: 1, dependencies: { a: { version: "1.0.0" } } }, undefined, "npm", "prefetch-lockfile-version-unsupported"],
    ["a lockfile that is not JSON", undefined, "{ not json", "npm", "prefetch-lockfile-unreadable"],
    ["a pnpm target", undefined, undefined, "pnpm", "prefetch-manager-unsupported"],
  ] as const)("does not prefetch for %s", async (_label, lockfile, lockText, manager, reasonCode) => {
    const t = await target(lockfile, { manager, ...(lockText ? { lockText } : {}) });
    const r = registry();
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "not-assessed", reasonCode, manager });
    expect(r.requests).toEqual([]);
  });

  it("discards a tarball whose bytes differ from the lockfile's integrity, and fails the prefetch so the install does not run", async () => {
    const t = await target(lock({ "node_modules/good": entry("good"), "node_modules/evil": entry("evil") }));
    const r = registry({ [registryUrl("evil", "1.0.0")]: Buffer.from("substituted bytes") });
    r.serve("good");
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "failed", reasonCode: "prefetch-integrity-mismatch", packages: { planned: 2 } });
    expect(record.reason).toContain("evil@1.0.0 do not match the sha512 integrity");
    expect(record.reason).toContain("the install was not run");
    const stored = await storedDigests(t.store);
    expect(stored).not.toContain(sri(Buffer.from("substituted bytes")));
    expect(stored).not.toContain(entry("evil").integrity);
    expect(readNamesSafe(join(t.store, "_cacache"))).not.toContain("tmp");
  });

  it("fails the prefetch on a registry error without storing the missing tarball", async () => {
    const t = await target(lock({ "node_modules/gone": entry("gone") }));
    const r = registry({ [registryUrl("gone", "1.0.0")]: 503 });
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "failed", reasonCode: "prefetch-fetch-failed", registryHost: "registry.npmjs.org", packages: { planned: 1, verified: 0 } });
    expect(record.reason).toContain("HTTP 503 for gone@1.0.0");
    expect(await storedDigests(t.store)).toEqual([]);
  });
  it("continues a short write until the whole tarball is on disk, and stores it", async () => {
    storeFaults.mode = "short";
    const t = await target(lock({ "node_modules/zod": entry("zod", "3.25.76") }));
    const r = registry(); r.serve("zod", "3.25.76");
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "passed", reasonCode: "prefetch-verified" });
    expect(await storedDigests(t.store)).toEqual([sri(tarballBytes("zod@3.25.76"))]);
  });

  // 187-R1-1: the digest covers what arrived, so a store that keeps less must end in its own reason code, never in the store.
  it.each([
    ["a write that throws (a full disk)", "throw"],
    ["a write that reports success and keeps half the bytes", "truncate"],
  ] as const)("ends in prefetch-store-write-failed, naming Harvey's storage, for %s, and leaves nothing in the store", async (_label, mode) => {
    storeFaults.mode = mode;
    const t = await target(lock({ "node_modules/zod": entry("zod", "3.25.76") }));
    const r = registry(); r.serve("zod", "3.25.76");
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "failed", reasonCode: "prefetch-store-write-failed", packages: { planned: 1, verified: 0 } });
    expect(record.reason).toContain("its own disposable store");
    expect(record.reason).not.toContain("interrupted");
    expect(record.falsifier).toContain("Free space under the disposable temp parent");
    expect(record.falsifier).not.toContain("reachable");
    expect(await storedDigests(t.store)).toEqual([]);
    expect(readNamesSafe(join(t.store, "_cacache"))).not.toContain("tmp");
  });

  // 187-D1-2: a client-controlled key is never echoed raw; a control character in it is a disclosed refusal, not a throw later.
  it("refuses a lockfile entry key with a control character without echoing it", async () => {
    const t = await target(lock({ "node_modules/a\u0000b": entry("a", "1.0.0", { resolved: "git+ssh://git@github.com/acme/a.git" }), "node_modules/ok": entry("ok") }));
    const r = registry(); r.serve("ok");
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: r.fetchImpl });
    expect(record).toMatchObject({ status: "not-assessed", reasonCode: "prefetch-lockfile-unreadable", registryHost: null });
    expect(record.reason).toContain("control character");
    expect([...JSON.stringify(record)].every((char) => char.charCodeAt(0) >= 0x20) && !JSON.stringify(record).includes("\\u0000")).toBe(true);
    expect(r.requests).toEqual([]);
  });

  it("quotes an entry key it does name, so a quote in it cannot end the quoted key early", async () => {
    const t = await target(lock({ 'node_modules/x"y': entry("x", "1.0.0", { resolved: "file:../x.tgz" }) }));
    const record = await prefetchReadinessDependencies({ plan: t.plan, stageId: t.stageId, sourceRoot: t.source, storeDir: t.store, platform: ARM64, fetchImpl: registry().fetchImpl });
    expect(record.reasonCode).toBe("prefetch-entry-not-registry");
    expect(record.reason).toContain('entry "node_modules/x\\"y"');
  });
});
