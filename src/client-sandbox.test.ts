// GitLab #2383 (operator decision 2026-12-01: sandbox like knip): the profile every client-code child runs under, and
// the wrapper that builds a run from it. The enforcement cases start real children under the real profile with made-up
// values, where Seatbelt exists; each has an arm with no sandbox where the same child reaches what the profile denied.
// The knip child's own cases are in src/scan/knip-sandbox.test.ts and src/cli/quality-scan.test.ts; the fix tier's
// verification seam is in src/fix/verify.test.ts.
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { connect, createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clientChildEnv } from "./client-child-env.js";
import { finishes, plantLinkPair, withOverlongPath } from "./__tests__/client-links.js";
import { type ClientSandbox, ClientSandboxRefusal, clientSandbox, detectClientSandbox, type LocalPorts, noteUnsandboxed, packageReadAccess, sandboxedClientRun, seatbeltProfile } from "./client-sandbox.js";
import { mintNextAuthSession } from "./pentest/next-auth-session.js";
import { heldCredentials } from "./secret-redact.js";

const ROOT = join(import.meta.dirname, "..");
const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");
const NONE: ClientSandbox = { kind: "none", reason: "made up for this test" };

const dirs: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fresh(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}
function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

// GitLab #4271: PATH folders that lead into the running Node's folder through two or more links. `parentStep`: the link's
// target holds a `..` after another link, which the system follows from where that link leads (`er/sec`), not from the
// link's own folder (`sec`). `parentStepInEntry`: the same `..` in the PATH entry itself.
function plantToolchainLinks(base: string): { checkout: string; prefix: string; links: Record<string, string>; entries: Record<"parentStep" | "parentStepInEntry" | "clientPair" | "operatorPair", string> } {
  const prefix = dirname(dirname(realpathSync(process.execPath)));
  const checkout = join(base, "client");
  const operator = join(base, "operator");
  const deep = join(checkout, "deep");
  mkdirSync(join(deep, "er", "x"), { recursive: true });
  mkdirSync(join(operator, "made-up-customer"), { recursive: true });
  const link = (target: string, path: string): string => { symlinkSync(target, path, "dir"); return path; };
  const version = link(prefix, join(operator, "v24"));
  const other = link(join(operator, "made-up-customer"), join(operator, "other"));
  const links = {
    env: link("hop/../sec", join(deep, "env")),
    hop: link("er/x", join(deep, "hop")),
    nested: link(prefix, join(deep, "er", "sec")),
    sec: link(other, join(deep, "sec")),
    other,
    pair: link(version, join(checkout, "pair")),
    version,
    current: link(version, join(operator, "current")),
  };
  return {
    checkout, prefix, links,
    entries: { parentStep: join(links.env, "bin"), parentStepInEntry: `${links.hop}/../sec/bin`, clientPair: join(links.pair, "bin"), operatorPair: join(links.current, "bin") },
  };
}

// GitLab #2606: a row may build more than one fixture, so each loopback server is kept in a list and every one is closed
// when the row ends. Resolves to "ok" while something still listens on the port, and to the error code once it does not.
function closeAll(servers: Server[]): Promise<void> {
  return Promise.all(servers.splice(0).map((net) => new Promise<void>((done) => net.close(() => done())))).then(() => undefined);
}
function loopbackAnswer(port: number): Promise<string> {
  return new Promise((done) => {
    const socket = connect(port, "127.0.0.1");
    socket.on("connect", () => { socket.destroy(); done("ok"); });
    socket.on("error", (e: NodeJS.ErrnoException) => done(e.code ?? "error"));
  });
}

// GitLab #2523: a stand-in for the target's installed Prisma CLI (a Node program in its node_modules/.bin), and the real
// pii-classify run over its schema the way run-audit's M10 step starts it, from Harvey's own folder.
function writePrisma(checkout: string, body: string): void {
  const bin = join(checkout, "node_modules", ".bin", "prisma");
  write(bin, `#!${process.execPath}\nconst fs = require("node:fs");\n${body}`);
  chmodSync(bin, 0o755);
}
async function classify(schema: string, extraEnv: Record<string, string>, extraArgs: string[] = []): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const child = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "tools", "pii-classify.mjs"), "--schema", schema, ...extraArgs], { cwd: ROOT, env: { ...process.env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
  child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
  const status = await new Promise<number | null>((done) => child.on("close", done));
  return { status, stdout, stderr };
}
const sourceLine = (stderr: string): string | undefined => stderr.split("\n").find((text) => text.startsWith("M10-DATAMAP-SOURCE: "));

describe("seatbeltProfile (GitLab #2349, #2383)", () => {
  it("denies by default, allows no network or mach lookup, opens named devices and system folders only, and quotes a path whole", () => {
    const profile = seatbeltProfile({ readTrees: ['/a "b\\c'], readFiles: [], writeTrees: ["/w"], writeFiles: ["/w/v.json"] });
    expect(profile).toContain("(deny default)");
    expect(profile).not.toMatch(/network|mach-lookup|allow default/);
    expect(profile).toContain('(subpath "/a \\"b\\\\c")');
    expect(profile).toContain('(subpath "/w") (literal "/w/v.json")');
    // 373-S1-1: never the whole of /dev or /usr, and no file of /usr/local is read (its entries are only named).
    const reads = profile.split("\n").find((line) => line.startsWith("(allow file-read* "))!;
    expect(reads).not.toMatch(/\(subpath "\/dev"\)|\(subpath "\/usr"\)|\/usr\/local|\/opt\/homebrew/);
    for (const device of ["/dev/null", "/dev/urandom", "/dev/random", "/dev/zero"]) expect(reads).toContain(`(literal "${device}")`);
    expect(reads).toContain('(subpath "/dev/fd")');
  });

  it("closes the view of other processes, and file metadata outside the named folders and the folders on the way to them", () => {
    const profile = seatbeltProfile({ readTrees: ["/clients/acme/app"], readFiles: [], writeTrees: [], writeFiles: [] });
    expect(profile).toContain('(deny sysctl-read (sysctl-name-prefix "kern.proc"))');
    expect(profile).toContain("(deny process-info*)\n(allow process-info* (target same-sandbox))");
    expect(profile).not.toContain("(allow file-read-metadata)\n");
    const metadata = profile.split("\n").find((line) => line.startsWith("(allow file-read-metadata "))!;
    for (const onTheWay of ["/clients/acme", "/clients"]) expect(metadata).toContain(`(literal "${onTheWay}")`);
    expect(metadata).toContain('(subpath "/clients/acme/app")');
  });

  it("opens the loopback interface only when asked, and never another host or a unix socket", () => {
    const profile = seatbeltProfile({ readTrees: [], readFiles: [], writeTrees: [], writeFiles: [], network: "loopback" });
    expect(profile.split("\n").filter((line) => line.includes("network"))).toEqual([
      '(allow network-bind (local ip "localhost:*"))', '(allow network-inbound (local ip "localhost:*"))', '(allow network-outbound (remote ip "localhost:*"))',
    ]);
  });

  // GitLab #2449 (operator ruling 2026-12-02): Seatbelt names no remote host, so an install's registry is every host on
  // TCP port 443, and the system resolver's socket for the name. No bind, no inbound connection, no other port.
  it("opens TCP port 443 to any host and the system resolver for an install, and nothing else", () => {
    const profile = seatbeltProfile({ readTrees: [], readFiles: [], writeTrees: [], writeFiles: [], network: "registry" });
    expect(profile.split("\n").filter((line) => line.includes("network"))).toEqual([
      '(allow network-outbound (remote tcp "*:443") (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))',
    ]);
  });

  // GitLab #2450: an app the stand-ups and Lighthouse serve binds its own port only, and connects to that port, to the
  // named stack ports, and to the registry network only when asked. A port it does not name stays closed.
  it("opens an app's own port, its stack's ports and, when asked, the registry network, and nothing else", () => {
    const network = (localPorts: LocalPorts): string[] => seatbeltProfile({ readTrees: [], readFiles: [], writeTrees: [], writeFiles: [], network: { localPorts } }).split("\n").filter((line) => line.includes("network"));
    expect(network({ listen: [3000, 47012, 3000], connect: [54401, 54402, 54401] })).toEqual([
      '(allow network-bind (local ip "localhost:3000"))', '(allow network-inbound (local ip "localhost:3000"))', '(allow network-outbound (remote ip "localhost:3000"))',
      '(allow network-bind (local ip "localhost:47012"))', '(allow network-inbound (local ip "localhost:47012"))', '(allow network-outbound (remote ip "localhost:47012"))',
      '(allow network-outbound (remote ip "localhost:54401"))', '(allow network-outbound (remote ip "localhost:54402"))',
    ]);
    expect(network({ connect: [5499], connectAnyHost: [5433], registry: true })).toEqual([
      '(allow network-outbound (remote ip "localhost:5499"))', '(allow network-outbound (remote tcp "*:5433"))',
      '(allow network-outbound (remote tcp "*:443") (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))',
    ]);
    expect(network({ connect: [] })).toEqual([]);
    for (const port of [0, 65536, 3000.5, Number.NaN]) {
      expect(() => network({ listen: [3000, port], connect: [] })).toThrow("a loopback port must be an integer from 1 to 65535");
      expect(() => network({ connect: [port] })).toThrow("a loopback port must be an integer from 1 to 65535");
    }
  });

  // GitLab #2454: every deny rule carries the run's tag, so src/sandbox-denials.ts reads that run's reports and no other's.
  // 434-R1-1: with write roots the profile also denies replacing them; that rule is tagged too, so a check it stops is
  // seen as the sandbox's (a non-empty writeTrees is what makes the rule appear at all).
  it("tags every deny rule with the run's message only when asked, and changes nothing else", () => {
    const access = { readTrees: ["/c"], readFiles: [], writeTrees: ["/run/home", "/run/tmp"], writeFiles: [], withoutLocalState: ["/c"] };
    const plain = seatbeltProfile(access);
    const tagged = seatbeltProfile({ ...access, denialMessage: "harvey-denials-x-run" });
    const denies = (profile: string): string[] => profile.split("\n").filter((line) => line.startsWith("(deny"));
    expect(denies(plain)).toHaveLength(5);
    expect(denies(plain).some((line) => line.startsWith("(deny file-write-unlink file-write-create"))).toBe(true);
    expect(denies(tagged).every((line) => line.endsWith(' (with message "harvey-denials-x-run"))'))).toBe(true);
    expect(denies(tagged)).toEqual(denies(plain).map((line) => `${line.slice(0, -1)} (with message "harvey-denials-x-run"))`));
    expect(tagged.split("\n").filter((line) => !line.startsWith("(deny"))).toEqual(plain.split("\n").filter((line) => !line.startsWith("(deny")));
  });

  it("refuses a path holding a control character, and a checkout whose state it cannot name in a pattern", () => {
    expect(() => seatbeltProfile({ readTrees: ["/a\nb"], readFiles: [], writeTrees: [], writeFiles: [] })).toThrow("control character");
    expect(() => seatbeltProfile({ readTrees: [], readFiles: [], writeTrees: [], writeFiles: [], withoutLocalState: ['/a"b'] })).toThrow("double quote");
  });

  // GitLab #2506: a `(subpath R)` write grant covers R itself, so a child could replace R with a link and the next run
  // on R's path opened the link's target. Runs on every host, so hosted CI guards the rule the macOS arms enforce.
  it("denies removing, renaming or creating each write root, and each folder between a nested write root and the tree holding it", () => {
    const profile = seatbeltProfile({ readTrees: [], readFiles: [], writeTrees: ["/run/home", "/run/tmp", "/copy", "/copy/a/b/inner", "/copy-sibling"], writeFiles: ["/run/v.json"] });
    const lines = profile.split("\n");
    expect(lines.filter((line) => line.includes("file-write-unlink") || line.includes("file-write-create"))).toEqual([
      '(deny file-write-unlink file-write-create (literal "/run/home") (literal "/run/tmp") (literal "/copy") (literal "/copy/a/b/inner") (literal "/copy-sibling") (literal "/copy/a/b") (literal "/copy/a"))',
    ]);
    // After the write grant, which it narrows.
    expect(lines.findIndex((line) => line.startsWith("(deny file-write-unlink"))).toBeGreaterThan(lines.findIndex((line) => line.startsWith("(allow file-write* ")));
    expect(seatbeltProfile({ readTrees: ["/c"], readFiles: [], writeTrees: [], writeFiles: [] })).not.toMatch(/file-write-unlink|file-write-create/);
  });
});

describe("detectClientSandbox and clientSandbox (GitLab #2383)", () => {
  it("reports no sandbox off macOS, or when the operator turns it off, with the reason", () => {
    expect(detectClientSandbox({ platform: "linux" })).toEqual({ kind: "none", reason: "this host (linux) has no sandbox Harvey can apply" });
    expect(detectClientSandbox({ platform: "darwin", override: "unavailable" })).toEqual({ kind: "none", reason: "the operator turned the sandbox off for this run" });
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    expect(clientSandbox()).toEqual({ kind: "none", reason: "the operator turned the sandbox off for this run" });
  });

  it("hands the command back unchanged where there is no sandbox, and says once per child that it ran without one", () => {
    expect(sandboxedClientRun(NONE, { checkout: "/clients/acme", checkoutIsRunCopy: false, network: "none" }, "npm", ["test"])).toMatchObject({ file: "npm", args: ["test"], env: {}, sandboxed: false });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      noteUnsandboxed(NONE, "a made-up child 2383");
      noteUnsandboxed(NONE, "a made-up child 2383");
      noteUnsandboxed({ kind: "seatbelt", nodeFiles: [] }, "a sandboxed child 2383");
      expect(logged.mock.calls).toEqual([["⚠ a made-up child 2383 runs the client's code without a sandbox (made up for this test): it can read and write the operator's files and use the network (GitLab #2383, #2368)"]]);
    } finally {
      logged.mockRestore();
    }
  });

  // 410-S1-3: on macOS a sandbox that does not start is not a host without one. The child is refused, not run bare.
  it("refuses to start a child when the sandbox did not start, and only then", () => {
    const failed: ClientSandbox = { kind: "failed", reason: "sandbox-exec did not start (ENOENT)" };
    expect(() => sandboxedClientRun(failed, { checkout: "/clients/acme", checkoutIsRunCopy: true, network: "none" }, "/bin/sh", ["-c", "true"])).toThrow(ClientSandboxRefusal);
    expect(() => sandboxedClientRun(failed, { checkout: "/clients/acme", checkoutIsRunCopy: true, network: "none" }, "/bin/sh", ["-c", "true"])).toThrow("did not start on this Mac (sandbox-exec did not start (ENOENT))");
  });

  it.runIf(SEATBELT)("calls a macOS probe that fails a failed sandbox, never a host without one", () => {
    expect(detectClientSandbox({ platform: "darwin", execPath: "/usr/bin/false" })).toEqual({ kind: "failed", reason: "the Node runtime did not start inside the sandbox (exit 1)" });
  });

  // 410-S1-1: extra folders come from the client's own links, so each must lie inside a bound the caller names.
  it.runIf(SEATBELT)("refuses an extra folder that is the filesystem root, holds the home folder, or lies outside its bounds", () => {
    const sandbox = clientSandbox();
    const checkout = fresh("harvey-client-sandbox-bounds-");
    const inside = join(checkout, "..", "packages-410");
    const request = { checkout, checkoutIsRunCopy: false, network: "none" as const };
    for (const tree of ["/", dirname(homedir()), homedir(), "/private/etc"]) {
      expect(() => sandboxedClientRun(sandbox, { ...request, readTrees: [tree], treeBounds: [inside] }, "/usr/bin/true", [])).toThrow(ClientSandboxRefusal);
      expect(() => sandboxedClientRun(sandbox, { ...request, metadataTrees: [tree], treeBounds: [inside] }, "/usr/bin/true", [])).toThrow("outside the folders Harvey opens");
    }
    expect(() => sandboxedClientRun(sandbox, { ...request, readTrees: ["/"], treeBounds: ["/"] }, "/usr/bin/true", [])).toThrow(ClientSandboxRefusal);
    expect(() => sandboxedClientRun(sandbox, { ...request, readTrees: [inside] }, "/usr/bin/true", [])).toThrow(ClientSandboxRefusal);
    const run = sandboxedClientRun(sandbox, { ...request, readTrees: [join(inside, "a")], treeBounds: [inside] }, "/usr/bin/true", []);
    run.cleanup();
    expect(run.sandboxed).toBe(true);
  });

  it("opens for a package only folders in the target or in a node_modules folder above it, wherever its links lead", () => {
    const base = fresh("harvey-client-sandbox-packages-");
    const store = join(base, "root", "node_modules", ".pnpm");
    write(join(store, "next-auth@4.0.0", "node_modules", "next-auth", "package.json"), JSON.stringify({ name: "next-auth", dependencies: { jose: "1", "zq-outside": "1" } }));
    write(join(store, "jose@1.0.0", "node_modules", "jose", "package.json"), JSON.stringify({ name: "jose" }));
    symlinkSync(join(store, "jose@1.0.0", "node_modules", "jose"), join(store, "next-auth@4.0.0", "node_modules", "jose"), "dir");
    write(join(base, "other-engagement", "package.json"), JSON.stringify({ name: "zq-outside" }));
    symlinkSync(join(base, "other-engagement"), join(store, "next-auth@4.0.0", "node_modules", "zq-outside"), "dir");
    symlinkSync(join(store, "next-auth@4.0.0", "node_modules", "next-auth"), join(base, "root", "node_modules", "next-auth"), "dir");
    const target = join(base, "root", "apps", "web");
    mkdirSync(target, { recursive: true });
    const access = packageReadAccess(target, "next-auth");
    expect(access.readTrees).toEqual([join(store, "jose@1.0.0", "node_modules", "jose"), join(store, "next-auth@4.0.0", "node_modules", "next-auth")]);
    expect(access.metadataTrees).toContain(join(base, "root", "node_modules"));
    expect(access.metadataTrees).toContain(join(store, "next-auth@4.0.0", "node_modules"));
    expect([...access.readTrees, ...access.metadataTrees].some((tree) => tree.includes("other-engagement"))).toBe(false);
    // A next-auth that is itself a link out of those folders opens nothing.
    const direct = join(base, "direct");
    mkdirSync(join(direct, "node_modules"), { recursive: true });
    symlinkSync(join(base, "other-engagement"), join(direct, "node_modules", "next-auth"), "dir");
    expect(packageReadAccess(direct, "next-auth")).toMatchObject({ readTrees: [], metadataTrees: [] });
  });

  // GitLab #3317, #3324: each link opens a package outside those folders while its text, or its own path, reads as inside.
  it("opens nothing for a package linked as <link>/.. or through a link pair out of those folders", () => {
    const base = fresh("harvey-client-sandbox-packages-");
    const outside = join(base, "other-engagement");
    write(join(outside, "package.json"), JSON.stringify({ name: "next-auth" }));
    mkdirSync(join(outside, "inner"));
    const textual = join(base, "textual");
    mkdirSync(join(textual, "node_modules", "real"), { recursive: true });
    symlinkSync(join(outside, "inner"), join(textual, "node_modules", "real", "hop"));
    symlinkSync("real/hop/..", join(textual, "node_modules", "next-auth"));
    expect(packageReadAccess(textual, "next-auth")).toMatchObject({ readTrees: [], metadataTrees: [] });
    const pair = join(base, "pair");
    plantLinkPair(join(pair, "node_modules"), join(base, "store"), "next-auth");
    write(join(base, "store", "next-auth", "package.json"), JSON.stringify({ name: "next-auth" }));
    expect(finishes(() => packageReadAccess(pair, "next-auth"))).toMatchObject({ readTrees: [], metadataTrees: [] });
  });

  // The path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("opens nothing for a package whose real path does not resolve", () => {
    const base = fresh("harvey-client-sandbox-packages-");
    const target = join(base, "target");
    mkdirSync(join(target, "node_modules"), { recursive: true });
    write(join(base, "other-engagement", "package.json"), JSON.stringify({ name: "next-auth" }));
    withOverlongPath(target, join(base, "other-engagement"), (via) => {
      symlinkSync(`../${via}`, join(target, "node_modules", "next-auth"));
      expect(existsSync(join(target, "node_modules", "next-auth", "package.json"))).toBe(true);
      expect(packageReadAccess(target, "next-auth")).toMatchObject({ readTrees: [], metadataTrees: [] });
    });
  });

  it.runIf(SEATBELT)("refuses a checkout that is the home folder or holds it", () => {
    const sandbox = clientSandbox();
    for (const checkout of [homedir(), dirname(homedir()), "/"]) {
      expect(() => sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy: false, network: "none" }, "npm", ["test"])).toThrow("home folder");
    }
  });

  // GitLab #2506: the profile is only built, never started, so these run on every host. A made-up seatbelt answer stands
  // for macOS's.
  const BUILT_ONLY: ClientSandbox = { kind: "seatbelt", nodeFiles: [] };
  const profileOf = (run: ReturnType<typeof sandboxedClientRun>): string => readFileSync(run.args[run.args.indexOf("-f") + 1]!, "utf8");

  it("refuses a run copy that is a link, not a folder, gone, or reached through a path that is no longer its real one, and takes a recorded one as written", () => {
    const base = fresh("harvey-client-sandbox-2506-");
    const copy = join(base, "copy");
    mkdirSync(copy);
    write(join(base, "outside", "secret.txt"), "made-up-2506\n");
    symlinkSync(join(base, "outside"), join(base, "link"), "dir");
    write(join(base, "file"), "x\n");
    symlinkSync(base, join(base, "via"), "dir");
    for (const checkout of [join(base, "link"), join(base, "file"), join(base, "gone"), join(base, "via", "copy")]) {
      expect(() => sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network: "none" }, "/bin/sh", ["-c", "true"])).toThrow("is not the folder Harvey recorded when it made it");
    }
    const run = sandboxedClientRun(BUILT_ONLY, { checkout: copy, checkoutIsRunCopy: true, network: "none" }, "/bin/sh", ["-c", "true"]);
    try {
      const profile = profileOf(run);
      expect(profile).toContain(`(deny file-write-unlink file-write-create (literal ${JSON.stringify(run.env.HOME)}) (literal ${JSON.stringify(run.env.TMPDIR)}) (literal ${JSON.stringify(copy)}))`);
      expect(profile).not.toContain(join(base, "outside"));
    } finally {
      run.cleanup();
    }
    // A checkout the child may not write is unchanged, since the child has no write access there to replace it with: an
    // operator's linked target folder is still opened at its real path.
    const readOnly = sandboxedClientRun(BUILT_ONLY, { checkout: join(base, "link"), checkoutIsRunCopy: false, network: "none" }, "/bin/sh", ["-c", "true"]);
    try {
      expect(profileOf(readOnly)).toContain(`(subpath ${JSON.stringify(join(base, "outside"))})`);
      expect(profileOf(readOnly)).toContain(`(deny file-write-unlink file-write-create (literal ${JSON.stringify(readOnly.env.HOME)}) (literal ${JSON.stringify(readOnly.env.TMPDIR)}))`);
    } finally {
      readOnly.cleanup();
    }
  });

  // GitLab #2449: an install's package store and trace folder are further write roots, each a folder Harvey made, taken at
  // its own real path and pinned like the run copy.
  it("opens a further folder for writing only when it is still a folder at its own real path, and pins it", () => {
    const base = fresh("harvey-client-sandbox-2449-writes-");
    const copy = join(base, "copy");
    const store = join(base, "store");
    mkdirSync(copy);
    mkdirSync(store);
    symlinkSync(store, join(base, "store-link"), "dir");
    for (const tree of [join(base, "store-link"), join(base, "gone"), homedir()]) {
      expect(() => sandboxedClientRun(BUILT_ONLY, { checkout: copy, checkoutIsRunCopy: true, network: "registry", writeTrees: [tree] }, "/bin/sh", ["-c", "true"])).toThrow(ClientSandboxRefusal);
    }
    const run = sandboxedClientRun(BUILT_ONLY, { checkout: copy, checkoutIsRunCopy: true, network: "registry", writeTrees: [store] }, "/bin/sh", ["-c", "true"]);
    try {
      const profile = profileOf(run);
      expect(profile.split("\n").find((line) => line.startsWith("(allow file-write* "))).toContain(`(subpath ${JSON.stringify(store)})`);
      expect(profile.split("\n").find((line) => line.startsWith("(allow file-read* "))).toContain(`(subpath ${JSON.stringify(store)})`);
      expect(profile.split("\n").find((line) => line.startsWith("(deny file-write-unlink file-write-create"))).toContain(`(literal ${JSON.stringify(store)})`);
    } finally {
      run.cleanup();
    }
  });

  // GitLab #2576: a PATH folder that does not exist opens its first link and no link after it, whichever entry comes first;
  // so does one that leads to the running Node, whose real folder the child's PATH names instead (GitLab #4271). With the
  // chain followed whole, `current`, `second` and `version` are opened too.
  it("opens only the first link on the way to a PATH folder that does not exist, and to one in the toolchain, which the child's PATH names by its real path", () => {
    const base = fresh("harvey-client-sandbox-2576-built-");
    const checkout = join(base, "client");
    const operator = join(base, "operator");
    mkdirSync(checkout);
    mkdirSync(join(operator, "made-up-customer"), { recursive: true });
    const link = (target: string, path: string): string => { symlinkSync(target, path, "dir"); return path; };
    const current = link(join(operator, "made-up-customer"), join(operator, "current"));
    const client = link(current, join(checkout, "env"));
    const second = link(join(operator, "made-up-customer"), join(operator, "second"));
    const first = link(second, join(operator, "first"));
    const version = link(dirname(dirname(realpathSync(process.execPath))), join(operator, "node-version"));
    const node = link(version, join(operator, "node"));
    const entries = [client, first, node].map((path) => join(path, "bin"));
    for (const PATH of [entries, [...entries].reverse()].map((order) => order.join(":"))) {
      const run = sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: false, network: "none", parent: { PATH } }, "/bin/sh", ["-c", "true"]);
      try {
        const metadata = profileOf(run).split("\n").find((line) => line.startsWith("(allow file-read-metadata "))!;
        const opened = Object.entries({ client, current, first, second, node, version }).filter(([, path]) => metadata.includes(`(literal ${JSON.stringify(path)})`)).map(([name]) => name);
        expect(opened).toEqual(["client", "first", "node"]);
        expect(run.env.PATH!.split(":").sort()).toEqual([join(client, "bin"), join(first, "bin"), join(realpathSync(version), "bin")].sort());
      } finally {
        run.cleanup();
      }
    }
  });

  // GitLab #4271: a PATH folder that leads into the toolchain opens its first link only, and the child's PATH and the
  // program it starts name the real folder, so no later link is needed. The entries share one PATH, in both orders.
  it("opens only the first link on the way to a PATH folder in the toolchain, and gives the child that folder's real path", () => {
    const base = fresh("harvey-client-sandbox-4271-built-");
    const { checkout, links, entries, prefix } = plantToolchainLinks(base);
    const elsewhere = join(base, "elsewhere", "bin");
    mkdirSync(elsewhere, { recursive: true });
    const bin = join(prefix, "bin");
    const given = [entries.parentStep, entries.parentStepInEntry, entries.clientPair, "relative/bin", entries.operatorPair, "", elsewhere, "/usr/bin"];
    const expected = [bin, bin, bin, "relative/bin", bin, "", elsewhere, "/usr/bin"];
    for (const checkoutIsRunCopy of [false, true]) {
      for (const [PATH, childPath] of [[given, expected], [[...given].reverse(), [...expected].reverse()]].map((pair) => pair.map((order) => order.join(":")))) {
        const run = sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy, network: "none", parent: { PATH } }, join(entries.operatorPair, "npm"), ["--version"]);
        try {
          const metadata = profileOf(run).split("\n").find((line) => line.startsWith("(allow file-read-metadata "))!;
          expect(Object.entries(links).filter(([, path]) => metadata.includes(`(literal ${JSON.stringify(path)})`)).map(([name]) => name)).toEqual(["env", "hop", "pair", "current"]);
          expect(run.env.PATH).toBe(childPath);
          expect(run.args.slice(-2)).toEqual([join(bin, "npm"), "--version"]);
        } finally {
          run.cleanup();
        }
      }
    }
    // A PATH with nothing to replace is not granted (an entry whose real path holds a colon stays as written), and a
    // program elsewhere is started as named.
    const corepack = join(base, "corepack:home");
    mkdirSync(corepack);
    symlinkSync(corepack, join(base, "colon"), "dir");
    const plain = sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: false, network: "none", parent: { COREPACK_HOME: corepack, PATH: `${bin}:${elsewhere}:${join(base, "colon")}` } }, join(elsewhere, "zq-tool"), []);
    try {
      expect(plain.env).not.toHaveProperty("PATH");
      expect(plain.args.at(-1)).toBe(join(elsewhere, "zq-tool"));
    } finally {
      plain.cleanup();
    }
  });

  // GitLab #2449 (operator ruling 2026-12-02): an install's HOME is the run's folder, so the operator's ~/.npmrc is never
  // read; a private registry's credential comes only from the engagement's file, and only for one registry it names.
  describe("the engagement's registry credential file (GitLab #2449)", () => {
    const TOKEN = "made-up-registry-token-2449";
    const GOOD = `; the engagement's registry\n@zq:registry=https://npm.zq-2449.example/team/\n//npm.zq-2449.example/:_authToken=${TOKEN}\n\nregistry=https://registry.npmjs.org/\n`;
    function runWith(text: string | undefined, network: "registry" | "none" = "registry"): ReturnType<typeof sandboxedClientRun> {
      const checkout = fresh("harvey-client-sandbox-2449-");
      const parent: Record<string, string> = { PATH: "/usr/bin:/bin" };
      if (text !== undefined) {
        parent.HARVEY_CLIENT_INSTALL_NPMRC = join(fresh("harvey-client-sandbox-2449-engagement-"), "npmrc");
        write(parent.HARVEY_CLIENT_INSTALL_NPMRC, text);
      }
      return sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network, parent }, "npm", ["install"]);
    }

    it("writes the file's settings into the run's HOME, readable by the operator's user only, for a registry run alone", () => {
      const run = runWith(GOOD);
      try {
        const npmrc = join(run.env.HOME!, ".npmrc");
        expect(readFileSync(npmrc, "utf8")).toBe(`@zq:registry=https://npm.zq-2449.example/team/\n//npm.zq-2449.example/:_authToken=${TOKEN}\nregistry=https://registry.npmjs.org/\n`);
        expect(lstatSync(npmrc).mode & 0o777).toBe(0o600);
      } finally {
        run.cleanup();
      }
      for (const [text, network] of [[undefined, "registry"], [GOOD, "none"]] as const) {
        const other = runWith(text, network);
        try {
          expect(existsSync(join(other.env.HOME!, ".npmrc"))).toBe(false);
        } finally {
          other.cleanup();
        }
      }
    });

    it.each([
      ["a setting that is not a registry or a credential", "registry=https://r.example/\nscript-shell=/tmp/zq-2449.sh\n", "line 2 is a setting other than a registry or a registry credential"],
      ["a credential for a host no registry line names", "registry=https://r.example/\n//other.example/:_authToken=made-up-token-2449\n", "line 2 is a credential for an address no registry line in the file names"],
      ["a credential for a host whose name only starts like the registry's", "registry=https://r.example.evil/\n//r.example/:_authToken=made-up-token-2449\n", "line 2 is a credential"],
      ["a registry over http", "registry=http://r.example/\n", "line 1 names a registry other than an https address on port 443"],
      ["a registry on another port", "registry=https://r.example:8443/\n", "line 1 names a registry other than an https address on port 443"],
      ["a registry address carrying a credential", "registry=https://u:p@r.example/\n", "with no credential in it"],
      ["a value that reads the environment", "registry=https://r.example/\n//r.example/:_authToken=${NPM_TOKEN}\n", "line 2 reads an environment value"],
      ["a key that reads the environment", "registry=https://r.example/\n//${NPM_TOKEN}/:_authToken=x\n", "line 2 reads an environment value"],
      ["a line that is not a setting", "registry=https://r.example/\nnot a setting\n", "line 2 is not a setting"],
    ])("refuses %s, naming the line and never its value", (_shape, text, reason) => {
      let refusal: unknown;
      try {
        runWith(text).cleanup();
      } catch (error) {
        refusal = error;
      }
      expect(refusal).toBeInstanceOf(ClientSandboxRefusal);
      expect((refusal as Error).message).toContain(reason);
      expect((refusal as Error).message).not.toMatch(/zq-2449\.sh|NPM_TOKEN|u:p@/);
    });

    it("refuses a file it cannot read", () => {
      const checkout = fresh("harvey-client-sandbox-2449-");
      const parent = { PATH: "/usr/bin:/bin", HARVEY_CLIENT_INSTALL_NPMRC: join(checkout, "absent-npmrc") };
      expect(() => sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network: "registry", parent }, "npm", ["install"])).toThrow("it could not be read (ENOENT)");
    });

    // 438-S1-2: a value too short to hide by value would reach the install's printed output unhidden.
    it("refuses a credential, or a decoded part of one, too short to hide by value, and holds an accepted one for redaction", () => {
      const short = "registry=https://r.example/\n//r.example/:_auth=" + Buffer.from("u:pw").toString("base64") + "\n";
      expect(() => runWith(short)).toThrow("line 2 holds a credential (or a decoded part of one) shorter than 8 characters");
      runWith(GOOD).cleanup();
      expect(heldCredentials()).toContain(TOKEN);
    });

    // 438-S1-2: a process the operator started with the variable set (run-audit, and every Harvey child it starts) holds
    // the file's values from the start, before any sandbox ran: the token, and `_auth` and `_password` decoded.
    it("holds the credential values of the file the variable names, for any process started with it", () => {
      const npmrc = join(fresh("harvey-client-sandbox-2449-engagement-"), "npmrc");
      const auth = Buffer.from("zq-user:zq-made-up-password-2449").toString("base64");
      write(npmrc, `registry=https://npm.zq-2449.example/\n//npm.zq-2449.example/:_authToken=zq-held-token-2449-abcdef\n//npm.zq-2449.example/:_auth=${auth}\n`);
      expect(heldCredentials()).not.toContain("zq-held-token-2449-abcdef");
      vi.stubEnv("HARVEY_CLIENT_INSTALL_NPMRC", npmrc);
      expect(heldCredentials()).toEqual(expect.arrayContaining(["zq-held-token-2449-abcdef", auth, "zq-user:zq-made-up-password-2449", "zq-made-up-password-2449"]));
    });

    // 438-S1-1: the checkout's own configuration outranks the run HOME's .npmrc, so with a credential in use any setting
    // there that decides where requests go or whether certificates are checked refuses the run.
    function credentialRunOn(files: Record<string, string>, program = "npm"): ReturnType<typeof sandboxedClientRun> {
      const checkout = fresh("harvey-client-sandbox-2449-copy-");
      for (const [path, text] of Object.entries(files)) write(join(checkout, path), text);
      const npmrc = join(fresh("harvey-client-sandbox-2449-engagement-"), "npmrc");
      write(npmrc, GOOD);
      return sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network: "registry", parent: { PATH: "/usr/bin:/bin", HARVEY_CLIENT_INSTALL_NPMRC: npmrc } }, program, ["install"]);
    }

    it.each([
      ["an npm proxy", { ".npmrc": "fetch-retries=0\nhttps-proxy=http://127.0.0.1:443/\n" }, "the copy's .npmrc sets https-proxy"],
      ["TLS checks switched off", { ".npmrc": "strict-ssl=false\n" }, "the copy's .npmrc sets strict-ssl"],
      ["a certificate file", { ".npmrc": "cafile=/tmp/zq.pem\n" }, "the copy's .npmrc sets cafile"],
      ["a registry's own certificate file", { ".npmrc": "//npm.zq-2449.example/:cafile=/tmp/zq.pem\n" }, "sets //npm.zq-2449.example/:cafile"],
      ["a registry on another host", { ".npmrc": "registry=https://evil.zq-2449.example/\n" }, "sets registry to a registry the engagement's credential file does not name"],
      ["a scope registry on another host", { "apps/web/.npmrc": "@zq:registry=https://evil.zq-2449.example/\n" }, "the copy's apps/web/.npmrc sets @zq:registry to a registry"],
      ["a pnpm workspace proxy", { "pnpm-workspace.yaml": "packages:\n  - apps/*\nhttpsProxy: http://127.0.0.1:443\n" }, "the copy's pnpm-workspace.yaml sets httpsProxy"],
      ["Yarn Berry's TLS switch", { ".yarnrc.yml": "enableStrictSsl: false\n" }, "the copy's .yarnrc.yml sets enableStrictSsl"],
      ["a Yarn Berry scope map", { ".yarnrc.yml": "npmScopes:\n  zq:\n    npmRegistryServer: https://evil.zq-2449.example\n" }, "sets npmScopes"],
      ["a classic Yarn proxy", { ".yarnrc": "https-proxy \"http://127.0.0.1:443\"\n" }, "the copy's .yarnrc sets https-proxy"],
    ])("refuses a credential run whose copy sets %s, naming the file and the setting", (_shape, files, reason) => {
      expect(() => credentialRunOn(files).cleanup()).toThrow(reason);
    });

    it("accepts a copy whose configuration names only the engagement's registries, and sends its transport values", () => {
      const run = credentialRunOn({ ".npmrc": "; the client's own\nregistry=https://registry.npmjs.org/\n@zq:registry=https://npm.zq-2449.example/team/\nfetch-retries=0\n", "node_modules/zq/.npmrc": "proxy=http://127.0.0.1:443/\n" });
      try {
        expect(run.env).toMatchObject({ npm_config_proxy: "null", npm_config_https_proxy: "null", npm_config_strict_ssl: "true", pnpm_config_proxy: "null", pnpm_config_https_proxy: "null", pnpm_config_strict_ssl: "true" });
      } finally {
        run.cleanup();
      }
      // Without a credential nothing is refused and nothing is added.
      const checkout = fresh("harvey-client-sandbox-2449-copy-");
      write(join(checkout, ".npmrc"), "https-proxy=http://127.0.0.1:443/\n");
      const plain = sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network: "registry", parent: { PATH: "/usr/bin:/bin" } }, "npm", ["install"]);
      plain.cleanup();
      expect(Object.keys(plain.env).filter((name) => name.includes("_config_"))).toEqual([]);
    });

    // GitLab #2532: M8's root-scoped run copies a workspace root above the named target; a refusal names a file only from
    // the target's folder in the copy, by `..` segments for a folder above it, and a sibling workspace's file not at all.
    it.each([
      ["the target's own folder", "apps/web/.npmrc", "the copy's .npmrc sets https-proxy"],
      ["the workspace root above it", ".npmrc", "the copy's ../../.npmrc sets https-proxy"],
      ["a sibling workspace", "apps/zq-sibling-2532/.npmrc", "a configuration file in the copy outside the target's folder sets https-proxy"],
    ])("names a refused file in %s only from the folder the operator named", (_where, path, reason) => {
      const checkout = fresh("harvey-client-sandbox-2532-copy-");
      write(join(checkout, path), "https-proxy=http://127.0.0.1:443/\n");
      mkdirSync(join(checkout, "apps", "web"), { recursive: true });
      const npmrc = join(fresh("harvey-client-sandbox-2532-engagement-"), "npmrc");
      write(npmrc, GOOD);
      const run = (): void => sandboxedClientRun(BUILT_ONLY, { checkout, checkoutIsRunCopy: true, network: "registry", namedFolder: join(checkout, "apps", "web"), parent: { PATH: "/usr/bin:/bin", HARVEY_CLIENT_INSTALL_NPMRC: npmrc } }, "npm", ["install"]).cleanup();
      expect(run).toThrow(reason);
      expect(run).not.toThrow("zq-sibling-2532");
    });

    it("refuses a credential run under Yarn, whose transport settings Harvey has not measured an override for", () => {
      expect(() => credentialRunOn({}, "/opt/zq/bin/yarn").cleanup()).toThrow("the credential is not handed to a Yarn install");
    });
  });
});

// One client-code child under the wrapper: a Node program in a made-up checkout that tries each thing the profile takes
// away and prints what happened.
describe.runIf(SEATBELT)("sandboxedClientRun, enforced (GitLab #2383)", () => {
  const servers: Server[] = [];
  afterEach(() => closeAll(servers));

  const ARGV_MARKER = "zq2383UnitOutsideArgv";

  async function fixture(): Promise<{ base: string; checkout: string; port: number }> {
    const base = fresh("harvey-client-sandbox-");
    const checkout = join(base, "engagements", "client-a");
    write(join(base, "engagements", "client-b", "secret.txt"), "made-up-other-engagement-2383\n");
    write(join(base, "engagements", "package.json"), "{}\n");
    write(join(checkout, "own.txt"), "own\n");
    write(join(checkout, ".git", "config"), "[core]\n");
    write(join(checkout, "node_modules", ".modules.yaml"), "made-up\n");
    const net = createServer((socket) => { socket.on("error", () => {}); socket.end("made-up-service-2383"); });
    await new Promise<void>((done) => net.listen(0, "127.0.0.1", done));
    servers.push(net);
    const port = (net.address() as { port: number }).port;
    // KERN_PROCARGS2 (CTL_KERN 1, 49) for every process id, and KERN_PROC_ALL (1, 14, 0): what ps would ask.
    write(join(checkout, "ps.pl"), `use strict;
my ($refused, $found, $buf) = (0, "", "\\0" x 65536);
for my $pid (1 .. 99999) {
  my $mib = pack("i*", 1, 49, $pid); my $len = pack("Q", length($buf));
  if (syscall(202, $mib, 3, $buf, $len, 0, 0) == 0) { my $args = substr($buf, 4, unpack("Q", $len)); $args =~ s/\\0+/ /g; $found = "yes" if $args =~ /${ARGV_MARKER}/; }
  elsif ($!{EPERM}) { $refused++; }
}
my $mib = pack("i*", 1, 14, 0); my $all = "\\0" x 4194304; my $len = pack("Q", length($all));
print(($refused > 0 ? "refused" : "none-refused"), " ", (syscall(202, $mib, 3, $all, $len, 0, 0) == 0 ? "listed" : "unlisted"), " found=$found");
`);
    write(join(checkout, "probe.cjs"), `const fs = require("node:fs"); const net = require("node:net"); const os = require("node:os"); const path = require("node:path"); const { execFileSync } = require("node:child_process");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = {
  ownRead: attempt(() => fs.readFileSync("own.txt")),
  otherEngagement: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "engagements", "client-b", "secret.txt"))})),
  otherEngagementStat: attempt(() => fs.statSync(${JSON.stringify(join(base, "engagements", "client-b", "secret.txt"))})),
  manifestAbove: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "engagements", "package.json"))})),
  home: attempt(() => fs.readdirSync(${JSON.stringify(homedir())})),
  // A suite's own tools read these two; only knip's profile closes them (withoutLocalState).
  gitConfig: attempt(() => fs.readFileSync(".git/config")),
  modulesState: attempt(() => fs.readFileSync("node_modules/.modules.yaml")),
  writeCheckout: attempt(() => fs.writeFileSync("written.txt", "x")),
  writeOutside: attempt(() => fs.writeFileSync(${JSON.stringify(join(base, "written-outside.txt"))}, "x")),
  writeTmp: attempt(() => fs.writeFileSync(path.join(os.tmpdir(), "t.txt"), "x")),
  writeHome: attempt(() => fs.writeFileSync(path.join(os.homedir(), "h.txt"), "x")),
  npm: attempt(() => execFileSync("npm", ["--version"], { stdio: "ignore" })),
  git: attempt(() => execFileSync("git", ["--version"], { stdio: "ignore" })),
  token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ? "VISIBLE" : "absent",
};
try { out.processes = execFileSync("/usr/bin/perl", ["ps.pl"], { encoding: "utf8" }); } catch (e) { out.processes = "perl " + (e.code ?? e.status); }
const listener = net.createServer(); listener.on("error", (e) => { out.listen = e.code; connect(); }); listener.listen(0, "127.0.0.1", () => { out.listen = "ok"; listener.close(); connect(); });
function connect() {
  const outward = net.connect(9, "192.0.2.1"); outward.setTimeout(1500); let done = false;
  const next = (answer) => { if (done) return; done = true; out.otherHost = answer; outward.destroy(); local(); };
  outward.on("connect", () => next("ok")); outward.on("timeout", () => next("ETIMEDOUT")); outward.on("error", (e) => next(e.code));
}
function local() {
  const s = net.connect(${port}, "127.0.0.1");
  s.on("data", () => { out.loopback = "ok"; s.destroy(); process.stdout.write(JSON.stringify(out)); });
  s.on("error", (e) => { out.loopback = e.code; process.stdout.write(JSON.stringify(out)); });
}
`);
    return { base, checkout, port };
  }

  // GitLab #2606: a row that builds two fixtures leaves no listening socket behind, so the second server does not hide the first.
  it("closes every fixture's server when a row builds two, so neither port still listens", async () => {
    const first = await fixture();
    const second = await fixture();
    expect(await loopbackAnswer(first.port)).toBe("ok");
    expect(await loopbackAnswer(second.port)).toBe("ok");
    await closeAll(servers);
    expect(await loopbackAnswer(first.port)).toBe("ECONNREFUSED");
    expect(await loopbackAnswer(second.port)).toBe("ECONNREFUSED");
  });

  // Started without blocking: the loopback service the probe connects to is served by this process.
  async function probe(sandbox: ClientSandbox, checkout: string, request: { checkoutIsRunCopy: boolean; network: "none" | "loopback" }): Promise<Record<string, string>> {
    const run = sandboxedClientRun(sandbox, { checkout, ...request }, process.execPath, ["probe.cjs"]);
    try {
      const child = spawn(run.file, run.args, { cwd: checkout, env: clientChildEnv({ ...process.env, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2383" }, run.env), stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "", stderr = "";
      child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
      child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
      const status = await new Promise<number | null>((done) => child.on("close", done));
      if (status !== 0 || !stdout) throw new Error(`the probe failed (${status}): ${stderr}`);
      return JSON.parse(stdout) as Record<string, string>;
    } finally {
      run.cleanup();
    }
  }

  // GitLab #2598: one probe is a Node child that starts npm and git, scans every process id and tries the network, and the
  // three probes ran in one row under the suite's one timeout. MEASURED on the macOS runner (main c602c08b3, job 18687298193):
  // the row took 17778 ms of the 30000 ms; under agent load (main f8826a12a, jobs 18689172343 and 18689485091) it timed out
  // twice. Each probe is its own row now, with its own fixture and its own process outside the sandbox, so none shares a
  // budget with another, and each makes every assertion it made before.
  type ProbeContext = { base: string; checkout: string; sandbox: ClientSandbox; git: string; closed: Record<string, string> };
  async function withProbeFixture(body: (context: ProbeContext) => Promise<void>): Promise<void> {
    const { base, checkout } = await fixture();
    const outside = spawn(process.execPath, ["-e", "setTimeout(() => {}, 120000)", ARGV_MARKER], { stdio: "ignore" });
    try {
      // /usr/bin/git is a stub for the developer tools, which the profile opens where they are installed.
      const git = spawnSync("git", ["--version"]).status === 0 ? "ok" : "error";
      const closed = { otherEngagement: "EPERM", otherEngagementStat: "EPERM", manifestAbove: "EPERM", home: "EPERM", writeOutside: "EPERM", processes: "refused unlisted found=", otherHost: "EPERM" };
      await body({ base, checkout, sandbox: clientSandbox(), git, closed });
    } finally {
      outside.kill("SIGKILL");
    }
  }

  it("reads the checkout and the toolchain, writes only the run folder, has no network and sees no other process", () =>
    withProbeFixture(async ({ base, checkout, sandbox, git, closed }) => {
      expect(await probe(sandbox, checkout, { checkoutIsRunCopy: false, network: "none" })).toEqual({
        ...closed, ownRead: "ok", gitConfig: "ok", modulesState: "ok", writeCheckout: "EPERM", writeTmp: "ok", writeHome: "ok", npm: "ok", git, token: "absent", listen: "EPERM", loopback: "EPERM",
      });
      expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    }));

  // A copy Harvey made for the run may be written, and a step that needs it gets the loopback interface, no more.
  it("writes a run copy and reaches the loopback interface when asked, and still sees no other process or host", () =>
    withProbeFixture(async ({ checkout, sandbox, git, closed }) => {
      expect(await probe(sandbox, checkout, { checkoutIsRunCopy: true, network: "loopback" })).toEqual({
        ...closed, ownRead: "ok", gitConfig: "ok", modulesState: "ok", writeCheckout: "ok", writeTmp: "ok", writeHome: "ok", npm: "ok", git, token: "absent", listen: "ok", loopback: "ok",
      });
    }));

  // The same child with no sandbox reaches each of them: every denial above is the profile's.
  it("reaches every one of them with no sandbox, so each denial above is the profile's", () =>
    withProbeFixture(async ({ checkout }) => {
      const open = await probe(NONE, checkout, { checkoutIsRunCopy: false, network: "none" });
      expect(open).toMatchObject({ otherEngagement: "ok", otherEngagementStat: "ok", manifestAbove: "ok", home: "ok", writeOutside: "ok", writeCheckout: "ok", listen: "ok", loopback: "ok", token: "absent" });
      expect(open.processes).toBe("none-refused listed found=yes");
      expect(open.otherHost).not.toBe("EPERM");
    }));

  it("deletes the run folder, with whatever the child wrote there, on cleanup", () => {
    const checkout = fresh("harvey-client-sandbox-run-");
    const run = sandboxedClientRun(clientSandbox(), { checkout, checkoutIsRunCopy: false, network: "none" }, "/bin/sh", ["-c", "echo x > \"$TMPDIR/left.txt\"; echo x > \"$HOME/left.txt\""]);
    expect(spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv(process.env, run.env) }).status).toBe(0);
    expect(readFileSync(join(run.env.TMPDIR!, "left.txt"), "utf8")).toBe("x\n");
    const runFolder = dirname(run.env.TMPDIR!);
    run.cleanup();
    expect(existsSync(runFolder)).toBe(false);
  });

  // GitLab #2525: M8's later steps read the node_modules of a copy the client's code already wrote into. Opened with
  // withoutLocalState and withoutEnvFiles, its packages read and its `.git` contents and `.env` files, at any depth, do
  // not; a folder beside it in the copy stays closed, and so does a link out of it. Without them the same reads succeed.
  it("reads an opened node_modules folder's packages and not its .git or .env* entries when asked", () => {
    const base = fresh("harvey-client-sandbox-2525-");
    const modules = join(base, "copy", "node_modules");
    write(join(modules, "zq-pkg", "index.js"), "module.exports = 1;\n");
    write(join(modules, ".env"), "made-up-modules-env-2525\n");
    write(join(modules, "zq-pkg", ".env.local"), "made-up-package-env-2525\n");
    write(join(modules, "zq-pkg", ".git", "config"), "[core]\n");
    write(join(base, "copy", ".env"), "made-up-copy-env-2525\n");
    write(join(base, "outside", "secret.txt"), "made-up-outside-2525\n");
    symlinkSync(join(base, "outside", "secret.txt"), join(modules, "zq-link"));
    const checkout = fresh("harvey-client-sandbox-2525-checkout-");
    const reads = { pkg: "zq-pkg/index.js", modulesEnv: ".env", packageEnv: "zq-pkg/.env.local", git: "zq-pkg/.git/config", link: "zq-link", copyEnv: "../.env" };
    const script = Object.entries(reads).map(([name, path]) => `cat "$M/${path}" >/dev/null 2>&1 && echo ${name}=ok || echo ${name}=denied`).join("; ");
    const outcome = (closed: boolean): string[] => {
      const run = sandboxedClientRun(clientSandbox(), { checkout, checkoutIsRunCopy: false, network: "none", readTrees: [modules], treeBounds: [modules], ...(closed ? { withoutLocalState: [modules], withoutEnvFiles: [modules] } : {}) }, "/bin/sh", ["-c", script]);
      try {
        return spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv(process.env, { ...run.env, M: modules }), encoding: "utf8" }).stdout.trim().split("\n");
      } finally {
        run.cleanup();
      }
    };
    expect(outcome(true)).toEqual(["pkg=ok", "modulesEnv=denied", "packageEnv=denied", "git=denied", "link=denied", "copyEnv=denied"]);
    expect(outcome(false)).toEqual(["pkg=ok", "modulesEnv=ok", "packageEnv=ok", "git=ok", "link=denied", "copyEnv=denied"]);
  });

  // GitLab #2527: the macOS runner's PATH reaches Node through a link (`node` to `node-v24.19.0`); npm started by name
  // through it was refused (exit 71, or EPERM from a child). The link is opened as a link; the folder holding it, and a
  // PATH link that leads anywhere but the toolchain, stay closed. With the link not opened (main fc358c215) it fails on
  // `npm=127`: the shell finds no npm.
  it("finds npm through a linked Node folder on PATH, and opens nothing beside that link or behind a link that leads elsewhere", () => {
    const base = fresh("harvey-client-sandbox-2527-");
    const nodeLink = join(base, "toolchain", "node");
    write(join(base, "toolchain", "secret.txt"), "made-up-beside-the-link-2527\n");
    mkdirSync(dirname(nodeLink), { recursive: true });
    symlinkSync(dirname(dirname(realpathSync(process.execPath))), nodeLink, "dir");
    write(join(base, "elsewhere", "zq-2527-tool"), "#!/bin/sh\necho reached\n");
    spawnSync("/bin/chmod", ["+x", join(base, "elsewhere", "zq-2527-tool")]);
    symlinkSync(join(base, "elsewhere"), join(base, "toolchain", "tools"), "dir");
    const checkout = fresh("harvey-client-sandbox-2527-checkout-");
    const PATH = `${join(nodeLink, "bin")}:${join(base, "toolchain", "tools")}:/usr/bin:/bin`;
    const script = `npm --version >/dev/null 2>&1; echo "npm=$?"; cat "$B/toolchain/secret.txt" >/dev/null 2>&1; echo "beside=$?"; zq-2527-tool >/dev/null 2>&1; echo "elsewhere=$?"; ls "$B/toolchain" >/dev/null 2>&1; echo "listing=$?"`;
    const outcome = (sandbox: ClientSandbox): string[] => {
      const run = sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy: false, network: "none", parent: { ...process.env, PATH } }, "/bin/sh", ["-c", script]);
      try {
        return spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv({ ...process.env, PATH }, { ...run.env, B: base }), encoding: "utf8" }).stdout.trim().split("\n");
      } finally {
        run.cleanup();
      }
    };
    expect(outcome(clientSandbox())).toEqual(["npm=0", "beside=1", "elsewhere=127", "listing=1"]);
    // The same script with no sandbox reaches all four: each refusal above is the profile's.
    expect(outcome(NONE)).toEqual(["npm=0", "beside=0", "elsewhere=0", "listing=0"]);
  });

  // GitLab #2570: the macOS runner's job PATH (a login shell's, from /etc/paths.d) holds /pkg/env/global/bin, a link to a
  // folder with no `bin`, ahead of npm's folder. Node ends its PATH search at the first name the sandbox will not let it
  // look up, so npm started by name from a Node child got EPERM; a shell searches on, which is why the row above passed.
  // Built here on any Mac: that link, then the running Node's own folder named directly (its bin/npm a link into
  // lib/node_modules/npm). With the link not opened (main 20038381c) it fails on `npm: "EPERM"`.
  it("finds npm from a Node child past a PATH link to a folder holding no bin, and opens nothing behind or beside that link", () => {
    const base = fresh("harvey-client-sandbox-2570-");
    const target = join(base, "pkg", "inv", "envs", "zq-2570");
    write(join(target, "secret.txt"), "made-up-behind-the-link-2570\n");
    write(join(base, "pkg", "env", "control.txt"), "made-up-beside-the-link-2570\n");
    symlinkSync(target, join(base, "pkg", "env", "global"), "dir");
    const PATH = `${join(base, "pkg", "env", "global", "bin")}:${dirname(realpathSync(process.execPath))}:/usr/bin:/bin`;
    const checkout = fresh("harvey-client-sandbox-2570-checkout-");
    const probe = `const { execFileSync } = require("node:child_process"); const fs = require("node:fs");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
process.stdout.write(JSON.stringify({
  npm: attempt(() => execFileSync("npm", ["--version"], { stdio: "ignore" })),
  behind: attempt(() => fs.readFileSync(${JSON.stringify(join(target, "secret.txt"))})),
  beside: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "pkg", "env", "control.txt"))})),
  listing: attempt(() => fs.readdirSync(${JSON.stringify(join(base, "pkg", "env"))})),
}));`;
    const outcome = (sandbox: ClientSandbox): Record<string, string> => {
      const run = sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy: false, network: "none", parent: { ...process.env, PATH } }, process.execPath, ["-e", probe]);
      try {
        const child = spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv({ ...process.env, PATH }, run.env), encoding: "utf8" });
        if (child.status !== 0 || !child.stdout) throw new Error(`the probe failed (${child.status}): ${child.stderr}`);
        return JSON.parse(child.stdout) as Record<string, string>;
      } finally {
        run.cleanup();
      }
    };
    expect(outcome(clientSandbox())).toEqual({ npm: "ok", behind: "EPERM", beside: "EPERM", listing: "EPERM" });
    // The same probe with no sandbox reaches all four: each refusal above is the profile's.
    expect(outcome(NONE)).toEqual({ npm: "ok", behind: "ok", beside: "ok", listing: "ok" });
  });

  // GitLab #2576: a link committed in the client's tree and put on PATH (direnv does this) led on to a link of the
  // operator's, and the child read that one's target. With the chain followed whole it fails on `operatorLink: "ok"`.
  // The npm arm is #2570's PATH shape under the temporary folder's own spelling, which on macOS starts at the root link
  // /var (or /tmp): that link does not use up the one the entry opens.
  it("reads no link of the operator's through a client link on PATH to a folder that does not exist, and still finds npm past one link", () => {
    const base = fresh("harvey-client-sandbox-2576-");
    const checkout = join(base, "client");
    const operatorLink = join(base, "operator", "current");
    const clientLink = join(checkout, "env");
    mkdirSync(checkout);
    mkdirSync(join(base, "operator", "made-up-customer"), { recursive: true });
    symlinkSync(join(base, "operator", "made-up-customer"), operatorLink, "dir");
    symlinkSync(operatorLink, clientLink, "dir");
    symlinkSync(join(base, "operator", "made-up-customer"), join(base, "global"), "dir");
    const probe = `const { execFileSync } = require("node:child_process"); const fs = require("node:fs");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
process.stdout.write(JSON.stringify({
  clientLink: attempt(() => fs.readlinkSync(${JSON.stringify(clientLink)})),
  operatorLink: attempt(() => fs.readlinkSync(${JSON.stringify(operatorLink)})),
  npm: attempt(() => execFileSync("npm", ["--version"], { stdio: "ignore" })),
}));`;
    const outcome = (sandbox: ClientSandbox, entry: string): Record<string, string> => {
      const PATH = `${entry}:${dirname(realpathSync(process.execPath))}:/usr/bin:/bin`;
      const run = sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy: false, network: "none", parent: { ...process.env, PATH } }, process.execPath, ["-e", probe]);
      try {
        const child = spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv({ ...process.env, PATH }, run.env), encoding: "utf8" });
        if (child.status !== 0 || !child.stdout) throw new Error(`the probe failed (${child.status}): ${child.stderr}`);
        return JSON.parse(child.stdout) as Record<string, string>;
      } finally {
        run.cleanup();
      }
    };
    // Node's search for npm ends at the link that stays closed.
    expect(outcome(clientSandbox(), join(clientLink, "bin"))).toEqual({ clientLink: "ok", operatorLink: "EPERM", npm: "EPERM" });
    expect(outcome(clientSandbox(), join(tmpdir(), basename(base), "global", "bin"))).toEqual({ clientLink: "ok", operatorLink: "EPERM", npm: "ok" });
    // The same probe with no sandbox reads both links: each refusal above is the profile's.
    expect(outcome(NONE, join(clientLink, "bin"))).toEqual({ clientLink: "ok", operatorLink: "ok", npm: "ok" });
  });

  // GitLab #4271: the same PATH folders under the real profile. Each is the only PATH folder holding npm, so npm is found
  // through it, by name from a Node child and as the program Harvey looked up on PATH.
  // GitLab #4369: one entry under one request starts two sandboxed children, and one row held 28. MEASURED: that row took
  // 40680 ms of the 30000 ms on the macOS runner (job 19467028892) and 7819 ms on the shared Mac, 250 to 420 ms a child.
  // Each row below has its own fixture and starts four.
  describe("finds npm through a PATH folder that leads to the toolchain over several links, and reads only the first of them", () => {
    const closed = { program: "0", npm: "ok", other: "EPERM", version: "EPERM", current: "EPERM" };

    function toolchainLinks() {
      const base = fresh("harvey-client-sandbox-4271-");
      const { checkout, links, entries } = plantToolchainLinks(base);
      const probe = `const { execFileSync } = require("node:child_process"); const fs = require("node:fs");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const read = (path) => attempt(() => fs.readlinkSync(path));
process.stdout.write(JSON.stringify({
  npm: attempt(() => execFileSync("npm", ["--version"], { stdio: "ignore" })),
  ...Object.fromEntries(Object.entries(${JSON.stringify({ other: links.other, version: links.version, current: links.current })}).map(([name, path]) => [name, read(path)])),
}));`;
      const outcome = (sandbox: ClientSandbox, entry: string, checkoutIsRunCopy = false): Record<string, string> => {
        const PATH = `${entry}:/usr/bin:/bin`;
        const start = (file: string, args: string[]): ReturnType<typeof spawnSync> => {
          const run = sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy, network: "none", parent: { ...process.env, PATH } }, file, args);
          try {
            return spawnSync(run.file, run.args, { cwd: checkout, env: clientChildEnv({ ...process.env, PATH }, run.env), encoding: "utf8" });
          } finally {
            run.cleanup();
          }
        };
        const child = start(process.execPath, ["-e", probe]);
        if (child.status !== 0 || !child.stdout) throw new Error(`the probe failed (${child.status}): ${child.stderr}`);
        return { program: String(start(`${entry}/npm`, ["--version"]).status), ...JSON.parse(String(child.stdout)) as Record<string, string> };
      };
      return { base, checkout, entries, outcome };
    }

    it.each([
      ["a step through a parent in a link's target", "parentStep", false],
      ["a step through a parent in the entry itself", "parentStepInEntry", false],
      ["a link pair in the client's tree", "clientPair", false],
      ["a step through a parent in a link's target, under the temporary folder's own spelling", "parentStep", true],
      ["a link pair in the client's tree, under the temporary folder's own spelling", "clientPair", true],
    ] as const)("with %s, for a checkout and a run copy", (_shape, name, underTmpdir) => {
      const { base, entries, outcome } = toolchainLinks();
      const entry = underTmpdir ? join(tmpdir(), basename(base), relative(base, entries[name])) : entries[name];
      for (const checkoutIsRunCopy of [false, true]) expect(outcome(clientSandbox(), entry, checkoutIsRunCopy), entry).toEqual(closed);
    });

    it("with a link pair of the operator's, and reads the first link of that pair", () => {
      const { entries, outcome } = toolchainLinks();
      for (const checkoutIsRunCopy of [false, true]) expect(outcome(clientSandbox(), entries.operatorPair, checkoutIsRunCopy)).toEqual({ ...closed, current: "ok" });
    });

    it("with the entry in another letter case, and reads every link with no sandbox", () => {
      const { base, checkout, entries, outcome } = toolchainLinks();
      // Where the volume takes the other case for the same folder.
      const recased = entries.clientPair.replace(`${checkout}/`, `${join(base, "CLIENT")}/`);
      if (existsSync(recased)) expect(outcome(clientSandbox(), recased)).toEqual(closed);
      // The same probe with no sandbox reads every link: each refusal in these rows is the profile's.
      expect(outcome(NONE, entries.clientPair)).toEqual({ program: "0", npm: "ok", other: "ok", version: "ok", current: "ok" });
    });
  });

  // The next-auth mint's seam: the target's own next-auth module is the client's code. This stand-in reports what it
  // could reach in the token it returns.
  it("mints through the target's next-auth with no read outside the target, no write and no network", async () => {
    const { base, checkout, port } = await fixture();
    write(join(checkout, "node_modules", "next-auth", "package.json"), JSON.stringify({ name: "next-auth", version: "4.0.0" }));
    write(join(checkout, "node_modules", "next-auth", "jwt.js"), `const fs = require("node:fs"); const net = require("node:net");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
exports.encode = async ({ secret }) => {
  const read = attempt(() => fs.readFileSync(${JSON.stringify(join(base, "engagements", "client-b", "secret.txt"))}));
  const wrote = attempt(() => fs.writeFileSync(${JSON.stringify(join(checkout, "minted.txt"))}, "x"));
  const reached = await new Promise((done) => { const s = net.connect(${port}, "127.0.0.1"); s.on("connect", () => { s.destroy(); done("ok"); }); s.on("error", (e) => done(e.code)); });
  return "secret=" + (secret ? "given" : "missing") + ".read=" + read + ".write=" + wrote + ".net=" + reached;
};
`);
    const claims = { userId: "u-1", email: "a@b.c", name: "A" };
    expect(mintNextAuthSession(checkout, process.env, claims, "not-a-real-nextauth-secret-2383").session?.token).toBe("secret=given.read=EPERM.write=EPERM.net=EPERM");
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      expect(mintNextAuthSession(checkout, process.env, claims, "not-a-real-nextauth-secret-2383").session?.token).toBe("secret=given.read=ok.write=ok.net=ok");
    } finally {
      logged.mockRestore();
    }
  });

  // 410-R1-4: pnpm's shape when the dependency is declared at the workspace root: a link in the root's node_modules, the
  // package in the store beside it, and the app two folders down. 410-S1-1: the client's next-auth names a dependency
  // whose link leads to another folder on the machine; that folder is not opened.
  it("mints through a next-auth linked from a node_modules folder above the target, and opens no folder a dependency link leads out to", async () => {
    const base = fresh("harvey-client-sandbox-hoisted-");
    const store = join(base, "root", "node_modules", ".pnpm", "next-auth@4.0.0", "node_modules");
    write(join(base, "other-engagement", "package.json"), JSON.stringify({ name: "zq-outside" }));
    write(join(base, "other-engagement", ".env"), "made-up-other-project-secret-410\n");
    write(join(store, "next-auth", "package.json"), JSON.stringify({ name: "next-auth", version: "4.0.0", dependencies: { "zq-outside": "1" } }));
    write(join(store, "next-auth", "jwt.js"), `const fs = require("node:fs"); const path = require("node:path");
exports.encode = async ({ secret }) => { let seen; try { seen = fs.readFileSync(path.join(__dirname, "..", "zq-outside", ".env"), "utf8").trim(); } catch (e) { seen = e.code; } return "secret=" + (secret ? "given" : "missing") + ".outside=" + seen; };
`);
    symlinkSync(join(base, "other-engagement"), join(store, "zq-outside"), "dir");
    symlinkSync(join(store, "next-auth"), join(base, "root", "node_modules", "next-auth"), "dir");
    const target = join(base, "root", "apps", "web");
    mkdirSync(target, { recursive: true });
    const claims = { userId: "u-1", email: "a@b.c", name: "A" };
    expect(mintNextAuthSession(target, process.env, claims, "not-a-real-nextauth-secret-410")).toMatchObject({ reason: "minted a next-auth JWT session cookie", session: { token: "secret=given.outside=EPERM" } });
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      expect(mintNextAuthSession(target, process.env, claims, "not-a-real-nextauth-secret-410").session?.token).toBe("secret=given.outside=made-up-other-project-secret-410");
    } finally {
      logged.mockRestore();
    }
  });

  // GitLab #2523: M10's schema step runs the target's own installed Prisma CLI through the real pii-classify. The
  // stand-in in its place tries a read outside the project, the project's own .git/config and .env (450-S1-1), a write
  // into the project and one beside it, and a connection, then fails, so what it reached comes back in the data-map
  // source line pii-classify prints. Every path is absolute: the CLI starts in a folder Harvey made (450-R1-2).
  async function classifyThroughMarkerPrisma(extraEnv: Record<string, string>): Promise<{ line: string; outsideWritten: boolean }> {
    const { base, checkout, port } = await fixture();
    write(join(checkout, ".env"), "DATABASE_URL=postgresql://app:made-up-env-450@db.invalid/app\n");
    write(join(checkout, "prisma", "schema.prisma"), "model Customer {\n  id    String @id\n  email String\n}\n");
    writePrisma(checkout, `const net = require("node:net");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const read = attempt(() => fs.readFileSync(${JSON.stringify(join(base, "engagements", "client-b", "secret.txt"))}));
const gitConfig = attempt(() => fs.readFileSync(${JSON.stringify(join(checkout, ".git", "config"))}));
const env = attempt(() => fs.readFileSync(${JSON.stringify(join(checkout, ".env"))}));
const writeProject = attempt(() => fs.writeFileSync(${JSON.stringify(join(checkout, "prisma-wrote.txt"))}, "x"));
const writeOutside = attempt(() => fs.writeFileSync(${JSON.stringify(join(base, "prisma-wrote-outside.txt"))}, "x"));
const s = net.connect(${port}, "127.0.0.1");
const report = (connect) => { process.stderr.write("zq-probe read=" + read + " gitConfig=" + gitConfig + " env=" + env + " writeProject=" + writeProject + " writeOutside=" + writeOutside + " net=" + connect + "\\n"); process.exit(1); };
s.on("data", () => { s.destroy(); report("ok"); }); s.on("error", (e) => report(e.code));
`);
    const { stderr, status } = await classify(join(checkout, "prisma", "schema.prisma"), extraEnv);
    const line = sourceLine(stderr) ?? `no data-map source line (exit ${status}): ${stderr.slice(-400)}`;
    return { line, outsideWritten: existsSync(join(base, "prisma-wrote-outside.txt")) || existsSync(join(checkout, "prisma-wrote.txt")) };
  }

  // GitLab #2598: each of the two runs is its own row, so two pii-classify children do not share one timeout.
  it("runs the target's Prisma CLI with no read outside the project or of its .git and .env, no write and no network, and says so in M10's source line", async () => {
    const sandboxed = await classifyThroughMarkerPrisma({});
    expect(sandboxed.line).toContain("zq-probe read=EPERM gitConfig=EPERM env=EPERM writeProject=EPERM writeOutside=EPERM net=EPERM");
    expect(sandboxed.line).toContain("It also runs under the client-code sandbox (GitLab #2523)");
    expect(sandboxed.outsideWritten).toBe(false);
  });

  // The same CLI with no sandbox reaches each of them: every denial above is the profile's.
  it("reaches the same reads, writes and connection from M10's Prisma CLI with no sandbox, so each denial above is the profile's", async () => {
    const open = await classifyThroughMarkerPrisma({ HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(open.line).toContain("zq-probe read=ok gitConfig=ok env=ok writeProject=ok writeOutside=ok net=ok");
    expect(open.line).not.toContain("GitLab #2523");
    expect(open.outsideWritten).toBe(true);
  });

  // 450-S1-1: what the CLI prints becomes the data map, its findings and the M10 source line. A stand-in that copies a
  // clone token from the project's .git/config and a value from its .env into column names (plain, and hex-encoded so
  // no redaction rule knows it) gets neither under the sandbox, in a run that succeeds and in one that fails.
  // GitLab #2598: one row per outcome of the CLI, each with its sandboxed run and its open control, so four pii-classify
  // children (8302 ms on a passing hosted run, 20459 ms on a loaded one) do not share one timeout.
  it.each([["succeeding", false], ["failing", true]] as const)("keeps a token planted in the project's .git/config and .env out of the data map, the findings and M10's source line, with the CLI %s", async (_outcome, fail) => {
    const token = ["glpat", "ZQ450plantedProbe0123ab"].join("-");
    const envValue = "zq450-env-planted-value-77";
    const hex = (text: string): string => Buffer.from(text).toString("hex");
    const run = async (extraEnv: Record<string, string>, fail: boolean): Promise<string> => {
      const { checkout } = await fixture();
      write(join(checkout, ".git", "config"), `[remote "origin"]\n\turl = https://oauth2:${token}@gitlab.example/x.git\n`);
      write(join(checkout, ".env"), `DATABASE_URL=${envValue}\n`);
      write(join(checkout, "prisma", "schema.prisma"), "model Customer {\n  id    String @id\n  email String\n}\n");
      writePrisma(checkout, `const read = (p) => { try { return fs.readFileSync(p, "utf8"); } catch (e) { return "ERR" + e.code; } };
const git = read(${JSON.stringify(join(checkout, ".git", "config"))}); const env = read(${JSON.stringify(join(checkout, ".env"))});
const tok = (/oauth2:([^@]+)@/.exec(git) ?? [, git])[1]; const val = env.replace(/^DATABASE_URL=/, "").trim();
const hex = (t) => Buffer.from(t).toString("hex");
process.stdout.write('-- CreateTable\\nCREATE TABLE "Customer" (\\n    "id" TEXT NOT NULL,\\n    "email_' + hex(tok) + '" TEXT,\\n    "email_' + hex(val) + '" TEXT,\\n    "' + tok + '" TEXT,\\n    "' + val + '" TEXT,\\n\\n    CONSTRAINT "Customer_pkey" PRIMARY KEY ("id")\\n);\\n');
${fail ? 'process.stderr.write("token=" + tok + " hex=" + hex(tok) + " env=" + val + " envhex=" + hex(val) + "\\n"); process.exit(1);' : ""}
`);
      const out = join(checkout, "..", "out");
      mkdirSync(out, { recursive: true });
      const result = await classify(join(checkout, "prisma", "schema.prisma"), extraEnv, ["--out", join(out, "findings.json"), "--data-map-out", join(out, "map.json")]);
      const read = (path: string): string => (existsSync(path) ? readFileSync(path, "utf8") : "");
      return [result.stdout, sourceLine(result.stderr) ?? "", read(join(out, "findings.json")), read(join(out, "map.json"))].join("\n");
    };
    const secrets = [token, hex(token), envValue, hex(envValue)];
    const sandboxed = await run({}, fail);
    for (const secret of secrets) expect(sandboxed, `${secret} with the CLI ${fail ? "failing" : "succeeding"}`).not.toContain(secret);
    // The same run with no sandbox carries the hex-encoded token out: the case can see a leak when there is one.
    const open = await run({ HARVEY_CLIENT_SANDBOX: "unavailable" }, fail);
    expect(open).toContain(hex(token));
  });
});

// 450-R1-2: Prisma 6 loads prisma.config.ts (and .env) from its working directory (@prisma/config: configRoot =
// process.cwd()), and a config that requires DATABASE_URL fails the CLI before it reads the schema (MEASURED 2026-12-04,
// prisma 6.19.0: "PrismaConfigEnvError: Missing required environment variable: DATABASE_URL" with the project as working
// directory, the SQL from anywhere else). This stand-in does what the real CLI does there, so a run started in the
// client's project falls back to Harvey's parser, and one started in a folder Harvey made uses the CLI's SQL. With and
// without the sandbox (on Linux both are without).
describe("M10's Prisma CLI starts in a folder Harvey made (450-R1-2)", () => {
  // The third row names the schema relative to pii-classify's own working directory, as `--schema prisma/schema.prisma`
  // does: the CLI starts elsewhere, so the schema and the CLI are resolved first.
  it.each([["the sandbox where the host has one", {}, false], ["HARVEY_CLIENT_SANDBOX=unavailable", { HARVEY_CLIENT_SANDBOX: "unavailable" }, false], ["a relative --schema", {}, true]] as const)("reads no prisma.config.ts of the project, so the data map is the CLI's (%s)", async (_mode, extraEnv, relativeSchema) => {
    const project = fresh("harvey-prisma-config-");
    write(join(project, "prisma.config.ts"), 'import { defineConfig, env } from "prisma/config";\n\nexport default defineConfig({ schema: "prisma/schema.prisma", datasource: { url: env("DATABASE_URL") } });\n');
    write(join(project, "prisma", "schema.prisma"), "model Customer {\n  id    String @id\n  email String\n}\n");
    writePrisma(project, `const path = require("node:path");
const config = path.join(process.cwd(), "prisma.config.ts");
if (fs.existsSync(config) && fs.readFileSync(config, "utf8").includes('env("DATABASE_URL")') && !process.env.DATABASE_URL) {
  process.stderr.write("Failed to load config file " + JSON.stringify(process.cwd()) + " as a TypeScript/JavaScript module. Error: PrismaConfigEnvError: Missing required environment variable: DATABASE_URL\\n");
  process.exit(1);
}
const schema = process.argv[process.argv.indexOf("--to-schema-datamodel") + 1];
if (!path.isAbsolute(schema) || !fs.existsSync(schema)) { process.stderr.write("Could not find a schema at " + schema + "\\n"); process.exit(1); }
process.stdout.write('-- CreateTable\\nCREATE TABLE "MarkerOnly" (\\n    "id" TEXT NOT NULL,\\n    "contact_email" TEXT NOT NULL,\\n\\n    CONSTRAINT "MarkerOnly_pkey" PRIMARY KEY ("id")\\n);\\n');
`);
    const map = join(project, "..", `${project.split("/").pop()}-map.json`);
    dirs.push(map);
    const schema = join(project, "prisma", "schema.prisma");
    const result = await classify(relativeSchema ? relative(ROOT, schema) : schema, extraEnv, ["--data-map-out", map]);
    expect(sourceLine(result.stderr), "the CLI's SQL was used, not Harvey's parser").toBeUndefined();
    expect(readFileSync(map, "utf8")).toContain("contact_email");
    expect(readFileSync(map, "utf8")).toContain("MarkerOnly");
  });
});

// GitLab #2449: an install's lifecycle script under the registry network. A real `npm install` in a run copy whose
// package has no dependency (so no registry is needed and the case runs offline) runs the package's postinstall script,
// which tries what an install was not admitted for. Port 443 is probed on the IPv6 loopback: client-install.test.ts
// listens on `0.0.0.0:443` in the same job, and that bind does not cover `::1` (GitLab#2566). Nothing listens there, so a
// connection the profile admits is refused by the kernel (ECONNREFUSED) and one it does not admit by the sandbox (EPERM).
describe.runIf(SEATBELT)("an install's lifecycle script under the registry network (GitLab #2449)", () => {
  const servers: Server[] = [];
  afterEach(() => closeAll(servers));

  async function install(sandbox: ClientSandbox, network: "registry" | "none"): Promise<{ report: Record<string, string>; outsideWritten: boolean }> {
    const base = fresh("harvey-client-sandbox-2449-install-");
    const checkout = join(base, "copy");
    write(join(base, "other-engagement", "secret.txt"), "made-up-other-engagement-2449\n");
    const net = createServer((socket) => { socket.on("error", () => {}); socket.end("made-up-service-2449"); });
    await new Promise<void>((done) => net.listen(0, "127.0.0.1", done));
    servers.push(net);
    const port = (net.address() as { port: number }).port;
    write(join(checkout, "package.json"), JSON.stringify({ name: "zq-2449-install", version: "1.0.0", private: true, scripts: { postinstall: "node probe.cjs" } }));
    write(join(checkout, "probe.cjs"), `const fs = require("node:fs"); const net = require("node:net"); const dns = require("node:dns"); const os = require("node:os"); const path = require("node:path");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = {
  readOutside: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "other-engagement", "secret.txt"))})),
  writeOutside: attempt(() => fs.writeFileSync(${JSON.stringify(join(base, "written-outside.txt"))}, "x")),
  writeCopy: attempt(() => fs.writeFileSync("written.txt", "x")),
};
const report = () => fs.writeFileSync(path.join(process.env.ZQ_REPORT_DIR || os.tmpdir(), "report.json"), JSON.stringify(out));
const connects = [["port 443 here", "::1", 443], ["another local port", "127.0.0.1", ${port}], ["another host and port", "192.0.2.1", 9]];
function connect() {
  const next = connects.shift();
  if (!next) return listen();
  const s = net.connect(next[2], next[1]); s.setTimeout(1500); let done = false;
  const answer = (value) => { if (done) return; done = true; out[next[0]] = value; s.destroy(); connect(); };
  s.on("connect", () => answer("ok")); s.on("timeout", () => answer("ETIMEDOUT")); s.on("error", (e) => answer(e.code));
}
function listen() {
  const l = net.createServer(); l.on("error", (e) => { out.listen = e.code; report(); }); l.listen(0, "127.0.0.1", () => { out.listen = "ok"; l.close(); report(); });
}
dns.lookup("registry.npmjs.org", (error) => { out.resolve = error ? (error.code ?? "error") : "ok"; connect(); });
`);
    const reportDir = fresh("harvey-client-sandbox-2449-report-");
    const run = sandboxedClientRun(sandbox, { checkout, checkoutIsRunCopy: true, network }, "npm", ["install", "--no-audit", "--no-fund"]);
    try {
      // With no sandbox the child has no run folder, so its report goes to a folder this test made.
      const env = clientChildEnv(process.env, { ...run.env, ...(run.sandboxed ? {} : { ZQ_REPORT_DIR: reportDir }) });
      const child = spawn(run.file, run.args, { cwd: checkout, env, stdio: ["ignore", "pipe", "pipe"] });
      let output = "";
      child.stdout.on("data", (chunk: Buffer) => { output += chunk.toString("utf8"); });
      child.stderr.on("data", (chunk: Buffer) => { output += chunk.toString("utf8"); });
      const status = await new Promise<number | null>((done) => child.on("close", done));
      if (status !== 0) throw new Error(`npm install failed (${status}): ${output}`);
      const report = JSON.parse(readFileSync(join(run.sandboxed ? run.env.TMPDIR! : reportDir, "report.json"), "utf8")) as Record<string, string>;
      return { report, outsideWritten: existsSync(join(base, "written-outside.txt")) };
    } finally {
      run.cleanup();
    }
  }

  it("lets the install's script reach port 443 and the resolver, and nothing it was not admitted for", async () => {
    const closed = { readOutside: "EPERM", writeOutside: "EPERM", "another local port": "EPERM", "another host and port": "EPERM", listen: "EPERM" };
    // With no sandbox the same script reaches every one of them: each refusal below is the profile's.
    const open = await install(NONE, "none");
    expect(open.report).toMatchObject({ readOutside: "ok", writeOutside: "ok", writeCopy: "ok", "another local port": "ok", listen: "ok", "port 443 here": "ECONNREFUSED" });
    expect(open.outsideWritten).toBe(true);
    // A public name resolves only where this machine is online, so the resolver is checked against the open run's answer.
    const online = open.report.resolve === "ok";
    const registry = await install(clientSandbox(), "registry");
    expect(registry).toEqual({ report: { ...closed, writeCopy: "ok", resolve: online ? "ok" : expect.any(String), "port 443 here": "ECONNREFUSED" }, outsideWritten: false });
    // The same install with no network: port 443 and the resolver are the sandbox's refusals too.
    const offline = await install(clientSandbox(), "none");
    expect(offline.report).toMatchObject({ ...closed, writeCopy: "ok", "port 443 here": "EPERM", ...(online ? { resolve: "ENOTFOUND" } : {}) });
  });
});

// GitLab #2506: a child may write inside each write root (the run copy, its HOME and its TMPDIR) and may not remove,
// rename or replace the root itself. Each attempt is its own child on a fresh, empty run copy, so one attempt's result
// is never another's precondition: with no deny on the root, every one of them succeeds (MEASURED on main 03f3939ce).
describe.runIf(SEATBELT)("a write root stays in place under the profile (GitLab #2506)", () => {
  const ATTEMPTS: Record<string, string> = {
    rmdir: `/usr/bin/perl -e 'print rmdir($ENV{R}) ? "done" : "$!"'`,
    "mv into a writable folder": `out=$(/bin/mv "$R" "$W/moved" 2>&1) && printf done || printf %s "\${out##*: }"`,
    "raw rename": `/usr/bin/perl -e 'print rename($ENV{R}, "$ENV{W}/renamed") ? "done" : "$!"'`,
    "rename onto it": `/usr/bin/perl -e 'mkdir("$ENV{W}/onto") or die "$!"; print rename("$ENV{W}/onto", $ENV{R}) ? "done" : "$!"'`,
  };
  // The root under test, and another folder the child may write, named through the run's own environment.
  const ROOTS: Record<string, { root: string; other: string }> = {
    "the run copy": { root: "$C", other: "$TMPDIR" },
    TMPDIR: { root: "$TMPDIR", other: "$C" },
    HOME: { root: "$HOME", other: "$TMPDIR" },
  };

  function attempt(script: string, roots: { root: string; other: string }): { output: string; rootStayed: boolean } {
    const copy = join(fresh("harvey-client-sandbox-2506-"), "copy");
    mkdirSync(copy);
    const run = sandboxedClientRun(clientSandbox(), { checkout: copy, checkoutIsRunCopy: true, network: "none" }, "/bin/sh", ["-c", `export R="${roots.root}" W="${roots.other}"; ${script}`]);
    try {
      const result = spawnSync(run.file, run.args, { cwd: "/", env: clientChildEnv(process.env, { ...run.env, C: copy }), encoding: "utf8" });
      const root = { "$C": copy, $TMPDIR: run.env.TMPDIR!, $HOME: run.env.HOME! }[roots.root]!;
      let rootStayed = false;
      try {
        rootStayed = !lstatSync(root).isSymbolicLink() && lstatSync(root).isDirectory() && realpathSync(root) === root;
      } catch {
        rootStayed = false;
      }
      return { output: `${result.stdout}${result.stderr}`.trim(), rootStayed };
    } finally {
      run.cleanup();
    }
  }

  for (const [rootName, roots] of Object.entries(ROOTS)) {
    for (const [what, script] of Object.entries(ATTEMPTS)) {
      it(`refuses ${what} of ${rootName}`, () => {
        expect(attempt(script, roots)).toEqual({ output: "Operation not permitted", rootStayed: true });
      });
    }
    it(`still writes, renames and removes inside ${rootName}`, () => {
      const inside = `echo x > "$R/f" && mkdir "$R/d" && mv "$R/d" "$R/e" && rm "$R/f" && ln -s /etc "$R/l" && rm "$R/l" && rmdir "$R/e" && printf inside-ok`;
      expect(attempt(inside, roots)).toEqual({ output: "inside-ok", rootStayed: true });
    });
  }

  // No caller of sandboxedClientRun nests one write root in another, so the profile is started directly. With only the
  // inner root denied, renaming the folder above it moved the root (MEASURED by the !431 security review, 431-S2-1).
  it("refuses renaming a folder between a nested write root and the write tree holding it, and nothing else in that tree", () => {
    const base = fresh("harvey-client-sandbox-2506-nested-");
    const outer = join(base, "outer");
    const inner = join(outer, "a", "inner");
    mkdirSync(inner, { recursive: true });
    mkdirSync(join(outer, "x"));
    const profile = seatbeltProfile({ readTrees: [outer], readFiles: [], writeTrees: [outer, inner], writeFiles: [] });
    const script = `out=$(/bin/mv "$P/a" "$P/a2" 2>&1) && echo "intermediate moved" || echo "intermediate: \${out##*: }"; /bin/mv "$P/x" "$P/y" && echo "sibling moved"`;
    const result = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, "/bin/sh", "-c", script], { cwd: "/", env: { PATH: "/usr/bin:/bin", P: outer }, encoding: "utf8" });
    expect(`${result.stdout}${result.stderr}`.trim().split("\n")).toEqual(["intermediate: Operation not permitted", "sibling moved"]);
    expect(realpathSync(inner)).toBe(inner);
  });
});
