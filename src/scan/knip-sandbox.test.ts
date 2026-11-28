// GitLab #2349 / #2352: the knip child's environment, its Seatbelt profile, the outward-link check and the verdict read.
// The enforcement cases start a real Node under the real profile and probe it with made-up values; they run where
// Seatbelt exists. Real operator paths are only asked about with access(), never opened or read (373 round 2).
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { clientReadAccess, detectKnipSandbox, harveyReadAccess, isHarveyCalibrationTarget, knipChildEnv, knipFailureKind, knipFailureSentence, outwardKnipLinks, outwardLinkRefusal, readChildFile, sanitizeKnipReport, seatbeltCommand, seatbeltProfile } from "./knip-sandbox.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");

const dirs: string[] = [];
afterEach(() => {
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

describe("knipChildEnv (GitLab #2349)", () => {
  it("passes no variable of the parent's but the locale, starts PATH with the running Node and empties OpenSSL's configuration", () => {
    const env = knipChildEnv("/run/home", "/run/tmp", {
      HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349", AWS_SECRET_ACCESS_KEY: "fake", NODE_OPTIONS: "--require /x.js", PATH: ".:/opt/bin", HOME: "/Users/op", LANG: "en_US.UTF-8", NODE_PATH: "/x", OPENSSL_CONF: "/op/openssl.cnf",
    }, "/opt/node/bin/node");
    expect(env).toEqual({ PATH: "/opt/node/bin:/usr/bin:/bin", HOME: "/run/home", TMPDIR: "/run/tmp", OPENSSL_CONF: "/dev/null", LANG: "en_US.UTF-8" });
  });
});

describe("seatbeltProfile (GitLab #2349)", () => {
  it("denies by default, allows no network, opens named devices and system folders only, and quotes a path whole", () => {
    const profile = seatbeltProfile({ readTrees: ['/a "b\\c'], readFiles: [], writeTrees: ["/w"], writeFiles: ["/w/v.json"] });
    expect(profile).toContain("(deny default)");
    expect(profile).not.toMatch(/network|mach-lookup|allow default/);
    expect(profile).toContain('(subpath "/a \\"b\\\\c")');
    expect(profile).toContain('(subpath "/w") (literal "/w/v.json")');
    // 373-S1-1: never the whole of /dev or /usr.
    expect(profile).not.toMatch(/\(subpath "\/dev"\)|\(subpath "\/usr"\)|\/usr\/local/);
    for (const device of ["/dev/null", "/dev/urandom", "/dev/random", "/dev/zero"]) expect(profile).toContain(`(literal "${device}")`);
    expect(profile).toContain('(subpath "/dev/fd")');
  });

  it("refuses a path holding a control character", () => {
    expect(() => seatbeltProfile({ readTrees: ["/a\nb"], readFiles: [], writeTrees: [], writeFiles: [] })).toThrow("control character");
  });
});

describe("clientReadAccess (373-S1-1, 373-R1-3)", () => {
  it("opens the boundary itself even inside an enclosing repository, and only node_modules and named files above it", () => {
    const base = fresh("harvey-knip-access-");
    mkdirSync(join(base, "engagements", ".git"), { recursive: true });
    mkdirSync(join(base, "engagements", "client-a"), { recursive: true });
    const access = clientReadAccess(join(base, "engagements", "client-a"), "/nonexistent-home");
    expect(access.readTrees[0]).toBe(join(base, "engagements", "client-a"));
    expect(access.readTrees.slice(1).every((tree) => tree.endsWith("/node_modules"))).toBe(true);
    expect(access.readTrees).not.toContain(join(base, "engagements"));
    expect(access.readFiles).toContain(join(base, "engagements", "package.json"));
  });

  it("refuses a boundary that is the home folder or holds it", () => {
    const home = fresh("harvey-knip-home-");
    mkdirSync(join(home, "work"));
    expect(() => clientReadAccess(home, home)).toThrow("home folder");
    expect(() => clientReadAccess(dirname(home), home)).toThrow("home folder");
    expect(clientReadAccess(join(home, "work"), home).readTrees[0]).toBe(join(home, "work"));
  });
});

/** A stand-in Harvey checkout: knip with one dependency, an unrelated package, a jiti cache and the settings module. */
function fakeHarvey(): string {
  const root = fresh("harvey-knip-fakeroot-");
  write(join(root, "node_modules", "knip", "package.json"), JSON.stringify({ name: "knip", dependencies: { "dep-a": "1" }, peerDependencies: { typescript: "5" } }));
  write(join(root, "node_modules", "dep-a", "package.json"), JSON.stringify({ name: "dep-a" }));
  write(join(root, "node_modules", "typescript", "package.json"), JSON.stringify({ name: "typescript" }));
  write(join(root, "node_modules", "unrelated", "package.json"), JSON.stringify({ name: "unrelated" }));
  write(join(root, "node_modules", ".cache", "jiti", "other-client-vitest.config.mjs"), "export default {};\n");
  write(join(root, "src", "scan", "knip-settings.ts"), 'import { x } from "./bound.js";\nexport const y = x;\n');
  write(join(root, "src", "scan", "bound.ts"), "export const x = 1;\n");
  write(join(root, "src", "secret.ts"), "export const s = 1;\n");
  write(join(root, ".env"), "MADE_UP=1\n");
  return root;
}

describe("harveyReadAccess (373-S1-1)", () => {
  it("opens knip's dependency closure and the settings module's imports, not node_modules, its .cache or the Node install", () => {
    const root = fakeHarvey();
    const access = harveyReadAccess(root, join(root, "src", "scan", "knip-settings.ts"));
    expect(access.readTrees).toEqual(["dep-a", "knip", "typescript"].map((name) => join(root, "node_modules", name)));
    expect(access.readFiles.slice(0, 2)).toEqual([join(root, "src", "scan", "bound.ts"), join(root, "src", "scan", "knip-settings.ts")]);
    const everything = [...access.readTrees, ...access.readFiles];
    for (const forbidden of [join(root, "node_modules"), join(root, "node_modules", ".cache"), join(root, "src"), join(root, ".env"), dirname(dirname(realpathSync(process.execPath)))]) {
      expect(everything).not.toContain(forbidden);
    }
  });
});

describe("outwardKnipLinks and its sentence (GitLab #2352, 373-R1-1)", () => {
  function tree(): { base: string; target: string } {
    const base = fresh("harvey-knip-links-");
    const target = join(base, "target");
    mkdirSync(join(target, "src", "node_modules"), { recursive: true });
    mkdirSync(join(base, "zq7-destination"));
    writeFileSync(join(base, "zq7-destination", "vite.config.ts"), "export default {};\n");
    writeFileSync(join(base, "zq7-destination", "python"), "#!/bin/sh\n");
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    return { base, target };
  }

  it("finds a link to a loadable file or a folder outside the boundary, at any depth, and nothing else", () => {
    const { target } = tree();
    symlinkSync("../zq7-destination/vite.config.ts", join(target, "vite.config.ts"));
    symlinkSync("../../zq7-destination", join(target, "src", "linked"));
    symlinkSync("./a.ts", join(target, "src", "inside.ts"));
    symlinkSync("../missing", join(target, "dangling"));
    symlinkSync("../../../zq7-destination", join(target, "src", "node_modules", "dep"));
    mkdirSync(join(target, ".venv", "bin"), { recursive: true });
    symlinkSync("../../../zq7-destination/python", join(target, ".venv", "bin", "python"));
    expect(outwardKnipLinks(target, target)).toEqual(["src/linked", "vite.config.ts"]);
  });

  it("leaves out what knip's .gitignore handling ignores", () => {
    const { target } = tree();
    mkdirSync(join(target, "build"));
    symlinkSync("../../zq7-destination", join(target, "build", "out"));
    symlinkSync("../zq7-destination/vite.config.ts", join(target, "vite.config.ts"));
    expect(outwardKnipLinks(target, target, (path) => path.startsWith(join(target, "build")))).toEqual(["vite.config.ts"]);
  });

  it("answers the folder itself when it is a link out of the boundary", () => {
    const { base, target } = tree();
    symlinkSync("../zq7-destination", join(target, "member"));
    expect(outwardKnipLinks(join(target, "member"), target)).toEqual([""]);
    expect(outwardKnipLinks(target, base)).toEqual([]);
  });

  it("names the first place inside the target and counts the rest, never a place above it", () => {
    expect(outwardLinkRefusal(["vite.config.ts", "src/linked"])).toBe("the project holds a link at \"vite.config.ts\" (and 1 other link(s) like it) that leads outside the project, which the dead-code engine would follow and could run a file through, so the dead-code pass was not run; remove the link, or audit the folder it leads to as its own target");
    expect(outwardLinkRefusal([undefined])).toMatch(/^the project holds a link that leads outside/);
  });
});

describe("readChildFile (373-S1-3)", () => {
  it("reads a small regular file, and nothing through a link, from a FIFO or over the size limit", () => {
    const base = fresh("harvey-knip-verdict-");
    writeFileSync(join(base, "verdict.json"), '{"notApplied":[]}');
    writeFileSync(join(base, "outside.json"), '{"refusal":"made-up"}');
    symlinkSync(join(base, "outside.json"), join(base, "linked.json"));
    writeFileSync(join(base, "big.json"), "x".repeat(64 * 1024 + 1));
    expect(spawnSync("/usr/bin/mkfifo", [join(base, "fifo.json")]).status).toBe(0);
    expect(readChildFile(join(base, "verdict.json"))).toBe('{"notApplied":[]}');
    expect(readChildFile(join(base, "linked.json"))).toBeUndefined();
    const started = Date.now();
    expect(readChildFile(join(base, "fifo.json"))).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(readChildFile(join(base, "big.json"))).toBeUndefined();
    expect(readChildFile(join(base, "absent.json"))).toBeUndefined();
  });
});

describe("isHarveyCalibrationTarget (373-R1-4)", () => {
  it("vouches for Harvey's calibration target and what is inside it, by real path, and nothing else", () => {
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets", "calibration"), REPO_ROOT)).toBe(true);
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets", "calibration", "dead"), REPO_ROOT)).toBe(true);
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets"), REPO_ROOT)).toBe(false);
    expect(isHarveyCalibrationTarget(fresh("harvey-knip-calibration-copy-"), REPO_ROOT)).toBe(false);
  });
});

describe("detectKnipSandbox (GitLab #2349, 373-R1-2)", () => {
  it("reports no sandbox off macOS, or when the operator turns it off, with the reason", () => {
    expect(detectKnipSandbox({ platform: "linux", override: undefined })).toEqual({ kind: "none", reason: "this host (linux) has no sandbox Harvey can apply" });
    expect(detectKnipSandbox({ platform: "darwin", override: "unavailable" })).toEqual({ kind: "none", reason: "the operator turned the sandbox off for this run" });
  });

  it.runIf(SEATBELT)("finds Seatbelt when the running Node starts under the profile, and lists the Node binary", () => {
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined });
    expect(sandbox.kind).toBe("seatbelt");
    expect(sandbox.kind === "seatbelt" && sandbox.nodeFiles).toContain(realpathSync(process.execPath));
  });

  // The probe runs the given runtime itself under the profile: a stand-in that reads a file outside every allowed folder
  // starts outside the sandbox and fails inside it.
  it.runIf(SEATBELT)("reports no sandbox, naming no path, when the runtime does not start under the profile", () => {
    const base = fresh("harvey-knip-standin-");
    writeFileSync(join(base, "outside.txt"), "made-up\n");
    const standIn = join(base, "node");
    writeFileSync(standIn, `#!/bin/sh\n/bin/cat ${JSON.stringify(join(base, "outside.txt"))} > /dev/null\n`);
    chmodSync(standIn, 0o755);
    expect(spawnSync(standIn, ["-e", "0"]).status).toBe(0);
    expect(detectKnipSandbox({ platform: "darwin", override: undefined, execPath: standIn })).toEqual({ kind: "none", reason: "the Node runtime did not start inside the sandbox (exit 1)" });
  });

  // 373-R1-2: Homebrew's Node loads its libraries from /opt/homebrew and reads its OpenSSL configuration at start.
  it.runIf(SEATBELT && existsSync("/opt/homebrew/bin/node"))("starts a Homebrew Node under the profile, with the libraries it loads", () => {
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined, execPath: "/opt/homebrew/bin/node" });
    expect(sandbox.kind).toBe("seatbelt");
    expect(sandbox.kind === "seatbelt" && sandbox.nodeFiles.some((file) => file.startsWith("/opt/homebrew/") && file.endsWith(".dylib"))).toBe(true);
  });
});

// The profile quality-scan writes, applied to a Node process standing in for knip's client-configuration code.
describe.runIf(SEATBELT)("the Seatbelt profile, enforced (GitLab #2349, 373-S1-1)", () => {
  let server: Server | undefined;
  afterEach(() => new Promise<void>((done) => { if (server) server.close(() => done()); else done(); }));

  it("lets the child read its target, devices it needs and knip's closure, and denies everything listed in round 1", async () => {
    let connections = 0;
    server = createServer((socket) => { connections += 1; socket.destroy(); });
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    const port = (server.address() as { port: number }).port;
    const base = fresh("harvey-knip-seatbelt-");
    const harvey = fakeHarvey();
    const target = join(base, "engagements", "client-a");
    const run = join(base, "run");
    mkdirSync(join(base, "engagements", ".git"), { recursive: true });
    for (const dir of [target, join(run, "home"), join(run, "tmp")]) mkdirSync(dir, { recursive: true });
    writeFileSync(join(target, "own.txt"), "own");
    writeFileSync(join(base, "engagements", "client-b.txt"), "made-up-other-engagement-2349");
    const nodePrefix = dirname(dirname(realpathSync(process.execPath)));
    const ttys = ["/dev/ttys000", "/dev/ttys001", "/dev/console"].filter((tty) => existsSync(tty));
    const probe = join(target, "probe.mjs");
    writeFileSync(probe, `import { accessSync, constants, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { connect } from "node:net";
const attempt = (f) => { try { f(); return "allowed"; } catch (e) { return e.code; } };
const readable = (path) => attempt(() => accessSync(path, constants.R_OK));
const out = {
  ownRead: attempt(() => readFileSync(${JSON.stringify(join(target, "own.txt"))})),
  enclosingRepository: attempt(() => readFileSync(${JSON.stringify(join(base, "engagements", "client-b.txt"))})),
  knipClosure: attempt(() => readFileSync(${JSON.stringify(join(harvey, "node_modules", "dep-a", "package.json"))})),
  unrelatedPackage: attempt(() => readFileSync(${JSON.stringify(join(harvey, "node_modules", "unrelated", "package.json"))})),
  jitiCache: attempt(() => readdirSync(${JSON.stringify(join(harvey, "node_modules", ".cache", "jiti"))})),
  harveyEnv: attempt(() => readFileSync(${JSON.stringify(join(harvey, ".env"))})),
  nodePrefix: attempt(() => readdirSync(${JSON.stringify(nodePrefix)})),
  usrLocal: readable("/usr/local"),
  ttys: ${JSON.stringify(ttys)}.map(readable),
  devNull: attempt(() => readFileSync("/dev/null")),
  random: attempt(() => randomBytes(8)),
  targetWrite: attempt(() => writeFileSync(${JSON.stringify(join(target, "written.txt"))}, "x")),
  tmpWrite: attempt(() => writeFileSync(${JSON.stringify(join(run, "tmp", "ok.txt"))}, "x")),
  token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ? "VISIBLE" : "absent",
  net: await new Promise((done) => { const s = connect(${port}, "127.0.0.1"); s.on("connect", () => { s.destroy(); done("allowed"); }); s.on("error", (e) => done(e.code)); }),
};
process.stdout.write(JSON.stringify(out));
`);
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined });
    if (sandbox.kind !== "seatbelt") throw new Error(sandbox.reason);
    const client = clientReadAccess(target, homedir());
    const harveyAccess = harveyReadAccess(harvey, join(harvey, "src", "scan", "knip-settings.ts"));
    const profilePath = join(run, "knip.sb");
    writeFileSync(profilePath, seatbeltProfile({
      readTrees: [...client.readTrees, ...harveyAccess.readTrees, run], readFiles: [...client.readFiles, ...harveyAccess.readFiles, ...sandbox.nodeFiles],
      writeTrees: [join(run, "home"), join(run, "tmp")], writeFiles: [],
    }));
    const command = seatbeltCommand(profilePath, process.execPath, [probe]);
    const result = spawnSync(command.file, command.args, { cwd: target, env: knipChildEnv(join(run, "home"), join(run, "tmp")), encoding: "utf8" });
    expect(result.stderr).toBe("");
    expect(JSON.parse(result.stdout)).toEqual({
      ownRead: "allowed", enclosingRepository: "EPERM", knipClosure: "allowed", unrelatedPackage: "EPERM", jitiCache: "EPERM", harveyEnv: "EPERM",
      nodePrefix: "EPERM", usrLocal: existsSync("/usr/local") ? "EPERM" : "ENOENT", ttys: ttys.map(() => "EPERM"), devNull: "allowed", random: "allowed",
      targetWrite: "EPERM", tmpWrite: "allowed", token: "absent", net: "EPERM",
    });
    expect(connections).toBe(0);
    expect(readFileSync(join(run, "tmp", "ok.txt"), "utf8")).toBe("x");
    // The same probe outside the sandbox reaches what it was denied, so each denial above is the profile's.
    const control = spawnSync(process.execPath, [probe], { cwd: target, env: { ...process.env, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349" }, encoding: "utf8" });
    expect(JSON.parse(control.stdout)).toMatchObject({ enclosingRepository: "allowed", unrelatedPackage: "allowed", jitiCache: "allowed", nodePrefix: "allowed", targetWrite: "allowed", token: "VISIBLE", net: "allowed" });
  });
});

// !373 373-S2-1: the client's configuration can write a whole knip report of its own; a name reaches a finding only when
// it occurs in the file it cites inside the project.
describe("sanitizeKnipReport (373-S2-1)", () => {
  function project(): string {
    const target = fresh("harvey-knip-report-");
    write(join(target, "src", "used.ts"), "export const realExport = 1;\nexport type RealType = string;\nexport enum Colour { Red }\n");
    write(join(target, "src", "dead.ts"), "export const dead = 1;\n");
    write(join(target, "package.json"), JSON.stringify({ name: "p", dependencies: { "left-pad": "1" }, devDependencies: { vitest: "1" }, scripts: { build: "tsx build.ts" } }));
    return target;
  }

  it("keeps names that occur in the cited file and drops and counts every other one", () => {
    const target = project();
    const leak = "ZQLEAK pid 4242 argv: /Users/op/other-client/run.sh";
    const { report, dropped } = sanitizeKnipReport({
      files: ["src/dead.ts", "src/absent.ts", "../outside.ts", "/etc/hosts"],
      issues: [
        { file: "src/used.ts", owners: [{ name: "@op" }], exports: [{ name: "realExport", line: 1, col: 1 }, { name: leak, line: 1 }], types: [{ name: "RealType", line: 2 }],
          enumMembers: { Colour: [{ name: "Red", line: 3 }, { name: leak, line: 3 }], [leak]: [{ name: "x", line: 1 }] }, duplicates: [[{ name: "realExport", line: 1 }], [{ name: leak, line: 1 }]],
          unlisted: [{ name: leak, line: 1 }] },
        { file: "package.json", exports: [], types: [], dependencies: [{ name: "left-pad", line: 1 }, { name: leak, line: 1 }], devDependencies: [{ name: "vitest", line: 1 }], binaries: [{ name: "tsx" }, { name: leak }] },
        { file: "src/absent.ts", exports: [{ name: "x", line: 1 }], types: [] },
      ],
    }, target, target);
    expect(report.files).toEqual(["src/dead.ts"]);
    expect(report.issues).toEqual([
      { file: "src/used.ts", exports: [{ name: "realExport", line: 1 }], types: [{ name: "RealType", line: 2 }], unlisted: [], duplicates: [[{ name: "realExport", line: 1 }]], enumMembers: { Colour: [{ name: "Red", line: 3 }] } },
      { file: "package.json", exports: [], types: [], dependencies: [{ name: "left-pad", line: 1 }], devDependencies: [{ name: "vitest", line: 1 }], binaries: [{ name: "tsx" }] },
    ]);
    expect(JSON.stringify(report)).not.toContain("ZQLEAK");
    // 3 files, 1 owner, 1 export, 1 enum member, 1 enum, 1 duplicate cluster, 1 unlisted, 1 dependency, 1 binary, 1 entry of the absent file.
    expect(dropped).toBe(12);
  });

  it("does not take a dependency that only occurs elsewhere in package.json", () => {
    const target = project();
    const { report, dropped } = sanitizeKnipReport({ files: [], issues: [{ file: "package.json", exports: [], types: [], dependencies: [{ name: "build", line: 1 }] }] }, target, target);
    expect(report.issues[0]!.dependencies).toEqual([]);
    expect(dropped).toBe(1);
  });
});

// !373 373-R2-2: the child's output chooses one of Harvey's sentences and is never quoted.
describe("knipFailureKind and knipFailureSentence (373-R2-2)", () => {
  it.each([
    ["ERROR: Error loading /x/vitest.config.ts\nReason: Cannot find module 'vitest/config'", true, "not-installed"],
    ["Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'vite'", false, "not-installed"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: EPERM: operation not permitted, open '/y/packages/config/vitest.mjs'", true, "sandbox-denied"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: EPERM: operation not permitted, open '/y'", false, "config-load"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: boom", true, "config-load"],
    ["Segmentation fault", true, "other"],
  ] as const)("classifies %j (sandboxed %s) as %s", (output, sandboxed, kind) => {
    expect(knipFailureKind(output, sandboxed)).toBe(kind);
  });

  it("names the remedy for each kind and quotes nothing", () => {
    expect(knipFailureSentence("not-installed", "")).toBe("a configuration file imports a package that is not installed, so the dead-code engine could not load it; install the project's dependencies (npm, pnpm or yarn install) and re-run for plugin-resolved findings; the engine's own output is kept in the operator's log, not quoted here");
    expect(knipFailureSentence("sandbox-denied", "")).toContain("audit from the repository root");
    expect(knipFailureSentence("config-load", "")).toContain("failed to load");
    expect(knipFailureSentence("other", " (exit 2)")).toBe("the dead-code engine stopped with an error (exit 2) while loading or analysing the project; the engine's own output is kept in the operator's log, not quoted here");
  });
});
