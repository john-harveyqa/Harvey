// GitLab #2349 / #2352: the knip child's environment, its Seatbelt profile and the outward-link check. The enforcement
// cases start a real Node under the real profile and probe it with made-up values; they run where Seatbelt exists.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { clientReadAccess, detectKnipSandbox, harveyReadAccess, knipChildEnv, outwardKnipLinks, outwardLinkRefusal, seatbeltCommand, seatbeltProfile } from "./knip-sandbox.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fresh(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}

describe("knipChildEnv (GitLab #2349)", () => {
  it("passes no variable of the parent's but the locale, and starts PATH with the running Node", () => {
    const env = knipChildEnv("/run/home", "/run/tmp", {
      HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349", AWS_SECRET_ACCESS_KEY: "fake", NODE_OPTIONS: "--require /x.js", PATH: ".:/opt/bin", HOME: "/Users/op", LANG: "en_US.UTF-8", NODE_PATH: "/x",
    }, "/opt/node/bin/node");
    expect(env).toEqual({ PATH: "/opt/node/bin:/usr/bin:/bin", HOME: "/run/home", TMPDIR: "/run/tmp", LANG: "en_US.UTF-8" });
  });
});

describe("seatbeltProfile (GitLab #2349)", () => {
  it("denies by default and allows no network, and quotes a path whole", () => {
    const profile = seatbeltProfile({ readTrees: ['/a "b\\c'], readFiles: [], writeTrees: ["/w"], writeFiles: ["/w/v.json"] });
    expect(profile).toContain("(deny default)");
    expect(profile).not.toMatch(/network|mach-lookup|allow default/);
    expect(profile).toContain('(subpath "/a \\"b\\\\c")');
    expect(profile).toContain('(subpath "/w") (literal "/w/v.json")');
  });

  it("refuses a path holding a control character", () => {
    expect(() => seatbeltProfile({ readTrees: ["/a\nb"], readFiles: [], writeTrees: [], writeFiles: [] })).toThrow("control character");
  });
});

describe("clientReadAccess (GitLab #2349)", () => {
  it("opens the repository holding the run folder, and only named files and node_modules above it", () => {
    const base = fresh("harvey-knip-access-");
    mkdirSync(join(base, "repo", ".git"), { recursive: true });
    mkdirSync(join(base, "repo", "apps", "web"), { recursive: true });
    const access = clientReadAccess(join(base, "repo", "apps", "web"), "/nonexistent-home");
    expect(access.readTrees[0]).toBe(join(base, "repo"));
    expect(access.readTrees.slice(1).every((tree) => tree.endsWith("/node_modules"))).toBe(true);
    expect(access.readTrees).toContain(join(base, "node_modules"));
    expect(access.readFiles).toContain(join(base, "package.json"));
    expect(access.readFiles).not.toContain(base);
  });

  it("opens only the run folder when no repository holds it below the home folder", () => {
    const home = fresh("harvey-knip-home-");
    mkdirSync(join(home, ".git"));
    mkdirSync(join(home, "work", "target"), { recursive: true });
    expect(clientReadAccess(join(home, "work", "target"), home).readTrees[0]).toBe(join(home, "work", "target"));
  });
});

describe("outwardKnipLinks and its sentence (GitLab #2352)", () => {
  function tree(): { base: string; target: string } {
    const base = fresh("harvey-knip-links-");
    const target = join(base, "target");
    mkdirSync(join(target, "src", "node_modules"), { recursive: true });
    mkdirSync(join(base, "zq7-destination"));
    writeFileSync(join(base, "zq7-destination", "vite.config.ts"), "export default {};\n");
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    return { base, target };
  }

  it("finds a link to a file or folder outside the boundary, at any depth, and nothing else", () => {
    const { target } = tree();
    symlinkSync("../zq7-destination/vite.config.ts", join(target, "vite.config.ts"));
    symlinkSync("../../zq7-destination", join(target, "src", "linked"));
    symlinkSync("./a.ts", join(target, "src", "inside.ts"));
    symlinkSync("../missing", join(target, "dangling"));
    symlinkSync("../../../zq7-destination", join(target, "src", "node_modules", "dep"));
    expect(outwardKnipLinks(target, target)).toEqual(["src/linked", "vite.config.ts"]);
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

describe("detectKnipSandbox (GitLab #2349)", () => {
  it("reports no sandbox off macOS, or when the operator turns it off, with the reason", () => {
    expect(detectKnipSandbox("linux", undefined)).toEqual({ kind: "none", reason: "this host (linux) has no sandbox Harvey can apply" });
    expect(detectKnipSandbox("darwin", "unavailable")).toEqual({ kind: "none", reason: "the operator turned the sandbox off for this run" });
  });

  it.runIf(process.platform === "darwin")("finds Seatbelt on macOS", () => {
    expect(detectKnipSandbox("darwin", undefined)).toEqual({ kind: "seatbelt" });
  });
});

// The profile quality-scan writes, applied to a Node process standing in for knip's client-configuration code.
describe.runIf(process.platform === "darwin")("the Seatbelt profile, enforced (GitLab #2349)", () => {
  let server: Server | undefined;
  afterEach(() => new Promise<void>((done) => { if (server) server.close(() => done()); else done(); }));

  it("lets the child read its target and write its own folder, and denies the network, other folders and other writes", async () => {
    let connections = 0;
    server = createServer((socket) => { connections += 1; socket.destroy(); });
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    const port = (server.address() as { port: number }).port;
    const base = fresh("harvey-knip-seatbelt-");
    const target = join(base, "target");
    const run = join(base, "run");
    for (const dir of [target, join(run, "home"), join(run, "tmp"), join(base, "zq7-sibling")]) mkdirSync(dir, { recursive: true });
    writeFileSync(join(target, "own.txt"), "own");
    writeFileSync(join(base, "zq7-sibling", "secret.txt"), "made-up-secret-2349");
    const probe = join(target, "probe.mjs");
    writeFileSync(probe, `import { readFileSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
const attempt = (f) => { try { f(); return "allowed"; } catch (e) { return e.code; } };
const out = {
  ownRead: attempt(() => readFileSync(${JSON.stringify(join(target, "own.txt"))})),
  siblingRead: attempt(() => readFileSync(${JSON.stringify(join(base, "zq7-sibling", "secret.txt"))})),
  targetWrite: attempt(() => writeFileSync(${JSON.stringify(join(target, "written.txt"))}, "x")),
  tmpWrite: attempt(() => writeFileSync(${JSON.stringify(join(run, "tmp", "ok.txt"))}, "x")),
  token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ? "VISIBLE" : "absent",
  net: await new Promise((done) => { const s = connect(${port}, "127.0.0.1"); s.on("connect", () => { s.destroy(); done("allowed"); }); s.on("error", (e) => done(e.code)); }),
};
process.stdout.write(JSON.stringify(out));
`);
    const client = clientReadAccess(target, homedir());
    const harvey = harveyReadAccess(join(dirname(fileURLToPath(import.meta.url)), "..", ".."));
    const profilePath = join(run, "knip.sb");
    writeFileSync(profilePath, seatbeltProfile({
      readTrees: [...client.readTrees, ...harvey.readTrees, run], readFiles: [...client.readFiles, ...harvey.readFiles],
      writeTrees: [join(run, "home"), join(run, "tmp")], writeFiles: [],
    }));
    const command = seatbeltCommand(profilePath, process.execPath, [probe]);
    const result = spawnSync(command.file, command.args, { cwd: target, env: { ...knipChildEnv(join(run, "home"), join(run, "tmp")) }, encoding: "utf8" });
    expect(result.stderr).toBe("");
    expect(JSON.parse(result.stdout)).toEqual({ ownRead: "allowed", siblingRead: "EPERM", targetWrite: "EPERM", tmpWrite: "allowed", token: "absent", net: "EPERM" });
    expect(connections).toBe(0);
    expect(readFileSync(join(run, "tmp", "ok.txt"), "utf8")).toBe("x");
    // The same probe outside the sandbox reaches all of it, so each denial above is the profile's.
    const control = spawnSync(process.execPath, [probe], { cwd: target, env: { ...process.env, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349" }, encoding: "utf8" });
    expect(JSON.parse(control.stdout)).toMatchObject({ siblingRead: "allowed", targetWrite: "allowed", token: "VISIBLE", net: "allowed" });
  });
});
