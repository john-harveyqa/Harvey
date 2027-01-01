import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { inspect } from "node:util";
import ts from "typescript";
import { deflateSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { readAiAuthorshipHistory } from "./ai-authorship-history.js";
import { cloneClientRepository, runClientGit, runClientGitAsync } from "./client-git.js";
import { readNamesSafe } from "./fs-walk.js";
import type { VitalsReport } from "./hotspot-scan.js";
import { gitProbeRefusal, gitRefusalOf } from "./scan/git-probe.js";
import { gitRefusalSummary, pushLineWithoutClientText, withoutClientText } from "./scan/git-refusal.js";
import { prepareVitalsRun, vitalsAvailability, vitalsAvailabilityFinding } from "./vitals-history.js";

// GitLab #2494: git echoes a client's own configuration value in its refusal ("bad numeric config value '<value>' for
// 'index.threads'"), and Node puts a failed child's whole stderr in the thrown error's message and its fields. A scan CLI
// that let such an error reach its default handler, or printed `error.stderr`, wrote the client's value to the operator's
// terminal and, through a child's output, into a not-assessed reason. Every value below is made up and lives only in a
// repository this test creates.
const ROOT = new URL("..", import.meta.url).pathname;
const TSX = join(ROOT, "tools/harvey-tsx");
const CREDENTIAL = "lettersonlypassword";
const roots: string[] = [];
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });

const scratch = (): string => { const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-refusal-text-"))); roots.push(root); return root; };
// Each variant is a configuration value git reads at a different point, so a different command fails: rev-parse (the
// launcher's own configuration read and the probes), `ls-files` after rev-parse succeeded (index.threads), and `log`.
function plantedRepo(root: string, key: string, value: string): string {
  const dir = join(root, "client repo");
  mkdirSync(dir);
  execFileSync("git", ["init", "-q", dir]);
  // A tracked file, added before the value is set: git reads `index.threads` only for an index that has entries.
  writeFileSync(join(dir, "a.txt"), "one\n");
  execFileSync("git", ["add", "a.txt"], { cwd: dir });
  execFileSync("git", ["config", key, value], { cwd: dir });
  return dir;
}
const OBJECT_FORMAT = ["extensions.objectformat", `/srv/a: password: ${CREDENTIAL}`] as const;
const INDEX_THREADS = ["index.threads", `password: ${CREDENTIAL}`] as const;

interface Run { stdout: string; stderr: string; status: number | null }
function child(script: string, args: string[], env: NodeJS.ProcessEnv = {}): Promise<Run> {
  return new Promise((resolve) => {
    execFile(TSX, [script, ...args], { encoding: "utf8", env: { ...process.env, ...env }, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      resolve({ stdout, stderr, status: error === null ? 0 : typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : null });
    });
  });
}
const cli = (name: string): string => join(ROOT, "src/cli", name);
const hiddenValue = (text: string): void => {
  expect(text).not.toContain(CREDENTIAL);
  expect(text).not.toContain("/srv/a");
};
// An error's text names no repository path either; a CLI's own banner may print the path its operator typed.
const hidden = (text: string, dir: string): void => {
  hiddenValue(text);
  expect(text).not.toContain(dir);
};

describe("the error runClientGit throws prints no part of git's stderr (GitLab #2494)", () => {
  const everyWayToPrint = (error: unknown): string[] => {
    const failure = error as Error & Record<string, unknown>;
    return [failure.message, String(error), failure.stack ?? "", inspect(error, { depth: 6 }), JSON.stringify(error, Object.getOwnPropertyNames(error).filter((name) => name !== "stderr" && name !== "stdout" && name !== "output")), JSON.stringify(Object.entries(failure))];
  };

  it.each([
    ["the launcher's own configuration read", OBJECT_FORMAT],
    ["a command after the launcher's read", INDEX_THREADS],
  ] as const)("runClientGit, %s", (_where, [key, value]) => {
    const dir = plantedRepo(scratch(), key, value);
    let thrown: unknown;
    try { runClientGit(dir, key === "index.threads" ? ["ls-files", "-z"] : ["rev-parse", "--show-toplevel"]); } catch (error) { thrown = error; }
    expect(thrown).toBeInstanceOf(Error);
    for (const text of everyWayToPrint(thrown)) hidden(text, dir);
    // The callers that classify a failure by git's text still get it.
    expect(String((thrown as { stderr: unknown }).stderr)).toContain("fatal: ");
    expect(Object.keys(thrown as object)).not.toContain("stderr");
    // GitLab #4160: a caller that prints git's refusal gets its first line alone, with the client's text taken out.
    expect(gitProbeRefusal(thrown)).toMatch(/^(?:fatal|error): /);
    expect((thrown as Error).message).toMatch(/^git (?:rev-parse|ls-files|config) failed \(exit 128\): (?:fatal|error): /);
  });

  // GitLab #2495: a quoted value of several words with a short first word printed whole through the summary. GitLab
  // #4160: the quoted value is the client's, so none of it prints now.
  it("runClientGit, a quoted credential of several words in a boolean git rejects", () => {
    const dir = plantedRepo(scratch(), "core.bare", `password="ab Qz7 ${CREDENTIAL}"`);
    let thrown: unknown;
    try { runClientGit(dir, ["rev-parse", "--show-toplevel"]); } catch (error) { thrown = error; }
    expect(thrown).toBeInstanceOf(Error);
    expect(String((thrown as { stderr: unknown }).stderr), "git echoes the value").toContain(CREDENTIAL);
    for (const text of everyWayToPrint(thrown)) {
      hidden(text, dir);
      expect(text).not.toContain("Qz7");
    }
    expect((thrown as Error).message).toMatch(/^git (?:rev-parse|config) failed \(exit 128\): fatal: bad boolean config value '\[withheld\]' for 'core\.bare'$/);
  });

  it("runClientGitAsync, a command after the launcher's read", async () => {
    const dir = plantedRepo(scratch(), ...INDEX_THREADS);
    const thrown: unknown = await runClientGitAsync(dir, ["ls-files", "-z"]).then(() => undefined, (error: unknown) => error);
    expect(thrown).toBeInstanceOf(Error);
    for (const text of everyWayToPrint(thrown)) hidden(text, dir);
    expect(String((thrown as { stderr: unknown }).stderr)).toContain("fatal: ");
    expect(Object.keys(thrown as object)).not.toContain("stderr");
  });

  it("still tells a non-repository from a refusal, and carries the exit status", () => {
    const dir = join(scratch(), "plain");
    mkdirSync(dir);
    let thrown: unknown;
    try { runClientGit(dir, ["rev-parse", "--show-toplevel"], { stderr: "pipe" }); } catch (error) { thrown = error; }
    // Outside a repository git's own "not a git repository" is the expected answer, and nothing in the error hides that.
    const refusal = gitProbeRefusal(thrown);
    expect(refusal === undefined || /not a git repository/.test(refusal)).toBe(true);
    expect((thrown as { status?: number }).status).toBe(128);
  });
});

// GitLab #4160: git's message about a path it does not open quotes the path, and a `commondir` is the client's text.
describe("a git refusal prints nothing a client wrote under .git (GitLab #4160)", () => {
  const MARKER = "Zq4160Marker";
  const repository = (arrange: (gitDir: string) => void): string => {
    const dir = join(scratch(), "repo");
    execFileSync("git", ["init", "-q", dir]);
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "one"], { cwd: dir });
    arrange(join(dir, ".git"));
    return dir;
  };
  /** `length` links in `.git`, each to the one before it, with a commondir that goes through the last. */
  const chain = (length: number) => (gitDir: string): void => {
    mkdirSync(join(gitDir, MARKER));
    for (let at = 1; at <= length; at++) symlinkSync(at === 1 ? MARKER : `${MARKER}${at - 1}`, join(gitDir, `${MARKER}${at}`));
    writeFileSync(join(gitDir, "commondir"), `${MARKER}${length}/..\n`);
  };
  const LAYOUTS = {
    "an over-long commondir": (gitDir: string) => writeFileSync(join(gitDir, "commondir"), `${MARKER.repeat(534)}\n`),
    "a commondir through a link that names itself": (gitDir: string) => {
      symlinkSync(`${MARKER}Loop`, join(gitDir, `${MARKER}Loop`));
      writeFileSync(join(gitDir, "commondir"), `${MARKER}Loop/x\n`);
    },
    "a commondir through one link more than git follows": chain(34),
  } as const;
  const raw = (dir: string): string => {
    try {
      execFileSync("git", ["rev-parse", "--git-common-dir"], { cwd: dir, encoding: "utf8", stdio: "pipe" });
    } catch (error) {
      return String((error as { stderr: unknown }).stderr);
    }
    return "";
  };

  it.each(Object.entries(LAYOUTS))("%s: the error, SEC-TH-GH-00's reason and M3-AVAILABILITY-00 name the entry and none of its text", (_layout, arrange) => {
    const dir = repository(arrange);
    expect(raw(dir), "git itself quotes the client's text").toContain(MARKER);
    let thrown: unknown;
    try { runClientGit(dir, ["rev-parse", "--show-toplevel"]); } catch (error) { thrown = error; }
    const prepared = prepareVitalsRun({ targetDir: dir, toolVersion: "0.2.0", cacheRoot: join(scratch(), "cache") });
    let row: string;
    try {
      row = vitalsAvailabilityFinding(vitalsAvailability({} as VitalsReport, prepared.binding)).evidence;
    } finally {
      prepared.cleanup();
    }
    for (const text of [(thrown as Error).message, inspect(thrown, { depth: 6 }), gitRefusalOf(dir) ?? "", row]) {
      expect(text).not.toContain(MARKER);
      expect(text).toContain(".git/commondir names a path git does not open");
    }
  });

  it("still reads a commondir through as many links as git follows", () => {
    const dir = repository(chain(33));
    expect(raw(dir)).toBe("");
    expect(runClientGit(dir, ["rev-parse", "--is-inside-work-tree"]).trim()).toBe("true");
  });

  // The other layer, for a message no check reaches before git does: what git printed for the layouts above.
  it.each(Object.entries(LAYOUTS))("withholds the quoted path in git's own message for %s", (_layout, arrange) => {
    const dir = repository(arrange);
    const printed = withoutClientText(raw(dir), new Set([dir]), "rev-parse");
    expect(printed).not.toContain(MARKER);
    // git cuts an over-long message short, which leaves its quote open.
    expect(printed).toMatch(/^fatal: (?:Invalid path|More than 32 nested symlinks on path) '(?:\(local path\)'|\[withheld\])$/);
  });

  it.each([
    ["a quoted value that holds quotes and a line end", `fatal: bad boolean config value 'a' Zq4160Marker 'b\nZq4160Marker' for 'core.bare'`, "fatal: bad boolean config value '[withheld]"],
    ["a value that ends the line like git's own words", `fatal: bad boolean config value 'x' for 'Zq4160Marker.Confidential'\nmore' for 'core.bare'`, "fatal: bad boolean config value '[withheld]' for '[withheld]'"],
    ["a value that ends the line with a key git reads", `fatal: bad boolean config value 'x' for 'core.pager'\nmore' for 'core.bare'`, "fatal: bad boolean config value '[withheld]' for '[withheld]'"],
    ["the key the value belongs to", "fatal: bad numeric config value 'Zq4160Marker' for 'index.threads': invalid unit", "fatal: bad numeric config value '[withheld]' for 'index.threads': invalid unit"],
    ["a key named first", "error: invalid value for 'extensions.objectformat': 'Zq4160Marker'", "error: invalid value for 'extensions.objectformat': '[withheld]'"],
    ["a path printed bare, with git's reason", "fatal: failed to read /elsewhere/Zq4160Marker: Permission denied", "fatal: failed to read (local path): Permission denied"],
    ["a ref's name", "fatal: bad object refs/heads/Zq4160Marker", "fatal: bad object [withheld]"],
    ["a fixed entry of the repository", "fatal: failed to read /repo/.git/commondir: Too many levels of symbolic links", "fatal: failed to read /repo/.git/commondir: Too many levels of symbolic links"],
    ["the repository itself", "fatal: detected dubious ownership in repository at '/repo'", "fatal: detected dubious ownership in repository at '/repo'"],
    ["a value printed bare after a label", "error: invalid color value: Zq4160Marker two", "error: invalid color value: [withheld]"],
    ["a value printed bare after the key", "error: malformed value for push.default: Zq4160Marker", "error: malformed value for push.default: [withheld]"],
    ["a date format", "fatal: unknown date format Zq4160Marker", "fatal: unknown date format [withheld]"],
    ["a wording Harvey does not know", "error: Zq4160Marker is a new message of some later git: .git/index", "error: git log gave a message Harvey does not print, because it can quote files the client wrote"],
    ["a line with no severity", "Zq4160Marker says something", "fatal: git log gave a message Harvey does not print, because it can quote files the client wrote"],
    ["a later line, when the first is not a wording", "Zq4160Marker says something\nfatal: index file corrupt", "fatal: index file corrupt"],
    ["an index entry's format", "error: unknown index entry format 0x45450000", "error: unknown index entry format 0x[withheld]"],
    ["a pack index of a later version", "error: index file /elsewhere/objects/pack/Zq4160Marker.idx is version 9 and is not supported by this binary (try upgrading GIT to a newer version)", "error: index file (pack index) is version 9 and is not supported by this binary (try upgrading GIT to a newer version)"],
    ["an object git does not open", `error: unable to open loose object ${"a".repeat(40)}: Permission denied`, `error: unable to open loose object ${"a".repeat(40)}: Permission denied`],
    ["a failed mapping", "fatal: mmap failed: No such device", "fatal: mmap failed: No such device"],
    ["a pack folder git does not open", "error: unable to open object pack directory: .git/objects/pack: Permission denied", "error: unable to open object pack directory: (local path): Permission denied"],
  ])("%s", (_what, stderr, printed) => {
    expect(withoutClientText(stderr, new Set(["/repo", "/repo/.git/commondir"]), "log")).toBe(printed);
  });
});

// GitLab #4160: git and curl can take part of a URL's user part for the host, so no push line prints one.
describe("a failed push's line prints no host, address or port (GitLab #4160)", () => {
  const H = "zq4160.invalid";
  const url = "fatal: unable to access 'https://x.invalid/': ";
  const shown = "fatal: unable to access '[withheld]': ";
  it.each([
    [`ssh: Could not resolve hostname ${H}: Name or service not known`, "ssh: Could not resolve hostname [withheld]: Name or service not known"],
    [`ssh: Could not resolve hostname ${H}: some other words`, "ssh: Could not resolve hostname [withheld]"],
    [`ssh: connect to host ${H} port 4160: Connection refused`, "ssh: connect to host [withheld] port [withheld]: Connection refused"],
    [`ssh: ${H} said something else`, undefined],
    [`${url}Could not resolve host: ${H}`, `${shown}Could not resolve host: [withheld]`],
    [`${url}Failed to connect to ${H} port 4160 after 3 ms: Couldn't connect to server`, `${shown}Failed to connect to [withheld] port [withheld] after 3 ms: Couldn't connect to server`],
    [`${url}Failed to connect to ${H} port 4160: Connection refused`, `${shown}Failed to connect to [withheld] port [withheld]: Connection refused`],
    [`${url}OpenSSL SSL_connect: SSL_ERROR_SYSCALL in connection to ${H}:443`, `${shown}[withheld]`],
    [`error: RPC failed; curl 6 Could not resolve host: ${H}`, "error: RPC failed; [withheld]"],
    [`Connection closed by ${H} port 22`, "Connection closed by [withheld] port [withheld]"],
    [`Unable to negotiate with ${H} port 22: no matching host key type found. Their offer: ssh-rsa`, "Unable to negotiate with [withheld] port [withheld]: no matching host key type found. Their offer: [withheld]"],
    [`Received disconnect from ${H} port 22:2: Too many authentication failures`, "Received disconnect from [withheld] port [withheld]: Too many authentication failures"],
    [`Permissions 0644 for '/home/x/${H}' are too open.`, "Permissions 0644 for '[withheld]' are too open."],
    ["Permission denied (publickey).", "Permission denied (publickey)."],
    ["kex_exchange_identification: Connection closed by remote host", "kex_exchange_identification: Connection closed by remote host"],
    [`kex_exchange_identification: banner from ${H}`, "kex_exchange_identification: [withheld]"],
    ["ERROR: This repository was archived so it is read-only.", "ERROR: This repository was archived so it is read-only."],
    ["fatal: protocol error: bad line length character:", "fatal: protocol error: bad line length character: [withheld]"],
    ["fatal: remote error:", "fatal: remote error: [withheld]"],
    [url.trimEnd(), `${shown}[withheld]`],
    ["error: remote unpack failed:", "error: remote unpack failed: "],
    [`${url}CONNECT tunnel failed, response 407`, `${shown}CONNECT tunnel failed, response 407`],
    [`${url}server certificate verification failed. CAfile: /x/${H} CRLfile: none`, `${shown}server certificate verification failed. CAfile: [withheld] CRLfile: [withheld]`],
    [`${url}gnutls_handshake() failed: ${H}`, `${shown}gnutls_handshake() failed: [withheld]`],
    [`${url}SSL certificate problem: ${H}`, `${shown}SSL certificate problem: [withheld]`],
    [`${url}error setting certificate file: /x/${H}`, `${shown}error setting certificate file: [withheld]`],
    [`${url}Operation timed out after 30 milliseconds with 0 bytes received`, `${shown}Operation timed out after 30 milliseconds with 0 bytes received`],
    ["fatal: the remote end hung up upon initial contact", "fatal: the remote end hung up upon initial contact"],
    ["u@zq4160.invalid: Permission denied (publickey,gssapi-with-mic).", "[withheld]: Permission denied (publickey,gssapi-with-mic)."],
    ["u@zq4160.invalid: Permission denied ().", "[withheld]: Permission denied ([withheld])."],
    ["u@zq4160.invalid: Permission denied (zq4160@vendor.invalid).", "[withheld]: Permission denied ([withheld])."],
    ["u@zq4160.invalid: Permission denied (publickey,zq4160).", "[withheld]: Permission denied ([withheld])."],
    ["Permission denied (zq4160.marker).", "Permission denied ([withheld])."],
    [`fatal: protocol error: bad line length character: ${H}`, "fatal: protocol error: bad line length character: [withheld]"],
    [`fatal: remote error: access denied for ${H}`, "fatal: remote error: [withheld]"],
  ])("%s", (line, printed) => {
    expect(pushLineWithoutClientText(line)).toBe(printed);
  });

  // The refused-login row cuts the front off a server line, header name and all, before the redaction reads it.
  it.each([
    "remote: Cookie: sid=1: Permission denied (zq4160marker).",
    "remote: Set-Cookie: sid=1: Permission denied (zq4160-marker,publickey).",
    "remote: Cookie: /home/some one/x: Permission denied (zq4160marker).",
  ])("prints no more of a server line than the redaction of the raw line does: %s", (line) => {
    const read = gitRefusalSummary(pushLineWithoutClientText(line)!, "/repo");
    const main = gitRefusalSummary(line, "/repo");
    expect(main, "the redaction hides it in the raw line").not.toContain("zq4160");
    // Beside what the redaction of the raw line shows, only Harvey's placeholder and ssh's own words.
    const added = read.replaceAll("[withheld]", "").replace("Permission denied", "").split(/[^A-Za-z0-9]+/).filter((word) => word !== "" && !main.includes(word));
    expect(added).toEqual([]);
  });
});

// GitLab #4160: real damaged repositories. What stopped the read and which entry stay; nothing the client wrote does.
describe("a damaged repository's refusal says what stopped the read (GitLab #4160)", () => {
  const MARKER = "Zq4160Marker";
  const git = (dir: string, ...args: string[]): string => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: dir, encoding: "utf8", stdio: "pipe" });
  const repository = (commit = true): string => {
    const dir = join(scratch(), "repo");
    execFileSync("git", ["init", "-q", dir]);
    if (commit) {
      writeFileSync(join(dir, "a.txt"), "one\n".repeat(20));
      git(dir, "add", "a.txt");
      git(dir, "commit", "-qm", "one");
    }
    return dir;
  };
  const overwrite = (path: string, bytes: string | Buffer): void => {
    rmSync(path, { force: true, recursive: true });
    writeFileSync(path, bytes);
  };
  const looseObject = (dir: string, revision: string): string => {
    const id = git(dir, "rev-parse", revision).trim();
    return join(dir, ".git", "objects", id.slice(0, 2), id.slice(2));
  };
  const packed = (dir: string, extension: string): string => {
    git(dir, "gc", "-q");
    const folder = join(dir, ".git", "objects", "pack");
    return join(folder, readNamesSafe(folder).find((name) => name.endsWith(extension))!);
  };
  const printed = (dir: string, args: string[]): string => {
    let thrown: unknown;
    try { runClientGit(dir, args); } catch (error) { thrown = error; }
    expect(thrown, args.join(" ")).toBeInstanceOf(Error);
    return gitRefusalSummary(gitProbeRefusal(thrown)!, dir);
  };
  const LOG = ["log", "-1", "--format=%H"];

  it.each([
    ["a truncated index", ["ls-files", "-z"], "fatal: .git/index: index file smaller than expected", () => { const dir = repository(); overwrite(join(dir, ".git", "index"), "xx"); return dir; }],
    ["an index that is a folder", ["ls-files", "-z"], "fatal: .git/index: unable to map index file: No such device", () => { const dir = repository(); rmSync(join(dir, ".git", "index")); mkdirSync(join(dir, ".git", "index")); return dir; }],
    ["no commits yet, asked for the log", LOG, "fatal: your current branch '[withheld]' does not have any commits yet", () => repository(false)],
    ["no commits yet, asked for HEAD", ["rev-parse", "HEAD"], "fatal: ambiguous argument 'HEAD': unknown revision or path not in the working tree.", () => repository(false)],
    ["a bad packed-refs line", LOG, "fatal: unexpected line in .git/packed-refs: [withheld]", () => { const dir = repository(); writeFileSync(join(dir, ".git", "packed-refs"), `${MARKER}: own words\n`); return dir; }],
    ["an empty commit object", LOG, "error: object file (loose object) is empty", () => { const dir = repository(); overwrite(looseObject(dir, "HEAD"), ""); return dir; }],
    ["a corrupt commit object", LOG, "error: inflate: data stream error (incorrect header check)", () => { const dir = repository(); overwrite(looseObject(dir, "HEAD"), MARKER); return dir; }],
    ["a damaged pack", LOG, "error: file (pack) is not a GIT packfile", () => { const dir = repository(); overwrite(packed(dir, ".pack"), MARKER.repeat(8)); return dir; }],
    ["a damaged pack index", LOG, "error: index file (pack index) is too small", () => { const dir = repository(); overwrite(packed(dir, ".idx"), "junk"); return dir; }],
    ["an index extension git does not know", ["ls-files", "-z"], "error: index uses [withheld] extension, which we do not understand", () => {
      const dir = repository();
      const index = join(dir, ".git", "index");
      const body = Buffer.concat([readFileSync(index).subarray(0, -20), Buffer.from("zqMK\0\0\0\0", "latin1")]);
      overwrite(index, Buffer.concat([body, createHash("sha1").update(body).digest()]));
      return dir;
    }],
    ["a truncated pack", LOG, "error: packfile (pack) does not match index", () => {
      const dir = repository();
      const pack = packed(dir, ".pack");
      const bytes = readFileSync(pack).subarray(0, -10);
      overwrite(pack, bytes);
      return dir;
    }],
    ["an index of a later version", ["ls-files", "-z"], "error: bad index version 9", () => {
      const dir = repository();
      const index = join(dir, ".git", "index");
      const bytes = readFileSync(index);
      bytes[7] = 9;
      overwrite(index, bytes);
      return dir;
    }],
    ["a gitfile that names no path", LOG, "fatal: no path in gitfile: (repo-wide)/.git", () => { const dir = repository(); overwrite(join(dir, ".git"), "gitdir: \n"); return dir; }],
    ["a gitfile too large to be one", LOG, "fatal: too large to be a .git file: '(repo-wide)/.git'", () => { const dir = repository(); overwrite(join(dir, ".git"), "x".repeat(2 * 1024 * 1024)); return dir; }],
    ["an empty commondir", LOG, "fatal: failed to read (repo-wide)/.git/commondir: Success", () => { const dir = repository(); writeFileSync(join(dir, ".git", "commondir"), ""); return dir; }],
    ["a blank line in packed-refs", LOG, "fatal: unexpected line in .git/packed-refs: [withheld]", () => { const dir = repository(); writeFileSync(join(dir, ".git", "packed-refs"), "\n"); return dir; }],
    ["a blank line in shallow", LOG, "fatal: bad shallow line: [withheld]", () => { const dir = repository(); writeFileSync(join(dir, ".git", "shallow"), "\n"); return dir; }],
    ["a configuration key with no value", LOG, "error: missing value for 'core.excludesfile'", () => { const dir = repository(); writeFileSync(join(dir, ".git", "config"), "[core]\n\texcludesfile\n", { flag: "a" }); return dir; }],
    ["an include path too long to print whole", LOG, "fatal: unable to access '[withheld]", () => { const dir = repository(); git(dir, "config", "include.path", MARKER.repeat(500)); return dir; }],
    ["a configuration that includes itself", LOG, "fatal: exceeded maximum include depth (10) while including", () => { const dir = repository(); git(dir, "config", "include.path", "config"); return dir; }],
    ["an exclude file that is a folder", ["ls-files", "--others", "--exclude-standard"], "fatal: cannot use .git/info/exclude as an exclude file", () => {
      const dir = repository();
      const exclude = join(dir, ".git", "info", "exclude");
      rmSync(exclude, { force: true });
      mkdirSync(exclude, { recursive: true });
      return dir;
    }],
  ] as const)("%s", (_what, args, expected, arrange) => {
    expect(printed(arrange(), [...args])).toBe(expected);
  });

  it.each([
    ["a ref with a null object id", "", "fatal: '[withheld]' has a null OID", `refs/tags/${MARKER}`],
    ["a ref that names no object", `${"1".repeat(40)}\n`, `fatal: update_ref failed for ref '[withheld]': cannot update ref '[withheld]': trying to write ref '[withheld]' with nonexistent object ${"1".repeat(40)}`, "refs/heads/main"],
  ])("names why a clone stopped at %s", (_what, content, expected, ref) => {
    const dir = repository();
    git(dir, "symbolic-ref", "HEAD", "refs/heads/main");
    git(dir, "update-ref", "refs/heads/main", git(dir, "commit-tree", "-m", "two", `${git(dir, "write-tree").trim()}`).trim());
    writeFileSync(join(dir, ".git", ref), content);
    let thrown: unknown;
    try { cloneClientRepository(dir, join(scratch(), "clone"), { checkout: false }); } catch (error) { thrown = error; }
    expect(gitRefusalSummary(gitProbeRefusal(thrown)!, dir)).toBe(expected);
  });

  // A file where the object's folder was: nobody opens the object, whatever user runs the suite.
  it("names an object git does not open, and why", () => {
    const dir = repository();
    const folder = dirname(looseObject(dir, "HEAD"));
    overwrite(folder, "");
    // git 2.43.0 names the object; git 2.39.5 names the path it failed to read.
    expect(printed(dir, LOG)).toMatch(/^(?:error: unable to open loose object [0-9a-f]{40}|fatal: failed to read \((?:loose object|local path)\)): Not a directory$/);
  });

  it("names an object whose header is too long", () => {
    const dir = repository();
    overwrite(looseObject(dir, "HEAD"), deflateSync(Buffer.from(`commit ${"1".repeat(40)}\0x`)));
    expect(printed(dir, LOG)).toMatch(/^error: header for [0-9a-f]{40} too long, exceeds 32 bytes$/);
  });

  // The value ends git's first line like the key git names after it; the words are the client's.
  it.each([["core.bare", ["rev-parse", "--show-toplevel"]], ["index.threads", ["ls-files", "-z"]]] as const)("keeps no key a value of %s wrote", (key, args) => {
    const dir = repository();
    git(dir, "config", key, "x' for 'AcmeCorp.Confidential'\nmore");
    const text = printed(dir, [...args]);
    expect(text).not.toContain("AcmeCorp");
    expect(text).toMatch(/^fatal: bad (?:boolean|numeric) config value '\[withheld\]/);
    expect(gitRefusalOf(dir) ?? "").not.toContain("AcmeCorp");
  });

  it("names a malformed .git/config.worktree in SEC-TH-GH-00's reason", () => {
    const dir = repository();
    git(dir, "config", "extensions.worktreeConfig", "true");
    writeFileSync(join(dir, ".git", "config.worktree"), `[core]\n[${MARKER}\n`);
    expect(gitRefusalOf(dir)).toBe("fatal: bad config line 2 in file .git/config.worktree");
  });

  it("names .git/packed-refs in the AI-authorship reason", () => {
    const dir = repository();
    writeFileSync(join(dir, ".git", "packed-refs"), `${MARKER}\n`);
    const read = JSON.stringify(readAiAuthorshipHistory(dir));
    expect(read).toContain(".git/packed-refs");
    expect(read).not.toContain(MARKER);
  });

  const addConfig = (dir: string, lines: string): void => writeFileSync(join(dir, ".git", "config"), `${readFileSync(join(dir, ".git", "config"), "utf8")}${lines}\n`);

  it("names a colour key with no value in SEC-TH-GH-00's reason", () => {
    const dir = repository();
    addConfig(dir, '[color "advice"]\n\thint');
    expect(gitRefusalOf(dir)).toBe("error: missing value for 'color.advice.hint'");
  });

  it("names a colour key with no value in the AI-authorship reason, a log read", () => {
    const dir = repository();
    addConfig(dir, '[color "diff"]\n\tmeta');
    expect(JSON.stringify(readAiAuthorshipHistory(dir))).toContain("git log failed (exit 128): error: missing value for 'color.diff.meta'");
  });

  it.each(["transfer.advertisesid", "uploadpack.allowfilter", "uploadpack.allowrefinwant", "lsrefs.unborn"])("names %s, whose value stopped a clone", (key) => {
    const dir = repository();
    git(dir, "config", key, MARKER);
    let thrown: unknown;
    try { cloneClientRepository(dir, join(scratch(), "clone"), { checkout: false }); } catch (error) { thrown = error; }
    const text = gitRefusalSummary(gitProbeRefusal(thrown)!, dir);
    expect(text).toContain(`'${key}'`);
    expect(text).not.toContain(MARKER);
  });

  it.each([
    ["a blank line", "\n", "unexpected"],
    ["a damaged header", `# pack-refs: ${MARKER}\n`, "unexpected"],
    ["a line with colons", `${MARKER}: b: c\n`, "unexpected"],
    ["an unterminated line with a colon", `# ${MARKER}: b`, "unterminated"],
  ])("names packed-refs in the Vitals clone's reason for %s, where git writes it from inside the git directory", (_what, content, which) => {
    const dir = repository();
    writeFileSync(join(dir, ".git", "packed-refs"), content);
    expect(() => prepareVitalsRun({ targetDir: dir, toolVersion: "0.2.0", cacheRoot: join(scratch(), "cache") })).toThrow(`${which} line in ./packed-refs: [withheld]`);
  });

  it("names HEAD, git's own word, when a clone stops at a detached HEAD that names no object", () => {
    const dir = repository();
    writeFileSync(join(dir, ".git", "HEAD"), `${"1".repeat(40)}\n`);
    let thrown: unknown;
    try { cloneClientRepository(dir, join(scratch(), "clone"), { checkout: false }); } catch (error) { thrown = error; }
    expect(gitRefusalSummary(gitProbeRefusal(thrown)!, dir)).toBe(`fatal: update_ref failed for ref 'HEAD': cannot update ref 'HEAD': trying to write ref 'HEAD' with nonexistent object ${"1".repeat(40)}`);
  });

  // Every other file under `.git` that a client writes and git reads as text.
  it.each(["info/attributes", "info/exclude", "info/grafts", "shallow", "packed-refs", "objects/info/alternates", "HEAD"])("prints nothing written in .git/%s", (entry) => {
    const dir = repository();
    writeFileSync(join(dir, ".git", entry), `${MARKER},own words: ${MARKER} '${MARKER}'\n`);
    const commands = [["rev-parse", "--show-toplevel"], ["rev-parse", "HEAD"], ["ls-files", "-z"], ["status", "--porcelain"], LOG, ["log", "--name-only", "--pretty=format:"], ["rev-list", "--count", "HEAD"]];
    for (const args of commands) {
      try { runClientGit(dir, args); } catch (error) {
        expect(inspect(error, { depth: 6 }), args.join(" ")).not.toContain(MARKER);
        expect(gitRefusalSummary(gitProbeRefusal(error) ?? "", dir), args.join(" ")).not.toContain(MARKER);
      }
    }
  });

  // The seam of the acceptance check: git prints an invalid attribute name at the start of its line, when it compares a
  // renamed and edited file and a later commit's tree is gone.
  it("keeps an attribute name out of the M3-AIAUTHOR-00 finding hotspot-scan writes", async () => {
    const dir = repository();
    const old = git(dir, "rev-parse", "HEAD^{tree}").trim();
    git(dir, "mv", "a.txt", "b.txt");
    writeFileSync(join(dir, "b.txt"), `${"one\n".repeat(20)}two\n`);
    git(dir, "commit", "-qam", "two");
    writeFileSync(join(dir, "c.txt"), "three\n");
    git(dir, "add", "c.txt");
    git(dir, "commit", "-qm", "three");
    git(dir, "mv", "c.txt", "d.txt");
    writeFileSync(join(dir, "d.txt"), "three\nfour\n");
    git(dir, "commit", "-qam", "four");
    // An attributed commit in the window is what makes the AI-authorship read ask git for the window's files.
    git(dir, "commit", "-q", "--allow-empty", "-m", "five\n\nCo-Authored-By: Claude <noreply@anthropic.com>");
    writeFileSync(join(dir, ".git", "info", "attributes"), `* ${MARKER}%x\n`);
    rmSync(join(dir, ".git", "objects", old.slice(0, 2), old.slice(2)));
    const out = join(scratch(), "M3.json");
    const run = await child(cli("hotspot-scan.ts"), [dir, "--report", join(ROOT, "src/__fixtures__/vitals-report.json"), "--out", out]);
    const written = readFileSync(out, "utf8");
    expect(written).toContain("M3-AIAUTHOR-00");
    expect(written).toContain("[withheld] is not a valid attribute name: .git/info/attributes:1");
    expect(written + run.stdout + run.stderr).not.toContain(MARKER);
  });
});

// The CLIs, each in a child, exactly as an operator runs them. Each failed on main with the planted value on stderr.
describe("a scan CLI prints no part of a refusal git echoes from a client's configuration (GitLab #2494)", () => {
  it("hotspot-scan's reduced tier prints the redacted summary and still says why M3 has no ranking", async () => {
    const root = scratch();
    const home = join(root, "home");
    mkdirSync(home);
    const dir = plantedRepo(root, ...OBJECT_FORMAT);
    const run = await child(cli("hotspot-scan.ts"), [dir, "--out", join(root, "M3.json")], { HOME: home });
    expect(run.status).toBe(1);
    hiddenValue(run.stderr);
    expect(run.stderr).toMatch(/✗ M3 reduced tier: vitals plugin unavailable AND `git log` failed/);
    expect(run.stderr).toMatch(/(?:fatal|error): /);
    expect(run.stderr).toContain("M3 cannot produce a hotspot ranking with neither vitals nor git history");
  });

  it("genai-admission-census --local lets no raw refusal reach the default handler", async () => {
    const root = scratch();
    const dir = plantedRepo(root, ...OBJECT_FORMAT);
    const run = await child(cli("genai-admission-census.ts"), ["--local", dir]);
    expect(run.status).not.toBe(0);
    hiddenValue(run.stderr);
    expect(run.stderr).toMatch(/git (?:config|rev-parse|log) failed \(exit 128\): (?:fatal|error): /);
  });

  // The repository passes `rev-parse` and fails `ls-files`, so the refusal is raised after the probe that already prints
  // a summary: the throw is the whole report of the failure.
  it("static-detect names a failed `git ls-files` without the client's value", async () => {
    const root = scratch();
    const dir = plantedRepo(root, ...INDEX_THREADS);
    const run = await child(cli("static-detect.ts"), [dir, "--out", join(root, "findings.json")]);
    expect(run.status).not.toBe(0);
    hiddenValue(run.stderr);
    expect(run.stderr).toMatch(/git ls-files failed \(exit 128\): (?:fatal|error): /);
  });

  // run-audit starts quick-scan as a child and quotes its output in a not-assessed reason (audit-runners.ts childFailure):
  // what the child prints is what the client's report can carry.
  it("quick-scan, whose output run-audit quotes in a not-assessed reason, names the failure without the value", async () => {
    const root = scratch();
    const dir = plantedRepo(root, ...INDEX_THREADS);
    const run = await child(cli("quick-scan.ts"), ["--dir", dir, "--json", "--out", join(root, "report.json")]);
    expect(run.status).not.toBe(0);
    hiddenValue(run.stdout + run.stderr);
    expect(run.stderr).toMatch(/git ls-files failed \(exit 128\): (?:fatal|error): /);
  });
});

// Whole tree: the places that read a thrown git error's raw fields. `.stderr`, `.stdout` and `.output` on anything but
// `process` give the client's text back to a caller, so each is reviewed: it classifies a failure (never printed), or it
// passes every line through gitRefusalSummary first. A new read, or a read that moved to a printing caller, fails here.
describe("no first-party caller of the git launcher prints a failed git child's raw fields (GitLab #2494)", () => {
  const LAUNCHER_CALLS = /\b(?:runClientGit|runClientGitAsync|cloneClientRepository|checkoutClientCommit)\b/;
  const REVIEWED: Record<string, { count: number; why: string }> = {
    "src/cli/hotspot-scan.ts#stderr": { count: 6, why: "the Vitals plugin's Python children (version check, report, coupling re-run), not git; the git log failure prints gitRefusalSummary" },
    "src/pentest/live-standup.ts#stderr": { count: 2, why: "supabase, docker and npm child output through the run-isolation runner, not git; its two git reads print gitRefusalSummary" },
    "src/pentest/live-standup.ts#stdout": { count: 2, why: "the same runner" },
    "src/pentest/live-standup.ts#output": { count: 1, why: "the same runner's result" },
    "src/cli/verified-source-policy.ts#stderr":{ count: 1, why: "startsWith('fatal: not a git repository') only; the thrown SourceCopyError carries the summarised cause" },
    "src/trackers/fix-diff.ts#stderr": { count: 1, why: "`git apply` writes, so client-git runs it only in a clone Harvey made, which copies none of the client's configuration: there is no client value for git to echo" },
    "src/trackers/fix-diff.ts#stdout": { count: 1, why: "the same clone, when git wrote its failure to stdout" },
  };

  // The handlers of a failure: every `catch` and every promise rejection handler in a file that calls the launcher (a
  // wrapper such as verified-source-policy's `git()` hides the call from a narrower rule). A read in one is a read of a
  // thrown error, and the reviewed rows say which of them are not git's.
  function rawFieldReads(path: string, text: string): string[] {
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const handlers: ts.Node[] = [];
    const collect = (node: ts.Node): void => {
      if (ts.isCatchClause(node)) handlers.push(node);
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const name = node.expression.name.text;
        if (name === "then" && node.arguments[1]) handlers.push(node.arguments[1]);
        if (name === "catch" && node.arguments[0]) handlers.push(node.arguments[0]);
      }
      ts.forEachChild(node, collect);
    };
    collect(source);
    const found: string[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAccessExpression(node) && ["stderr", "stdout", "output"].includes(node.name.text)) {
        const receiver = node.expression;
        if (!(ts.isIdentifier(receiver) && receiver.text === "process")) found.push(`${path}#${node.name.text}`);
      }
      ts.forEachChild(node, visit);
    };
    for (const handler of handlers) visit(handler);
    return found;
  }

  const files = (): string[] => execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "src"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\0").filter((path) => /\.(?:ts|mts)$/.test(path) && !/\.test\.|\.d\.ts$|\/__fixtures__\/|\/__tests__\//.test(path) && path !== "src/client-git.ts");

  it("reads a launcher child's raw output only where a reviewer judged it safe", () => {
    const found = new Map<string, number>();
    let inspected = 0;
    for (const path of files()) {
      let text: string;
      try { text = readFileSync(join(ROOT, path), "utf8"); } catch { continue; }
      if (!LAUNCHER_CALLS.test(text)) continue;
      inspected++;
      for (const key of rawFieldReads(path, text)) found.set(key, (found.get(key) ?? 0) + 1);
    }
    expect(inspected).toBeGreaterThanOrEqual(8);
    const unreviewed = [...found].filter(([key, count]) => count > (REVIEWED[key]?.count ?? 0)).map(([key, count]) => `${key} x${count}`);
    const stale = Object.entries(REVIEWED).filter(([key, entry]) => (found.get(key) ?? 0) < entry.count).map(([key]) => key);
    expect(unreviewed, "a raw .stderr/.stdout/.output read next to a launcher call: pass it through gitRefusalSummary, or review it here").toEqual([]);
    expect(stale, "a reviewed read that no longer exists: remove its row").toEqual([]);
  });

  it("sees a raw read (the scanner's own failing direction)", () => {
    const sample = 'import { runClientGit } from "./client-git.js";\ntry { runClientGit(d, ["log"]); } catch (e) { console.error(e.stderr); process.stderr.write("x"); }\n';
    expect(rawFieldReads("src/sample.ts", sample)).toEqual(["src/sample.ts#stderr"]);
  });
});
