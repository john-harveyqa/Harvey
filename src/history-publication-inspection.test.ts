// GitLab #1378: every refusal class the publication inspection promises, exercised against real Git
// repositories. A fake scanner (pinned version string, gitleaks JSON report shape) flags a planted
// marker so these run without the binary; the last suite repeats the gzip plant with the real
// pinned Gitleaks when it is installed.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crc32, deflateRawSync, gzipSync } from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { inspectHistoryPublication, type Adjudication } from "./history-publication-inspection.js";

const root = mkdtempSync(join(tmpdir(), "harvey-publication-test-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const PLANT = "PLANTED-SECRET-Q7V3K9";
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
let counter = 0;

function git(repo: string, ...args: string[]): string {
  return execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", env: { PATH: process.env.PATH, HOME: root, GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" } }).trim();
}

function repository(): string {
  const repo = join(root, `repo-${counter++}`);
  mkdirSync(repo);
  git(repo, "init", "-q", "-b", "main");
  return repo;
}

function commit(repo: string, files: Record<string, Buffer | string>, ref = "main"): string {
  for (const [path, content] of Object.entries(files)) { mkdirSync(join(repo, path, ".."), { recursive: true }); writeFileSync(join(repo, path), content); }
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", `commit ${counter++}`);
  if (ref !== "main") git(repo, "branch", "-f", ref, "HEAD");
  return git(repo, "rev-parse", "HEAD");
}

/** Minimal ZIP writer: stored or deflated members, optionally flagged encrypted. */
function zip(members: Record<string, Buffer | string>, options: { encrypted?: boolean } = {}): Buffer {
  const locals: Buffer[] = [], centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, text] of Object.entries(members)) {
    const data = Buffer.isBuffer(text) ? text : Buffer.from(text), packed = deflateRawSync(data), nameBytes = Buffer.from(name), flags = options.encrypted ? 1 : 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(flags, 6); local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc32(data), 14); local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(flags, 8); central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc32(data), 16); central.writeUInt32LE(packed.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBytes.length, 28); central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, packed);
    centrals.push(central, nameBytes);
    offset += 30 + nameBytes.length + packed.length;
  }
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(members).length, 8); end.writeUInt16LE(Object.keys(members).length, 10); end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

/** A stand-in scanner with the pinned version and gitleaks' JSON report shape. */
function fakeScanner(options: { failDir?: boolean; version?: string; onScan?: string; argvLog?: string } = {}): string {
  const path = join(root, `scanner-${counter++}.mjs`);
  writeFileSync(path, `#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
const [command, dir] = process.argv.slice(2);
if (command === "version") { console.log(${JSON.stringify(options.version ?? "8.30.1")}); process.exit(0); }
${options.failDir ? "process.exit(2);" : ""}
${options.onScan ? `execFileSync("git", ${options.onScan});` : ""}
${options.argvLog ? `const at = process.argv.indexOf("--gitleaks-ignore-path"); writeFileSync(${JSON.stringify(options.argvLog)}, JSON.stringify({ argv: process.argv.slice(2), cwd: realpathSync(process.cwd()), ignorePath: at === -1 ? null : realpathSync(process.argv[at + 1]), ignoreDirEntries: at === -1 ? null : readdirSync(process.argv[at + 1]) }));` : ""}
const report = process.argv[process.argv.indexOf("--report-path") + 1];
// Gitleaks' own exemptions, emulated: an inline allow comment, and a .gitleaksignore under the
// ignore path (default "."). Either one suppresses a finding unless the invocation disables it.
const honoursAllow = !process.argv.includes("--ignore-gitleaks-allow");
const ignoreFlag = process.argv.indexOf("--gitleaks-ignore-path");
const ignoreFile = (ignoreFlag === -1 ? "." : process.argv[ignoreFlag + 1]) + "/.gitleaksignore";
const ignored = existsSync(ignoreFile) && readFileSync(ignoreFile, "utf8").includes("planted-marker");
const findings = [];
for (const name of readdirSync(dir)) {
  const text = readFileSync(dir + "/" + name, "latin1");
  const match = text.match(/${PLANT}/);
  if (match && !(honoursAllow && text.includes("gitleaks:allow")) && !ignored) findings.push({ RuleID: "planted-marker", File: dir + "/" + name, Secret: match[0], Match: match[0] });
}
writeFileSync(report, JSON.stringify(findings));
`);
  chmodSync(path, 0o755);
  return path;
}

const inspect = (repo: string, refs: { name: string; oid: string }[], scanner = fakeScanner(), extra: Partial<Parameters<typeof inspectHistoryPublication>[0]> = {}) =>
  inspectHistoryPublication({ repo, refs, scanner: { path: scanner, version: "8.30.1" }, ...extra });

describe("history publication inspection (GitLab #1378)", () => {
  it("publishes a clean graph and records original and decoded hashes for every decoded payload", async () => {
    const repo = repository();
    const oid = commit(repo, { "a.txt": "plain", "b.json.gz": gzipSync("decoded gzip text"), "c.docx": zip({ "word/document.xml": "<w>benign</w>" }) });
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }]);
    expect(report.refusals).toEqual([]);
    expect(report.verdict).toBe("publishable");
    expect(report.scanner).toMatchObject({ name: "gitleaks", version: "8.30.1", binarySha256: expect.stringMatching(/^[a-f0-9]{64}$/) });
    const chains = report.payloads.map((payload) => payload.chain.join(">")).sort();
    expect(chains).toEqual(["", "gzip", "zip:word/document.xml"]);
    const gz = report.payloads.find((payload) => payload.chain[0] === "gzip")!;
    expect(gz.decodedSha256).toBe(sha256("decoded gzip text"));
    expect(gz.originalSha256).not.toBe(gz.decodedSha256);
  });

  it.each([
    ["gzip", (secret: string) => ({ "fixture.json.gz": gzipSync(`{"token":"${secret}"}`) }), ["gzip"]],
    ["ZIP", (secret: string) => ({ "report.docx": zip({ "word/document.xml": `<w>${secret}</w>` }) }), ["zip:word/document.xml"]],
    ["gzip inside ZIP", (secret: string) => ({ "bundle.zip": zip({ "inner.gz": gzipSync(secret) }) }), ["zip:inner.gz"]],
  ])("refuses a credential planted in a %s blob and never emits its value", async (_label, files, chainPrefix) => {
    const repo = repository();
    const oid = commit(repo, files(PLANT));
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }]);
    expect(report.verdict).toBe("refused");
    expect(report.candidates).toEqual([expect.objectContaining({ ruleId: "planted-marker", candidateSha256: sha256(`planted-marker\0${PLANT}`), chain: expect.arrayContaining(chainPrefix) })]);
    expect(report.refusals.join("\n")).toContain("unclassified planted-marker candidate");
    expect(JSON.stringify(report)).not.toContain(PLANT);
  });

  it("refuses a credential blob that commit subtraction would call already published", async () => {
    const repo = repository();
    const published = commit(repo, { "data/seed.json.gz": gzipSync(PLANT) }, "published");
    const proposed = commit(repo, { "docs/new.txt": "only this file changed" }, "proposed");
    expect(git(repo, "diff", "--name-only", published, proposed)).toBe("docs/new.txt");
    const report = await inspect(repo, [{ name: "refs/heads/proposed", oid: proposed }]);
    expect(report.verdict).toBe("refused");
    expect(report.candidates.map((candidate) => candidate.blobOid)).toEqual([git(repo, "rev-parse", `${published}:data/seed.json.gz`)]);
  });

  // GitLab #2423: a git that quits before reading the object ids made the write an unhandled EPIPE that killed the process.
  // The stand-in lists enough object ids to overfill the pipe, answers `cat-file --batch` by exiting at once, and runs the
  // real git for everything else. Exit 3 is a failure; exit 0 is a git that answered none of the objects it was asked for.
  it.each([3, 0])("rejects, rather than crashing or publishing, when cat-file exits %i before reading its input", async (status) => {
    const repo = repository();
    const oid = commit(repo, { "a.txt": "a" });
    const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
    const bin = join(root, `bin-${counter++}`);
    mkdirSync(bin);
    writeFileSync(join(bin, "git"), `#!${process.execPath}
const argv = process.argv.slice(2);
if (argv.includes("cat-file")) process.exit(${status});
if (argv.includes("rev-list")) {
  // writeSync, not stdout.write: a pipe write is asynchronous on macOS, so exiting right after it cut the list at 64 KiB.
  const fs = require("node:fs");
  const list = Buffer.from(Array.from({ length: 40000 }, (_, i) => i.toString(16).padStart(40, "a")).join("\\n") + "\\n");
  for (let at = 0; at < list.length;) at += fs.writeSync(1, list, at);
  process.exit(0);
}
const run = require("node:child_process").spawnSync(${JSON.stringify(realGit)}, argv, { stdio: "inherit" });
process.exit(run.status ?? 1);
`);
    chmodSync(join(bin, "git"), 0o755);
    const saved = process.env.PATH;
    process.env.PATH = `${bin}:${saved ?? ""}`;
    try {
      await expect(inspect(repo, [{ name: "refs/heads/main", oid }])).rejects.toThrow(/git cat-file --batch exited \d+ with an incomplete object stream/);
    } finally {
      process.env.PATH = saved;
    }
  });

  it("keeps a missing reachable object offline", async () => {
    const repo = repository();
    const oid = commit(repo, { "kept.txt": "kept", "lost.txt": "this blob is deleted from the object store" });
    const blob = git(repo, "rev-parse", `${oid}:lost.txt`);
    unlinkSync(join(repo, ".git/objects", blob.slice(0, 2), blob.slice(2)));
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }]);
    expect(report.verdict).toBe("refused");
    expect(report.objects.missing).toContain(blob);
    expect(report.refusals.join("\n")).toMatch(/1 reachable object\(s\) are unavailable/);
  });

  it.each([
    ["a gzip decompression bound breach", () => ({ "bomb.gz": gzipSync(Buffer.alloc(2 * 1024 * 1024)) }), /gzip decode failed/],
    ["a ZIP member over the bound", () => ({ "bomb.zip": zip({ "zeros.txt": "\0".repeat(2 * 1024 * 1024) }) }), /decompression bound breached: ZIP member/],
    ["an encrypted archive", () => ({ "locked.zip": zip({ "creds.txt": "anything" }, { encrypted: true }) }), /encrypted ZIP member "creds.txt"/],
    ["a gzip cut inside its trailer", () => { const whole = gzipSync("x".repeat(5000)); return { "cut.gz": whole.subarray(0, whole.length - 1) }; }, /gzip decode failed in [0-9a-f]{40}: unexpected end of file/],
    ["a gzip cut mid-stream", () => ({ "cut.gz": gzipSync(Buffer.from(Array.from({ length: 4000 }, (_, i) => (i * 7919) % 251))).subarray(0, 200) }), /gzip decode failed/],
    ["an undecoded container encoding", () => ({ "data.bz2": Buffer.concat([Buffer.from("BZh91AY&SY"), Buffer.alloc(32, 1)]) }), /bzip2 container is not decoded/],
  ])("refuses %s", async (_label, files, message) => {
    const repo = repository();
    const oid = commit(repo, files());
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }], undefined, { bounds: { maxDecodedBytes: 1024 * 1024 } });
    expect(report.verdict).toBe("refused");
    expect([...report.refusals, ...report.unsupported.map((row) => row.reason)].join("\n")).toMatch(message);
  });

  it("refuses a scanner failure and an unpinned scanner identity", async () => {
    const repo = repository();
    const oid = commit(repo, { "a.txt": "plain" });
    const failed = await inspect(repo, [{ name: "refs/heads/main", oid }], fakeScanner({ failDir: true }));
    expect(failed).toMatchObject({ verdict: "refused", scanner: null });
    expect(failed.refusals.join("\n")).toContain("scanner failed");
    const other = await inspect(repo, [{ name: "refs/heads/main", oid }], fakeScanner({ version: "8.18.0" }));
    expect(other.refusals.join("\n")).toContain('scanner identity "8.18.0" is not the pinned "8.30.1"');
  });

  it("refuses a proposed ref bound to a different object, or moved while it was inspected", async () => {
    const repo = repository();
    const first = commit(repo, { "a.txt": "one" });
    const second = commit(repo, { "a.txt": "two" });
    const stale = await inspect(repo, [{ name: "refs/heads/main", oid: first }]);
    expect(stale.verdict).toBe("refused");
    expect(stale.refusals).toEqual([`proposed ref refs/heads/main resolves to ${second}, not bound ${first}`]);
    const moving = await inspect(repo, [{ name: "refs/heads/main", oid: second }], fakeScanner({ onScan: JSON.stringify(["-C", repo, "update-ref", "refs/heads/main", first]) }));
    expect(moving.verdict).toBe("refused");
    expect(moving.refusals.join("\n")).toContain(`resolves to ${first}, not bound ${second}`);
  });

  it("lets no exemption inside the scanned bytes or the caller's cwd suppress a candidate", async () => {
    const repo = repository();
    const oid = commit(repo, { "allowed.json.gz": gzipSync(`const key = "${PLANT}"; # gitleaks:allow\n`) });
    const argvLog = join(root, `argv-${counter++}.json`);
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }], fakeScanner({ argvLog }));
    expect(report.verdict).toBe("refused");
    expect(report.candidates).toEqual([expect.objectContaining({ ruleId: "planted-marker", chain: ["gzip"] })]);
    const seen = JSON.parse(readFileSync(argvLog, "utf8")) as { argv: string[]; cwd: string; ignorePath: string | null; ignoreDirEntries: string[] | null };
    expect(seen.argv).toContain("--ignore-gitleaks-allow");
    expect(seen.ignorePath).toBe(seen.cwd);
    expect(seen.cwd).not.toBe(realpathSync(process.cwd()));
    expect(seen.ignoreDirEntries).toEqual([]);
  });

  it("accepts only a narrow, provenance-bearing adjudication for the exact candidate in the exact blob", async () => {
    const repo = repository();
    const oid = commit(repo, { "advisory.json.gz": gzipSync(`example ${PLANT}`), "elsewhere.gz": gzipSync(`copy ${PLANT}`) });
    const blob = git(repo, "rev-parse", `${oid}:advisory.json.gz`);
    const ruling: Adjudication = { candidateSha256: sha256(`planted-marker\0${PLANT}`), blobOid: blob, ruleId: "planted-marker", classification: "expired-signed-url", provenance: "Upstream advisory GHSA-xxxx attachment URL, captured from the public OSV record", expiresAt: "2026-01-01T00:00:00Z" };
    const report = await inspect(repo, [{ name: "refs/heads/main", oid }], undefined, { adjudications: [ruling], now: new Date("2026-10-15T00:00:00Z") });
    expect(report.candidates.find((candidate) => candidate.blobOid === blob)?.adjudication).toMatchObject({ classification: "expired-signed-url", provenance: ruling.provenance, expiresAt: ruling.expiresAt });
    expect(report.refusals).toEqual([expect.stringMatching(new RegExp(`unclassified planted-marker candidate [a-f0-9]{64} in blob (?!${blob})`))]);
    const unexpired = await inspect(repo, [{ name: "refs/heads/main", oid }], undefined, { adjudications: [{ ...ruling, expiresAt: "2027-01-01T00:00:00Z" }], now: new Date("2026-10-15T00:00:00Z") });
    expect(unexpired.refusals.filter((refusal) => refusal.includes(blob))).toHaveLength(1);
  });
});

let gitleaks: string | undefined;
try { gitleaks = execFileSync("which", ["gitleaks"], { encoding: "utf8" }).trim() || undefined; } catch { gitleaks = undefined; }
describe.skipIf(!gitleaks)("history publication inspection with the real pinned Gitleaks (GitLab #1378)", () => {
  it("refuses an AWS key planted in a gzip blob", async () => {
    const version = execFileSync(gitleaks!, ["version"], { encoding: "utf8" }).trim();
    const key = ["AKIA", "QWERTYUIOPASDFGH"].join("");
    const repo = repository();
    const oid = commit(repo, { "fixture.json.gz": gzipSync(`const key = "${key}";\n`) });
    const report = await inspectHistoryPublication({ repo, refs: [{ name: "refs/heads/main", oid }], scanner: { path: gitleaks!, version } });
    expect(report.verdict).toBe("refused");
    expect(report.candidates).toEqual([expect.objectContaining({ ruleId: "aws-access-token", chain: ["gzip"] })]);
    expect(JSON.stringify(report)).not.toContain(key);
  });

  it("refuses an AWS key whose own line carries an inline gitleaks:allow comment", async () => {
    const version = execFileSync(gitleaks!, ["version"], { encoding: "utf8" }).trim();
    const key = ["AKIA", "QWERTYUIOPASDFGH"].join("");
    const repo = repository();
    const oid = commit(repo, { "fixture.json.gz": gzipSync(`const key = "${key}"; # gitleaks:allow\n`) });
    const report = await inspectHistoryPublication({ repo, refs: [{ name: "refs/heads/main", oid }], scanner: { path: gitleaks!, version } });
    expect(report.verdict).toBe("refused");
    expect(report.candidates).toEqual([expect.objectContaining({ ruleId: "aws-access-token", chain: ["gzip"] })]);
    expect(JSON.stringify(report)).not.toContain(key);
  });
});
