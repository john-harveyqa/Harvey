import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runGuardCommand } from "./guard-mutation-process.js";

const dirs: string[] = [];
afterEach(() => { vi.unstubAllEnvs(); for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });
function fixture(source: string) {
  const dir = mkdtempSync(join(tmpdir(), "harvey-guard-process-")); dirs.push(dir);
  const script = join(dir, "child.cjs"); writeFileSync(script, source);
  return { dir, options: { command: [process.execPath, script], cwd: dir, bundleDir: dir, outputPrefix: "child", timeoutMs: 5_000, killGraceMs: 150 } };
}

describe("isolated guard processes and first-byte responsiveness", () => {
  it("services the parent event loop while a real child waits; anchors latency to the child's first byte", async () => {
    const p = fixture("process.stdout.write('READY '+Date.now()+'\\n'); setTimeout(()=>process.stdout.write('DONE\\n'), 800);");
    let firstByteObserved = 0; let ticksAfterByte = 0;
    const heartbeat = setInterval(() => { if (firstByteObserved) ticksAfterByte++; }, 20);
    try {
      const result = await runGuardCommand({ ...p.options, onFirstByte: () => { firstByteObserved = Date.now(); } });
      const childFirstByte = Number(/READY (\d+)/.exec(result.stdout.tail)?.[1]);
      expect(result.state).toBe("exited"); expect(result.exitCode).toBe(0);
      expect(childFirstByte).toBeGreaterThan(0);
      // A synchronous process call observes READY only after the 800ms child has finished.
      expect(firstByteObserved - childFirstByte).toBeLessThan(500);
      expect(ticksAfterByte).toBeGreaterThan(10);
      expect(result.fromFirstByteMs).toBeGreaterThan(700);
      expect(result.maxParentBlockMs).toBeLessThan(500);
      expect(result.stdout.bytes).toBe(readFileSync(join(p.dir, "child.stdout.log")).length);
    } finally { clearInterval(heartbeat); }
  });

  it("retains complete output and bounded tails for a failed child", async () => {
    const p = fixture("process.stdout.write('x'.repeat(60000)); process.stderr.write('distinct-shard-cause\\n'); process.exitCode=9;");
    const result = await runGuardCommand(p.options);
    expect(result.exitCode).toBe(9); expect(result.stdout.bytes).toBe(60000);
    expect(Buffer.byteLength(result.stdout.tail)).toBe(16 * 1024);
    expect(result.stderr.tail).toContain("distinct-shard-cause");
    expect(readFileSync(join(p.dir, "child.stdout.log")).length).toBe(60000);
  });

  it("times out a silent process and kills its independently running descendant", async () => {
    const p = fixture(`const {spawn}=require('node:child_process'); const fs=require('node:fs');
const child=spawn(process.execPath,['-e',"setInterval(()=>{},1000)"],{stdio:'ignore'});
fs.writeFileSync('descendant.pid',String(child.pid)); process.on('SIGTERM',()=>{}); setInterval(()=>{},1000);`);
    const result = await runGuardCommand({ ...p.options, timeoutMs: 350 });
    expect(result.state).toBe("timed-out"); expect(result.firstByteAt).toBeNull();
    expect(result.terminationAcknowledged).toBe(true); expect(result.elapsedMs).toBeLessThan(2_000);
    const pid = Number(readFileSync(join(p.dir, "descendant.pid"), "utf8"));
    expect(() => process.kill(pid, 0)).toThrow();
  });

  it("records cancellation and a missing executable as terminal results", async () => {
    const p = fixture("process.stdout.write('READY\\n'); setInterval(()=>{},1000);");
    const abort = new AbortController();
    const result = await runGuardCommand({ ...p.options, signal: abort.signal, onFirstByte: () => abort.abort() });
    expect(result.state).toBe("aborted"); expect(result.terminationAcknowledged).toBe(true);
    const missing = await runGuardCommand({ ...p.options, command: [join(p.dir, "absent")], outputPrefix: "absent" });
    expect(missing.state).toBe("spawn-error"); expect(missing.error).toContain("ENOENT");
  });

  it("fully replaces the environment when supplied and preserves inheritance when omitted", async () => {
    vi.stubEnv("HARVEY_GUARD_PARENT_CANARY", "parent-only");
    const p = fixture("process.stdout.write(JSON.stringify({parent:process.env.HARVEY_GUARD_PARENT_CANARY??null,only:process.env.HARVEY_GUARD_ONLY??null}));");
    const isolated = await runGuardCommand({ ...p.options, env: { HARVEY_GUARD_ONLY: "child" } });
    expect(isolated.state).toBe("exited"); expect(isolated.stdout.complete).toBe(true);
    expect(JSON.parse(isolated.stdout.tail)).toEqual({ parent: null, only: "child" });
    const inherited = await runGuardCommand({ ...p.options, outputPrefix: "inherited" });
    expect(JSON.parse(inherited.stdout.tail)).toEqual({ parent: "parent-only", only: null });
  });

  it("caps the combined raw prefix, reports observed versus retained bytes, and kills the overflowing group", async () => {
    const p = fixture(`const {spawn}=require('node:child_process'),fs=require('node:fs');
const child=spawn(process.execPath,['-e',"setInterval(()=>{},1000)"],{stdio:'ignore'});
fs.writeFileSync('descendant.pid',String(child.pid)); process.on('SIGTERM',()=>{});
process.stdout.write('FIRST:'+ 'x'.repeat(10000)); process.stderr.write('SECOND:'+ 'y'.repeat(10000)); setInterval(()=>{},1000);`);
    const result = await runGuardCommand({ ...p.options, maxOutputBytes: 2048 });
    expect(result.state).toBe("output-limited"); expect(result.terminationAcknowledged).toBe(true);
    expect(result.error).toMatch(/2048-byte limit.*retained prefix/);
    expect(result.signal).toBe("SIGKILL");
    expect(result.stdout.complete).toBe(false); expect(result.stderr.complete).toBe(false);
    expect(result.stdout.retainedBytes + result.stderr.retainedBytes).toBe(2048);
    expect(result.stdout.truncatedBytes + result.stderr.truncatedBytes).toBeGreaterThan(0);
    for (const [name, complete] of [["stdout", `FIRST:${"x".repeat(10000)}`], ["stderr", `SECOND:${"y".repeat(10000)}`]] as const) {
      const output = result[name], retained = readFileSync(join(p.dir, output.path));
      expect(retained.length).toBe(output.retainedBytes);
      expect(output.bytes).toBe(output.retainedBytes + output.truncatedBytes);
      expect(retained.toString()).toBe(complete.slice(0, retained.length));
      expect(output.sha256).toBe(createHash("sha256").update(retained).digest("hex"));
    }
    expect(() => process.kill(Number(readFileSync(join(p.dir, "descendant.pid"), "utf8")), 0)).toThrow();
  });

  it.each([0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1])("rejects invalid output cap %s before spawning", async (maxOutputBytes) => {
    const p = fixture("require('node:fs').writeFileSync('ran','unexpected');");
    await expect(runGuardCommand({ ...p.options, maxOutputBytes })).rejects.toThrow(/positive safe integer/);
    expect(existsSync(join(p.dir, "ran"))).toBe(false);
  });

  // #1389: the leader exits cleanly, but its group's last member is a zombie whose parent (in a
  // sibling job group) reaps nothing for 300 ms. macOS answers the post-close sweep with EPERM until
  // that parent exits; reading it as an error made a clean run report `exited` with an error set.
  it("does not turn a clean exit into an error while the group's last member is still being reaped", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-guard-process-")); dirs.push(dir);
    const joinLeaderGroup = "perl -e '$g = shift; if (!fork) { setpgrp(0, $g); exit 0 } select(undef, undef, undef, 0.3)' $$ </dev/null >/dev/null 2>&1 & sleep 0.1";
    const result = await runGuardCommand({ command: ["/bin/sh", "-c", `set -m; ${joinLeaderGroup}`], cwd: dir, bundleDir: dir, outputPrefix: "child", timeoutMs: 5_000, killGraceMs: 150 });
    expect(result).toMatchObject({ state: "exited", exitCode: 0, error: null, terminationAcknowledged: true });
  });
});
