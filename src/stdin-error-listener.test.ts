// GitLab #2423: a write to a child's piped stdin with no `error` listener on that stream kills Harvey with an unhandled
// EPIPE whenever the child exits before reading. This discovery check keeps every such write behind a listener.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));

/** Receivers (`child.stdin`, `stdin`) written to with end() or write() and given no error listener, in source order. */
function unguardedStdinWrites(text: string): string[] {
  const code = text.split("\n").filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line)).join("\n").replace(/\?\./g, ".");
  const writes = [...code.matchAll(/((?:[\w$]+\.)*stdin)\.(?:end|write)\(/g)].map((match) => match[1]!);
  return [...new Set(writes)].filter((receiver) => receiver !== "process.stdin" && !new RegExp(`${receiver.replace(/\./g, "\\.")}\\.(?:on|once|addListener)\\(\\s*["']error["']`).test(code));
}

function productionSources(): string[] {
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "src", "tools"], { cwd: PROJECT_ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);
  return listed.filter((path) => /\.(?:ts|mts|mjs|js)$/.test(path) && !/\.test\.[mc]?[jt]s$/.test(path) && !path.includes("__fixtures__") && !path.endsWith(".d.ts"));
}

describe("every piped child stdin write has an error listener (GitLab #2423)", () => {
  it("flags a write with no listener and passes one that has it, whatever the receiver is called", () => {
    expect(unguardedStdinWrites("child.stdin.end(input);")).toEqual(["child.stdin"]);
    expect(unguardedStdinWrites("child.stdin?.end(input);")).toEqual(["child.stdin"]);
    expect(unguardedStdinWrites("const stdin = child.stdin;\nstdin.write(x);")).toEqual(["stdin"]);
    expect(unguardedStdinWrites('child.stdin?.on("error", () => {});\nchild.stdin?.end(input);')).toEqual([]);
    expect(unguardedStdinWrites("stdin.once('error', f);\nstdin.end(input);")).toEqual([]);
    // A listener on another child's stdin does not cover this one, in either order.
    expect(unguardedStdinWrites('a.stdin.on("error", f);\nb.stdin.end(x);')).toEqual(["b.stdin"]);
    expect(unguardedStdinWrites('b.stdin.end(x);\nb.stdin.on("error", f);\na.stdin.end(y);')).toEqual(["a.stdin"]);
    expect(unguardedStdinWrites("// child.stdin.end(x)\n * child.stdin.write(y)")).toEqual([]);
  });

  it("finds no first-party source that writes to a child's stdin without one", () => {
    const sources = productionSources();
    expect(sources.length).toBeGreaterThan(100);
    const offenders = sources.flatMap((path) => unguardedStdinWrites(readFileSync(resolve(PROJECT_ROOT, path), "utf8")).map((receiver) => `${path}: ${receiver}`));
    expect(offenders).toEqual([]);
  });
});
