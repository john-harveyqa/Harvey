import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { discoverReadinessPlan, serializeReadinessPlanV1 } from "../src/audit-readiness.js";
import { parseReadinessAuthorizations } from "../src/audit-readiness-run.js";
import { capturePublicProblems, machinePaths, neutralRootProblems, pathRulesOf, type SampleCapture, type SampleManifest } from "../src/sample-report.js";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { IMAGE_FILES, LAYOUT, layout, sampleAuthorization } from "./sample-neutral-root.mjs";

// GitLab#3118: the public sample's run is made under the neutral root its manifest declares, so every path its sealed readiness block records
// (the audited directory, each stage's working directory, the toolchain's search path) is one the public-text check allows.
const ROOT = new URL("..", import.meta.url);
const text = (path: string): string => readFileSync(new URL(path, ROOT), "utf8");
const manifest = JSON.parse(text("report-template/sample-manifest.json")) as SampleManifest;
// Read in the test bodies: a production call at collection time leaves no test to fail (src/guard-collection-shape.test.ts).
const rules = () => pathRulesOf(manifest);
// The rule a capture taken under the root meets (operator ruling 2026-12-18): every filesystem path outside the root refused.
const strict = () => pathRulesOf(manifest, { neutralRoot: manifest.neutralRoot });
const paths = (value: Record<string, string>): [string, string][] => Object.entries(value).filter(([key]) => key !== "root");

describe("tools/sample-neutral-root.mjs", () => {
  it("lays every path of the run under the manifest's neutral root, where the public-text check allows each one and anything under it", () => {
    expect(LAYOUT.root).toBe(manifest.neutralRoot);
    expect(neutralRootProblems(LAYOUT.root)).toEqual([]);
    for (const [name, path] of paths(LAYOUT)) {
      expect(path.startsWith(LAYOUT.root), name).toBe(true);
      // A file under the path, as a stage's working directory or a tool under the toolchain is: allowed under the root, and no path of the layout
      // holds a machine root's name, which layer 1 reads under the root too.
      expect(machinePaths(`${path}/x`, rules()), name).toEqual([]);
      expect(machinePaths(`${path}/x`, strict()), name).toEqual([]);
      expect(machinePaths(`${path}/tmp/x`, { publicPaths: [] }).length, name).toBeGreaterThan(0);
    }
    // The layout follows the root it is given: a root under a machine root lays out paths the check refuses.
    for (const [name, path] of paths(layout("/tmp/harvey-sample/"))) expect(machinePaths(path, rules()).length, name).toBeGreaterThan(0);
    // A layout under another top-level directory than the root is outside it: the stricter rule refuses every path of it.
    for (const [name, path] of paths(layout("/usr/harvey-sample/"))) expect(machinePaths(path, strict()).length, name).toBeGreaterThan(0);
  });

  it("authorizes every planned stage of the sample app, with containment, toolchain and disposable copies under the root, in the form run-audit reads", () => {
    const plan = discoverReadinessPlan(new URL("targets/sample-app", ROOT).pathname);
    const sha = createHash("sha256").update(serializeReadinessPlanV1(plan)).digest("hex");
    const image = `sha256:${"a".repeat(64)}`;
    const authorization = sampleAuthorization(plan, sha, image);
    const parsed = parseReadinessAuthorizations(JSON.parse(JSON.stringify(authorization)), sha);
    const planned = plan.stages.filter((stage) => stage.assessment === "planned");
    expect(parsed.stageAuthorizations.map((row) => row.stageId).sort()).toEqual(planned.map((stage) => stage.id).sort());
    for (const row of parsed.stageAuthorizations) expect(row.effect, row.stageId).toBe(planned.find((stage) => stage.id === row.stageId)!.kind === "install" ? "target-install" : "disposable-local");
    expect(parsed.containment).toEqual({ kind: "docker-local", socketPath: LAYOUT.socket, imageId: image, nodePath: LAYOUT.node, toolchainPath: LAYOUT.toolchain });
    for (const path of [parsed.toolchainPath!, parsed.disposableTempParent!, parsed.containment!.socketPath, parsed.containment!.nodePath!, ...parsed.containment!.toolchainPath!.split(":")]) {
      expect(path.startsWith(LAYOUT.root), path).toBe(true);
    }
    // Its text is sealed into the run's readiness block, which the sample publishes as it is: nothing in it is text the public-text check refuses.
    expect(capturePublicProblems({ readiness: authorization } as unknown as SampleCapture, [], rules())).toEqual([]);
    // Bound to the plan it was made for: another digest is refused.
    expect(() => parseReadinessAuthorizations(authorization, "0".repeat(64))).toThrow();
  });

  it("builds the image from tracked files and gives the run an environment whose every directory lies under the root", () => {
    const dockerfile = text("tools/sample-neutral-root/Dockerfile");
    expect(dockerfile).toContain(`HARVEY_TOOL_BIN=${LAYOUT.tools} `);
    expect(dockerfile).toContain(`${LAYOUT.root}toolchain`);
    for (const file of IMAGE_FILES as string[]) expect(() => text(file), file).not.toThrow();
    const entrypoint = text("tools/sample-neutral-root/entrypoint.sh");
    const [, root] = /^root=(\S+)$/m.exec(entrypoint)!;
    expect(`${root}/`).toBe(LAYOUT.root);
    const resolved = (value: string) => value.replace(/\$work/g, `${root}/work`).replace(/\$root/g, root!);
    const assigned = [...entrypoint.matchAll(/\b([A-Za-z_]+)="([^"]*\$(?:work|root)[^"]*)"/g)].map(([, name, value]) => [name!, resolved(value!)] as const);
    expect(assigned.map(([name]) => name)).toEqual(expect.arrayContaining(["HOME", "TMPDIR", "XDG_CACHE_HOME", "COREPACK_HOME", "npm_config_cache", "PATH"]));
    for (const [name, value] of assigned) {
      // The search path's system entries (/usr/bin, /bin) are the run's own and not the toolchain its readiness stages record.
      for (const entry of value.split(":").filter((part) => name !== "PATH" || !["/usr/bin", "/bin"].includes(part))) expect(entry.startsWith(LAYOUT.root), `${name}: ${entry}`).toBe(true);
    }
    expect(resolved(/PATH="([^"]+)"/.exec(entrypoint)![1]!).split(":").slice(0, 2)).toEqual([LAYOUT.toolchain, LAYOUT.tools]);
  });

  it("keeps a stage's half-closed attach stream open through the socket proxy for longer than the stage's timeout (GitLab#3133)", () => {
    // Without -t, socat ends a connection 0.5 s after one side's end, and readiness containment then reads the stage as aborted.
    const [, seconds] = /^\s*socat -t (\d+) /m.exec(text("tools/sample-neutral-root/entrypoint.sh")) ?? [];
    expect(Number(seconds) * 1000).toBeGreaterThan(sampleAuthorization({ stages: [] }, "0".repeat(64), `sha256:${"a".repeat(64)}`).timeoutMs);
  });
});
