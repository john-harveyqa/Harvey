import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReadinessPlanBindingV1 } from "../audit-readiness-authority.js";
import { captureSourceSentinel, type SourceSentinelV1 } from "../disposable-target.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import type { VerifiedScanScope } from "./scan-scope.js";
import {
  assertMechanicalSourceBinding, claimMechanicalSourceBinding, openOwnedMechanicalScanSession,
  withOwnedMechanicalScanSession, withOwnedMechanicalSourceScan, type OwnedMechanicalScanSession,
} from "./mechanical-session.js";

const hooks = vi.hoisted(() => ({
  afterSentinel: undefined as ((sentinel: SourceSentinelV1) => void | Promise<void>) | undefined,
  afterScope: undefined as ((scope: VerifiedScanScope) => void | Promise<void>) | undefined,
  constructed: [] as MechanicalScanContext[],
}));
vi.mock("../disposable-target.js", async (original) => {
  const actual = await original<typeof import("../disposable-target.js")>();
  return { ...actual, captureSourceSentinel: async (...args: Parameters<typeof actual.captureSourceSentinel>) => {
    const sentinel = await actual.captureSourceSentinel(...args);
    await hooks.afterSentinel?.(sentinel);
    return sentinel;
  } };
});
vi.mock("./scan-scope.js", async (original) => {
  const actual = await original<typeof import("./scan-scope.js")>();
  return { ...actual, resolveVerifiedScanScope: async (...args: Parameters<typeof actual.resolveVerifiedScanScope>) => {
    const scope = await actual.resolveVerifiedScanScope(...args);
    await hooks.afterScope?.(scope);
    return scope;
  } };
});
vi.mock("./mechanical-context.js", async (original) => {
  const actual = await original<typeof import("./mechanical-context.js")>();
  return { ...actual, MechanicalScanContext: class extends actual.MechanicalScanContext {
    constructor(root: string) { super(root); hooks.constructed.push(this); }
  } };
});

const roots: string[] = [], sessions: OwnedMechanicalScanSession[] = [];
afterEach(async () => {
  hooks.afterSentinel = undefined; hooks.afterScope = undefined;
  vi.restoreAllMocks();
  for (const session of sessions.splice(0)) await session.close();
  for (const context of hooks.constructed.splice(0)) context.dispose();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function temp(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-owned-mechanical-")));
  roots.push(root); return root;
}
function git(root: string, args: string[]): void {
  execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "user.name=Owned fixture", "-c", "user.email=owned@example.invalid", "-C", root, ...args], { stdio: "pipe" });
}
async function fixture(tracked = false) {
  const parent = temp(), root = join(parent, "source"); mkdirSync(root);
  writeFileSync(join(root, "package.json"), '{"name":"owned-fixture","private":true}');
  writeFileSync(join(root, "source.ts"), 'export const source = "SOURCE_CONTENT_CANARY";');
  writeFileSync(join(root, "notes.txt"), "original");
  if (tracked) { git(root, ["init", "-q"]); git(root, ["add", "package.json", "source.ts"]); git(root, ["commit", "-qm", "fixture"]); }
  const source = await captureSourceSentinel(root);
  const binding: ReadinessPlanBindingV1 = { schemaVersion: 1, planSha256: "a".repeat(64), source };
  return { root, parent, binding };
}
async function bound(state: Awaited<ReturnType<typeof fixture>>) {
  const session = await openOwnedMechanicalScanSession({ sourceRoot: state.root, bundleMode: "bound-readiness", sourceBinding: state.binding });
  sessions.push(session); return session;
}
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}
function replaceRootWithEqualFiles(root: string): void {
  const saved = `${root}-saved`; roots.push(saved);
  renameSync(root, saved); mkdirSync(root);
  for (const path of ["package.json", "source.ts", "notes.txt"]) writeFileSync(join(root, path), readFileSync(join(saved, path)));
}

describe("owned mechanical context lifetime and original provenance", () => {
  it("creates one exact context and retains separate S/P/T/C domains without source bytes or scratch paths in origin evidence", async () => {
    const state = await fixture(true), initialContexts = hooks.constructed.length;
    const session = await bound(state);
    expect(hooks.constructed.length - initialContexts).toBe(1);
    expect(session.context.identity.root).not.toBe(state.root);
    expect(session.sourceRoot).toBe(state.root);
    expect(session.origin.originalSource).toEqual({
      schemaVersion: 1, contentSha256: state.binding.source.contentSha256, entries: state.binding.source.entries,
      bytes: state.binding.source.bytes, git: state.binding.source.git,
    });
    expect(session.origin.projection.selection.mode).toBe("tracked");
    expect(session.origin.projection.files.map((file) => file.path)).toEqual(["package.json", "source.ts"]);
    expect(session.origin.workspaceManifestPaths).toEqual(["package.json"]);
    expect(Object.keys(session.origin.originalRootIdentity).sort()).toEqual(["birthtimeNs", "device", "inode"]);
    expect(session.origin.mechanicalContextSha256).toBe(session.context.identity.contentDigest);
    expect(session.origin.policy.limitations.join(" ")).toContain("parent");
    expect(new Set([session.origin.originalSource.contentSha256, session.origin.policy.sha256, session.origin.projection.treeSha256, session.origin.mechanicalContextSha256]).size).toBe(4);
    expect(Object.isFrozen(session.origin.projection.files[0])).toBe(true);
    expect(JSON.stringify(session.origin)).not.toContain("SOURCE_CONTENT_CANARY");
    expect(JSON.stringify(session.origin)).not.toContain(session.context.identity.root);
    expect(() => JSON.stringify(session)).toThrow(/cannot be serialized/);
    expect(() => structuredClone(session)).toThrow();
    await assertMechanicalSourceBinding(session, session.context, state.binding);
    expect(hooks.constructed.length - initialContexts).toBe(1);
  });

  it("rejects cloned, forged, and equal-digest different-instance context capabilities", async () => {
    const state = await fixture(), session = await bound(state);
    const other = new MechanicalScanContext(session.context.identity.root);
    expect(other.identity.contentDigest).toBe(session.context.identity.contentDigest);
    for (const forged of [{ ...session }, {}, Object.create(session) as object]) {
      await expect(assertMechanicalSourceBinding(forged as OwnedMechanicalScanSession, session.context, state.binding)).rejects.toThrow(/forged or cloned/);
    }
    await expect(assertMechanicalSourceBinding(session, other, state.binding)).rejects.toThrow(/context instance/);
    await assertMechanicalSourceBinding(session, session.context, state.binding);
  });

  it("requires every original sentinel and plan field even when the context digest matches", async () => {
    const state = await fixture(true), session = await bound(state);
    const mutations: ((binding: ReadinessPlanBindingV1) => void)[] = [
      (binding) => { binding.planSha256 = "b".repeat(64); },
      (binding) => { binding.source.sourceRoot = temp(); },
      (binding) => { binding.source.contentSha256 = "b".repeat(64); },
      (binding) => { binding.source.entries++; }, (binding) => { binding.source.bytes++; },
      (binding) => { binding.source.git = { status: "absent" }; },
      (binding) => { if (binding.source.git.status === "present") binding.source.git.head = null; },
      (binding) => { if (binding.source.git.status === "present") binding.source.git.statusSha256 = "b".repeat(64); },
    ];
    for (const mutate of mutations) {
      const wrong = structuredClone(state.binding); mutate(wrong);
      await expect(assertMechanicalSourceBinding(session, session.context, wrong)).rejects.toThrow(/binding mismatch/);
    }
    await assertMechanicalSourceBinding(session, session.context, state.binding);
  });

  it("refuses an initial full-source mismatch before creating a context", async () => {
    const state = await fixture(), initialContexts = hooks.constructed.length;
    writeFileSync(join(state.root, "notes.txt"), "modified");
    await expect(bound(state)).rejects.toThrow(/initial original full source/);
    expect(hooks.constructed.length).toBe(initialContexts);
  });

  it("compares S2 with S1 and the binding after projection and cleans a refused factory", async () => {
    const state = await fixture();
    let scratch = "";
    hooks.afterScope = (scope) => {
      hooks.afterScope = undefined; scratch = scope.scanDir;
      writeFileSync(join(state.root, "notes.txt"), "modified");
    };
    await expect(bound(state)).rejects.toThrow(/changed during verified projection/);
    expect(scratch).not.toBe(""); expect(existsSync(scratch)).toBe(false);
    expect(hooks.constructed).toHaveLength(0);
  });

  it("checks full original bytes outside tracked projection and typed context independently", async () => {
    const state = await fixture(true), session = await bound(state);
    expect(existsSync(join(session.context.identity.root, "notes.txt"))).toBe(false);
    const contextSha = session.context.identity.contentDigest, treeSha = session.origin.projection.treeSha256;
    writeFileSync(join(state.root, "notes.txt"), "modified");
    expect(session.context.identity.contentDigest).toBe(contextSha);
    expect(session.origin.projection.treeSha256).toBe(treeSha);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/full source or Git sentinel changed/);
    writeFileSync(join(state.root, "notes.txt"), "original");
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/integrity was invalidated/);
  });

  it.each(["head", "status"])("independently rejects changed Git %s with identical original bytes and tracked population", async (kind) => {
    const state = await fixture(true), session = await bound(state);
    if (kind === "head") git(state.root, ["commit", "--allow-empty", "-qm", "new head"]);
    else git(state.root, ["update-index", "--chmod=+x", "source.ts"]);
    const changed = await captureSourceSentinel(state.root);
    expect(changed.contentSha256).toBe(state.binding.source.contentSha256);
    expect(changed.git).not.toEqual(state.binding.source.git);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/full source or Git sentinel changed/);
  });

  it("checks the entire projection even when a same-length text mutation is outside the context digest", async () => {
    const state = await fixture(), session = await bound(state);
    const digest = session.context.identity.contentDigest;
    writeFileSync(join(session.context.identity.root, "notes.txt"), "modified");
    expect(session.context.identity.contentDigest).toBe(digest);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/population or content changed/);
  });

  it.each(["root", "ancestor"])("rechecks original %s identity after an awaited full sentinel without changing source content", async (kind) => {
    const state = await fixture();
    hooks.afterSentinel = () => {
      hooks.afterSentinel = undefined;
      if (kind === "root") {
        replaceRootWithEqualFiles(state.root);
      } else {
        const saved = `${state.parent}-saved`; roots.push(saved);
        renameSync(state.parent, saved); mkdirSync(state.parent); renameSync(join(saved, "source"), state.root);
      }
    };
    await expect(bound(state)).rejects.toThrow(/original source root or ancestor identity changed/);
  });

  it("rejects an equal-content original root replaced after awaited projection and cleans its scratch", async () => {
    const state = await fixture();
    let scratch = "";
    hooks.afterScope = (scope) => {
      hooks.afterScope = undefined; scratch = scope.scanDir;
      replaceRootWithEqualFiles(state.root);
    };
    await expect(bound(state)).rejects.toThrow(/original source root or ancestor identity changed/);
    expect(scratch).not.toBe(""); expect(existsSync(scratch)).toBe(false);
    expect(hooks.constructed).toHaveLength(0);
  });

  it("rejects an equal-content original root replaced during a live awaited assertion", async () => {
    const state = await fixture(), session = await bound(state);
    hooks.afterSentinel = () => { hooks.afterSentinel = undefined; replaceRootWithEqualFiles(state.root); };
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/original source root or ancestor identity changed/);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/integrity was invalidated/);
  });

  it("refuses disposed contexts through the actual class liveness check even if metrics is overwritten", async () => {
    const state = await fixture(), session = await bound(state);
    session.context.dispose();
    vi.spyOn(session.context, "metrics").mockReturnValue({} as ReturnType<MechanicalScanContext["metrics"]>);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/lifetime ended/);
  });

  it("refuses a replaced identity object with identical strings", async () => {
    const state = await fixture(), session = await bound(state);
    Reflect.set(session.context, "identity", Object.freeze({ ...session.context.identity }));
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/owned context identity/);
  });

  it("refuses substituted source inventories even when the context and its identity are unchanged", async () => {
    const state = await fixture(), session = await bound(state), identity = session.context.identity, sources = session.context.sourceFiles;
    Reflect.set(session.context, "sourceFiles", Object.freeze([]));
    expect(session.context.identity).toBe(identity);
    const consumer = vi.fn(async () => "unproved source result");
    await expect(withOwnedMechanicalSourceScan(session, consumer)).rejects.toThrow(/input inventory changed/);
    expect(consumer).not.toHaveBeenCalled();
    Reflect.set(session.context, "sourceFiles", sources);
    await expect(withOwnedMechanicalSourceScan(session, consumer)).rejects.toThrow(/integrity was invalidated/);
  });

  it("cannot upgrade a source-only session and runs its exact context only once", async () => {
    const state = await fixture();
    const session = await openOwnedMechanicalScanSession({ sourceRoot: state.root, bundleMode: "source-only" }); sessions.push(session);
    await expect(claimMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/source-only/);
    const consumer = vi.fn(async (input: { context: MechanicalScanContext; sourceRoot: string; scanDir: string }) => {
      expect(input.context).toBe(session.context); expect(input.sourceRoot).toBe(state.root); expect(input.scanDir).toBe(session.context.identity.root);
      return "actual source result";
    });
    expect(await withOwnedMechanicalSourceScan(session, consumer)).toBe("actual source result");
    await expect(withOwnedMechanicalSourceScan(session, consumer)).rejects.toThrow(/already used/);
    expect(consumer).toHaveBeenCalledTimes(1);
  });

  it("claims capture once, finishes before source execution, and never reuses the capability", async () => {
    const state = await fixture(), session = await bound(state);
    const claim = await claimMechanicalSourceBinding(session, session.context, state.binding);
    await expect(claimMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/already used/);
    await expect(withOwnedMechanicalSourceScan(session, async () => "too early")).rejects.toThrow(/has not finished/);
    expect(await claim.run(async () => "capture observed")).toBe("capture observed");
    claim.finish();
    await expect(claim.run(async () => "late capture")).rejects.toThrow(/finished/);
    expect(await withOwnedMechanicalSourceScan(session, async ({ context }) => context)).toBe(session.context);
    await expect(claimMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/already used/);
  });

  it("does not release capture while an observed consumer still holds the exact context", async () => {
    const state = await fixture(), session = await bound(state), entered = deferred(), release = deferred();
    const claim = await claimMechanicalSourceBinding(session, session.context, state.binding);
    const capturing = claim.run(async () => { entered.resolve(); await release.promise; return "settled capture"; });
    await entered.promise;
    expect(() => claim.finish()).toThrow(/consumer is still active/);
    await expect(withOwnedMechanicalSourceScan(session, async () => "too early")).rejects.toThrow(/has not finished/);
    release.resolve();
    expect(await capturing).toBe("settled capture");
    claim.finish();
    expect(await withOwnedMechanicalSourceScan(session, async () => "source after capture")).toBe("source after capture");
  });

  it("waits for active verification to settle and refuses its late result after close begins", async () => {
    const state = await fixture(), session = await bound(state), entered = deferred(), release = deferred();
    hooks.afterSentinel = async () => { hooks.afterSentinel = undefined; entered.resolve(); await release.promise; };
    const assertion = assertMechanicalSourceBinding(session, session.context, state.binding);
    const rejected = expect(assertion).rejects.toThrow(/closing or closed/);
    await entered.promise;
    let closed = false;
    const closing = session.close().then((receipt) => { closed = true; return receipt; });
    await Promise.resolve();
    expect(closed).toBe(false); expect(existsSync(session.context.identity.root)).toBe(true);
    expect(() => session.context.metrics()).not.toThrow();
    release.resolve(); await rejected;
    expect(await closing).toMatchObject({ status: "passed", context: "disposed", projection: "removed" });
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/closing or closed/);
  });

  it("drains an active source consumer before disposal and rejects work finishing after close", async () => {
    const state = await fixture(), session = await bound(state), entered = deferred(), release = deferred();
    const running = withOwnedMechanicalSourceScan(session, async () => { entered.resolve(); await release.promise; return "too late"; });
    const rejected = expect(running).rejects.toThrow(/closing or closed/);
    await entered.promise;
    const closing = session.close();
    expect(existsSync(session.context.identity.root)).toBe(true);
    expect(() => session.context.metrics()).not.toThrow();
    release.resolve(); await rejected;
    expect((await closing).status).toBe("passed");
    expect(() => session.context.metrics()).toThrow(/lifetime ended/);
    expect(await session.close()).toEqual(await closing);
  });

  it("verifies failed source work as well and prevents an active consumer from awaiting its own cleanup", async () => {
    const state = await fixture(), session = await bound(state);
    await expect(withOwnedMechanicalSourceScan(session, async () => {
      expect(() => session.close()).toThrow(/own cleanup/);
      writeFileSync(join(session.context.identity.root, "notes.txt"), "modified");
      throw new Error("source detector failed");
    })).rejects.toThrow(/consumer and final source verification failed/);
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/integrity was invalidated/);
  });

  it("returns factual failed cleanup while retaining a substituted foreign root", async () => {
    const state = await fixture(), session = await bound(state), scratch = session.context.identity.root;
    const saved = `${scratch}-saved`; roots.push(saved, scratch);
    renameSync(scratch, saved); mkdirSync(scratch); writeFileSync(join(scratch, "foreign.txt"), "preserve");
    expect(await session.close()).toMatchObject({ status: "failed", context: "disposed", projection: "retained" });
    expect(readFileSync(join(scratch, "foreign.txt"), "utf8")).toBe("preserve");
    await expect(assertMechanicalSourceBinding(session, session.context, state.binding)).rejects.toThrow(/closing or closed/);
  });

  it("the outer owner disposes and cleans on success or a thrown consumer", async () => {
    const state = await fixture();
    let captured: OwnedMechanicalScanSession | undefined;
    await expect(withOwnedMechanicalScanSession({ sourceRoot: state.root, bundleMode: "source-only" }, async (session) => {
      captured = session;
      throw new Error("consumer failed");
    })).rejects.toThrow("consumer failed");
    expect(captured).toBeDefined();
    expect(existsSync(captured!.context.identity.root)).toBe(false);
    expect(() => captured!.context.metrics()).toThrow(/lifetime ended/);
    expect(await withOwnedMechanicalScanSession({ sourceRoot: state.root, bundleMode: "source-only" }, async (session) => {
      captured = session; return 42;
    })).toBe(42);
    expect(existsSync(captured!.context.identity.root)).toBe(false);
  });
});
