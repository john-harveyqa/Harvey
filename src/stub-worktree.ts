// M8 stub-check disposable worktree (#600/#607). --stub-check mutates a COPY of the target so the
// live checkout is never opened for writing; node_modules is not re-copied but wired back in.
//
// #607: on a workspace monorepo, `node_modules/<pkg>` (or `node_modules/@scope/<pkg>`) is a symlink
// pointing back at the target's OWN `packages/*` source. Symlinking node_modules wholesale would
// resolve those workspace packages to the ORIGINAL (unstubbed) source, so a stub applied to a file
// in `packages/foo` is silently bypassed by any cross-package import. mirrorNodeModules instead
// rebuilds node_modules as a real directory: ordinary entries (third-party packages, the pnpm
// store, `.bin`) symlink straight back to the original install, but a workspace-package symlink is
// re-pointed at the COPY of that source so stubs are honored across package boundaries.

import { existsSync, lstatSync, mkdirSync, realpathSync, symlinkSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { realPathOf } from "./client-sandbox.js";
import { isUnreadablePathError, readNamesSafe } from "./fs-walk.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { SourceCopyError } from "./source-copy.js";

// Callers receive this as the inferred return of mirrorNodeModules — no name needs exporting.
interface NodeModulesMirror {
  // Workspace-package symlinks re-pointed at the copy (path relative to node_modules).
  repointed: string[];
  // Workspace-package symlinks whose source was NOT in the copy, so they still resolve to the
  // ORIGINAL source — a stub in them can be bypassed. Disclosed to the caller, never silent.
  // GitLab #3317: also a link that opens but whose real path does not resolve, which may lead to
  // first-party source or anywhere else; it is left out of the mirror.
  unresolvedWorkspacePkgs: string[];
}

const TOOL_CACHE = /^\.(?:cache|vite|vite-temp)$/;

/** Whether `path` is `folder` or below it, both real paths. */
function inside(folder: string, path: string): boolean {
  const rel = relative(folder, path);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

// A symlink is a workspace package when its real path lives inside the target tree but outside
// node_modules — i.e. it points at first-party source the copy already mirrors. GitLab #3315: the
// target's root is one too (a helper package that links back to the package under test), whose copy is the
// copy itself; linked to the original root, a test that went through it never met the stub.
// GitLab #2450 (448-R2-1): `anyDepth` reads a path with a node_modules folder anywhere in it as a package, not only one
// under the base's own node_modules (a member's nested node_modules, when the base is the workspace root).
function classifyLink(real: string, targetDir: string, anyDepth = false): { workspaceRel: string } | undefined {
  const relFromTarget = relative(targetDir, real);
  const parts = relFromTarget.split(sep);
  const insideNodeModules = anyDepth ? parts.includes("node_modules") : parts[0] === "node_modules";
  return inside(targetDir, real) && !insideNodeModules ? { workspaceRel: relFromTarget } : undefined;
}

/**
 * `workspace` (GitLab #2450, 448-R2-1): the root the copy was made of and its copy. Each link is then judged against that
 * root, not against `targetDir`, so a member's link to a sibling package (pnpm's `apps/web/node_modules/@repo/ui ->
 * ../../../../packages/ui`) is re-pointed at the sibling's copy; and the original package's node_modules is never linked
 * into the copied package, because the caller mirrors every node_modules folder of the root itself, and a mirror made
 * through such a link would write into the client's own folder.
 */
export function mirrorNodeModules(targetDir: string, copyDir: string, workspace?: { source: string; copy: string }, unreadable?: (folder: string) => void): NodeModulesMirror {
  const targetNM = join(targetDir, "node_modules");
  const copyNM = join(copyDir, "node_modules");
  // realPathOf (below, on each symlink) canonicalizes through OS-level symlinks (e.g. macOS
  // /var → /private/var), so the base we measure "inside the target?" against must be canonical too.
  // GitLab #3324: both sides are the operating system's own answer; a committed link pair kept Node's resolver looping.
  const realTargetDir = realpathSync.native(workspace?.source ?? targetDir);
  // GitLab #3323: the links are written from the folder's real path. The client-code sandbox opens only real paths, so
  // through a target named by a link every package lookup in the copy was refused.
  const linkNM = join(realpathSync.native(targetDir), "node_modules");
  const mirror: NodeModulesMirror = { repointed: [], unresolvedWorkspacePkgs: [] };
  const copyRoot = workspace?.copy ?? copyDir;
  const realCopyRoot = realpathSync.native(copyRoot);
  // GitLab #3401: the mirror makes its folder only inside the copy.
  const realCopyDir = realPathOf(copyDir);
  if (realCopyDir === undefined || !inside(realCopyRoot, realCopyDir)) throw new SourceCopyError(`Cannot stage installed packages ${encodedTargetPath(relative(realTargetDir, linkNM))}: their folder in the copy is not inside the copy`);
  mkdirSync(copyNM, { recursive: true });

  const linkEntry = (rel: string) => {
    const src = join(targetNM, rel);
    const link = join(linkNM, rel);
    const dest = join(copyNM, rel);
    let stat;
    try {
      stat = lstatSync(src);
    } catch {
      return;
    }
    // GitLab #3386: an entry is made only in a folder whose real path is inside the copy. Thrown, not returned with the
    // unresolved links: some callers drop those that still lead to the original.
    const place = realPathOf(dirname(dest));
    if (place === undefined || !inside(realCopyRoot, place)) throw new SourceCopyError(`Cannot stage installed package ${encodedTargetPath(relative(realTargetDir, link))}: its folder in the copy is not inside the copy`);
    if (stat.isSymbolicLink()) {
      const real = realPathOf(src);
      if (real === undefined) {
        // The lister drops a link that leads nowhere, so this one opens: its real path is longer than the system allows.
        mirror.unresolvedWorkspacePkgs.push(rel);
        return;
      }
      const local = classifyLink(real, realTargetDir, workspace !== undefined);
      if (local) {
        const copyPath = join(copyRoot, local.workspaceRel);
        // GitLab #3386: only a place whose real path is inside the copy is the copy's own.
        const realCopyPath = realPathOf(copyPath);
        if (realCopyPath !== undefined && inside(realCopyRoot, realCopyPath)) {
          symlinkSync(copyPath, dest, "dir");
          mirror.repointed.push(rel);
          // The copied workspace package has no node_modules of its own (excluded from the copy);
          // give it the original's so its local (non-hoisted) deps still resolve.
          const realNM = join(real, "node_modules");
          const copyPkgNM = join(copyPath, "node_modules");
          if (workspace === undefined && existsSync(realNM) && !existsSync(copyPkgNM)) symlinkSync(realNM, copyPkgNM, "dir");
        } else {
          symlinkSync(link, dest, "dir"); // copy missing (excluded dir?) — fall back to original, disclosed below
          mirror.unresolvedWorkspacePkgs.push(rel);
        }
        return;
      }
      symlinkSync(link, dest, "dir"); // ordinary symlink (pnpm store link, etc.) — resolve through the original
      return;
    }
    if (stat.isDirectory() && rel.startsWith("@") && !rel.includes(sep)) {
      // An @scope directory holds the actual packages one level down (some of which are workspace
      // symlinks) — recurse so those are classified individually rather than symlinked as a block.
      mkdirSync(dest, { recursive: true });
      let children: string[];
      try {
        children = readNamesSafe(src);
      } catch (error) {
        // 239-R3-1: a scope folder the auditor may not list is handed to the caller's recorder by its own path and
        // skipped alone, so the packages beside it are still mirrored. Without a recorder it throws, as before.
        if (unreadable === undefined || !isUnreadablePathError(error)) throw error;
        unreadable(src);
        return;
      }
      for (const child of children) linkEntry(join(rel, child));
      return;
    }
    symlinkSync(link, dest, stat.isDirectory() ? "dir" : "file");
  };

  // GitLab #2448: the folders Vite and other tools write their caches and bundled configs into are left out, as the
  // workspace runner's copy leaves them out, so the copy's run makes its own instead of writing through a link into the
  // target's node_modules. MEASURED 2026-12-02 (macOS 27, Vitest 3.2.7): with the target's `.vite-temp` linked in, the
  // sandboxed native vitest failed with "failed to load config", its bundled config write denied in the target.
  for (const entry of readNamesSafe(targetNM)) if (!TOOL_CACHE.test(entry)) linkEntry(entry);
  return mirror;
}
