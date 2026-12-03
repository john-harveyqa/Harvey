# `knip-5.88.1-report.json` — provenance

CAPTURED, not hand-written. Real `knip --reporter json` output, consumed by the base
`knipToFindings` unit tests in `src/quality-scan.test.ts`. Before #1150 the `knipReport` literal was
hand-built.

**Do not hand-edit this file.** If it needs to change, re-capture it.

## How it was captured

```
knip --version: 5.88.1
knip --reporter json --no-exit-code
```

Captured 2026-07-26 against a purpose-built mini TypeScript project:

- `src/index.ts` — the sole entry (`knip.json` `entry: ["src/index.ts"]`), importing `usedHelper`
  from `clean.ts` and `usedByMixed` from `mixed.ts`.
- `src/clean.ts` — its one export is imported, so knip reports NO issue for it (a fully-used file
  never appears in knip's output — see the note under the "skipping clean files" test).
- `src/mixed.ts` — reachable via `usedByMixed`, but its `neverImported` value export (line 4) and
  `UnusedType` type export (line 9) are unreferenced → the one `issues` record.
- `src/dead.ts` — imported by nothing → listed whole in `files`.

## What was elided, and what was not

**Nothing was elided.** The report is byte-faithful (re-indented by `jq`). Every field knip's json
reporter emitted is present, including the empty issue-category arrays (`dependencies`, `unlisted`,
`binaries`, …) and the `col`/`pos` offsets on each export record that `KnipExportIssue` does not
read. Keeping them proves the parser tolerates the real, wider record shape.

## `knip-5.88.1-{pnpm,bun,yarn}-catalog.json`, `-unlisted-binaries.json`, `-referenced-optional-peer.json` (#2438, #2447)

CAPTURED 2026-12-02 with the same knip 5.88.1, `knip --reporter json --no-exit-code`, re-indented by
`jq`, one tiny project each (`knip.json` `entry: ["src/index.ts"]`, `src/index.ts` = `export const x = 1;`):

- pnpm: `package.json` with `left-pad: "catalog:"` plus `pnpm-workspace.yaml` `catalog:` of `left-pad` and `stale-lib`.
- bun: `package.json` with `workspaces.catalog` of `left-pad` and `stale-lib`.
- yarn: `package.json` plus `.yarnrc.yml` `catalog:` of `left-pad` and `stale-lib`.
- unlisted-binaries: `package.json` script `concurrently "nodemon server.js" "tsc -w"`, no dependencies.
- referenced-optional-peer: `peerDependencies` + `peerDependenciesMeta` optional `react-dom`, imported by `src/index.ts`.

Nothing elided. The `left-pad` unused-dependency record in the catalog projects is knip's own output.

## `knip-5.88.1-bun-leftover-pnpm-workspace.json`, `-bun-leftover-yarnrc.json`, `-pnpm-flow-catalog.json` (#2438, !414 review finding 414-R1-1)

CAPTURED 2026-12-02, knip 5.88.1, same command and project shape as the catalog captures above:

- bun-leftover-pnpm-workspace: the bun project (`workspaces.catalog` in `package.json`) plus a
  `pnpm-workspace.yaml` that holds only `packages: []`. knip cites `pnpm-workspace.yaml` for the
  `stale-lib` entry, with no `line`, although the catalog is in `package.json`.
- bun-leftover-yarnrc: the same bun project plus a `.yarnrc.yml` that holds only
  `nodeLinker: node-modules`. knip cites `.yarnrc.yml`, again with no `line`.
- pnpm-flow-catalog: a pnpm project whose `pnpm-workspace.yaml` is `packages: []` and
  `catalog: {flowlib: 1.0.0, "q-flow": 2}`. These entries really are in the cited YAML file and
  still carry no `line`, so a missing `line` alone does not mean "not in this file".

Nothing elided.

## `knip-5.88.1-bun-leftover-pnpm-overrides.json`, `-bun-and-pnpm-named-catalog.json` (#2438, !414 findings 414-R2-1)

CAPTURED 2026-12-02, knip 5.88.1, same command and project shape as above (the bun project, catalog in
`package.json` `workspaces.catalog`: `left-pad` and `stale-lib`):

- bun-leftover-pnpm-overrides: plus a `pnpm-workspace.yaml` of `packages: []`, a commented-out
  `# catalog:` / `#   stale-lib: 1.0.0`, and an `overrides:` section pinning `stale-lib`. knip cites
  `pnpm-workspace.yaml` for `stale-lib`, with no `line`; the YAML holds no catalog.
- bun-and-pnpm-named-catalog: plus a `pnpm-workspace.yaml` of `packages: []` and
  `catalogs:` / `legacy:` / `stale-lib: 1.0.0`. knip reports `stale-lib` twice for that file: once with
  no `line` (the package.json default catalog) and once with `line: 4` (the named YAML catalog).

Nothing elided.

## `knip-5.88.1-pnpm-blank-line-and-named-catalog.json`, `-pnpm-four-space-and-named-catalog.json` (#2438, !414 finding 414-R3-1)

CAPTURED 2026-12-02, knip 5.88.1, same command and project shape as above (a pnpm project whose
`package.json` has `left-pad: "catalog:"`, no catalog of its own). `pnpm-workspace.yaml` holds a default
`catalog:` of `left-pad` and `stale-lib`, and `catalogs:` / `legacy:` / `stale-lib`:

- pnpm-blank-line-and-named-catalog: a blank line before `stale-lib` in `catalog:`.
- pnpm-four-space-and-named-catalog: `catalog:` entries indented four spaces.

In both, knip reports `stale-lib` twice for `pnpm-workspace.yaml`: the default catalog's entry with no
`line` (knip's line finder stops at the blank line or the deeper indent) and the named catalog's with a
`line`. Both belong to pnpm: package.json's catalog is read only when the YAML has no `catalog:` key.

Nothing elided.

## `knip-5.88.1-pnpm-catalog-and-package-json-named-catalog.json`, `-package-json-catalog-and-pnpm-named-catalog.json` (#2438, !414 finding 414-R4-1)

CAPTURED 2026-12-02, knip 5.88.1, same command and project shape as above. Each mixes a YAML catalog section
with the other section in `package.json`, which knip resolves by two separate fallback chains:

- pnpm-catalog-and-package-json-named-catalog: `pnpm-workspace.yaml` holds `catalog:` (`left-pad`, used);
  `package.json` holds `catalogs.legacy.old-lib`, unused. knip reports `old-lib` at `pnpm-workspace.yaml`,
  with no `line`, although it is not in that file.
- package-json-catalog-and-pnpm-named-catalog: `package.json` holds `catalog.stale-lib`, unused;
  `pnpm-workspace.yaml` holds `catalogs.legacy.stale-lib`, used through `catalog:legacy`. knip reports
  `stale-lib` at `pnpm-workspace.yaml`, with no `line`, and it is package.json's entry.

Nothing elided.

## `knip-5.88.1-dev-dependency-also-dependency.json`, `-unlisted-binary-declared-not-installed.json` (#2480, #2463)

CAPTURED 2026-12-03, knip 5.88.1, `knip --reporter json --no-exit-code` (re-indented by `jq`), one tiny project each, no `node_modules`, no knip configuration:

- dev-dependency-also-dependency: `package.json` lists `yaml` under both `dependencies` and `devDependencies`, and `index.js` (the `main` entry) does `require("yaml")`. knip reports `yaml` under `devDependencies` although code imports it (`DependencyDeputy.settleDependencyIssues` reports a devDependency that is also a dependency whether or not it is used).
- unlisted-binary-declared-not-installed: `package.json` has script `build` = `tsc -p .` and `typescript` in `devDependencies`, which is not installed. knip reports `tsc` under `binaries`, because it learns a package's programs from the installed package (`manifest/index.js`).

Nothing elided.
