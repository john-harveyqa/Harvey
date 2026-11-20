import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  // ".claude" holds agent worktrees (.claude/worktrees/<agent>/ — full repo copies while a
  // parallel agent runs). Top-level ignores don't apply to those nested copies, so without
  // this entry `pnpm verify` fails locally whenever an agent worktree exists.
  // "site" is the harvey-qa.com marketing site. Since #1597 it is a pnpm WORKSPACE MEMBER rather
  // than a separate npm project, but it still has its own Next toolchain and its own eslint
  // (site/eslint.config.mjs, run by `next lint` in the site-ci job), so the root pass keeps out of
  // it — the same split epic-builder-web has. knip DOES cover it now (knip.json `workspaces`).
  // ".vercel" is the Vercel CLI's link + `vercel build` output, which #1597 moved to the REPO ROOT
  // when the deploy started uploading from here. Without this entry, `pnpm verify` fails with ~33
  // errors in generated launcher/chunk files the moment anyone runs `vercel build` locally
  // (MEASURED 2026-07-30 — that is exactly how this line was found).
  // #1427 — scratch and engagement trees that live in the working directory but are not part of
  // the repository. Git agrees they are not: `migration-handoff/.gitignore` is a single `*`, so
  // every file under it is ignored and `git status` reports nothing. eslint has no such view and
  // walked all of it. MEASURED 2026-10-17 on a tree carrying them: `pnpm exec eslint .` produced
  // **44,719 errors, none in tracked source** — 44,625 from migration-handoff alone. A developer
  // who sees 44k errors on every `pnpm verify` stops reading the output, which is how a real lint
  // regression gets through; that is the cost this entry buys back.
  //
  // These are a deny-list on purpose, unlike the vitest allowlist that #1427 also introduced. The
  // failure modes are opposite: a missed scratch directory here is LOUD (errors appear), while a
  // missed one in a collection allowlist is silent. The silent direction is the one that needs the
  // allowlist; this one needs `src/lint-scope.test.ts`, which asserts no TRACKED file is ignored —
  // so this list can only ever remove things git already considers outside the repo.
  //
  // `harvey-readiness-e2e-*` carries a random suffix per run, hence the glob.
  //
  // ".harvey-verify" is `pnpm verify`'s generated output (git-ignored, #1688). Since GitLab #2061 the
  // typecheck's `source` part writes its declaration files there while the typecheck runs; the parts
  // script deletes them when it ends, but a part run by hand or a killed run leaves them behind.
  {
    ignores: [
      "node_modules",
      "report-template/out",
      "coverage",
      "targets",
      "epic-builder-web",
      "site",
      ".claude",
      ".vercel",
      "migration-handoff",
      "audit-runs",
      "harvey-readiness-e2e-*",
      ".pnpm-store",
      ".stryker-tmp",
      ".harvey-verify",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.mjs"],
    languageOptions: { globals: { console: "readonly", process: "readonly", fetch: "readonly" } },
  },
  // GitLab #1727: Harvey's Cypress and WebdriverIO reporters are plain CommonJS because the frameworks load them by path
  // inside the target's own process, where no TypeScript loader exists.
  {
    files: ["**/*.cjs"],
    languageOptions: { sourceType: "commonjs", globals: { require: "readonly", module: "writable", process: "readonly", SharedArrayBuffer: "readonly", Atomics: "readonly" } },
    rules: { "@typescript-eslint/no-require-imports": "off" },
  },
);
