import { describe, expect, it } from "vitest";
import { downgradesAsNonShipping, isNonShippingPath, shippingDespitePath } from "./shipping-path.js";

// GitLab #1715: every path below produced a Critical/High row on Langfuse @ 0ca8994 (MEASURED
// 2026-11-03) with no exploitable surface. Each is test, seed, dev-tooling or patch content.
const LANGFUSE_NON_SHIPPING = [
  "web/src/__tests__/server/scores-api-v1.servertest.ts",
  "web/src/__tests__/server/unit/mail-transport.servertest.ts",
  "web/src/features/ai-gateway/server/auth/ingestionTokenVerifier.servertest.ts",
  "web/src/context/LayerContext/LayerContext.clienttest.tsx",
  "worker/src/features/otel-ingestion/prepareOtelBatch.unit.test.ts",
  "packages/shared/src/server/outbound-url/fetch.test.ts",
  "packages/shared/src/server/postgresApplicationName.test.ts",
  "packages/shared/src/server/test-utils/tracing-factory.ts",
  "worker/src/__tests__/analyticsIntegrationLogRedaction.test.ts",
  "ai-gateway/src/resolution/tests.rs",
  "scripts/docker/nodejs-rpm/0004-tls-CVE-2026-106069-reject-non-canonical-ip.patch",
  "scripts/ask-ai/sync-search-bar-filter-prompt.sh",
  "web/scripts/build-json-parser-worker.mjs",
  ".agents/skills/add-model-price/scripts/validate-pricing-file.mjs",
  ".design-sync/overrides/dts.mjs",
  "packages/shared/scripts/seeder/seed-postgres.ts",
  "packages/shared/scripts/seeder/utils/postgres-seed-constants.ts",
  "packages/shared/clickhouse/scripts/dev-tables.sh",
];

// The shipping twin of each widened rule: one segment or suffix away, and it must stay shipping.
const SHIPPING = [
  "web/src/server/api/routers/models.ts",
  "web/src/features/models/server/publicApiModelService.ts",
  "web/public/scripts/analytics.js",
  "static/scripts/widget.js",
  "src/lib/release.latest.ts",
  "src/lib/release.contest.ts",
  "src/lib/manifest.ts",
  ".github/workflows/pipeline.yml",
  ".well-known/security.txt",
  ".env",
  ".env.local",
  "docker-compose.yml",
  "worker/src/constants/default-model-prices.json",
  "apps/web/storybook/index.ts",
  "src/seed.ts",
  "src/transcripts.rs",
];

describe("shared shipping-path classifier (GitLab #1715)", () => {
  it.each(LANGFUSE_NON_SHIPPING)("classifies %s as non-shipping", (path) => {
    expect(isNonShippingPath(path)).toBe(true);
  });
  it.each(SHIPPING)("keeps %s as shipping", (path) => {
    expect(isNonShippingPath(path)).toBe(false);
  });
  it("still classifies the #896 population", () => {
    for (const path of ["tests/typecheck.ts", "docs/examples/app.ts", "src/foo.spec.ts", "src/Button.stories.tsx", "e2e/login.ts", "src/__mocks__/db.ts"]) {
      expect(isNonShippingPath(path), path).toBe(true);
    }
  });
  // Each widened rule on a path no other rule covers, so removing it alone is seen.
  it("classifies seed directories and patch files outside scripts/", () => {
    for (const path of ["prisma/seeds/dev-users.ts", "packages/db/seeders/orgs.ts", "infra/nodejs/0001-backport.patch", "infra/nodejs/0002-backport.diff"]) {
      expect(isNonShippingPath(path), path).toBe(true);
    }
  });
});

// GitLab #1871: the secret producers' non-shipping DOWNGRADE. A credential in a non-shipping-named file
// is raised above the Low it read on main only on evidence the path carries: a framework convention
// file, CI or deployment configuration, or a patch a manifest applies on install (MR !260 round 2,
// 260-S2-1, 260-R2-3, 260-R2-4). The Semgrep path-traversal rules keep main's rule (semgrep.test.ts).
describe("secret producers' non-shipping downgrade (GitLab #1871)", () => {
  // The union of the reviewers' probe paths (rounds 1 and 2: sp.mts, remix.mts, r2sp.mts, r2sp2.mts,
  // probe-pt.ts, probe-paths.ts) plus this file's own, with the wanted secrets answer. FULL on a
  // non-shipping path is a raise above main and must be a convention file, CI configuration or a
  // resolved patch; LOW is main's answer.
  const SECRETS: [string, "FULL" | "LOW"][] = [
    // Framework convention files: raised (#1871.1), at any monorepo depth, below any folder name.
    ["app/scripts/route.ts", "FULL"],
    ["src/app/fixtures/[id]/route.ts", "FULL"],
    ["apps/web/src/app/api/seed/route.ts", "FULL"],
    ["apps/api/app/scripts/route.ts", "FULL"],
    ["apps/api/app/seed/route.ts", "FULL"],
    ["app/seed/route.ts", "FULL"],
    ["functions/app/scripts/route.ts", "FULL"],
    ["app/api/email/test/route.ts", "FULL"],
    ["app/api/spec/route.ts", "FULL"],
    ["app/docs/[slug]/page.tsx", "FULL"],
    ["app/docs/[slug]/opengraph-image.tsx", "FULL"],
    ["examples/nextjs/app/api/route.ts", "FULL"],
    ["docs/app/api/route.ts", "FULL"],
    ["pages/api/scripts/sign.ts", "FULL"],
    ["src/pages/api/test/token.ts", "FULL"],
    ["pages/api/admin/report.test.ts", "FULL"],
    ["web/src/pages/api/admin/report.test.ts", "FULL"],
    ["apps/web/pages/api/foo.test.ts", "FULL"],
    ["apps/web/src/pages/api/foo.test.ts", "FULL"],
    ["apps/web/pages/api/seed/[id].ts", "FULL"],
    ["pages/api/examples/download.ts", "FULL"],
    ["src/routes/fixtures/+server.ts", "FULL"],
    ["src/routes/test/+server.ts", "FULL"],
    ["src/routes/docs/[slug]/+page.server.ts", "FULL"],
    ["app/routes/fixtures/route.tsx", "FULL"],
    ["supabase/functions/seed/index.ts", "FULL"],
    ["netlify/functions/scripts/index.ts", "FULL"],
    ["api/seed/index.ts", "FULL"],
    // Test, fixture or tooling code with no convention-file evidence: main's Low.
    ["apps/web/src/app/api/private/[...route]/route.test.ts", "LOW"],
    ["app/api/__tests__/fixtures.ts", "LOW"],
    ["app/docs/middleware.ts", "LOW"],
    ["app/src/test/java/com/acme/ApiClientTest.java", "LOW"],
    ["apps/mobile/app/src/test/resources/fixtures/keystore.properties", "LOW"],
    ["app/models/fixtures/seed_data.rb", "LOW"],
    ["src/app/__mocks__/stripe.ts", "LOW"],
    ["src/app/components/Button.stories.tsx", "LOW"],
    ["spec/dummy/app/config/secrets.yml", "LOW"],
    ["test/fixtures/app/scripts/route.ts", "LOW"],
    ["packages/app-tests/e2e/api/v2/helpers.ts", "LOW"],
    ["web/src/features/evals/v2/pages/EvaluatorSetupPage.clienttest.tsx", "LOW"],
    ["packages/site/apps/web/pages/docs/x.tsx", "LOW"],
    ["apps/api/v1/pages/api/seed/[id].ts", "LOW"],
    ["pages/api/vendor/upstream.patch", "LOW"],
    ["app/routes/admin.test.tsx", "LOW"],
    ["app/routes/api.test.ts", "LOW"],
    ["app/routes/files.spec.$name.tsx", "LOW"],
    ["app/routes/seed.test.ts", "LOW"],
    ["app/routes/fixtures/$id.tsx", "LOW"],
    ["app/routes/docs/$slug.tsx", "LOW"],
    ["app/routes/docs/index.tsx", "LOW"],
    ["src/routes/foo.test.ts", "LOW"],
    ["src/routes/api.test.ts", "LOW"],
    ["src/routes/__fixtures__/token.ts", "LOW"],
    ["src/routes/users.test.js", "LOW"],
    ["src/routes/api/users/server.test.ts", "LOW"],
    ["src/routes/__tests__/auth.test.ts", "LOW"],
    ["routes/users.spec.js", "LOW"],
    ["backend/src/routes/auth.test.ts", "LOW"],
    ["server/routes/users.test.js", "LOW"],
    ["server/routes/__tests__/auth.test.js", "LOW"],
    ["server/routes/fixtures/users.json", "LOW"],
    ["server/api/test/helpers.ts", "LOW"],
    ["server/api/files.test.ts", "LOW"],
    ["server/api/seed/index.ts", "LOW"],
    ["api/tests/conftest.py", "LOW"],
    ["api/tests/fixtures/users.json", "LOW"],
    ["api/seed/run.ts", "LOW"],
    ["api/examples/download.ts", "LOW"],
    ["api/examples/hello.ts", "LOW"],
    ["api/docs/[slug].ts", "LOW"],
    ["api/scripts/cron.ts", "LOW"],
    ["api/cron.test.ts", "LOW"],
    ["api/_lib/scripts/helper.ts", "LOW"],
    ["functions/scripts/seed.js", "LOW"],
    ["functions/test/helpers.js", "LOW"],
    ["functions/test/hook.ts", "LOW"],
    ["functions/hook.spec.ts", "LOW"],
    ["functions/api/docs/[slug].ts", "LOW"],
    ["functions/docs/[[path]].ts", "LOW"],
    ["apps/api/src/services/benchmark/benchmark.service.ts", "LOW"],
    ["apps/api/src/services/benchmark/benchmark.module.ts", "LOW"],
    ["apps/api/src/services/benchmark/benchmark.service.spec.ts", "LOW"],
    ["apps/api/src/app/endpoints/benchmarks/benchmarks.controller.ts", "LOW"],
    ["apps/api/src/app/portfolio/portfolio.service.spec.ts", "LOW"],
    ["apps/api/tsconfig.spec.json", "LOW"],
    ["packages/api/src/client.test.ts", "LOW"],
    ["packages/database/supabase/functions/post-memo/post-memo.test.ts", "LOW"],
    ["packages/deployer/test/fixtures/key.ts", "LOW"],
    ["deploy/test/fixtures/fake.pem", "LOW"],
    ["deploy/scripts/migrate.sh", "LOW"],
    ["infra/deployment/test/values.yaml", "LOW"],
    ["deploy-staging/seed/env.sh", "LOW"],
    ["scripts/deploy/push.sh", "LOW"],
    ["test/fixtures/deploy/values.yaml", "LOW"],
    ["test/fixtures/upstream.patch", "LOW"],
    ["packages/shared/scripts/seeder/seed.ts", "LOW"],
    [".devcontainer/setup.sh", "LOW"],
    [".agents/skills/x/scripts/run.mjs", "LOW"],
    ["web/src/__tests__/server/llm-api-key.servertest.ts", "LOW"],
  ];
  // CI and deployment configuration: one class, full severity, wherever a tooling folder sits under it.
  const CI_DEPLOY = [
    ".circleci/config.yml",
    ".github/workflows/deploy.yml",
    ".github/scripts/release.sh",
    ".github/workflows/tests/integration.yml",
    ".gitlab-ci.yml",
    ".gitlab/ci/deploy.yml",
    ".buildkite/pipeline.yml",
    "bitbucket-pipelines.yml",
    "deploy/k8s/secret.yaml",
    "infra/deployment/values.yaml",
    "deploy-staging/env.sh",
  ];

  it.each(SECRETS)("reads %s at %s for a secret, raising above main's Low only on a convention file", (path, wanted) => {
    expect(isNonShippingPath(path), `${path} must read as non-shipping on main`).toBe(true);
    expect(downgradesAsNonShipping(path) ? "LOW" : "FULL", path).toBe(wanted);
    const reason = shippingDespitePath(path);
    if (wanted === "FULL") expect(reason, path).toContain("is a framework convention file that its route tree serves by its path");
    else expect(reason, path).toBeUndefined();
  });

  it.each(CI_DEPLOY)("keeps %s at full severity: CI and deployment configuration", (path) => {
    expect(downgradesAsNonShipping(path)).toBe(false);
  });

  it("states the CI class reason on every CI path that reads as tooling", () => {
    for (const path of [".circleci/config.yml", ".github/scripts/release.sh", ".github/workflows/tests/integration.yml"]) {
      expect(isNonShippingPath(path), path).toBe(true);
      expect(shippingDespitePath(path), path).toContain("CI or deployment configuration");
    }
  });

  it("keeps an install-time patch at full severity only when the caller resolved it from a manifest", () => {
    expect(downgradesAsNonShipping("patches/left-pad+1.3.0.patch", true)).toBe(false);
    expect(shippingDespitePath("patches/left-pad+1.3.0.patch", true)).toContain("applies to an installed dependency");
    expect(downgradesAsNonShipping("patches/left-pad+1.3.0.patch")).toBe(true);
  });

  it("never touches shipping paths", () => {
    for (const path of SHIPPING) {
      expect(downgradesAsNonShipping(path), path).toBe(false);
      expect(shippingDespitePath(path), path).toBeUndefined();
    }
  });
});
