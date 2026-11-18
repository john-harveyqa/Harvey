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

// GitLab #1871: the non-shipping DOWNGRADE is one decision shared by the secret producers and the
// Semgrep path-traversal rules. Every path below reads as test or tooling to isNonShippingPath, so
// each assertion that it keeps full severity is a downgrade this decision refuses.
describe("shared non-shipping downgrade (GitLab #1871)", () => {
  // The !224 verifier's shape, and the other route trees FRAMEWORK_ROUTE_PATH names.
  const ROUTE_TREE = [
    "app/scripts/route.ts",
    "src/app/fixtures/[id]/route.ts",
    "apps/web/src/app/api/seed/route.ts",
    "pages/api/scripts/sign.ts",
    "src/pages/api/test/token.ts",
    "pages/api/admin/report.test.ts",
    "web/src/pages/api/admin/report.test.ts",
    "app/routes/seed.test.ts",
    "app/routes/fixtures/route.tsx",
    "app/api/email/test/route.ts",
    "app/api/spec/route.ts",
    "apps/web/pages/api/foo.test.ts",
    "app/routes/admin.test.tsx",
    "app/routes/api.test.ts",
    "app/routes/files.spec.$name.tsx",
    "src/routes/foo.test.ts",
    "server/api/files.test.ts",
    "src/routes/fixtures/+server.ts",
    "server/api/seed/index.ts",
    "api/cron.test.ts",
    "functions/hook.spec.ts",
    "supabase/functions/seed/index.ts",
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

  it.each(ROUTE_TREE)("keeps %s at full severity: a route tree serves the file by its path", (path) => {
    expect(isNonShippingPath(path), path).toBe(true);
    expect(downgradesAsNonShipping(path)).toBe(false);
    expect(shippingDespitePath(path)).toContain("framework route tree");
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

  // The twins: each still lowers, so the refusals above are not a blanket "keep everything".
  it("still lowers test, fixture and tooling code outside those three shapes", () => {
    for (const path of [
      "apps/web/src/app/api/private/[...route]/route.test.ts",
      "apps/api/src/services/benchmark/benchmark.service.spec.ts",
      "packages/app-tests/e2e/api/v2/helpers.ts",
      "app/routes/fixtures/$id.tsx",
      "api/scripts/cron.ts",
      "functions/test/hook.ts",
      "deploy/scripts/migrate.sh",
      "infra/deployment/test/values.yaml",
      "deploy-staging/seed/env.sh",
      "pages/api/vendor/upstream.patch",
      "web/src/features/evals/v2/pages/EvaluatorSetupPage.clienttest.tsx",
      "src/app/components/Button.stories.tsx",
      "test/fixtures/upstream.patch",
      "scripts/deploy/push.sh",
      "test/fixtures/deploy/values.yaml",
      "packages/shared/scripts/seeder/seed.ts",
      ".devcontainer/setup.sh",
      ".agents/skills/x/scripts/run.mjs",
      "web/src/__tests__/server/llm-api-key.servertest.ts",
    ]) {
      expect(downgradesAsNonShipping(path), path).toBe(true);
      expect(shippingDespitePath(path), path).toBeUndefined();
    }
  });

  // MR !260 260-R1-4: a test, fixture or tooling folder below a route-tree or deploy folder is test
  // code, and the reason printed for a kept row has to be true of the file.
  it("lowers test, fixture and tooling folders below a route-tree or deploy folder, and never prints a reason for them", () => {
    for (const path of [
      "app/api/__tests__/fixtures.ts",
      "src/routes/__fixtures__/token.ts",
      "functions/test/helpers.js",
      "functions/scripts/seed.js",
      "api/tests/conftest.py",
      "api/tests/fixtures/users.json",
      "app/src/test/java/com/acme/ApiClientTest.java",
      "app/models/fixtures/seed_data.rb",
      "src/app/__mocks__/stripe.ts",
      "apps/mobile/app/src/test/resources/fixtures/keystore.properties",
      "deploy/test/fixtures/fake.pem",
      "packages/deployer/test/fixtures/key.ts",
      "apps/api/tsconfig.spec.json",
      "apps/api/src/app/portfolio/portfolio.service.spec.ts",
      "packages/api/src/client.test.ts",
      "packages/database/supabase/functions/post-memo/post-memo.test.ts",
      "spec/dummy/app/config/secrets.yml",
      "test/fixtures/app/scripts/route.ts",
    ]) {
      expect(downgradesAsNonShipping(path), path).toBe(true);
      expect(shippingDespitePath(path), path).toBeUndefined();
    }
  });

  it("keeps the files a route tree serves even below a test-named folder: convention files and project-root pages/", () => {
    for (const path of ["app/api/email/test/route.ts", "src/routes/test/+server.ts", "supabase/functions/seed/index.ts", "pages/api/test/token.ts", "server/api/test/ping.ts"]) {
      expect(downgradesAsNonShipping(path), path).toBe(false);
      expect(shippingDespitePath(path), path).toContain("framework route tree");
    }
  });

  it("never touches shipping paths", () => {
    for (const path of SHIPPING) {
      expect(downgradesAsNonShipping(path), path).toBe(false);
      expect(shippingDespitePath(path), path).toBeUndefined();
    }
  });
});
