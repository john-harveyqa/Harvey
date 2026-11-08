import { describe, expect, it } from "vitest";
import { isNonShippingPath } from "./shipping-path.js";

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
