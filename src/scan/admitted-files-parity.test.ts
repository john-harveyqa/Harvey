// GitLab #2116: the migration, workflow and infrastructure producers read the scan context's admitted
// files in a mechanical scan and a directory listing everywhere else. On a target with no declined
// path the two must agree exactly, or moving a producer onto the context changed what it reports.
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { checkOutsiderChain } from "./gha-outsider-chain.js";
import { checkWorkflowPermissions } from "./gha-permissions.js";
import { checkInfrastructureScope } from "./infra-scope.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import {
  checkMigrationDefinerAnonGrant,
  checkMigrationDefinerAuthz,
  checkMigrationDynamicSqlInjection,
  checkMigrationPolicySemantics,
  checkMigrationRlsBypass,
  checkMigrationRlsCommandCoverage,
  checkMigrationRlsInitplanStatic,
  checkMigrationRlsStatic,
  checkMigrationStorageBuckets,
  checkUnreadSqlSurfaces,
} from "./supabase-static.js";

const calibration = fileURLToPath(new URL("../../targets/calibration", import.meta.url));
const context = new MechanicalScanContext(calibration);
afterAll(() => context.dispose());

const producers = {
  checkMigrationRlsStatic,
  checkMigrationRlsBypass,
  checkMigrationRlsCommandCoverage,
  checkMigrationPolicySemantics,
  checkMigrationDefinerAuthz,
  checkMigrationDefinerAnonGrant,
  checkMigrationDynamicSqlInjection,
  checkMigrationRlsInitplanStatic,
  checkMigrationStorageBuckets,
  checkUnreadSqlSurfaces,
  checkWorkflowPermissions,
  checkOutsiderChain,
  checkInfrastructureScope,
};

describe("GitLab #2116: a producer reads the same files from the context as from the directory", () => {
  it("the calibration target declines no path, so the comparison is like for like", () => {
    expect(context.unadmittedPaths).toEqual([]);
  });

  it.each(Object.entries(producers))("%s reports the same findings either way", (_name, producer) => {
    const fromDirectory = producer(calibration);
    expect(fromDirectory.length).toBeGreaterThan(0);
    expect(producer(context)).toEqual(fromDirectory);
  });
});
