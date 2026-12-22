import type { CoverageRow } from "../src/findings.js";

export declare const TENANT_SCOPING_STEPS: readonly { readonly step: string; readonly reason: string; readonly notices: readonly string[]; readonly reportedBy: readonly string[] }[];
export declare function isTenantScopingNotice(id: string): boolean;
export declare function shortTenantScope(coverage: readonly CoverageRow[] | undefined): { module: "M1" | "M2"; why: string }[];
