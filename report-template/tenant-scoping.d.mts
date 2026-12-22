import type { CoverageRow } from "../src/findings.js";

export declare const TENANT_SCOPING_STEPS: readonly { readonly step: string; readonly reason: string; readonly notices: readonly string[] }[];
export declare const NOT_TENANT_SCOPING_STEPS: Readonly<Record<string, readonly string[]>>;
export declare const NOT_TENANT_SCOPING_NOTICES: Readonly<Record<string, readonly string[]>>;
export declare function isTenantScopingNotice(id: string): boolean;
export declare function shortTenantScope(coverage: readonly CoverageRow[] | undefined): { module: "M1" | "M2"; why: string }[];
