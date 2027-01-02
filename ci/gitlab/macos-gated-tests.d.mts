export interface Gate { why: string; mac?: boolean; linux?: boolean; value?: boolean; mayBeAbsent?: { tools?: string[]; env?: string[]; reason: string } }
export type Gates = Record<string, Gate>;
export interface Span { start: number; end: number; kind: "row" | "block"; names: string[] }
export interface ReportRow { status: string; fullName: string; location?: { line: number } }
export interface Report { testResults: { name: string; message?: string; assertionResults: ReportRow[] }[] }
export function analyzeFile(path: string, text: string, gates: Gates): { spans: Span[]; problems: string[]; used: string[] };
export function readGates(root?: string): Gates;
export function macOnlyFiles(paths: readonly string[], gates: Gates, read?: (path: string) => string): { files: Map<string, Span[]>; problems: string[]; used: Set<string> };
export function rowPattern(listed: { name: string; file: string; location?: { line: number } }[], files: Map<string, Span[]>): string;
export function judge(report: Report, files: Map<string, Span[]>, gates: Gates, env?: NodeJS.ProcessEnv): { failures: string[]; notRun: string[]; other: string[] };
