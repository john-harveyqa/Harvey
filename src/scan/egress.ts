// GitLab #2898: what a scan sent from the scanning machine, recorded where each request is made, so the report states
// what this run did rather than a fixed sentence. A request is recorded before its answer is known: one that failed
// may still have left the machine.

import type { Finding } from "../findings.js";

// credential-test: TruffleHog started with live verification (the item is the engagement tier, which bounds what it may
// contact). credential-confirmed: a match it confirmed working. credential-unfinished: a verifying run that did not
// finish. osv-scanner-run: a lockfile osv-scanner was started on. osv-lockfile: a package it was handed or listed.
// osv-query: a name asked of api.osv.dev directly. npm-registry: a name or name@version asked of registry.npmjs.org.
type EgressChannel = "credential-test" | "credential-confirmed" | "credential-unfinished" | "osv-scanner-run" | "osv-lockfile" | "osv-query" | "npm-registry";

type EgressSnapshot = Readonly<Record<EgressChannel, readonly string[]>>;

const sent: Record<EgressChannel, Set<string>> = {
  "credential-test": new Set(), "credential-confirmed": new Set(), "credential-unfinished": new Set(),
  "osv-scanner-run": new Set(), "osv-lockfile": new Set(), "osv-query": new Set(), "npm-registry": new Set(),
};

export function recordEgress(channel: EgressChannel, ...items: readonly string[]): void {
  for (const item of items) sent[channel].add(item);
}

export function resetEgress(): void {
  for (const items of Object.values(sent)) items.clear();
}

export function egressSnapshot(): EgressSnapshot {
  return Object.fromEntries(Object.entries(sent).map(([channel, items]) => [channel, [...items]])) as Record<EgressChannel, string[]>;
}

const counted = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

function credentialSentence(snapshot: EgressSnapshot, agreed: boolean): string {
  if (!agreed) return "Credential testing was off: no password, API key or token found in your code was sent anywhere to be tested.";
  const tiers = snapshot["credential-test"];
  if (tiers.length === 0) return "Credential testing was switched on, but the testing tool was not started, so nothing found in your code was sent to be tested.";
  // The tool lists only what it confirmed, not what it tried and rejected, so what was sent is stated of any match.
  const confirmed = snapshot["credential-confirmed"].length;
  const outcome = `${confirmed === 0 ? " This run confirmed none as working." : ` This run confirmed ${counted(confirmed, "match", "matches")} as working.`}${
    snapshot["credential-unfinished"].length ? " A testing run did not finish, so this may not cover everything it matched." : ""}`;
  return (tiers.includes("paid")
    ? "Credential testing was on, with your agreement: any API key, token or login the testing tool matched in your code, its git history or its built output was sent to the service it belongs to, including a server named in your code, to see whether it works."
    : "Credential testing was on, with your agreement: any API key or token the testing tool matched in your code, its git history or its built output was sent to the company that issued it, to see whether it works. Logins that point at a server named in your code were not tested.") + outcome;
}

/** The client-facing account of what left the machine, one sentence each for credentials, osv.dev and the npm registry. */
export function egressSentences(snapshot: EgressSnapshot, agreed: boolean): string[] {
  const locked = snapshot["osv-lockfile"].length;
  const queried = snapshot["osv-query"].length;
  const osv = [
    ...(locked ? [counted(locked, "package version from your lockfiles", "package versions from your lockfiles")] : []),
    ...(queried ? [counted(queried, "package name from your manifests", "package names from your manifests")] : []),
  ];
  const registry = snapshot["npm-registry"].length;
  const unsent = snapshot["osv-scanner-run"].length
    ? "osv-scanner was run on your lockfiles to ask the OSV vulnerability database (osv.dev) about their packages, so names and versions from them may have been sent; this run could not count them."
    : "No dependency names were sent to the OSV vulnerability database (osv.dev).";
  return [
    credentialSentence(snapshot, agreed),
    osv.length
      ? `Dependency names and versions were sent to the OSV vulnerability database (osv.dev): ${osv.join(" and ")}, including any workspace or private packages of yours among them.`
      : unsent,
    registry
      ? `Dependency names, some with versions, were sent to the public npm registry (registry.npmjs.org): ${counted(registry, "lookup", "lookups")}, including any private package names among them.`
      : "No dependency names were sent to the public npm registry.",
  ];
}

/** The same account as a report row, which is how it reaches the paid report. */
export function egressFinding(sentences: readonly string[]): Finding {
  return {
    id: "SEC-EGRESS-00",
    title: "What the automated code scan sent from the scanning machine",
    severity: "Info",
    confidence: "N/A",
    category: "Data handling",
    taxonomy: "Data handling — what left the scanning machine",
    // The scan ran; this states what it did, with no effect on any module's status.
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: sentences.join(" "),
    // A paid audit has other steps that send data (the AI review reads source; installing dependencies asks a registry),
    // so this row speaks for the automated scan alone.
    impact: "This row covers the automated scan for secrets, dependencies and code rules, which uploaded none of your source files; a request that failed is counted too. Other steps of a paid audit, such as the AI review or installing your dependencies to run your tests, send their own data and are not listed here.",
    fix: "No action needed. Credential testing runs only with your agreement (`--verify-credentials`).",
    value: 1,
    ease: 5,
    safety: 5,
  };
}
