// GitLab #2898: what a scan sent from the scanning machine, recorded where each request is made, so the report states
// what this run did rather than a fixed sentence. A request is recorded before its answer is known: one that failed
// may still have left the machine.

import type { Finding } from "../findings.js";

// credential-test: TruffleHog ran with live verification (the item is the engagement tier, which bounds what it may
// contact). osv-lockfile: a package osv-scanner was handed. osv-query: a name asked of api.osv.dev directly.
// npm-registry: a name or name@version asked of registry.npmjs.org.
type EgressChannel = "credential-test" | "osv-lockfile" | "osv-query" | "npm-registry";

type EgressSnapshot = Readonly<Record<EgressChannel, readonly string[]>>;

const sent: Record<EgressChannel, Set<string>> = { "credential-test": new Set(), "osv-lockfile": new Set(), "osv-query": new Set(), "npm-registry": new Set() };

export function recordEgress(channel: EgressChannel, ...items: readonly string[]): void {
  for (const item of items) sent[channel].add(item);
}

export function resetEgress(): void {
  for (const items of Object.values(sent)) items.clear();
}

export function egressSnapshot(): EgressSnapshot {
  return {
    "credential-test": [...sent["credential-test"]],
    "osv-lockfile": [...sent["osv-lockfile"]],
    "osv-query": [...sent["osv-query"]],
    "npm-registry": [...sent["npm-registry"]],
  };
}

const counted = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

function credentialSentence(snapshot: EgressSnapshot, agreed: boolean): string {
  if (!agreed) return "Credential testing was off: no password, API key or token found in your code was sent anywhere to be tested.";
  const tiers = snapshot["credential-test"];
  if (tiers.length === 0) return "Credential testing was switched on, but the testing tool was not started, so nothing found in your code was sent to be tested.";
  return tiers.includes("paid")
    ? "Credential testing was on, with your agreement: API keys, tokens and logins found in your code, its git history or its built output were sent to the services they belong to, including servers named in your code, to see whether they work."
    : "Credential testing was on, with your agreement: API keys and tokens found in your code, its git history or its built output were sent to the companies that issued them, to see whether they work. Logins that point at a server named in your code were not tested.";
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
  return [
    credentialSentence(snapshot, agreed),
    osv.length
      ? `Dependency names and versions were sent to the OSV vulnerability database (osv.dev): ${osv.join(" and ")}, including any private package names among them.`
      : "No dependency names were sent to the OSV vulnerability database (osv.dev).",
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
