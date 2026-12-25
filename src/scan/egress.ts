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

// GitLab #3469: what an audit run knows about its steps outside the automated code scan. Their requests are made in
// child processes, or outside the run, and nothing counts them, so the row says which steps the run started and which
// recorded results it was given, never how much was sent and never that nothing was.
interface OtherSteps {
  /** The argv of every command the run started. */
  commands: readonly (readonly string[])[];
  /** A live database was in scope, so the data classification step runs against one unless it was handed a schema file. */
  connected: boolean;
  /** Every recorded pass made for the audited folder in the files the run was given. `accepted`: it passed the freshness and validity checks. */
  passes: readonly { name: string; accepted: boolean; kind?: "semantic" | "verdict" }[];
  /** A recorded pass file was looked for, refused, and yielded no pass to name. */
  unreadablePassFile: boolean;
  /** A pass file's path could not be examined, so whether one is there is not known (GitLab #3544). */
  unknownPassFile: boolean;
  /** A file holds a record for another folder or module. Nothing it stores is printed: it can name another client. */
  foreignPassRecord: boolean;
  /** The automated code scan failed and returned no account of its own (SEC-EGRESS-00). */
  scanUnaccounted: boolean;
}

// Only what the run established is stated as fact. A command started says nothing about where its child installed, which
// credential or address it held, or whether it asked anything, so those stay conditional.
/** Undefined when the run started no such step and was given no recorded pass file: SEC-EGRESS-00 already says others are not listed there. */
export function otherStepsFinding(steps: OtherSteps): Finding | undefined {
  const started = (script: string): (readonly string[])[] => steps.commands.filter((argv) => argv.find((arg) => !arg.startsWith("-")) === script);
  const projects = new Set(started("perf-scan").map((argv) => argv[1])).size;
  const names = (accepted: boolean): string | undefined => {
    const list = [...new Set(steps.passes.filter((pass) => pass.accepted === accepted).map((pass) => pass.name))].sort();
    return list.length ? `(recorded ${list.length === 1 ? "pass" : "passes"}: ${list.join(", ")})` : undefined;
  };
  const given = names(true);
  const unused = names(false);
  const kinds = new Set(steps.passes.map((pass) => pass.kind));
  const sentences = [
    ...(steps.scanUnaccounted ? ["The automated code scan was started, did not finish, and returned no account of what it sent."] : []),
    ...(started("mutation-scan").some((argv) => argv.includes("--install"))
      ? ["The mutation testing step was started with permission to install packages. Installing asks a package registry about packages by name, which can include private ones. An install also runs packages' own install scripts, which can contact other servers and send what they can read. This run did not record whether anything was installed, what was asked or what any script sent."]
      : []),
    ...(projects
      ? [`The database advisor step was started for ${counted(projects, "Supabase project", "Supabase projects")}. If a Supabase access token was available to it, it asks Supabase (api.supabase.com) for advisor results, naming the project and presenting that token; this run did not record whether the request was made.`]
      : []),
    ...(steps.connected && started("pii-classify").some((argv) => !argv.includes("--schema"))
      ? ["The data classification step was started against a live database. It tries to connect to the database address supplied to it or, where none was supplied, to the database driver's default address; this run did not record which, whether it connected or what passed over the connection."]
      : []),
    ...(given ? [`This run was given recorded results of work done outside it ${given}. This run did not record what that work sent, or to whom.`] : []),
    ...(unused ? [`This run was given recorded results it did not accept as evidence ${unused}. Not accepting them does not mean the work they record sent nothing; this run did not record what it sent, or to whom.`] : []),
    ...(steps.unreadablePassFile ? ["A recorded pass file this run looked for was not accepted and no pass was read out of it, so any work it records is not named here."] : []),
    ...(steps.unknownPassFile ? ["This run could not tell whether a recorded pass file was there, so any work one records is not named here."] : []),
    ...(steps.foreignPassRecord ? ["A recorded pass file this run looked for holds a record that does not name this audit's folder and the module the file is for, so that record is not described here."] : []),
    ...(kinds.has("semantic") ? ["An AI review sends the source code it reads to the company that runs the AI model; this run did not record which company or which files."] : []),
    ...(kinds.has("verdict") ? ["A recorded maintainability verdict may have been made by a person or by an AI model; this run did not record which. An AI review sends the source code it reads to the company that runs the model."] : []),
  ];
  if (sentences.length === 0) return undefined;
  return {
    id: "SEC-EGRESS-01",
    title: "Other steps of this audit that can send data out",
    severity: "Info",
    confidence: "N/A",
    category: "Data handling",
    taxonomy: "Data handling — what left the scanning machine",
    coverageClass: "method-limit",
    location: "(repo-wide)",
    status: "Open",
    evidence: ["This row is made from the steps this audit run started and the recorded pass files it was given. Unlike the automated code scan's, their requests were not counted.", ...sentences].join(" "),
    impact: "A request described here may or may not have been made, and this row may not list everything that left your machine. Among what it does not cover: work this run did not start and was given no recorded pass for, requests your own code made while your tests or build configuration ran, and a readiness check's package downloads.",
    fix: "No action needed. Ask your auditor if you need what a particular step sent confirmed.",
    value: 1,
    ease: 5,
    safety: 5,
  };
}
