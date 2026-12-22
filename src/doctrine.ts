// The supervised-write rule, made mechanical.
//
// CLAUDE.md states it as prose: "The approval gate covers `MEMORY.md`, `MEMORY-INDEX.md`,
// `MEMORY-INDEX-ARCHIVE.md`, `CLAUDE.md`, and `docs/runbooks/**`: the supervisor proposes the exact
// replacement wording, the operator approves it, and only then is it written." Nothing re-tested
// that sentence, so it held exactly as well as each agent's memory of having read it.
//
// TWO RULES, TWO SENTENCES, read from the right one. CLAUDE.md also says the supervisor is the
// "sole writer" of those files PLUS `SESSION.md` — that is the delegation ban (no executor edits
// them; see .claude/agents/sweep-executor.md), and it is a wider set than this gate. Until
// 2026-10-18 one sentence carried both rules and this parser read it, which made the two
// inseparable: `SESSION.md` could not leave the approval gate without also losing its protection
// from concurrent executors. Operator ruling 2026-10-18 split them, so the parser keys on "approval
// gate covers" and `SESSION.md` is deliberately absent from it (#1428). Widening the sole-writer
// sentence no longer silently widens what needs approval.
//
// WHY A GATE AND NOT A RULE. The repo already learned this shape twice. A disclosure row that only
// an instruction asked for reached the client PDF with its reason replaced by boilerplate (#1433); a
// rule bound that lived only in a comment reached no gate at all (#1317). Both were fixed the same
// way — derive the obligation from the artifact instead of trusting the prose — and this is that fix
// applied to the one file every session reads before it does anything else.
//
// THE FLOW, which is the operator's: an agent PROPOSES a change, the operator APPROVES exact
// wording, the agent APPLIES it. The operator never edits a file. That is a deliberate inversion of
// the older arrangement, where an agent reported a falsified sentence in a PR body and a human was
// expected to carry it into the file by hand — a relay with a human step that drops, which is how a
// sentence falsified at 10:00 survived into the next session's premises.
//
// WHAT THIS IS NOT. It is a discipline gate, the same kind as the coverage guard: it makes an
// unapproved edit fail loud and leave a diff, and it raises forgery from "edit the file" to "edit
// the file, forge a queue entry, and forge its approval, in a reviewable diff". An agent determined
// to defeat it still can. Every gate in this repo has that property; what they buy is that the
// SILENT version stops being available.
//
// OPERATOR RULING 2026-10-17, recorded at the two points where it changed the design:
//   - the gate rides inside `pnpm verify` (so it blocks before commit and again in CI light:verify)
//   - approval pins EXACT WORDING, so approving one sentence never authorizes a different one

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const QUEUE_PATH = "doctrine/queue.json";
const BASELINE_PATH = "doctrine/baseline.json";

/**
 * The approval-gated set, DECLARED here and cross-checked against CLAUDE.md's "approval gate covers"
 * sentence (see `supervisedPathsFromProse`). Two readings of one rule that disagree is itself the
 * defect — editing the prose without the registry, or the registry without the prose, fails loud
 * rather than leaving the gate quietly scoped to something other than what the file promises.
 *
 * `SESSION.md` is NOT here and that is deliberate: it is supervisor-written but ungated. It was
 * last-write-wins handoff state refreshed at every milestone, where an approval round-trip per
 * refresh bought nothing; since 2026-12-22 it only says where each piece of work keeps its handoff. Its protection from delegated writers comes from the sole-writer sentence,
 * which this parser no longer reads.
 */
export const DECLARED_SUPERVISED = [
  "MEMORY.md",
  "MEMORY-INDEX.md",
  "MEMORY-INDEX-ARCHIVE.md",
  "CLAUDE.md",
  "docs/runbooks/**",
] as const;

export type EntryStatus = "proposed" | "approved" | "applied" | "rejected" | "adopted";

export interface DoctrineEntry {
  id: string;
  file: string;
  /** The exact text being replaced. Empty for an append, or for an `adopted` record. */
  anchor: string;
  /** The exact replacement text the operator is asked to approve. */
  recommended: string;
  /** Why the current text is wrong — the falsified claim, in one sentence. */
  claim: string;
  /** MEASURED/TRIED/ASSUMED plus the command and date, per the recorded-reasons convention. */
  provenance: string;
  reportedBy: string;
  reportedAt: string;
  status: EntryStatus;
  /** Snapshot of `recommended` taken at approval. `apply` refuses when the two diverge. */
  approvedWording?: string;
  approvedBy?: string;
  approvedAt?: string;
  appliedAt?: string;
  /** sha256 of the file's full content immediately after this entry was applied. */
  appliedHash?: string;
  rejectedReason?: string;
}

export interface BaselineRow {
  sha: string;
  /** The entry that authorized this content. `check` resolves it back to an approved queue row. */
  entryId: string;
  at: string;
}

export type Baseline = Record<string, BaselineRow>;

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * The gated paths as CLAUDE.md's own sentence spells them. Returns an empty list when the sentence
 * is absent or reworded past recognition, which `supervisedRegistryDrift` reports as a divergence
 * rather than silently narrowing the gate to nothing.
 *
 * Keyed on "approval gate covers", not "sole writer of": the two sentences name different sets on
 * purpose, and reading the wrong one would pull `SESSION.md` back under approval.
 */
export function supervisedPathsFromProse(claudeMd: string): string[] {
  const sentence = /approval gate covers\s+([^:]+):/i.exec(claudeMd);
  if (!sentence?.[1]) return [];
  return [...sentence[1].matchAll(/`([^`]+)`/g)].map((m) => m[1] as string);
}

/** Paths the prose and the registry disagree about, in either direction. */
export function supervisedRegistryDrift(claudeMd: string): { onlyInProse: string[]; onlyInRegistry: string[] } {
  const prose = new Set(supervisedPathsFromProse(claudeMd));
  const registry = new Set<string>(DECLARED_SUPERVISED);
  return {
    onlyInProse: [...prose].filter((p) => !registry.has(p)),
    onlyInRegistry: [...registry].filter((p) => !prose.has(p)),
  };
}

/** Git-tracked files the supervised patterns resolve to, relative to `base`. */
export function supervisedFiles(base: string): string[] {
  const tracked = execFileSync("git", ["ls-files"], { cwd: base, encoding: "utf8" }).split("\n").filter(Boolean);
  const out = new Set<string>();
  for (const pattern of DECLARED_SUPERVISED) {
    if (pattern.endsWith("/**")) {
      const prefix = pattern.slice(0, -2);
      for (const f of tracked) if (f.startsWith(prefix)) out.add(f);
    } else if (tracked.includes(pattern)) {
      out.add(pattern);
    }
  }
  return [...out].sort();
}

export function readQueue(base: string): DoctrineEntry[] {
  const path = join(base, QUEUE_PATH);
  return existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as DoctrineEntry[]) : [];
}

export function readBaseline(base: string): Baseline {
  const path = join(base, BASELINE_PATH);
  return existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as Baseline) : {};
}

export function writeQueue(base: string, entries: DoctrineEntry[]): void {
  writeFileSync(join(base, QUEUE_PATH), `${JSON.stringify(entries, null, 2)}\n`);
}

export function writeBaseline(base: string, baseline: Baseline): void {
  const ordered = Object.fromEntries(Object.entries(baseline).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(join(base, BASELINE_PATH), `${JSON.stringify(ordered, null, 2)}\n`);
}

export function nextEntryId(entries: DoctrineEntry[]): string {
  const highest = entries.reduce((max, e) => Math.max(max, Number(e.id.replace(/\D/g, "")) || 0), 0);
  return `DD-${String(highest + 1).padStart(4, "0")}`;
}

type ViolationKind = "unapproved" | "unadopted" | "orphan-baseline" | "registry-drift";

interface Violation {
  kind: ViolationKind;
  file: string;
  detail: string;
}

/**
 * The gate. Content that differs from its approved baseline is a violation unless an `apply` of an
 * approved entry put it there — and `apply` is the only writer of the baseline, so the comparison is
 * one hash. Resolving each baseline row back to its authorizing entry is what stops a hand-edited
 * `baseline.json` from laundering an edit on its own: the forger has to produce an approval too, in
 * a diff somebody reads.
 *
 * `files` is injectable so the negative control can run the real logic over a seeded tree.
 */
export function auditSupervised(
  files: { path: string; content: string }[],
  baseline: Baseline,
  queue: DoctrineEntry[],
  claudeMd: string | undefined,
): Violation[] {
  const violations: Violation[] = [];

  if (claudeMd !== undefined) {
    const drift = supervisedRegistryDrift(claudeMd);
    for (const p of drift.onlyInProse) {
      violations.push({ kind: "registry-drift", file: "CLAUDE.md", detail: `CLAUDE.md names \`${p}\` as supervised; DECLARED_SUPERVISED omits it` });
    }
    for (const p of drift.onlyInRegistry) {
      violations.push({ kind: "registry-drift", file: "CLAUDE.md", detail: `DECLARED_SUPERVISED lists \`${p}\`; CLAUDE.md's sentence omits it` });
    }
  }

  const byId = new Map(queue.map((e) => [e.id, e]));
  for (const { path, content } of files) {
    const row = baseline[path];
    if (!row) {
      violations.push({ kind: "unadopted", file: path, detail: "supervised, but absent from the baseline — record it with `doctrine adopt`" });
      continue;
    }
    const actual = sha256(content);
    if (actual !== row.sha) {
      violations.push({ kind: "unapproved", file: path, detail: `content sha ${actual.slice(0, 8)} differs from approved baseline ${row.sha.slice(0, 8)}` });
      continue;
    }
    const entry = byId.get(row.entryId);
    if (!entry) {
      violations.push({ kind: "orphan-baseline", file: path, detail: `baseline cites ${row.entryId}, which is absent from the queue` });
    } else if (entry.status !== "applied" && entry.status !== "adopted") {
      violations.push({ kind: "orphan-baseline", file: path, detail: `baseline cites ${row.entryId}, whose status is "${entry.status}"` });
    } else if (entry.appliedHash !== row.sha) {
      // `apply`/`adopt` write the same hash into the entry and the row. A row whose sha the entry never
      // recorded was edited by hand, however well the content matches it.
      violations.push({ kind: "orphan-baseline", file: path, detail: `baseline sha ${row.sha.slice(0, 8)} differs from ${row.entryId}'s recorded appliedHash ${entry.appliedHash?.slice(0, 8) ?? "(none)"}` });
    }
  }
  return violations;
}

/** Why an approved entry may not be applied, or undefined when it may. */
export function applyRefusal(entry: DoctrineEntry, currentContent: string): string | undefined {
  if (entry.status === "applied") return `${entry.id} is already applied`;
  if (entry.status === "rejected") return `${entry.id} was rejected: ${entry.rejectedReason ?? "no reason recorded"}`;
  if (entry.status !== "approved") return `${entry.id} is "${entry.status}" — it needs operator approval first`;
  if (entry.approvedWording === undefined) return `${entry.id} is approved but records no approved wording`;
  if (entry.approvedWording !== entry.recommended) {
    return `${entry.id}'s recommended text has changed since approval — re-approval required.\n` + `    approved: ${JSON.stringify(entry.approvedWording.slice(0, 120))}\n` + `    current:  ${JSON.stringify(entry.recommended.slice(0, 120))}`;
  }
  if (entry.anchor !== "" && !currentContent.includes(entry.anchor)) {
    return `${entry.id}'s anchor text is absent from ${entry.file} — the file moved underneath the proposal`;
  }
  if (entry.anchor !== "" && currentContent.split(entry.anchor).length > 2) {
    return `${entry.id}'s anchor text appears more than once in ${entry.file} — narrow it`;
  }
  return undefined;
}

export function applyToContent(entry: DoctrineEntry, content: string): string {
  if (entry.anchor === "") return content.endsWith("\n") ? `${content}${entry.recommended}\n` : `${content}\n${entry.recommended}\n`;
  const at = content.indexOf(entry.anchor);
  if (at === -1) return content;
  const after = content.slice(at + entry.anchor.length);
  // The anchor stops short of its own newline, so a recommended block ending in one would stack it on the
  // text's. Consume it, or every apply leaves one more blank line (#1433). Slicing, not String.replace, so
  // a "$&" in the wording stays literal.
  const wording = entry.recommended.endsWith("\n") && !entry.anchor.endsWith("\n") && after.startsWith("\n") ? entry.recommended.slice(0, -1) : entry.recommended;
  return content.slice(0, at) + wording + after;
}

// ---------------------------------------------------------------------------
// Staleness (the second gate). These report; they do not block.
// ---------------------------------------------------------------------------

export interface Staleness {
  kind: "checkout-drift" | "aged-claim" | "dead-host-command";
  file: string;
  line?: number;
  detail: string;
}

/**
 * Instruction files in the working tree that differ from the same files on the tracking branch.
 *
 * PROVENANCE: MEASURED 2026-10-17 — this check exists because of a failure it would have caught. A
 * session opened on a branch 232 commits behind `main`, loaded that branch's 167-line CLAUDE.md as
 * its standing instructions, and reported a careful set of measurements about a file the repo had
 * already replaced (`c06ede05` rebuilt it to 153 lines and moved the history to
 * docs/runbooks/agent-doctrine.md). Every number was right about the bytes read and wrong about the
 * repository. A CI gate would have seen nothing: in CI the checkout is correct by construction, and
 * the staleness lives in the agent's tree.
 */
export function checkoutDrift(base: string, ref = "origin/main"): Staleness[] {
  const git = (args: string[]): string | undefined => {
    try {
      return execFileSync("git", args, { cwd: base, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      return undefined;
    }
  };

  // CONTENT COMPARISON IS THE WRONG TEST, and the first cut of this used it. "Differs from
  // origin/main" is true of every file a feature branch legitimately touches, so on this very branch
  // it reported four supervised files as stale when all four held changes the operator had just
  // approved. A check that fires on ordinary work gets muted, which costs more than it was ever
  // going to save.
  //
  // The question is reachability, not equality: has the newest commit that touched this file on the
  // tracking branch been merged into mine? Behind → the instructions here are older than the
  // repository's. Ahead, diverged, or edited in the working tree → not stale, whatever the bytes say.
  const out: Staleness[] = [];
  for (const file of supervisedFiles(base)) {
    const upstreamCommit = git(["rev-list", "-1", ref, "--", file]);
    if (!upstreamCommit) continue; // never touched upstream, or no such ref
    // `merge-base --is-ancestor` answers with its EXIT CODE and prints nothing, so the helper's
    // undefined-on-failure is the answer here, not an error path.
    const reachable = git(["merge-base", "--is-ancestor", upstreamCommit, "HEAD"]) !== undefined;
    if (reachable) continue;
    const when = git(["log", "-1", "--format=%ad", "--date=short", upstreamCommit]) ?? "unknown date";
    const subject = git(["log", "-1", "--format=%s", upstreamCommit]) ?? "";
    out.push({
      kind: "checkout-drift",
      file,
      detail: `${ref} has ${upstreamCommit.slice(0, 8)} (${when}, "${subject}") touching this file; it is absent from HEAD, so this copy is older than the repository's`,
    });
  }
  return out;
}

const ISO_DATE = /\b(20\d{2}-\d{2}-\d{2})\b/g;

/** Dated claims older than `maxAgeDays`. A date in an instruction file is a claim about the past. */
export function agedClaims(file: string, text: string, now: Date, maxAgeDays: number): Staleness[] {
  const out: Staleness[] = [];
  text.split("\n").forEach((raw, i) => {
    for (const m of raw.matchAll(ISO_DATE)) {
      const when = new Date(`${m[1]}T00:00:00Z`);
      const ageDays = Math.floor((now.getTime() - when.getTime()) / 86_400_000);
      if (ageDays > maxAgeDays) {
        out.push({ kind: "aged-claim", file, line: i + 1, detail: `${m[1]} is ${ageDays} days old (limit ${maxAgeDays})` });
      }
    }
  });
  return out;
}

// The GitHub account was suspended 2026-09-30 and `origin` is GitLab, so a `gh` invocation in an
// instruction file routes the reader to an instrument that no longer answers. CLAUDE.md's own
// migration section says as much; this is that section applied to the rest of the tree.
const DEAD_HOST_COMMAND = /(?:^|[\s`(|])gh\s+(api|run|pr|issue|workflow|repo|auth|release)\b/;

/** Every `gh` invocation in the text, classified by nothing. The raw population. */
export function deadHostCommands(file: string, text: string): Staleness[] {
  const out: Staleness[] = [];
  let inFence = false;
  text.split("\n").forEach((raw, i) => {
    if (/^\s*(```|~~~)/.test(raw)) inFence = !inFence;
    const m = DEAD_HOST_COMMAND.exec(raw);
    if (m) out.push({ kind: "dead-host-command", file, line: i + 1, detail: `\`gh ${m[1]}\`${inFence ? " (in a fenced block)" : ""} — the GitHub token is dead; use \`glab\`` });
  });
  return out;
}

const ERA_MARKER = /<!--\s*host-era:\s*(github-history|gitlab-current|mixed)\s*-->/;

// WHY A DECLARATION RATHER THAN A CLASSIFIER.
//
// MEASURED 2026-10-17 over the whole population — 11 `gh` references across 5 supervised files,
// hand-classified. The split does not fall along any vocabulary a line-level rule can read:
//   docs/runbooks/false-decline-audit.md:52  "run as `gh api graphql …`"   → HISTORY (method record)
//   docs/runbooks/acceptance-check-recovery.md:194  "Also record `gh pr checks`"  → INSTRUCTION
// Same imperative shape, opposite meaning, and the thing that separates them is the document's
// purpose, which sits in its opening paragraph rather than near the command.
//
// A rule guessing between those would have produced ~10 false positives on a population of 11, and
// a noisy check is read once and muted. So this asks the document to SAY which it is, once, in a
// marker a grep can read — and reports the file, not the line, while it stays unsaid. The fix is a
// disclosure the repo wants anyway: writing it for acceptance-check-recovery.md is what surfaces
// that the runbook instructs a reader to use a host that no longer serves this project.
export function undeclaredDeadHost(file: string, text: string): Staleness[] {
  const hits = deadHostCommands(file, text);
  if (hits.length === 0) return [];
  if (ERA_MARKER.test(text)) return [];
  const lines = [...new Set(hits.map((h) => h.line))];
  return [
    {
      kind: "dead-host-command",
      file,
      line: lines[0],
      detail:
        `${hits.length} \`gh\` reference${hits.length === 1 ? "" : "s"} (line${lines.length === 1 ? "" : "s"} ${lines.join(", ")}) and no era declaration. ` +
        `Add one of <!-- host-era: github-history --> (a record of GitHub-era work, correct as written), ` +
        `<!-- host-era: gitlab-current --> (live instructions, so these need porting to \`glab\`), or <!-- host-era: mixed -->.`,
    },
  ];
}

/** Files whose `gh` references a declaration already accounts for — counted, never silent. */
export function declaredDeadHost(file: string, text: string): { file: string; era: string; hits: number } | undefined {
  const hits = deadHostCommands(file, text);
  const marker = ERA_MARKER.exec(text);
  return hits.length > 0 && marker?.[1] ? { file, era: marker[1], hits: hits.length } : undefined;
}
