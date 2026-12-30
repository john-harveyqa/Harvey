// GitLab #3500: one finding per GitHub Actions job in which an outside contributor's pull request reaches a
// write-scoped GITHUB_TOKEN. Three links must hold in that one job: an event an outsider causes and that runs with the
// base repository's token (`pull_request_target`, `workflow_run`, `issue_comment`), a step that fetches the
// contributor's code, and a write permission. The secrets and `id-token: write` the job also receives are listed
// beside them. A job whose token is read-only but which names secrets is a finding of its own, about the secrets.
//
// Tier: `high` only when every link is a fact of the workflow files. A link that something else decides makes the
// finding `review`, and `chains[].decidedBy` names each decider in a form the repository-settings check (GitLab #3502)
// can look up. A condition an outsider fails (a same-repository check, a member-only association) removes the chain.
//
// GitHub's own protections, MEASURED 2026-12-24 from the published sources of actions/checkout and github/docs:
//   - actions/checkout refuses a fork's code on `pull_request_target` and `workflow_run` unless the step sets
//     `allow-unsafe-pr-checkout: true` (dist/index.js, assertSafePrCheckout). It is in v2.8.0, v3.7.0, v4.4.0, v5.1.0,
//     v6.1.0, v7.0.0 and later, and in the moving tags v2 to v7; v1 and the releases before those do not have it.
//   - A default event policy blocks `pull_request_target` in public repositories, so that trigger is always `review`.
//   - The approval setting for fork pull requests holds the `pull_request` run a `workflow_run` follows. It never
//     applies to `pull_request_target`.
//
// A reusable workflow and a composite action inside the tree are followed. What stays undecided (a reusable workflow
// elsewhere, an action or a computed value that picks the checkout, an artifact of the contributor's run) is returned
// in `unresolved`, which `checkOutsiderChain` turns into the disclosure row CI-GHA-OUTSIDER-00.

import { existsSync } from "node:fs";
import { join, posix } from "node:path";
import type { Finding } from "../findings.js";
import { readFileInside, readNamesSafe } from "../fs-walk.js";
import { mechanicalFinding } from "./common.js";
import { distinctPrinted, redactedPath } from "./evidence-label.js";
import { NO_PERMISSIONS_TAXONOMY, WRITE_ALL_TAXONOMY } from "./gha-permissions.js";
import { ignoresNeeds, outsiderReach, sourceOf, type OutsiderEvent, type OutsiderTrigger, type RefSource } from "./gha-expression.js";
import { MAX_WORKFLOW_BYTES, parseWorkflowYaml, type WorkflowValue } from "./gha-workflow-yaml.js";
import type { AdmittedFiles } from "./mechanical-context.js";
import { CI_PIPELINE_CATEGORY } from "./semgrep.js";

/** Where the rows of this check are filed: the pipeline category is what makes a row M11's (src/pipeline-security.ts). */
export const OUTSIDER_CHAIN_CLASS = Object.freeze({
  category: CI_PIPELINE_CATEGORY,
  writeTaxonomy: "GitHub Actions job gives an outside pull request write access",
  secretsTaxonomy: "GitHub Actions job runs an outside pull request with secrets in reach",
  unresolvedTaxonomy: "Coverage — GitHub Actions outsider chain not resolved",
});

/** One place where the workflow files leave a link of the chain undecided. */
interface UnresolvedPipelineUse {
  kind: "workflow-not-read" | "reusable-workflow" | "action" | "checkout-ref" | "artifact";
  /** `file:line`, or the file alone when it was not read. */
  location: string;
  job?: string;
  reason: string;
}

/** What decides a link the workflow files do not. The first four are repository settings GitHub's API reports. */
type Decider =
  | "event-policy"
  | "default-token-permission"
  | "fork-run-approval"
  | "environment-protection"
  | "team-member-action"
  | "checkout-version"
  | "condition"
  | "access-check"
  | "upstream-workflow"
  | "code-execution";

interface OpenLink {
  decider: Decider;
  /** `file:line` of the text that leaves the link open. */
  at: string;
  /** The environment an `environment-protection` link names. */
  name?: string;
  reason: string;
}

interface OutsiderChain {
  findingId: string;
  job: string;
  trigger: OutsiderTrigger;
  checkoutLocation: string;
  /** Empty for a finding about secrets alone; undefined when the repository's default permission decides. */
  tokenWrites?: string[];
  secretsInReach: number;
  decidedBy: OpenLink[];
}

interface OutsiderChainAssessment {
  findings: Finding[];
  chains: OutsiderChain[];
  workflowsExamined: string[];
  jobsExamined: number;
  unresolved: UnresolvedPipelineUse[];
}

const WORKFLOW_PATH = /^\.github\/workflows\/[^/]+\.ya?ml$/i;
const MAX_JOBS = 500;
const MAX_CALL_DEPTH = 4;
const MAX_EXPANDED_STEPS = 20_000;
// Each fetch is judged against every step after it, and the first few decide the finding.
const MAX_FETCHES = 50;

type ValueMap = ReadonlyMap<string, WorkflowValue>;
type Texts = ReadonlyMap<string, string>;
const NO_VALUES: ValueMap = new Map();
const NO_TEXTS: Texts = new Map();

// Masked before the 80-character cut, so the cut never leaves part of a secret. The input is cut first: a workflow can
// repeat a megabyte value in every job by alias, and the credential patterns read all they are given.
const MAX_QUOTED_INPUT = 4000;
const quote = (text: string): string => `\`${redactedPath(text.replace(/[\s`]+/g, " ").trim().slice(0, MAX_QUOTED_INPUT)).slice(0, 80)}\``;
const fileOf = (location: string): string => location.replace(/:\d+$/, "");
const lineOf = (location: string): number => Number(/:(\d+)$/.exec(location)?.[1] ?? 0);
/** `file` or `file:line` as a row prints it: the file is masked alone, so a mask never takes the line number with it. */
const place = (location: string): string => `${redactedPath(fileOf(location))}${lineOf(location) > 0 ? `:${lineOf(location)}` : ""}`;
const listed = (names: readonly string[]): string => (names.length > 10 ? `${names.slice(0, 10).join(", ")} and ${names.length - 10} more` : names.join(", "));
const scalars = (value: WorkflowValue | undefined): string[] =>
  value?.text !== undefined ? [value.text] : (value?.items ?? []).flatMap((item) => (item.text === undefined ? [] : [item.text]));
const textMap = (value: WorkflowValue | undefined): [string, string][] =>
  [...(value?.map ?? NO_VALUES)].flatMap(([key, entry]) => (entry.text === undefined ? [] : [[key, entry.text] as [string, string]]));
/** The `default:` of each declared input of a reusable workflow or an action. */
const inputDefaults = (inputs: WorkflowValue | undefined): [string, string][] =>
  [...(inputs?.map ?? NO_VALUES)].flatMap(([name, entry]) => scalars(entry.map?.get("default")).map((text) => [name, text] as [string, string]));

class Tree {
  readonly unresolved: UnresolvedPipelineUse[] = [];
  readonly #noted = new Set<string>();
  readonly #cache = new Map<string, WorkflowValue | { problem: string } | undefined>();
  readonly #target: string | AdmittedFiles;
  stepBudget = MAX_EXPANDED_STEPS;

  constructor(target: string | AdmittedFiles) {
    this.#target = target;
  }

  workflowPaths(): string[] {
    const target = this.#target;
    if (typeof target !== "string") return target.paths.filter((path) => WORKFLOW_PATH.test(path) && target.admittedFileSize(path) !== undefined).sort();
    const dir = join(target, ".github", "workflows");
    return existsSync(dir) ? readNamesSafe(dir).map((name) => `.github/workflows/${name}`).filter((path) => WORKFLOW_PATH.test(path)).sort() : [];
  }

  /** The parsed file; undefined when the tree holds no such file. */
  file(path: string): WorkflowValue | { problem: string } | undefined {
    if (!this.#cache.has(path)) this.#cache.set(path, this.#read(path));
    return this.#cache.get(path);
  }

  /** The parsed file when it is a readable YAML mapping. */
  mapping(path: string): ValueMap | undefined {
    const file = this.file(path);
    return file && !("problem" in file) ? file.map : undefined;
  }

  #read(path: string): WorkflowValue | { problem: string } | undefined {
    const target = this.#target;
    if (typeof target !== "string") {
      const size = target.admittedFileSize(path);
      if (size === undefined) return undefined;
      if (size > MAX_WORKFLOW_BYTES) return { problem: `larger than ${MAX_WORKFLOW_BYTES} bytes` };
      const text = target.readAdmittedText(path);
      return text === undefined ? { problem: "the file did not open" } : parseWorkflowYaml(text);
    }
    if (!existsSync(join(target, path))) return undefined;
    try {
      return parseWorkflowYaml(readFileInside(target, join(target, path)));
    } catch {
      return { problem: "the file did not open" };
    }
  }

  /** `at` is the place as the tree spells it; `entry.location` is the printed one. */
  note(entry: UnresolvedPipelineUse, at: string): void {
    if (this.#noted.has(`${entry.kind} ${at}`)) return;
    this.#noted.add(`${entry.kind} ${at}`);
    this.unresolved.push(entry);
  }
}

interface Token {
  /** Undefined when no `permissions:` block applies and the repository's default decides. */
  writes?: { scope: string; at: string }[];
}

function tokenOf(value: WorkflowValue | undefined, file: string): Token | undefined {
  if (value?.text !== undefined) return { writes: value.text.trim() === "write-all" ? [{ scope: "write-all", at: `${file}:${value.keyLine}` }] : [] };
  if (!value?.map) return undefined;
  return { writes: [...value.map].flatMap(([scope, entry]) => (entry.text === "write" ? [{ scope, at: `${file}:${entry.keyLine}` }] : [])) };
}

/** A called workflow keeps at most what its caller holds. */
function capped(callee: Token | undefined, caller: Token): Token {
  if (!callee?.writes || callee.writes.length === 0) return callee ?? caller;
  if (!caller.writes) return caller;
  if (caller.writes.some(({ scope }) => scope === "write-all")) return callee;
  if (callee.writes.some(({ scope }) => scope === "write-all")) return caller;
  return { writes: callee.writes.filter(({ scope }) => caller.writes!.some((held) => held.scope === scope)) };
}

interface Gate {
  jobs: ValueMap;
  job: string;
  file: string;
}

interface JobRun {
  /** The job id, `caller.called` through a reusable workflow. */
  name: string;
  file: string;
  line: number;
  job: ValueMap;
  env: Texts;
  inputs: Texts;
  token: Token;
  gates: Gate[];
  /** Everything a secret this job receives can be written in. */
  secretScopes: { value: WorkflowValue; file: string }[];
}

const readOnly = (run: JobRun): boolean => run.token.writes?.length === 0;

const MAX_SUBSTITUTED = 1000;
const MAX_RESOLVED = 100_000;

/** Text with the workflow's own `env` and `inputs` values written in, so a ref passed through one is still read. */
function resolved(text: string, env: Texts, inputs: Texts, shell = false): string {
  let current = text;
  for (let pass = 0; pass < 3; pass += 1) {
    let room = MAX_RESOLVED;
    const put = (whole: string, value: string | undefined): string => {
      if (value === undefined || value.length > MAX_SUBSTITUTED || room < value.length) return whole;
      room -= value.length;
      return value;
    };
    let next = current.replace(/\$\{\{\s*(env|inputs)\.([\w-]+)\s*\}\}/g, (whole, from: string, name: string) => put(whole, (from === "env" ? env : inputs).get(name)));
    if (shell) next = next.replace(/\$(?:\{(\w+)\}|(\w+))/g, (whole, braced: string | undefined, bare: string | undefined) => put(whole, env.get(braced ?? bare ?? "")));
    if (next === current) break;
    current = next;
  }
  return current;
}

function jobRuns(tree: Tree, file: string, root: ValueMap, caller?: JobRun, depth = 0): JobRun[] {
  const jobs = root.get("jobs")?.map ?? NO_VALUES;
  const workflowEnv = root.get("env");
  return [...jobs].slice(0, MAX_JOBS).flatMap(([id, value]): JobRun[] => {
    const job = value.map;
    if (!job) return [];
    const own = tokenOf(job.get("permissions"), file) ?? tokenOf(root.get("permissions"), file);
    const run: JobRun = {
      name: caller ? `${caller.name}.${id}` : id,
      file,
      line: value.keyLine,
      job,
      env: new Map([...textMap(workflowEnv), ...textMap(job.get("env"))]),
      inputs: caller?.inputs ?? NO_TEXTS,
      token: caller ? capped(own, caller.token) : own ?? {},
      gates: [...(caller?.gates ?? []), { jobs, job: id, file }],
      secretScopes: [...(caller?.secretScopes ?? []), { value, file }, ...(workflowEnv ? [{ value: workflowEnv, file }] : [])],
    };
    const uses = job.get("uses");
    return uses?.text === undefined ? [run] : calledRuns(tree, run, uses.text, `${file}:${uses.keyLine}`, depth);
  });
}

function calledRuns(tree: Tree, run: JobRun, uses: string, at: string, depth: number): JobRun[] {
  const path = uses.startsWith("./") ? posix.normalize(uses) : undefined;
  const called = path !== undefined && WORKFLOW_PATH.test(path) && depth < MAX_CALL_DEPTH ? tree.mapping(path) : undefined;
  if (path === undefined || !called) {
    if (!readOnly(run) || secretsOf(run).length > 0) {
      tree.note({ kind: "reusable-workflow", location: place(at), job: run.name, reason: `the job runs the reusable workflow ${quote(uses)}, which ${path === undefined ? "is outside the audited tree" : "was not read from the audited tree"}` }, at);
    }
    return [];
  }
  const passed = textMap(run.job.get("with")).map(([name, text]) => [name, resolved(text, run.env, run.inputs)] as [string, string]);
  const inputs = new Map([...inputDefaults(called.get("on")?.map?.get("workflow_call")?.map?.get("inputs")), ...passed]);
  return jobRuns(tree, path, called, { ...run, inputs }, depth + 1);
}

interface Step {
  value: ValueMap;
  file: string;
  line: number;
  env: Texts;
  inputs: Texts;
  conditions: { text: string; at: string }[];
  /** A `uses: ./…` step: the action's files are the checked-out tree's. */
  local: boolean;
}

/** The composite action a local `uses:` names, when the tree holds it. */
function compositeAction(tree: Tree, uses: string): { path: string; root: ValueMap } | undefined {
  const dir = posix.normalize(uses);
  if (dir.startsWith("..")) return undefined;
  for (const path of [posix.join(dir, "action.yml"), posix.join(dir, "action.yaml")]) {
    const root = tree.mapping(path);
    if (root?.get("runs")?.map?.get("using")?.text === "composite") return { path, root };
  }
  return undefined;
}

function stepsOf(tree: Tree, run: Pick<Step, "file" | "env" | "inputs" | "conditions">, steps: WorkflowValue | undefined, depth = 0): Step[] {
  return (steps?.items ?? []).flatMap((item): Step[] => {
    if (!item.map || (tree.stepBudget -= 1) < 0) return [];
    const condition = item.map.get("if");
    const uses = item.map.get("uses")?.text ?? "";
    const step: Step = {
      value: item.map,
      file: run.file,
      line: item.line,
      env: new Map([...run.env, ...textMap(item.map.get("env"))]),
      inputs: run.inputs,
      conditions: condition?.text === undefined ? run.conditions : [...run.conditions, { text: condition.text, at: `${run.file}:${condition.keyLine}` }],
      local: uses.startsWith("./"),
    };
    const action = step.local && depth < MAX_CALL_DEPTH ? compositeAction(tree, uses) : undefined;
    if (!action) return [step];
    const passed = textMap(item.map.get("with")).map(([name, text]) => [name, resolved(text, step.env, step.inputs)] as [string, string]);
    const inside = { file: action.path, env: step.env, inputs: new Map([...inputDefaults(action.root.get("inputs")), ...passed]), conditions: step.conditions };
    return [step, ...stepsOf(tree, inside, action.root.get("runs")?.map?.get("steps"), depth + 1)];
  });
}

/** What an outsider still has to get past; undefined when a condition stops them. */
type Passage = OpenLink[] | undefined;

function conditionPassage(conditions: Step["conditions"], event: OutsiderEvent): Passage {
  const open: OpenLink[] = [];
  for (const { text, at } of conditions) {
    const reach = outsiderReach(text, event);
    if (reach === "no") return undefined;
    if (reach === "unknown") open.push({ decider: "condition", at, reason: `the \`if:\` condition at ${place(at)}, which depends on a value the workflow file does not hold` });
  }
  return open;
}

const ACCESS_CHECK = /author_association|getCollaboratorPermission|collaborators\/|\/memberships\/|(?:get|check)Membership|user-permission|team-member|org-member|permission-check|check-permission/i;

function accessCheck(steps: readonly { value: ValueMap; file: string; line: number }[]): OpenLink[] {
  const step = steps.find(({ value }) => ["uses", "run", "with"].some((key) => {
    const entry = value.get(key);
    return [entry?.text ?? "", ...textMap(entry).map(([, text]) => text)].some((text) => ACCESS_CHECK.test(text));
  }));
  if (!step) return [];
  const at = `${step.file}:${step.line}`;
  return [{ decider: "access-check", at, reason: `the access check in the step at ${place(at)}, which may stop the job for an outsider` }];
}

function gatePassage(gate: Gate, event: OutsiderEvent): Passage {
  const open: OpenLink[] = [];
  const pending = [gate.job];
  const seen = new Set<string>();
  while (pending.length > 0) {
    const id = pending.pop()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const job = gate.jobs.get(id)?.map;
    if (!job) continue;
    const condition = job.get("if");
    if (condition?.text !== undefined) {
      const passage = conditionPassage([{ text: condition.text, at: `${gate.file}:${condition.keyLine}` }], event);
      if (!passage) return undefined;
      open.push(...passage);
    }
    const environment = job.get("environment");
    const name = environment?.text ?? environment?.map?.get("name")?.text;
    if (environment && name !== undefined) {
      const at = `${gate.file}:${environment.keyLine}`;
      open.push({ decider: "environment-protection", at, name, reason: `the protection rules of the environment ${quote(name)} (${place(at)}; repository Settings, Environments), which may hold the job for a reviewer` });
    }
    if (id !== gate.job) open.push(...accessCheck((job.get("steps")?.items ?? []).map((item) => ({ value: item.map ?? NO_VALUES, file: gate.file, line: item.line }))));
    if (!ignoresNeeds(condition?.text ?? "")) pending.push(...scalars(job.get("needs")));
  }
  return open;
}

const OUTSIDER_ACTIONS: Record<OutsiderTrigger, readonly string[]> = {
  pull_request_target: ["opened", "synchronize", "reopened", "edited", "closed", "ready_for_review", "converted_to_draft"],
  workflow_run: ["completed", "requested", "in_progress"],
  issue_comment: ["created", "edited", "deleted"],
};
const DEFAULT_ACTIONS: Record<OutsiderTrigger, readonly string[]> = { ...OUTSIDER_ACTIONS, pull_request_target: ["opened", "synchronize", "reopened"] };
// Pull request activity that takes a role in the repository.
const TEAM_ACTIONS = ["labeled", "unlabeled", "assigned", "unassigned", "milestoned", "demilestoned", "locked", "unlocked", "review_requested", "review_request_removed", "enqueued", "dequeued", "auto_merge_enabled", "auto_merge_disabled"];

interface Trigger extends OutsiderEvent {
  at: string;
  open: OpenLink[];
}

function eventNames(on: WorkflowValue | undefined): ReadonlyMap<string, WorkflowValue> {
  if (on?.map) return on.map;
  const named = on?.text !== undefined ? [on] : on?.items ?? [];
  return new Map(named.flatMap((item) => (item.text === undefined ? [] : [[item.text, { line: item.line, keyLine: item.line }]])));
}

/** What decides whether the run a `workflow_run` follows is an outsider's; undefined when no outsider starts it. */
function upstreamPassage(tree: Tree, workflows: WorkflowValue | undefined, at: string): Passage {
  const starts = new Map<string, "pull_request" | "pull_request_target" | "other">();
  for (const path of tree.workflowPaths()) {
    const root = tree.mapping(path);
    if (!root) continue;
    const events = eventNames(root.get("on"));
    starts.set(root.get("name")?.text ?? path, events.has("pull_request") ? "pull_request" : events.has("pull_request_target") ? "pull_request_target" : "other");
  }
  const names = scalars(workflows);
  if (names.some((name) => starts.get(name) === "pull_request")) {
    return [{ decider: "fork-run-approval", at, reason: `the repository's approval setting for fork pull requests (Settings, Actions, General), which may hold the run that ${place(at)} follows until a maintainer approves it` }];
  }
  if (names.length > 0 && names.every((name) => starts.get(name) === "other")) return undefined;
  const quoted: string[] = [];
  for (const name of names) quoted.push(quote(name));
  return [{ decider: "upstream-workflow", at, reason: `which event starts the workflow that ${place(at)} follows (${quoted.length > 0 ? listed(quoted) : "none is named"}), because no workflow file of that name in the audited tree runs on \`pull_request\`` }];
}

function triggersOf(tree: Tree, root: ValueMap, file: string): Trigger[] {
  return [...eventNames(root.get("on"))].flatMap(([name, value]): Trigger[] => {
    if (!Object.hasOwn(OUTSIDER_ACTIONS, name)) return [];
    const trigger = name as OutsiderTrigger;
    const at = `${file}:${value.keyLine}`;
    const open: Passage = trigger === "workflow_run"
      ? upstreamPassage(tree, value.map?.get("workflows"), at)
      : trigger === "pull_request_target"
        ? [{ decider: "event-policy", at, reason: "the repository's visibility and its Actions event policy (Settings, Actions, Policies): GitHub's default policy blocks `pull_request_target` in a public repository, and does not apply to a private or internal one or where another event policy is set" }]
        : [];
    if (!open) return [];
    const types = value.map?.get("types");
    const actions = new Set(types ? scalars(types) : DEFAULT_ACTIONS[trigger]);
    return [
      ...OUTSIDER_ACTIONS[trigger].filter((action) => actions.has(action)).map((action) => ({ trigger, action, at, open })),
      ...(trigger === "pull_request_target" ? TEAM_ACTIONS : []).filter((action) => actions.has(action)).map((action): Trigger => ({
        trigger, action, at,
        open: [...open, { decider: "team-member-action", at, reason: `the ${quote(action)} activity that starts the job (${place(at)}), which someone with a role in the repository takes on the pull request` }],
      })),
    ];
  });
}

interface Fetch {
  source: "contributor" | "undecided";
  at: string;
  what: string;
  /** Position in the job's steps. */
  index: number;
  open: OpenLink[];
}

/** The commands of a `run:` script, one per statement, each with its line. */
function commandsOf(step: Step): { text: string; at: string }[] {
  const run = step.value.get("run");
  if (run?.text === undefined) return [];
  const out: { text: string; at: string }[] = [];
  const lines = run.text.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    const at = `${step.file}:${run.block ? run.line + 1 + index : run.keyLine}`;
    let joined = lines[index]!;
    while (joined.endsWith("\\") && index + 1 < lines.length) joined = `${joined.slice(0, -1)} ${lines[++index]!}`;
    if (/^\s*#/.test(joined)) continue;
    let command = "";
    const push = (): void => {
      const text = command.trim().replace(/^(?:(?:then|do|else|if|sudo)\s+|[!({]\s*|\w+=\S*\s+)+(?=\S)/, "");
      if (text) out.push({ text: resolved(text, step.env, step.inputs, true), at });
      command = "";
    };
    for (const part of joined.match(/\$\{\{.{0,1000}?\}\}|&&|\|\||[;|]|[^$&|;]+|./g) ?? []) {
      if (/^(&&|\|\||[;|])$/.test(part)) push();
      else command += part;
    }
    push();
  }
  return out;
}

const GIT = /^git\s+(?:-[Cc]\s+\S+\s+|-\S+\s+)*(fetch|pull|checkout|switch|merge|reset|clone|worktree|cherry-pick|rebase|restore|remote)\b(.*)$/s;
const CHANGES_WORKING_TREE = /^(checkout|switch|merge|reset|worktree|cherry-pick|rebase|restore)$/;
const NOT_RUNNING_CODE = /^(?:(?:git|gh|echo|cd|set|exit|fi|done|export|printf|true|esac)\b|[})])/;

function gitSource(args: string, event: OutsiderEvent, forkRemote: boolean): RefSource {
  const words = args.match(/(?:\$\{\{.{0,1000}?\}\}|\S)+/g) ?? [];
  const namesNewBranch = words.some((word) => /^-[bBcC]$/.test(word));
  const sources = words.filter((word) => !word.startsWith("-")).map((word): RefSource => {
    const bare = word.replace(/["']/g, "").replace(/^\+/, "").replace(/^((?:refs\/)?pull\/.+\/(?:head|merge)):.+$/, "$1");
    const source = sourceOf(bare, event);
    if (source === "branch" && forkRemote) return "contributor";
    return source === "base" && !namesNewBranch && /\$(?!\{\{)/.test(bare) ? "unknown" : source;
  });
  return (["contributor", "branch", "unknown"] as const).find((source) => sources.includes(source)) ?? "base";
}

const UNDECIDED_REF: Record<"branch" | "unknown", string> = {
  branch: "names the contributor's branch without the contributor's repository, so which repository the branch is read from decides whose code it is",
  unknown: "takes the ref from a value computed while the workflow runs",
};
const nothingRuns = (at: string): OpenLink => ({ decider: "code-execution", at, reason: `whether anything after the checkout at ${place(at)} runs the contributor's files, because no later step of the job runs a command` });

function scriptFetches(tree: Tree, steps: readonly Step[], index: number, event: OutsiderEvent, scan: { forkRemote: boolean; fetchesLeft: number }, job: string): Fetch[] {
  const commands = commandsOf(steps[index]!);
  return commands.flatMap(({ text, at }, position): Fetch[] => {
    if (event.trigger === "workflow_run" && /^gh\s+run\s+download\b/.test(text)) tree.note({ kind: "artifact", location: place(at), job, reason: ARTIFACT }, at);
    const git = GIT.exec(text);
    const verb = git?.[1];
    const source = git ? gitSource(git[2]!, event, scan.forkRemote) : /^gh\s+pr\s+checkout\b/.test(text) ? "contributor" : "base";
    if (verb === "remote") {
      if (source === "contributor") scan.forkRemote = true;
      return [];
    }
    if (source === "base" || source === "empty") return [];
    if (source !== "contributor") return [{ source: "undecided", at, what: UNDECIDED_REF[source], index, open: [] }];
    if ((scan.fetchesLeft -= 1) < 0) return [];
    const laterSteps = steps.slice(index + 1).filter((next) => conditionPassage(next.conditions, event));
    const later = [...commands.slice(position + 1), ...laterSteps.flatMap(commandsOf)];
    const open: OpenLink[] = [];
    if (verb === "fetch" && !later.some((next) => CHANGES_WORKING_TREE.test(GIT.exec(next.text)?.[1] ?? ""))) {
      open.push({ decider: "code-execution", at, reason: `whether the commit fetched at ${place(at)} is ever put in the working tree, because no later command checks it out` });
    }
    if (!laterSteps.some((next) => next.local) && later.every((next) => NOT_RUNNING_CODE.test(next.text))) open.push(nothingRuns(at));
    return [{ source, at, what: verb ? `git ${verb}` : "gh pr checkout", index, open }];
  });
}

const GUARD_SINCE: Record<string, number> = { 2: 8, 3: 7, 4: 4, 5: 1, 6: 1 };

/** Whether the actions/checkout release a step names refuses a fork's code; undefined when the name does not say. */
function refusesForks(version: string): boolean | undefined {
  const [, major, minor] = /^v(\d+)(?:\.(\d+)(?:\.\d+)?)?$/.exec(version) ?? [];
  if (major === undefined) return undefined;
  if (Number(major) < 2) return false;
  const since = GUARD_SINCE[major];
  return since === undefined || minor === undefined || Number(minor) >= since;
}

/** Whether actions/checkout itself lets a fork's code through in this step. */
function guardPassage(uses: string, optIn: string, event: OutsiderEvent, at: string): Passage {
  if (event.trigger === "issue_comment" || optIn.trim().toLowerCase() === "true") return [];
  const refuses = refusesForks(uses.slice(uses.indexOf("@") + 1));
  if (optIn.includes("${{") && refuses !== false) return [{ decider: "checkout-version", at, reason: `the value of \`allow-unsafe-pr-checkout\` on the step at ${place(at)}, which is computed while the workflow runs` }];
  if (refuses === undefined) {
    return [{ decider: "checkout-version", at, reason: `which release of actions/checkout ${quote(uses.slice(uses.indexOf("@")))} is (${place(at)}): current releases refuse a fork's code on this trigger unless the step sets \`allow-unsafe-pr-checkout: true\`, and older ones do not` }];
  }
  return refuses ? undefined : [];
}

function checkoutFetch(steps: readonly Step[], index: number, event: OutsiderEvent, uses: string): Fetch[] {
  const step = steps[index]!;
  const input = step.value.get("with")?.map ?? NO_VALUES;
  const read = (key: string): string => resolved(input.get(key)?.text ?? "", step.env, step.inputs);
  const repository = sourceOf(read("repository"), event);
  const ownRepository = repository === "empty" || (repository === "base" && read("repository").includes("${{"));
  const source = repository === "contributor" || repository === "unknown" ? repository : ownRepository ? sourceOf(read("ref"), event) : "base";
  if (source === "base" || source === "empty") return [];
  const at = `${step.file}:${input.get(ownRepository ? "ref" : "repository")!.keyLine}`;
  const guard = guardPassage(uses, read("allow-unsafe-pr-checkout"), event, at);
  if (!guard) return [];
  if (source !== "contributor") return [{ source: "undecided", at, what: UNDECIDED_REF[source], index, open: [] }];
  const path = posix.normalize(read("path") || ".").replace(/\/$/, "");
  const running = steps.slice(index + 1).filter((next) => (next.local || next.value.has("run")) && conditionPassage(next.conditions, event));
  const open = [...guard];
  if (running.length === 0) open.push(nothingRuns(at));
  else if (path !== "." && !running.some((next) => ["run", "working-directory", "uses"].some((key) => next.value.get(key)?.text?.includes(path)))) {
    open.push({ decider: "code-execution", at, reason: `whether a later step runs files from ${quote(path)}, the separate folder the contributor's code is placed in` });
  }
  return [{ source, at, what: "actions/checkout", index, open }];
}

const ARTIFACT = "the job downloads an artifact of the workflow run that started it, whose contents the contributor's run may have written";

function noteAction(tree: Tree, step: Step, uses: string, event: OutsiderEvent, job: string): void {
  const at = `${step.file}:${step.value.get("uses")!.keyLine}`;
  if (/^actions\/download-artifact@/i.test(uses) && event.trigger === "workflow_run" && step.value.get("with")?.map?.has("run-id")) tree.note({ kind: "artifact", location: place(at), job, reason: ARTIFACT }, at);
  if (/^(actions|github)\//i.test(uses) || (step.local && compositeAction(tree, uses))) return;
  tree.note({ kind: "action", location: place(at), job, reason: `the job runs the action ${quote(uses)}, whose own code decides whether it fetches the contributor's branch` }, at);
}

interface Chain {
  event: Trigger;
  fetch: Fetch;
  open: OpenLink[];
}

function chainFor(tree: Tree, run: JobRun, steps: readonly Step[], event: Trigger): Chain | undefined {
  const gates = run.gates.map((gate) => gatePassage(gate, event));
  if (gates.some((gate) => gate === undefined)) return undefined;
  const scan = { forkRemote: false, fetchesLeft: MAX_FETCHES };
  const found: Fetch[] = [];
  const opaque: [Step, string][] = [];
  steps.forEach((step, index) => {
    const reached = conditionPassage(step.conditions, event);
    if (!reached) return;
    const uses = step.value.get("uses")?.text?.trim() ?? "";
    const isCheckout = /^actions\/checkout@/i.test(uses);
    if (uses && !isCheckout) opaque.push([step, uses]);
    if (scan.fetchesLeft <= 0) return;
    const fetches = isCheckout ? checkoutFetch(steps, index, event, uses) : scriptFetches(tree, steps, index, event, scan, run.name);
    if (isCheckout && fetches[0]?.source === "contributor") scan.fetchesLeft -= 1;
    found.push(...fetches.map((fetch) => ({ ...fetch, open: [...reached, ...fetch.open] })));
  });
  const fetch = found.filter(({ source }) => source === "contributor").sort((a, b) => a.open.length - b.open.length)[0];
  if (!fetch) {
    for (const { at, what } of found) tree.note({ kind: "checkout-ref", location: place(at), job: run.name, reason: `the checkout ${what}` }, at);
    for (const [step, uses] of opaque) noteAction(tree, step, uses, event, run.name);
    return undefined;
  }
  const at = `${run.file}:${run.line}`;
  const defaultToken: OpenLink[] = run.token.writes ? [] : [{
    decider: "default-token-permission", at,
    reason: DEFAULT_TOKEN_REASON,
  }];
  const open = [...event.open, ...gates.flatMap((gate) => gate!), ...accessCheck(steps.slice(0, fetch.index + 1)), ...fetch.open, ...defaultToken];
  return { event, fetch, open: open.filter((link, index) => open.findIndex(({ reason }) => reason === link.reason) === index) };
}

const EVERY_SECRET = "every secret of the repository";
const DEFAULT_TOKEN_REASON = "the repository's default token permission (repository or organisation Settings, Actions, General, Workflow permissions), which applies because no `permissions:` block covers the job";

/** The names of the secrets a job is given, each with the first line that names it. */
function secretsOf(run: JobRun): string[] {
  const named = new Map<string, string>();
  for (const { value, file } of run.secretScopes) {
    const pending: [string, WorkflowValue][] = [["", value]];
    while (pending.length > 0) {
      const [key, current] = pending.pop()!;
      const add = (name: string, line: number): void => {
        if (name.toUpperCase() !== "GITHUB_TOKEN" && !named.has(name)) named.set(name, `${file}:${line}`);
      };
      if (key === "secrets" && current.text === "inherit") add(EVERY_SECRET, current.keyLine);
      (current.text ?? "").split("\n").forEach((line, index) => {
        const expressions = key === "if" ? [line] : line.match(/\$\{\{.{0,1000}?\}\}/g) ?? [];
        for (const match of expressions.flatMap((expression) => [...expression.matchAll(/(?<![\w.'-])secrets\b(?:\.([A-Za-z_]\w*)|\[\s*'([^']+)'\s*\])?/g)])) {
          add(match[1] ?? match[2] ?? EVERY_SECRET, current.block ? current.line + 1 + index : current.keyLine);
        }
      });
      const children: [string, WorkflowValue][] = [...(current.map ?? NO_VALUES), ...(current.items ?? []).map((item) => ["", item] as [string, WorkflowValue])];
      pending.push(...children.reverse());
    }
  }
  const printed: string[] = [];
  for (const [name, at] of named) printed.push(`${name === EVERY_SECRET ? EVERY_SECRET : quote(name)} (${place(at)})`);
  return printed;
}

const TRIGGER_TEXT: Record<OutsiderTrigger, string> = {
  pull_request_target: "a pull request from a fork starts it",
  workflow_run: "it follows a workflow that a pull request from a fork starts",
  issue_comment: "a comment on a pull request starts it",
};
// The scopes that change what the repository holds, publishes or deploys, or that sign in to a cloud account.
const RELEASE_SCOPES = new Set(["write-all", "contents", "packages", "actions", "deployments", "pages", "id-token", "attestations", "artifact-metadata"]);

function chainFinding(id: string, run: JobRun, chain: Chain, secrets: readonly string[]): Finding {
  const { event, fetch, open } = chain;
  const writes = run.token.writes;
  const secretsOnly = readOnly(run);
  const firm = open.length === 0;
  const scopes: string[] = [];
  for (const { scope, at } of writes ?? []) scopes.push(`${quote(scope === "write-all" ? scope : `${scope}: write`)} (${place(at)})`);
  // The default-permission sentence is this file's own, and the credential patterns would read "token permission" in it.
  const undecided: string[] = [];
  for (const link of open) undecided.push(link.decider === "default-token-permission" ? DEFAULT_TOKEN_REASON : redactedPath(link.reason));
  const idToken = writes?.find(({ scope }) => scope === "id-token" || scope === "write-all");
  const token = secretsOnly
    ? "The job's GITHUB_TOKEN has no write permission, so this finding is about the secrets, not about write access to the repository."
    : writes
      ? `(3) Token: the job's GITHUB_TOKEN holds ${listed(scopes)}.`
      : `(3) Token: no \`permissions:\` block covers the job (${place(`${run.file}:${run.line}`)}), so its GITHUB_TOKEN has the repository's default permission.`;
  const gains = secretsOnly ? "with the secrets the job is given" : writes ? "with the job's write-scoped token" : "with the repository's default token permission";
  return mechanicalFinding({
    id,
    title: `An outside pull request ${firm ? "runs" : "may run"} ${secretsOnly ? "with secrets in reach" : "with write access"} in job ${quote(run.name)}`,
    severity: secrets.length > 0 || writes?.some(({ scope }) => RELEASE_SCOPES.has(scope)) ? "High" : "Medium",
    category: OUTSIDER_CHAIN_CLASS.category,
    taxonomy: secretsOnly ? OUTSIDER_CHAIN_CLASS.secretsTaxonomy : OUTSIDER_CHAIN_CLASS.writeTaxonomy,
    location: place(fetch.at),
    evidence: [
      `These links meet in one job. (1) Trigger: \`${redactedPath(event.trigger)}\` (${place(event.at)}): ${TRIGGER_TEXT[event.trigger]}, and it runs with this repository's own token and secrets. (2) Checkout: \`${redactedPath(fetch.what)}\` (${place(fetch.at)}) fetches the contributor's code. ${token}`,
      secrets.length > 0 ? `Secrets in the job, whatever its token may do: ${listed(secrets)}.` : "The job names no other secret.",
      idToken ? `It holds \`id-token: write\` (${place(idToken.at)}${idToken.scope === "write-all" ? ", through write-all" : ""}), which lets it sign in to any cloud account or package registry that trusts this repository.` : "",
      firm ? "" : `Not decided by the workflow files: ${undecided.join("; ")}. Confirm this before treating the finding as an exposure.`,
    ].filter(Boolean).join(" "),
    impact: `${firm ? "A" : "If the open points are confirmed, a"} stranger's pull request can change what a build, test or install step runs, and that code runs ${gains}.${secrets.length > 0 || idToken ? " With the credentials named in the evidence, that can be enough to publish or deploy a tampered release." : ""}`,
    fix: "Build and test outside contributions on the plain `pull_request` trigger, which gives a fork's pull request a read-only token and no secrets. Where a privileged step is needed (a comment, a label, a deployment), put it in a separate job or workflow that never runs the contributor's code, and give that job only the permission and the secrets it needs.",
    precisionTier: firm ? "high" : "review",
  });
}

export function assessOutsiderChains(target: string | AdmittedFiles): OutsiderChainAssessment {
  const tree = new Tree(target);
  const result: OutsiderChainAssessment = { findings: [], chains: [], workflowsExamined: [], jobsExamined: 0, unresolved: tree.unresolved };
  for (const file of tree.workflowPaths()) {
    const parsed = tree.file(file);
    const root = tree.mapping(file);
    if (!root) {
      tree.note({ kind: "workflow-not-read", location: redactedPath(file), reason: `the workflow file was not read: ${parsed && "problem" in parsed ? parsed.problem : "it is not a YAML mapping"}` }, file);
      continue;
    }
    const jobCount = root.get("jobs")?.map?.size ?? 0;
    result.workflowsExamined.push(file);
    result.jobsExamined += Math.min(jobCount, MAX_JOBS);
    const triggers = triggersOf(tree, root, file);
    if (triggers.length === 0) continue;
    if (jobCount > MAX_JOBS) tree.note({ kind: "workflow-not-read", location: redactedPath(file), reason: `only the first ${MAX_JOBS} of the workflow's ${jobCount} jobs were read` }, file);
    for (const run of jobRuns(tree, file, root)) {
      const secrets = secretsOf(run);
      if (readOnly(run) && secrets.length === 0) continue;
      const steps = stepsOf(tree, { file: run.file, env: run.env, inputs: run.inputs, conditions: [] }, run.job.get("steps"));
      const chain = triggers.flatMap((event) => chainFor(tree, run, steps, event) ?? []).sort((a, b) => a.open.length - b.open.length)[0];
      if (!chain) continue;
      const findingId = `CI-GHA-OUTSIDER-${readOnly(run) ? "SECRETS" : "CHAIN"}-${redactedPath(posix.basename(file))}-${redactedPath(run.name).replace(/[^\w.-]/g, "_")}`;
      result.findings.push(chainFinding(findingId, run, chain, secrets));
      result.chains.push({
        findingId,
        job: run.name,
        trigger: chain.event.trigger,
        checkoutLocation: chain.fetch.at,
        ...(run.token.writes ? { tokenWrites: run.token.writes.map(({ scope }) => scope) } : {}),
        secretsInReach: secrets.length,
        decidedBy: chain.open,
      });
    }
    if (tree.stepBudget < 0) {
      tree.note({ kind: "workflow-not-read", location: redactedPath(file), reason: `not every step was read: the bound of ${MAX_EXPANDED_STEPS} steps was reached` }, file);
      tree.stepBudget = 0;
    }
  }
  // Two names that mask alike would share an id, so the later ones are numbered.
  const ids = distinctPrinted(result.findings.map(({ id }) => id), redactedPath);
  for (const [index, finding] of result.findings.entries()) finding.id = result.chains[index]!.findingId = ids[index]!;
  return result;
}

const UNRESOLVED_TEXT: Record<UnresolvedPipelineUse["kind"], string> = {
  "workflow-not-read": "workflow file(s) not read in full",
  "reusable-workflow": "job(s) that run a reusable workflow which was not read",
  "checkout-ref": "checkout(s) whose ref the files do not settle",
  action: "action(s) whose own code decides what is fetched",
  artifact: "artifact(s) taken from the run of another workflow",
};
const NAMED_PLACES = 20;

/**
 * The places where the check reached no answer, in one row. Each is a workflow file that was not read in full, or a job
 * an outsider's event can start that holds write access or secrets, so its class is `core-not-run`: M11 then reads
 * partial, and a repository whose only chain runs through such a place is never shown as clean.
 */
function unresolvedRow({ unresolved, workflowsExamined }: OutsiderChainAssessment): Finding[] {
  if (unresolved.length === 0) return [];
  const counts = Object.entries(UNRESOLVED_TEXT).flatMap(([kind, text]) => {
    const count = unresolved.filter((entry) => entry.kind === kind).length;
    return count > 0 ? [`${count} ${text}`] : [];
  });
  const places: string[] = [];
  for (const { location, job, reason } of unresolved.slice(0, NAMED_PLACES)) places.push(`${place(location)}${job === undefined ? "" : ` (job ${quote(job)})`}: ${redactedPath(reason)}`);
  const more = unresolved.length - places.length;
  return [mechanicalFinding({
    id: "CI-GHA-OUTSIDER-00",
    title: `${unresolved.length} place(s) in the workflow files where it is not established whether an outsider's code runs with write access or secrets`,
    severity: "Info",
    confidence: "N/A",
    category: OUTSIDER_CHAIN_CLASS.category,
    taxonomy: OUTSIDER_CHAIN_CLASS.unresolvedTaxonomy,
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    evidence: `${workflowsExamined.length} workflow file(s) were read for jobs that give an outside pull request write access or secrets. The check reached no answer for ${counts.join(", ")}. ${places.join("; ")}${more > 0 ? `; and ${more} more` : ""}.`,
    impact: "These places are neither reported nor cleared: a job named here may give an outside contributor's code write access or secrets, so the absence of a finding for it is not a clean result.",
    fix: "Read each place named here and confirm that nothing in the job fetches or runs the contributor's code. To have the check read it, keep the reusable workflow in the audited repository, and name the checkout's ref with an expression in the workflow file instead of a value computed while it runs.",
    precisionTier: "review",
  })];
}

/** The chain findings, and the row that counts what the check could not resolve. */
export function checkOutsiderChain(target: string | AdmittedFiles): Finding[] {
  const assessment = assessOutsiderChains(target);
  return [...assessment.findings, ...unresolvedRow(assessment)];
}

const CHECKOUT_RULE = /(?:^|\.)pull-request-target-code-checkout$/;

/**
 * Names, on each chain finding, the rows of the same scan that report one of its links on their own: the workflow
 * token's row and Semgrep's checkout row. Every row stays in the report; the sentence is what tells the reader that they
 * describe one exposure. It runs over the composed findings, so it never names a row the report does not hold.
 */
export function linkOutsiderChains(findings: readonly Finding[]): Finding[] {
  const pipeline = findings.filter(({ category }) => category === OUTSIDER_CHAIN_CLASS.category);
  return findings.map((chain) => {
    if (chain.category !== OUTSIDER_CHAIN_CLASS.category || (chain.taxonomy !== OUTSIDER_CHAIN_CLASS.writeTaxonomy && chain.taxonomy !== OUTSIDER_CHAIN_CLASS.secretsTaxonomy)) return chain;
    const cites = (text: string, file: string): boolean => chain.evidence.includes(`${text}(${file}:`);
    const token = pipeline.filter(({ taxonomy, location }) =>
      (taxonomy === WRITE_ALL_TAXONOMY && cites("`write-all` ", fileOf(location)))
      || (taxonomy === NO_PERMISSIONS_TAXONOMY && chain.evidence.includes("no `permissions:` block covers the job") && cites("", fileOf(location))));
    // Semgrep's match starts at the step, whose `ref:` line is the chain's location.
    const checkout = pipeline
      // The chain prints its file masked; Semgrep's row names it as the tree holds it.
      .filter(({ taxonomy, location }) => CHECKOUT_RULE.test(taxonomy) && redactedPath(fileOf(location)) === fileOf(chain.location) && lineOf(location) <= lineOf(chain.location))
      .sort((a, b) => lineOf(b.location) - lineOf(a.location))
      .slice(0, 1);
    const parts: string[] = [];
    for (const { id, location } of token) parts.push(`${redactedPath(id)} (the token's permission, ${place(location)})`);
    for (const { id, location } of checkout) parts.push(`${redactedPath(id)} (the checkout, ${place(location)})`);
    if (parts.length === 0) return chain;
    // Appended to the chain's own text: only the cited ids and places are new, and they are printed above.
    const linked = { ...chain };
    linked.evidence += ` Also reported as ${parts.length === 1 ? "a row of its own" : "rows of their own"}: ${parts.join(" and ")}. ${parts.length === 1 ? "It describes" : "Each describes"} one link of this chain, so count them as one exposure.`;
    return linked;
  });
}
