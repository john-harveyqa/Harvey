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
import { leavesCheckout, runsTreeFiles, shellStatements } from "./gha-shell.js";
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
  | "code-execution"
  | "named-repository";

interface OpenLink {
  decider: Decider;
  /** The link says the commands after it may run the base repository's files again. */
  baseAgain?: true;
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
// The first few contributor fetches of a job decide its finding.
const MAX_FETCHES = 50;
// A file can repeat one script, value or `needs` list across steps, jobs and events, so the work one run does on them is
// counted (characters and list entries) and what lies past the bound is disclosed as not judged.
const MAX_WORK = 10_000_000;
// One job run costs this much of it, which also bounds reusable workflows that call one another many times over.
const WORK_PER_JOB_RUN = 5000;
// A statement is matched against several patterns, so it costs more than its characters.
const WORK_PER_STATEMENT = 16;
// The masking time grows faster than the text it reads, so a character to mask costs several.
const WORK_PER_MASKED_CHARACTER = 8;
const MAX_ACTION_PATH = 500;
const MAX_WRITE_SCOPES = 100;
const MAX_ID_JOB = 200;

type ValueMap = ReadonlyMap<string, WorkflowValue>;
type Texts = Pick<ReadonlyMap<string, string>, "get">;
const NO_VALUES: ValueMap = new Map();
const NO_TEXTS: Texts = new Map<string, string>();
/** `over` in front of `base`, without copying either. */
const layered = (base: Texts, over: ReadonlyMap<string, string>): Texts => (over.size === 0 ? base : { get: (name) => over.get(name) ?? base.get(name) });

function cached<K, V>(map: { get(key: K): V | undefined; set(key: K, value: V): unknown }, key: K, make: () => V): V {
  let value = map.get(key);
  if (value === undefined) map.set(key, (value = make()));
  return value;
}

// The credential patterns cost far more than the text they read is long, and one job's links are printed for every fetch
// and event, so a run masks each distinct text once and charges it to its bound. The record holds only what
// `redactedPath` returned. It is a record and not a `Map` because the source-text walk (GitLab #1959) reads a map's keys
// as values it can give back.
function masked(by: Tree | undefined, text: string): string {
  if (!by) return redactedPath(text);
  if (by.masks[text] === undefined) {
    by.spend(text.length * WORK_PER_MASKED_CHARACTER);
    by.masks[text] = redactedPath(text);
  }
  return by.masks[text]!;
}

// Masked before the 80-character cut, so the cut never leaves part of a secret. The input is cut first: a workflow can
// repeat a megabyte value in every job by alias, and the credential patterns read all they are given.
const MAX_QUOTED_INPUT = 4000;
const quote = (by: Tree | undefined, text: string): string => `\`${masked(by, text.slice(0, MAX_QUOTED_INPUT).replace(/[\s`]+/g, " ").trim()).slice(0, 80)}\``;
const fileOf = (location: string): string => location.replace(/:\d+$/, "");
const lineOf = (location: string): number => Number(/:(\d+)$/.exec(location)?.[1] ?? 0);
/** `file` or `file:line` as a row prints it: the file is masked alone, so a mask never takes the line number with it. */
const place = (by: Tree | undefined, location: string): string => `${masked(by, fileOf(location))}${lineOf(location) > 0 ? `:${lineOf(location)}` : ""}`;
/** The first ten and how many more there are; `total` is given when only the first ten were printed. */
const listed = (names: readonly string[], total = names.length): string => (total > 10 ? `${names.slice(0, 10).join(", ")} and ${total - 10} more` : names.join(", "));
const scalars = (value: WorkflowValue | undefined): string[] =>
  value?.text !== undefined ? [value.text] : (value?.items ?? []).flatMap((item) => (item.text === undefined ? [] : [item.text]));
const TEXT_MAPS = new WeakMap<ValueMap, ReadonlyMap<string, string>>();
const textMap = (value: WorkflowValue | undefined): ReadonlyMap<string, string> =>
  cached(TEXT_MAPS, value?.map ?? NO_VALUES, () => new Map([...(value?.map ?? NO_VALUES)].flatMap(([key, entry]) => (entry.text === undefined ? [] : [[key, entry.text] as [string, string]]))));
const JOB_LISTS = new WeakMap<ValueMap, readonly (readonly [string, WorkflowValue])[]>();
/** The first `MAX_JOBS` jobs, listed once however many callers read the workflow. */
const jobList = (jobs: ValueMap): readonly (readonly [string, WorkflowValue])[] => cached(JOB_LISTS, jobs, () => [...jobs].slice(0, MAX_JOBS));
const USES_INPUT = 4000;
/** A step's `uses:`, cut before it is trimmed: a workflow can repeat a megabyte value in every step by alias. */
const usesOf = (step: ValueMap): string => (step.get("uses")?.text ?? "").slice(0, USES_INPUT).trim();
const DEFAULTS = new WeakMap<ValueMap, ReadonlyMap<string, string>>();
/** The `default:` of each declared input of a reusable workflow or an action. */
const inputDefaults = (inputs: WorkflowValue | undefined): ReadonlyMap<string, string> =>
  cached(DEFAULTS, inputs?.map ?? NO_VALUES, () => new Map([...(inputs?.map ?? NO_VALUES)].flatMap(([name, entry]) => scalars(entry.map?.get("default")).map((text) => [name, text] as [string, string]))));

class Tree {
  /** With no prototype: the keys are the audited project's text. */
  readonly masks = Object.create(null) as Record<string, string | undefined>;
  readonly unresolved: UnresolvedPipelineUse[] = [];
  readonly #noted = new Set<string>();
  readonly #cache = new Map<string, WorkflowValue | { problem: string } | undefined>();
  readonly #target: string | AdmittedFiles;
  stepBudget = MAX_EXPANDED_STEPS;
  #work = MAX_WORK;
  readonly reaches = new Map<string, Map<string, ReturnType<typeof outsiderReach>>>();
  readonly conditionLinks = new Map<string, OpenLink>();
  readonly commands = new WeakMap<Step, Command[]>();
  readonly aheadTexts = new WeakMap<Step, Map<number, string>>();
  readonly gateJobs = new WeakMap<ValueMap, GateJob>();
  readonly accessSteps = new WeakMap<ValueMap, boolean>();
  readonly accessTexts = new Map<string, boolean>();
  readonly actorTexts = new Map<string, boolean>();
  readonly actorMaps = new WeakMap<ValueMap, boolean>();
  readonly unreadSteps = new WeakMap<Step, { why: string | undefined }>();
  readonly tokens = new WeakMap<WorkflowValue, Token>();
  readonly secretNames = new WeakMap<WorkflowValue, ReadonlyMap<string, number>>();
  readonly secretTexts = [new Map<string, [string, number][]>(), new Map<string, [string, number][]>()] as const;
  upstream?: ReadonlyMap<string, Upstream>;

  /** False once the run's bound on its work is reached; nothing judged after that is reported as decided. */
  spend(units: number): boolean {
    this.#work -= units;
    return this.#work >= 0;
  }

  get spent(): boolean {
    return this.#work < 0;
  }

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

  /** `at` is the place as the tree spells it. The entry is printed once, so it is built only the first time. */
  note(kind: UnresolvedPipelineUse["kind"], at: string, entry: () => Omit<UnresolvedPipelineUse, "kind">): void {
    if (this.#noted.has(`${kind} ${at}`)) return;
    this.#noted.add(`${kind} ${at}`);
    this.unresolved.push({ kind, ...entry() });
  }
}

interface Token {
  /** Undefined when no `permissions:` block applies and the repository's default decides. */
  writes?: { scope: string; at: string }[];
}

function tokenOf(tree: Tree, value: WorkflowValue | undefined, file: string): Token | undefined {
  if (value === undefined || (value.text === undefined && !value.map)) return undefined;
  return cached(tree.tokens, value, () => readToken(value, file));
}

function readToken(value: WorkflowValue, file: string): Token {
  if (value.text !== undefined) return { writes: value.text.length < 100 && value.text.trim() === "write-all" ? [{ scope: "write-all", at: `${file}:${value.keyLine}` }] : [] };
  // GitHub has under twenty scopes, so the cut keeps whether there is a write and bounds comparing two blocks.
  return { writes: [...value.map!].flatMap(([scope, entry]) => (entry.text === "write" ? [{ scope, at: `${file}:${entry.keyLine}` }] : [])).slice(0, MAX_WRITE_SCOPES) };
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
  /** The workflow's or the job's `env` names whoever started the run. */
  givenActor: boolean;
  /** `defaults.run.working-directory` of the job or its workflow. */
  directory: string;
  /** A reusable workflow the job calls and the check did not read. */
  unread?: { at: string; uses: string; inTree: boolean };
}

const readOnly = (run: JobRun): boolean => run.token.writes?.length === 0;

const defaultDirectory = (value: ValueMap): string | undefined => value.get("defaults")?.map?.get("run")?.map?.get("working-directory")?.text;

const MAX_SUBSTITUTED = 1000;
const MAX_RESOLVED = 100_000;

/** Text with the workflow's own `env` and `inputs` values written in, so a ref passed through one is still read. */
function resolved(tree: Tree, text: string, env: Texts, inputs: Texts, shell = false): string {
  let current = text;
  for (let pass = 0; pass < 3; pass += 1) {
    if (!tree.spend(current.length)) break;
    let room = MAX_RESOLVED;
    const put = (whole: string, value: string | undefined): string => {
      if (value === undefined || value.length > MAX_SUBSTITUTED || room < value.length || !tree.spend(value.length)) return whole;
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

const NAMES_ACTOR = /\b(?:github\.(?:actor(?:_id)?|triggering_actor|event\.(?:sender|(?:comment|issue|review|pull_request)\.(?:user|author_association)))\b|GITHUB_(?:TRIGGERING_)?ACTOR|GITHUB_EVENT_PATH|context\.(?:actor|payload\.(?:sender|(?:comment|issue|pull_request)\.(?:user|author_association))))/i;

function namesActor(tree: Tree, text: string): boolean {
  return cached(tree.actorTexts, text, () => {
    tree.spend(text.length);
    return NAMES_ACTOR.test(text);
  });
}
/** Whether any value of an `env` or `with` names whoever started the run; read once however many jobs or steps hold it. */
const anyNamesActor = (tree: Tree, value: WorkflowValue | undefined): boolean =>
  cached(tree.actorMaps, value?.map ?? NO_VALUES, () => [...textMap(value).values()].some((text) => namesActor(tree, text)));

function jobRuns(tree: Tree, file: string, root: ValueMap, caller?: JobRun, depth = 0): JobRun[] {
  const jobs = root.get("jobs")?.map ?? NO_VALUES;
  const workflowEnv = root.get("env");
  if (jobs.size > MAX_JOBS) tree.note("workflow-not-read", file, () => ({ location: masked(tree, file), reason: `only the first ${MAX_JOBS} of the workflow's ${jobs.size} jobs were read` }));
  return jobList(jobs).flatMap(([id, value]): JobRun[] => {
    const job = value.map;
    if (!job || !tree.spend(WORK_PER_JOB_RUN)) return [];
    const own = tokenOf(tree, job.get("permissions"), file) ?? tokenOf(tree, root.get("permissions"), file);
    const run: JobRun = {
      name: caller ? `${caller.name}.${id}` : id,
      file,
      line: value.keyLine,
      job,
      env: layered(layered(NO_TEXTS, textMap(workflowEnv)), textMap(job.get("env"))),
      inputs: caller?.inputs ?? NO_TEXTS,
      token: caller ? capped(own, caller.token) : own ?? {},
      givenActor: caller?.givenActor === true || anyNamesActor(tree, workflowEnv) || anyNamesActor(tree, job.get("env")),
      directory: defaultDirectory(job) ?? defaultDirectory(root) ?? "",
      gates: [...(caller?.gates ?? []), { jobs, job: id, file }],
      secretScopes: [...(caller?.secretScopes ?? []), { value, file }, ...(workflowEnv ? [{ value: workflowEnv, file }] : [])],
    };
    const uses = job.get("uses");
    return uses?.text === undefined ? [run] : calledRuns(tree, run, uses.text, `${file}:${uses.keyLine}`, depth);
  });
}

/** The tree path a local `uses:` names; undefined for one outside the tree. */
const localPath = (uses: string): string | undefined => (uses.startsWith("./") && uses.length <= MAX_ACTION_PATH ? posix.normalize(uses) : undefined);

function calledWorkflow(tree: Tree, uses: string, depth: number): { path: string; root: ValueMap } | undefined {
  const path = localPath(uses);
  const root = path !== undefined && WORKFLOW_PATH.test(path) && depth < MAX_CALL_DEPTH ? tree.mapping(path) : undefined;
  return root && { path: path!, root };
}

function calledRuns(tree: Tree, run: JobRun, uses: string, at: string, depth: number): JobRun[] {
  const called = calledWorkflow(tree, uses, depth);
  // Whether an outsider's event can start the job is settled with its triggers, so it is only marked here.
  if (!called) return [{ ...run, unread: { at, uses, inTree: uses.startsWith("./") } }];
  const passed = passedInputs(tree, run.job.get("with"), run.env, run.inputs);
  const inputs = layered(layered(NO_TEXTS, inputDefaults(called.root.get("on")?.map?.get("workflow_call")?.map?.get("inputs"))), passed);
  return jobRuns(tree, called.path, called.root, { ...run, inputs }, depth + 1);
}

/** The `with:` values a call passes, with the caller's `env` and `inputs` written in. */
function passedInputs(tree: Tree, value: WorkflowValue | undefined, env: Texts, inputs: Texts): ReadonlyMap<string, string> {
  const given = textMap(value);
  if (!tree.spend(given.size)) return new Map();
  return new Map([...given].map(([name, text]) => [name, resolved(tree, text, env, inputs)] as const));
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
  /** A composite action in the tree whose steps were followed. */
  followed: boolean;
  /** A composite action nested deeper than this check follows. */
  cut: boolean;
  /** An `env` or `with` on the way to the step names whoever started the run. */
  givenActor: boolean;
  /** Where its script runs when the step names no directory: a job's default, which a composite action does not take. */
  directory: string;
}

/** The composite action a local `uses:` names, when the tree holds it. */
function compositeAction(tree: Tree, uses: string): { path: string; root: ValueMap } | undefined {
  const dir = localPath(uses);
  if (dir === undefined || dir.startsWith("..")) return undefined;
  for (const path of [posix.join(dir, "action.yml"), posix.join(dir, "action.yaml")]) {
    const root = tree.mapping(path);
    if (root?.get("runs")?.map?.get("using")?.text === "composite") return { path, root };
  }
  return undefined;
}

function stepsOf(tree: Tree, run: Pick<Step, "file" | "env" | "inputs" | "conditions" | "givenActor"> & { directory?: string }, steps: WorkflowValue | undefined, depth = 0): Step[] {
  if (tree.stepBudget < 0) return [];
  return (steps?.items ?? []).flatMap((item): Step[] => {
    // An item that is no mapping costs the same, so a long list of them is read once and not again for every job.
    if ((tree.stepBudget -= 1) < 0 || !item.map) return [];
    const condition = item.map.get("if");
    const uses = usesOf(item.map);
    const step: Step = {
      value: item.map,
      file: run.file,
      line: item.line,
      env: layered(run.env, textMap(item.map.get("env"))),
      inputs: run.inputs,
      conditions: condition?.text === undefined ? run.conditions : [...run.conditions, { text: condition.text, at: `${run.file}:${condition.keyLine}` }],
      local: uses.startsWith("./"),
      followed: false,
      cut: false,
      givenActor: run.givenActor || anyNamesActor(tree, item.map.get("env")) || anyNamesActor(tree, item.map.get("with")),
      directory: run.directory ?? "",
    };
    const action = step.local ? compositeAction(tree, uses) : undefined;
    step.followed = action !== undefined && depth < MAX_CALL_DEPTH;
    step.cut = action !== undefined && !step.followed;
    if (!action || !step.followed) return [step];
    const passed = passedInputs(tree, item.map.get("with"), step.env, step.inputs);
    const inside = { file: action.path, env: step.env, inputs: layered(layered(NO_TEXTS, inputDefaults(action.root.get("inputs"))), passed), conditions: step.conditions, givenActor: step.givenActor };
    return [step, ...stepsOf(tree, inside, action.root.get("runs")?.map?.get("steps"), depth + 1)];
  });
}

/** What an outsider still has to get past; undefined when a condition stops them. */
type Passage = OpenLink[] | undefined;

function conditionPassage(tree: Tree, conditions: Step["conditions"], event: OutsiderEvent): Passage {
  const open: OpenLink[] = [];
  for (const { text, at } of conditions) {
    tree.spend(1);
    const reach = cached(cached(tree.reaches, text, () => new Map()), `${event.trigger} ${event.action}`, () => {
      tree.spend(text.length);
      return outsiderReach(text, event);
    });
    if (reach === "no") return undefined;
    if (reach === "unknown") open.push(cached(tree.conditionLinks, at, () => ({ decider: "condition", at, reason: `the \`if:\` condition at ${place(tree, at)}, which depends on a value the workflow file does not hold` })));
  }
  return open;
}

const ACCESS_CHECK = /author_association|getCollaboratorPermission|collaborators\/|\/memberships\/|orgs\/[^\n]{1,100}?\/members\/|(?:get|check)Membership|user-permission|team-member|org-member|permission-check|check-permission/i;

// GitHub's own actions other than `github/command`, and these setup actions, are taken to let every run through: each
// installs a tool or signs in to a registry, and none takes an input that limits who may start the job. Any other
// action may be the job's access check, and its code is not read.
const SETUP_ACTIONS = /^(?:pnpm\/action-setup|oven-sh\/setup-bun|denoland\/setup-deno|ruby\/setup-ruby|shivammathur\/setup-php|dtolnay\/rust-toolchain|gradle\/actions\/setup-gradle|docker\/setup-buildx-action|docker\/setup-qemu-action|docker\/login-action)@/i;
const SCRIPT_STOPS = /setFailed|\bthrow\b|process\.exit/;

/**
 * Why a step's script may stop the job, from its first `upTo` commands. Command number `fetch` takes the contributor's
 * code, so being given who started the run does not make it a check.
 */
function scriptGate(tree: Tree, step: Step, upTo?: number, fetch?: number): string | undefined {
  const commands = commandsOf(tree, step).slice(0, upTo);
  if (!tree.spend(commands.length)) return undefined;
  if (commands.some(({ script }) => script)) return "runs a script of the repository, which was not read";
  if (commands.some(({ stops }) => stops)) return "can end the job on purpose";
  const named = step.givenActor || namesActor(tree, upTo === undefined ? step.value.get("run")?.text ?? "" : ahead(tree, step, upTo));
  return named && commands.some(({ quiet }, at) => !quiet && at !== fetch) ? "is given who started the run and can fail" : undefined;
}

/** Why a step may be an access check that the files do not show; undefined when it is not one. */
function unreadGate(tree: Tree, step: Step): string | undefined {
  return cached(tree.unreadSteps, step, () => {
    const uses = usesOf(step.value);
    if (uses === "") return { why: scriptGate(tree, step) };
    const unread = { why: `uses the action ${quote(tree, uses)}, which was not read` };
    if (step.local) return step.followed ? { why: undefined } : unread;
    if (/^actions\/github-script@/i.test(uses)) {
      const script = step.value.get("with")?.map?.get("script")?.text ?? "";
      tree.spend(script.length);
      return { why: step.givenActor || namesActor(tree, script) || SCRIPT_STOPS.test(script) ? "runs a script that may end the job" : undefined };
    }
    const known = (/^(actions|github)\//i.test(uses) && !/^github\/command[@/]/i.test(uses)) || SETUP_ACTIONS.test(uses);
    return known ? { why: undefined } : unread;
  }).why;
}

function namesLookup(tree: Tree, text: string): boolean {
  return cached(tree.accessTexts, text, () => {
    tree.spend(text.length);
    return ACCESS_CHECK.test(text);
  });
}

function namesAccessCheck(tree: Tree, value: ValueMap): boolean {
  return cached(tree.accessSteps, value, () => ["uses", "run", "with"].some((key) => {
    const entry = value.get(key);
    return [entry?.text ?? "", ...textMap(entry).values()].some((text) => namesLookup(tree, text));
  }));
}

/**
 * What a script says before its command number `upTo`: the lines above that command's, comments aside, which hold the
 * assignments a statement is read without, and the commands themselves, one of which may share its line in `a && b`.
 */
function ahead(tree: Tree, step: Step, upTo: number): string {
  return cached(cached(tree.aheadTexts, step, () => new Map()), upTo, () => {
    const commands = commandsOf(tree, step);
    const lines = (step.value.get("run")?.text ?? "").split("\n").slice(0, commands[upTo]?.line).filter((line) => !line.trimStart().startsWith("#"));
    const text = [...lines, ...commands.slice(0, upTo).map((command) => command.text)].join("\n");
    tree.spend(text.length);
    return text;
  });
}

/**
 * The first step that checks who started the run, or that may do so without the files showing it. `fetch` is a step of
 * which only the commands before the fetch are a gate.
 */
function accessCheck(tree: Tree, steps: readonly Step[], window?: Window): OpenLink[] {
  for (const [index, step] of steps.entries()) {
    if ((window && index > window.last) || !tree.spend(1)) break;
    const upTo = index === window?.last ? window.upTo : undefined;
    const checked = upTo === undefined ? namesAccessCheck(tree, step.value) : namesLookup(tree, ahead(tree, step, upTo));
    let why: string | undefined;
    const fetch = index === window?.fetch.index ? window.fetch.command : undefined;
    if (!checked) why = upTo === undefined && fetch === undefined ? unreadGate(tree, step) : scriptGate(tree, step, upTo, fetch);
    if (!checked && why === undefined) continue;
    const at = `${step.file}:${step.line}`;
    const reason = checked ? `the access check in the step at ${place(tree, at)}, which may stop the job for an outsider` : `whether the step at ${place(tree, at)} is an access check that stops the job for an outsider: it ${why}`;
    return [{ decider: "access-check", at, reason }];
  }
  return [];
}

/** What a job's own text says about passing it, read once however many events and jobs ask. */
interface GateJob {
  condition: Step["conditions"];
  environment?: OpenLink;
  needs: readonly string[];
  /** The job runs although one it needs was skipped, so what it needs does not gate it. */
  ignoresNeeds: boolean;
  /** The access checks among the job's own steps, for a job another one needs. */
  checks?: OpenLink[];
}

function gateJob(tree: Tree, job: ValueMap, file: string): GateJob {
  return cached(tree.gateJobs, job, () => {
    const condition = job.get("if");
    const environment = job.get("environment");
    const name = environment?.text ?? environment?.map?.get("name")?.text;
    const at = `${file}:${environment?.keyLine}`;
    tree.spend(condition?.text?.length ?? 0);
    return {
      condition: condition?.text === undefined ? [] : [{ text: condition.text, at: `${file}:${condition.keyLine}` }],
      ...(name === undefined ? {} : { environment: { decider: "environment-protection" as const, at, name, reason: `the protection rules of the environment ${quote(tree, name)} (${place(tree, at)}; repository Settings, Environments), which may hold the job for a reviewer` } }),
      needs: [...new Set(scalars(job.get("needs")))],
      ignoresNeeds: ignoresNeeds(condition?.text ?? ""),
    };
  });
}

/** A job's own condition and environment. */
function ownPassage(tree: Tree, gate: GateJob, event: OutsiderEvent): Passage {
  const passage = conditionPassage(tree, gate.condition, event);
  return passage && [...passage, ...(gate.environment ? [gate.environment] : [])];
}

/** The access checks of a job another one needs: its steps, or the jobs of the reusable workflow it calls. */
function neededChecks(tree: Tree, job: ValueMap, file: string, event: OutsiderEvent, depth: number): Passage {
  const uses = job.get("uses");
  if (uses?.text === undefined) {
    const gate = gateJob(tree, job, file);
    if (gate.checks) return gate.checks;
    const workflowEnv = tree.mapping(file)?.get("env");
    const env = layered(layered(NO_TEXTS, textMap(workflowEnv)), textMap(job.get("env")));
    const givenActor = anyNamesActor(tree, workflowEnv) || anyNamesActor(tree, job.get("env"));
    const steps = stepsOf(tree, { file, env, inputs: NO_TEXTS, conditions: [], givenActor }, job.get("steps"));
    const checks = accessCheck(tree, steps);
    // A job whose steps were cut at the step bound may check access past the cut.
    if (checks.length === 0 && tree.stepBudget < 0) {
      const at = `${file}:${job.get("steps")?.keyLine}`;
      return [{ decider: "access-check", at, reason: `whether the job at ${place(tree, at)}, whose steps were not all read, checks who started the run` }];
    }
    return (gate.checks = checks);
  }
  const at = `${file}:${uses.keyLine}`;
  const called = calledWorkflow(tree, uses.text, depth);
  if (!called) return [{ decider: "access-check", at, reason: `whether the reusable workflow called at ${place(tree, at)}, which was not read, checks who started the run before the jobs that need it` }];
  const open: OpenLink[] = [];
  let jobs = 0;
  let skipped = 0;
  for (const [, value] of jobList(called.root.get("jobs")?.map ?? NO_VALUES)) {
    if (!value.map || !tree.spend(1)) continue;
    jobs += 1;
    const own = ownPassage(tree, gateJob(tree, value.map, called.path), event);
    const inner = own && neededChecks(tree, value.map, called.path, event, depth + 1);
    if (own && inner) open.push(...own, ...inner);
    else skipped += 1;
  }
  // A call whose jobs are all skipped is skipped with them.
  if (jobs > 0 && skipped === jobs) return undefined;
  if (skipped > 0) open.push({ decider: "access-check", at, reason: `whether the reusable workflow called at ${place(tree, at)} stops the run for an outsider, because one of its jobs is skipped for them` });
  return open;
}

function gatePassage(tree: Tree, gate: Gate, event: OutsiderEvent): Passage {
  const open = new Set<OpenLink>();
  const pending = [gate.job];
  const seen = new Set<string>();
  while (pending.length > 0) {
    const id = pending.pop()!;
    if (seen.has(id) || !tree.spend(1)) continue;
    seen.add(id);
    const job = gate.jobs.get(id)?.map;
    if (!job) continue;
    const facts = gateJob(tree, job, gate.file);
    const own = ownPassage(tree, facts, event);
    const checks = own && (id === gate.job ? [] : neededChecks(tree, job, gate.file, event, 0));
    if (!own || !checks) return undefined;
    for (const link of [...own, ...checks]) open.add(link);
    if (facts.ignoresNeeds || !tree.spend(facts.needs.length)) continue;
    for (const needed of facts.needs) pending.push(needed);
  }
  return [...open];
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

type Upstream = "pull_request" | "pull_request_target" | "other";

/** Which outsider event, if any, starts each workflow of the tree, by name. */
function upstreamStarts(tree: Tree): ReadonlyMap<string, Upstream> {
  const starts = new Map<string, Upstream>();
  for (const path of tree.workflowPaths()) {
    const root = tree.mapping(path);
    if (!root) continue;
    const events = eventNames(root.get("on"));
    starts.set(root.get("name")?.text ?? path, events.has("pull_request") ? "pull_request" : events.has("pull_request_target") ? "pull_request_target" : "other");
  }
  return starts;
}

/** What decides whether the run a `workflow_run` follows is an outsider's; undefined when no outsider starts it. */
function upstreamPassage(tree: Tree, workflows: WorkflowValue | undefined, at: string): Passage {
  const starts = (tree.upstream ??= upstreamStarts(tree));
  const names = scalars(workflows);
  if (names.some((name) => starts.get(name) === "pull_request")) {
    return [{ decider: "fork-run-approval", at, reason: `the repository's approval setting for fork pull requests (Settings, Actions, General), which may hold the run that ${place(tree, at)} follows until a maintainer approves it` }];
  }
  if (names.length > 0 && names.every((name) => starts.get(name) === "other")) return undefined;
  const quoted: string[] = [];
  for (const name of names.slice(0, 10)) quoted.push(quote(tree, name));
  return [{ decider: "upstream-workflow", at, reason: `which event starts the workflow that ${place(tree, at)} follows (${names.length > 0 ? listed(quoted, names.length) : "none is named"}), because no workflow file of that name in the audited tree runs on \`pull_request\`` }];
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
        open: [...open, { decider: "team-member-action", at, reason: `the ${quote(tree, action)} activity that starts the job (${place(tree, at)}), which someone with a role in the repository takes on the pull request` }],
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
  /** Position of a script fetch among its step's commands. */
  command?: number;
  /** The folder of its own an actions/checkout places the files in. */
  folder?: string;
  /** A `git fetch`: the contributor's files are in the working tree only once a later command puts them there. */
  notYetInTree?: true;
  open: OpenLink[];
}

const GIT = /^git\s+(?:-[Cc]\s+\S+\s+|(?!-[Cc]\s)-\S+\s+)*(fetch|pull|checkout|switch|merge|reset|clone|worktree|cherry-pick|rebase|restore|remote)\b(.*)$/s;
const CHANGES_WORKING_TREE = /^(checkout|switch|merge|reset|worktree|cherry-pick|rebase|restore)$/;
const EXPRESSION = String.raw`\$\{\{(?:(?!\$\{\{|\}\})[^\n])*\}\}`;
const SCRIPT_WORDS = new RegExp(`(?:${EXPRESSION}|\\S)+`, "g");
// A statement that only prints, posts a comment or sets a variable is no check of who started the run.
const QUIET = /^(?:(?:echo|printf|export|set|cd|mkdir|true)\b|gh\s+(?:pr|issue)\s+comment\b)/;
const REPOSITORY_SCRIPT = /^(?:(?:bash|sh|zsh|node|python3?|ruby|perl|php|pwsh|tsx|ts-node|source|\.)\s+|(?:bun|deno)\s+run\s+)?(?:\.\/|[\w.-]+\/|\S+\.(?:sh|bash|[cm]?[jt]s|py|rb|pl|php|ps1)\b)/;

/** One statement of a `run:` script. */
interface Command {
  at: string;
  /** The statement with the `env` and `inputs` values written in, and the line of the script it starts on. */
  text: string;
  line: number;
  /** It puts the base repository's own branch back in the working tree. */
  restores?: OpenLink;
  /** It is known to run files of the working tree. */
  runs: boolean;
  /** Set when the shell does not reach it in every run: the link that says so. */
  unsure?: OpenLink;
  /** It can end the step on purpose. */
  stops: boolean;
  /** It runs a file of the repository by name, whose code is not read. */
  script: boolean;
  quiet: boolean;
  git?: { verb: string; args: string };
  prCheckout: boolean;
  download: boolean;
}

/** The commands of a `run:` script, one per statement, each with its line: the run key's for a script YAML folded. */
function commandsOf(tree: Tree, step: Step): Command[] {
  return cached(tree.commands, step, () => {
    const run = step.value.get("run");
    if (run?.text === undefined || !tree.spend(run.text.length)) return [];
    const elsewhere = leavesCheckout((step.value.get("working-directory")?.text ?? step.directory).slice(0, MAX_QUOTED_INPUT));
    const statements = shellStatements(run.text);
    if (!tree.spend(statements.length * WORK_PER_STATEMENT)) return [];
    return statements.map(({ text, line, conditional, stops }): Command => {
      const at = `${step.file}:${run.block ? run.line + 1 + line : run.keyLine}`;
      const read = resolved(tree, text, step.env, step.inputs, true);
      const git = GIT.exec(read);
      const runs = runsTreeFiles(read.match(SCRIPT_WORDS) ?? []);
      const unsure = conditional || elsewhere
        ? cached(tree.conditionLinks, `shell ${at}`, (): OpenLink => ({ decider: "condition", at, reason: `whether the command at ${place(tree, at)} runs, because it sits under a shell condition, loop, function or heredoc, follows a command that may fail or end the script, or runs outside the checkout` }))
        : undefined;
      return {
        at, text: read, line, runs, stops, ...(unsure ? { unsure } : {}),
        ...(git && takesBaseAgain(git[1]!, git[2]!) ? { restores: baseAgain(tree, at) } : {}),
        script: REPOSITORY_SCRIPT.test(read),
        quiet: QUIET.test(read),
        ...(git ? { git: { verb: git[1]!, args: git[2]! } } : {}),
        prCheckout: /^gh\s+pr\s+checkout\b/.test(read),
        download: /^gh\s+run\s+download\b/.test(read),
      };
    });
  });
}

function gitSource(args: string, event: OutsiderEvent, forkRemote: boolean): RefSource {
  const words = args.match(SCRIPT_WORDS) ?? [];
  const namesNewBranch = words.some((word) => /^-[bBcC]$/.test(word));
  const sources = words.filter((word) => !word.startsWith("-")).map((word): RefSource => {
    const bare = word.replace(/["']/g, "").replace(/^\+/, "").replace(/^((?:refs\/)?pull\/.+\/(?:head|merge)):.+$/s, "$1");
    const source = sourceOf(bare, event);
    if (source === "branch" && forkRemote) return "contributor";
    return source === "base" && !namesNewBranch && /\$(?!\{\{)/.test(bare) ? "unknown" : source;
  });
  return (["contributor", "branch", "unknown"] as const).find((source) => sources.includes(source)) ?? "base";
}

const folderOf = (path: string): string => posix.normalize(path.slice(0, MAX_QUOTED_INPUT) || ".").replace(/\/$/, "");
const directoryOf = (tree: Tree, step: Step): string => folderOf(resolved(tree, step.value.get("working-directory")?.text ?? step.directory, step.env, step.inputs));

/** Whether a step's text holds the name of the folder, so that what it runs may be the files placed there. */
function namesFolder(tree: Tree, step: Step, folder: string): boolean {
  if (!step.local && !step.value.has("run")) return false;
  return ["run", "working-directory", "uses"].some((key) => {
    const text = step.value.get(key)?.text ?? (key === "working-directory" && step.value.has("run") ? step.directory : "");
    return tree.spend(text.length) && text.includes(folder);
  });
}

// The base repository's branch or commit, spelled so that no branch of the contributor's can be meant.
const BASE_AGAIN = /^(?:(?:origin\/)?(?:main|master|\$\{\{\s*github\.(?:base_ref|event\.repository\.default_branch|event\.pull_request\.base\.ref)\s*\}\})|\$\{\{\s*github\.(?:sha|event\.pull_request\.base\.sha)\s*\}\}|\$(?:GITHUB_SHA|\{GITHUB_SHA\}))$/;

/** `git checkout origin/main` and its like: the whole tree, not one path of it. */
function takesBaseAgain(verb: string, args: string): boolean {
  if (!/^(checkout|switch|reset)$/.test(verb)) return false;
  const words = (args.match(SCRIPT_WORDS) ?? []).map((word) => word.replace(/["']/g, ""));
  const refs: string[] = [];
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index]!;
    const redirect = /^(?:\d*|&)(?:>>?|<)[&|]?(.*)$/s.exec(word);
    if (redirect) {
      if (!redirect[1]) index += 1;
    } else if (/^(?:-p|--patch|--pathspec.*)$/.test(word) || (word === "--" && index < words.length - 1)) {
      return false;
    } else if (/^(?:-[a-zA-Z]*[bBcC]|--(?:force-)?create|--orphan)$/.test(word)) {
      // The new branch's name; what it starts at is the ref.
      index += 1;
    } else if (!word.startsWith("-")) refs.push(word);
  }
  return refs.length === 1 && BASE_AGAIN.test(refs[0]!) && (verb !== "reset" || words.includes("--hard"));
}

const baseAgain = (by: Tree, at: string): OpenLink => ({ decider: "code-execution", baseAgain: true, at, reason: `whether the commands after ${place(by, at)} run the contributor's files, because the base repository's own branch is checked out again there` });

/** Whether an actions/checkout step puts the base repository's own branch back over the files in `folder`. */
function checksOutBaseAgain(tree: Tree, step: Step, event: OutsiderEvent, folder: string): boolean {
  const input = step.value.get("with")?.map ?? NO_VALUES;
  const read = (key: string): string => resolved(tree, input.get(key)?.text ?? "", step.env, step.inputs);
  if (input.has("repository") && !/^\$\{\{\s*github\.repository\s*\}\}$/.test(read("repository").trim())) return false;
  if (input.has("sparse-checkout") || folderOf(read("path")) !== folder) return false;
  const source = sourceOf(read("ref"), event);
  return source === "base" || source === "empty";
}

const UNDECIDED_REF: Record<"branch" | "unknown", string> = {
  branch: "names the contributor's branch without the contributor's repository, so which repository the branch is read from decides whose code it is",
  unknown: "takes the ref from a value computed while the workflow runs",
};
const nothingRuns = (by: Tree, at: string): OpenLink => ({ decider: "code-execution", at, reason: `whether anything after the checkout at ${place(by, at)} runs the contributor's files, because no later command of the job is one this check knows to run them` });

/** The open links on the way to a command that runs files; undefined when none does. The way with the fewest wins. */
type Route = readonly OpenLink[] | undefined;
const fewest = (a: Route, b: Route): Route => (!a || (b && b.length < a.length) ? b : a);
const joinedLinks = (a: readonly OpenLink[], b: readonly OpenLink[]): readonly OpenLink[] => (a.length === 0 ? b : [...a, ...b.filter((link) => !a.includes(link))]);

/** What the commands from one point of the job to its end do. */
interface Later {
  runs: Route;
  /** A command puts the fetched commit in the working tree, and a later one runs it. */
  changedThenRuns: Route;
  changes: boolean;
}
const NOTHING_LATER: Later = { runs: undefined, changedThenRuns: undefined, changes: false };

type GitCommand = NonNullable<Command["git"]>;

/** Whether a command puts what a fetch of the job brought in into the working tree. */
type ChecksOut = (git: GitCommand | undefined) => boolean;

/**
 * The access-check window's `bringsIn`, over every branch such a fetch writes and every remote of the contributor's.
 * A checkout of anything else leaves open whether the fetched commit is the one that runs.
 */
function checkoutTest(tree: Tree, steps: readonly Step[], event: OutsiderEvent): ChecksOut {
  const answers = new Map<GitCommand, boolean>();
  let written: { names: Set<string>; prefixes: string[] } | undefined;
  const read = (): NonNullable<typeof written> => {
    const names = new Set<string>();
    const prefixes: string[] = [];
    let forkRemote = false;
    for (const step of steps) {
      if (!conditionPassage(tree, step.conditions, event)) continue;
      for (const { git } of commandsOf(tree, step)) {
        if (!git || (git.verb !== "fetch" && git.verb !== "remote") || !tree.spend(git.args.length)) continue;
        const source = gitSource(git.args, event, forkRemote);
        if (git.verb === "remote") {
          const [action, name] = (git.args.match(SCRIPT_WORDS) ?? []).filter((word) => !word.startsWith("-"));
          if (source !== "contributor") continue;
          forkRemote = true;
          if (name && (action === "add" || action === "set-url")) prefixes.push(`${name}/`);
        } else if (source !== "base" || /\bFETCH_HEAD\b/.test(git.args)) {
          for (const name of fetchedInto(git.args)) {
            const star = name.indexOf("*");
            if (star < 0) names.add(name);
            else if (star > 0) prefixes.push(name.slice(0, star));
          }
        }
      }
    }
    return { names, prefixes };
  };
  return (git) => !!git && CHANGES_WORKING_TREE.test(git.verb) && cached(answers, git, () => {
    const { names, prefixes } = (written ??= read());
    // `merge-base` only prints, a reset short of `--hard` leaves the files alone, and paths behind `--` take only those.
    if (/^-\w/.test(git.args) || (git.verb === "reset" && !/(^|\s)--(?:hard|merge|keep)(\s|$)/.test(git.args))) return false;
    if (/\s--\s+(?!\.\/?\s*$)\S/.test(git.args)) return false;
    // Where output goes and the paths behind `--` name no commit, and `--source=` does.
    const args = git.args.replace(/(^|\s)(?:\d*|&)(?:>>?|<)[&|]?\s*(?:"[^"]*"|'[^']*'|\S+)/g, "$1").replace(/\s--\s.*$/s, "").replace(/(^|\s)--source=/g, "$1");
    if (!tree.spend(args.length)) return false;
    return bringsIn({ verb: git.verb, args }, event, names) || (args.match(SCRIPT_WORDS) ?? []).some((word) => {
      const ref = word.replace(/["']/g, "").replace(/^refs\/(?:heads|remotes)\//, "");
      return tree.spend(prefixes.length) && prefixes.some((prefix) => ref.startsWith(prefix));
    });
  });
}

/** `later` with one more command in front of it, reached past the `open` links. */
function before(later: Later, command: Pick<Command, "runs" | "git" | "unsure" | "restores">, reached: readonly OpenLink[], checksOut: ChecksOut): Later {
  // What runs past it may be the base repository's again, so the way there stays open. It fetches nothing of theirs.
  // One such link says so, however often a script checks the base out.
  if (command.restores) return !later.runs || later.runs.some(({ baseAgain }) => baseAgain) ? later : { ...later, runs: [...later.runs, command.restores] };
  const open = command.unsure ? joinedLinks(reached, [command.unsure]) : reached;
  const changes = checksOut(command.git);
  return {
    runs: command.runs ? fewest(later.runs, open) : later.runs,
    changedThenRuns: changes && later.runs ? fewest(later.changedThenRuns, joinedLinks(open, later.runs)) : later.changedThenRuns,
    changes: later.changes || changes,
  };
}

/**
 * For each step, what it and the steps after it do for this event. A step whose `if:` stops the outsider does nothing;
 * one whose `if:` is undecided does it only past that link. A local action runs files of the checked-out tree.
 */
function laterByStep(tree: Tree, steps: readonly Step[], event: OutsiderEvent, folder: string, checksOut: ChecksOut): Later[] {
  const out = new Array<Later>(steps.length + 1).fill(NOTHING_LATER);
  for (let index = steps.length - 1; index >= 0; index -= 1) {
    let later = out[index + 1]!;
    const open = conditionPassage(tree, steps[index]!.conditions, event);
    if (open) {
      const step = steps[index]!;
      if (/^actions\/checkout@/i.test(usesOf(step.value)) && checksOutBaseAgain(tree, step, event, folder)) {
        later = before(later, { runs: false, restores: baseAgain(tree, `${step.file}:${step.value.get("uses")!.keyLine}`) }, open, checksOut);
      }
      const commands = commandsOf(tree, step);
      // Files in a folder of their own are replaced only by a git command that runs there.
      const here = folder === "." || directoryOf(tree, step) === folder;
      if (tree.spend(commands.length + 1)) for (let at = commands.length - 1; at >= 0; at -= 1) if (here || !commands[at]!.restores) later = before(later, commands[at]!, open, checksOut);
      if (steps[index]!.local) later = before(later, { runs: true }, open, checksOut);
    }
    out[index] = later;
  }
  return out;
}

interface Scan {
  forkRemote: boolean;
  fetchesLeft: number;
  /** `laterByStep` of the job for this event, for the files in `folder`. */
  later: (folder: string) => readonly Later[];
  checksOut: ChecksOut;
}

function scriptFetches(tree: Tree, steps: readonly Step[], index: number, event: OutsiderEvent, scan: Scan, job: string): Fetch[] {
  const commands = commandsOf(tree, steps[index]!);
  if (!tree.spend(commands.length)) return [];
  const found: (Omit<Fetch, "open"> & { command: number; verb?: string })[] = [];
  commands.forEach(({ git, prCheckout, download, at }, position) => {
    if (tree.spent) return;
    if (event.trigger === "workflow_run" && download) tree.note("artifact", at, () => ({ location: place(tree, at), job, reason: ARTIFACT }));
    if (git) tree.spend(git.args.length);
    const source = git ? gitSource(git.args, event, scan.forkRemote) : prCheckout ? "contributor" : "base";
    if (git?.verb === "remote") {
      if (source === "contributor") scan.forkRemote = true;
      return;
    }
    if (source === "base" || source === "empty") return;
    if (source !== "contributor") found.push({ source: "undecided", at, what: UNDECIDED_REF[source], index, command: position });
    else if ((scan.fetchesLeft -= 1) >= 0) found.push({ source, at, what: git ? `git ${git.verb}` : "gh pr checkout", index, command: position, ...(git ? { verb: git.verb } : {}) });
  });
  if (!found.some(({ source }) => source === "contributor")) return found.map(({ source, at, what }) => ({ source, at, what, index, open: [] }));
  // The rest of this script runs under the conditions the fetch itself is reached past.
  const from = new Array<Later>(commands.length + 1).fill(scan.later(".")[index + 1]!);
  for (let at = commands.length - 1; at >= 0; at -= 1) from[at] = before(from[at + 1]!, commands[at]!, [], scan.checksOut);
  return found.map(({ command, verb, ...fetch }) => {
    if (fetch.source !== "contributor") return { ...fetch, open: [] };
    const unsure = commands[command]!.unsure;
    const later = from[command + 1]!;
    const notInTree = verb === "fetch" && !later.changes;
    const route = verb === "fetch" && later.changes ? later.changedThenRuns : later.runs;
    const open: OpenLink[] = notInTree ? [{ decider: "code-execution", at: fetch.at, reason: `whether the commit fetched at ${place(tree, fetch.at)} is ever put in the working tree, because no later command checks it out` }] : [];
    return { ...fetch, command, ...(verb === "fetch" ? { notYetInTree: true as const } : {}), open: [...(unsure ? [unsure] : []), ...open, ...(route ?? [nothingRuns(tree, fetch.at)])] };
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
function guardPassage(by: Tree, uses: string, optIn: string, event: OutsiderEvent, at: string): Passage {
  if (event.trigger === "issue_comment" || optIn.trim().toLowerCase() === "true") return [];
  const refuses = refusesForks(uses.slice(uses.indexOf("@") + 1));
  if (optIn.includes("${{") && refuses !== false) return [{ decider: "checkout-version", at, reason: `the value of \`allow-unsafe-pr-checkout\` on the step at ${place(by, at)}, which is computed while the workflow runs` }];
  if (refuses === undefined) {
    return [{ decider: "checkout-version", at, reason: `which release of actions/checkout ${quote(by, uses.slice(uses.indexOf("@")))} is (${place(by, at)}): current releases refuse a fork's code on this trigger unless the step sets \`allow-unsafe-pr-checkout: true\`, and older ones do not` }];
  }
  return refuses ? undefined : [];
}

function checkoutFetch(tree: Tree, steps: readonly Step[], index: number, event: OutsiderEvent, uses: string, scan: Scan): Fetch[] {
  const step = steps[index]!;
  const input = step.value.get("with")?.map ?? NO_VALUES;
  const read = (key: string): string => resolved(tree, input.get(key)?.text ?? "", step.env, step.inputs);
  const repository = sourceOf(read("repository"), event);
  const fromRepository = repository === "contributor" || repository === "unknown";
  // A repository written as plain text may be this one; the files do not say what the audited repository is called.
  const named = repository === "base" && !read("repository").includes("${{");
  let source = fromRepository ? repository : sourceOf(read("ref"), event);
  // Another repository's branch of the same name is not the contributor's.
  if (named && source === "branch") source = "base";
  if (source === "base" || source === "empty") return [];
  const at = `${step.file}:${input.get(fromRepository ? "repository" : "ref")!.keyLine}`;
  const guard = guardPassage(tree, uses, read("allow-unsafe-pr-checkout"), event, at);
  if (!guard) return [];
  if (source !== "contributor") return [{ source: "undecided", at, what: UNDECIDED_REF[source], index, open: [] }];
  const open = [...guard];
  if (named) {
    const namedAt = `${step.file}:${input.get("repository")!.keyLine}`;
    open.push({ decider: "named-repository", at: namedAt, reason: `whether the repository named at ${place(tree, namedAt)} is this one, which the commit of a pull request is then fetched from` });
  }
  // The path is compared in its resolved form and printed only as the workflow writes it: resolving and normalising
  // take away what the masking reads.
  const path = folderOf(read("path"));
  const route = scan.later(path)[index + 1]!.runs;
  if (!route) open.push(nothingRuns(tree, at));
  else {
    open.push(...route);
    const mentions = (next: Step): boolean => conditionPassage(tree, next.conditions, event) !== undefined && namesFolder(tree, next, path);
    if (path !== "." && !steps.slice(index + 1).some(mentions)) {
      open.push({ decider: "code-execution", at, reason: `whether a later step runs files from ${quote(tree, input.get("path")!.text!)}, the separate folder the contributor's code is placed in` });
    }
  }
  return [{ source, at, what: "actions/checkout", index, open, ...(path === "." ? {} : { folder: path }) }];
}

const ARTIFACT = "the job downloads an artifact of the workflow run that started it, whose contents the contributor's run may have written";

function noteAction(tree: Tree, step: Step, uses: string, event: OutsiderEvent, job: string): void {
  const at = `${step.file}:${step.value.get("uses")!.keyLine}`;
  if (/^actions\/download-artifact@/i.test(uses) && event.trigger === "workflow_run" && step.value.get("with")?.map?.has("run-id")) tree.note("artifact", at, () => ({ location: place(tree, at), job, reason: ARTIFACT }));
  if (step.cut) {
    tree.note("action", at, () => ({ location: place(tree, at), job, reason: `the composite action ${quote(tree, uses)} is nested deeper than the ${MAX_CALL_DEPTH} levels this check follows, so its steps were not read` }));
    return;
  }
  if (/^(actions|github)\//i.test(uses) || step.followed) return;
  tree.note("action", at, () => ({ location: place(tree, at), job, reason: `the job runs the action ${quote(tree, uses)}, whose own code decides whether it fetches the contributor's branch` }));
}

interface Chain {
  event: Trigger;
  fetch: Fetch;
  open: OpenLink[];
}

/** The last step an access check of a job is looked for in, and how many of that step's commands. */
interface Window {
  fetch: Pick<Fetch, "index" | "command">;
  last: number;
  /** Undefined when the whole of that step comes before the contributor's files run. */
  upTo?: number;
}

/** The names a `git fetch` gives what it fetched. */
const fetchedInto = (args: string): string[] => (args.match(SCRIPT_WORDS) ?? []).filter((word) => word.includes(":"))
  .map((word) => word.slice(word.lastIndexOf(":") + 1).replace(/["']/g, "").replace(/^refs\/(?:heads|remotes)\//, ""));

/** Whether a git command brings in what was fetched: it says so, or names a ref the files do not give to the base. */
function bringsIn({ verb, args }: { verb: string; args: string }, event: OutsiderEvent, fetched: ReadonlySet<string>): boolean {
  if (verb !== "pull" && !CHANGES_WORKING_TREE.test(verb)) return false;
  if (/\bFETCH_HEAD\b/.test(args) || gitSource(args, event, false) !== "base") return true;
  return (args.match(SCRIPT_WORDS) ?? []).some((word) => fetched.has(word.replace(/["']/g, "").replace(/^refs\/(?:heads|remotes)\//, "")));
}

/**
 * Up to the first command after the fetch that is sure to run the contributor's files: a check behind it does not keep
 * their code from running, and a check ahead of it can, in whichever step it is written. A command that runs the base
 * repository's files, before theirs are brought in or after the base is checked out again, does not end it.
 */
function accessWindow(tree: Tree, steps: readonly Step[], event: OutsiderEvent, fetch: Fetch, checksOut: ChecksOut): Window {
  let inTree = fetch.notYetInTree !== true;
  const folder = fetch.folder ?? ".";
  const own = fetch.command === undefined ? undefined : commandsOf(tree, steps[fetch.index]!)[fetch.command]?.git;
  const fetched = new Set(own ? fetchedInto(own.args) : []);
  for (let index = fetch.index; index < steps.length && tree.spend(1); index += 1) {
    const step = steps[index]!;
    const passage = conditionPassage(tree, step.conditions, event);
    const sure = passage?.length === 0;
    const runsThere = folder === "." || namesFolder(tree, step, folder);
    const gitThere = folder === "." || directoryOf(tree, step) === folder;
    if (index > fetch.index && passage && /^actions\/checkout@/i.test(usesOf(step.value)) && checksOutBaseAgain(tree, step, event, folder)) inTree = false;
    // A local action's own files are the ones in the working tree, so the step itself runs them.
    if (index > fetch.index && sure && inTree && runsThere && step.local) return { fetch, last: index - 1 };
    const commands = commandsOf(tree, step);
    const from = index === fetch.index ? (fetch.command ?? -1) + 1 : 0;
    if (!tree.spend(commands.length)) break;
    for (let at = from; at < commands.length; at += 1) {
      const { runs, unsure, git, restores, prCheckout } = commands[at]!;
      if (sure && inTree && runsThere && runs && !unsure) return { fetch, last: index, upTo: at };
      if (git) tree.spend(git.args.length);
      if (restores) inTree &&= !gitThere;
      else if (git?.verb === "fetch") for (const name of fetchedInto(git.args)) fetched.add(name);
      else inTree ||= prCheckout || (git?.verb === "pull" ? bringsIn(git, event, fetched) : checksOut(git));
    }
  }
  return { fetch, last: steps.length };
}

function chainFor(tree: Tree, run: JobRun, steps: readonly Step[], event: Trigger): Chain | undefined {
  const gates = run.gates.map((gate) => gatePassage(tree, gate, event));
  if (gates.some((gate) => gate === undefined)) return undefined;
  const later = new Map<string, Later[]>();
  const checksOut = checkoutTest(tree, steps, event);
  const scan: Scan = { forkRemote: false, fetchesLeft: MAX_FETCHES, checksOut, later: (folder) => {
    let built = later.get(folder);
    if (!built) later.set(folder, (built = laterByStep(tree, steps, event, folder, checksOut)));
    return built;
  } };
  const found: Fetch[] = [];
  const opaque: [Step, string][] = [];
  steps.forEach((step, index) => {
    if (tree.spent) return;
    const reached = conditionPassage(tree, step.conditions, event);
    if (!reached) return;
    const uses = usesOf(step.value);
    const isCheckout = /^actions\/checkout@/i.test(uses);
    if (uses && !isCheckout) opaque.push([step, uses]);
    if (scan.fetchesLeft <= 0) return;
    const fetches = isCheckout ? checkoutFetch(tree, steps, index, event, uses, scan) : scriptFetches(tree, steps, index, event, scan, run.name);
    if (isCheckout && fetches[0]?.source === "contributor") scan.fetchesLeft -= 1;
    for (const fetch of fetches) found.push({ ...fetch, open: [...reached, ...fetch.open] });
  });
  const fetch = found.filter(({ source }) => source === "contributor").sort((a, b) => a.open.length - b.open.length)[0];
  if (!fetch) {
    for (const { at, what } of found) tree.note("checkout-ref", at, () => ({ location: place(tree, at), job: run.name, reason: `the checkout ${what}` }));
    for (const [step, uses] of opaque) noteAction(tree, step, uses, event, run.name);
    return undefined;
  }
  const at = `${run.file}:${run.line}`;
  const defaultToken: OpenLink[] = run.token.writes ? [] : [{
    decider: "default-token-permission", at,
    reason: DEFAULT_TOKEN_REASON,
  }];
  const checks = accessCheck(tree, steps, accessWindow(tree, steps, event, fetch, checksOut));
  const open = [...event.open, ...gates.flatMap((gate) => gate!), ...checks, ...fetch.open, ...defaultToken];
  return { event, fetch, open: [...new Map(open.map((link) => [link.reason, link])).values()] };
}

const EVERY_SECRET = "every secret of the repository";
const DEFAULT_TOKEN_REASON = "the repository's default token permission (repository or organisation Settings, Actions, General, Workflow permissions), which applies because no `permissions:` block covers the job";

/** Where each `${{ }}` expression of a text starts and ends, however long it is and over however many lines. */
function expressionSpans(text: string): [number, number][] {
  const spans: [number, number][] = [];
  const end = /'[^']*'|\}\}/g;
  for (let from = text.indexOf("${{"); from >= 0; ) {
    end.lastIndex = from + 3;
    let found = end.exec(text);
    while (found && found[0] !== "}}") found = end.exec(text);
    spans.push([from, found?.index ?? text.length]);
    from = found ? text.indexOf("${{", found.index + 2) : -1;
  }
  return spans;
}

/** The secrets one text names, each with the line of the text it is on. */
function secretsInText(tree: Tree, text: string, condition: boolean): [string, number][] {
  return cached(tree.secretTexts[condition ? 1 : 0], text, () => {
    if (!tree.spend(text.length)) return [];
    const named: [string, number][] = [];
    let line = 0;
    // The next line break is kept, so many names on one long line do not each search for it again.
    let newline = text.indexOf("\n");
    for (const [start, end] of condition ? [[0, text.length] as const] : expressionSpans(text)) {
      for (const match of text.slice(start, end).matchAll(/(?<![\w.'-])secrets\b(?:\s*\.\s*([A-Za-z_][\w-]*)|\s*\[\s*'([^']+)'\s*\])?/gi)) {
        for (; newline >= 0 && newline < start + match.index; newline = text.indexOf("\n", newline + 1)) line += 1;
        named.push([match[1] ?? match[2] ?? EVERY_SECRET, line]);
      }
    }
    return named;
  });
}

/** The secrets one value of the file names, each with the first line that names it; read once however many jobs hold it. */
function secretsInValue(tree: Tree, value: WorkflowValue): ReadonlyMap<string, number> {
  return cached(tree.secretNames, value, () => {
    const named = new Map<string, number>();
    const add = (name: string, line: number): void => {
      if (name.toUpperCase() !== "GITHUB_TOKEN" && !named.has(name)) named.set(name, line);
    };
    const pending: [string, WorkflowValue][] = [["", value]];
    while (pending.length > 0) {
      const [key, current] = pending.pop()!;
      if (!tree.spend(1)) break;
      if (key === "secrets" && current.text === "inherit") add(EVERY_SECRET, current.keyLine);
      if (current.text !== undefined) {
        for (const [name, index] of secretsInText(tree, current.text, key === "if")) add(name, current.block ? current.line + 1 + index : current.keyLine);
      }
      const children: [string, WorkflowValue][] = [...(current.map ?? NO_VALUES), ...(current.items ?? []).map((item) => ["", item] as [string, WorkflowValue])];
      for (let index = children.length - 1; index >= 0; index -= 1) pending.push(children[index]!);
    }
    return named;
  });
}

/** The names of the secrets a job is given, each with the first place that names it. */
function secretsOf(tree: Tree, run: JobRun): ReadonlyMap<string, string> {
  const named = new Map<string, string>();
  for (const { value, file } of run.secretScopes) {
    const inside = secretsInValue(tree, value);
    if (!tree.spend(inside.size)) break;
    for (const [name, line] of inside) if (!named.has(name)) named.set(name, `${file}:${line}`);
  }
  return named;
}

const TRIGGER_TEXT: Record<OutsiderTrigger, string> = {
  pull_request_target: "a pull request from a fork starts it",
  workflow_run: "it follows a workflow that a pull request from a fork starts",
  issue_comment: "a comment on a pull request starts it",
};
// The scopes that change what the repository holds, publishes or deploys, or that sign in to a cloud account.
const RELEASE_SCOPES = new Set(["write-all", "contents", "packages", "actions", "deployments", "pages", "id-token", "attestations", "artifact-metadata"]);

function chainFinding(by: Tree, id: string, run: JobRun, chain: Chain, secrets: readonly [string, string][]): Finding {
  const { event, fetch, open } = chain;
  const writes = run.token.writes;
  const secretsOnly = readOnly(run);
  const firm = open.length === 0;
  const scopes: string[] = [];
  // Only the ten that are printed are built: one job can hold `MAX_WRITE_SCOPES`, and every finding would pay for each.
  for (const { scope, at } of (writes ?? []).slice(0, 10)) scopes.push(`${quote(by, scope === "write-all" ? scope : `${scope}: write`)} (${place(by, at)})`);
  const named: string[] = [];
  for (const [name, at] of secrets.slice(0, 10)) named.push(`${name === EVERY_SECRET ? EVERY_SECRET : quote(by, name)} (${place(by, at)})`);
  // The default-permission sentence is this file's own, and the credential patterns would read "token permission" in it.
  const undecided: string[] = [];
  for (const link of open) undecided.push(link.decider === "default-token-permission" ? DEFAULT_TOKEN_REASON : masked(by, link.reason));
  const idToken = writes?.find(({ scope }) => scope === "id-token" || scope === "write-all");
  const token = secretsOnly
    ? "The job's GITHUB_TOKEN has no write permission, so this finding is about the secrets, not about write access to the repository."
    : writes
      ? `(3) Token: the job's GITHUB_TOKEN holds ${listed(scopes, writes.length)}.`
      : `(3) Token: no \`permissions:\` block covers the job (${place(by, `${run.file}:${run.line}`)}), so its GITHUB_TOKEN has the repository's default permission.`;
  const gains = secretsOnly ? "with the secrets the job is given" : writes ? "with the job's write-scoped token" : "with the repository's default token permission";
  return mechanicalFinding({
    id,
    title: `An outside pull request ${firm ? "runs" : "may run"} ${secretsOnly ? "with secrets in reach" : "with write access"} in job ${quote(by, run.name)}`,
    severity: secrets.length > 0 || writes?.some(({ scope }) => RELEASE_SCOPES.has(scope)) ? "High" : "Medium",
    category: OUTSIDER_CHAIN_CLASS.category,
    taxonomy: secretsOnly ? OUTSIDER_CHAIN_CLASS.secretsTaxonomy : OUTSIDER_CHAIN_CLASS.writeTaxonomy,
    location: place(by, fetch.at),
    evidence: [
      `These links meet in one job. (1) Trigger: \`${masked(by, event.trigger)}\` (${place(by, event.at)}): ${TRIGGER_TEXT[event.trigger]}, and it runs with this repository's own token and secrets. (2) Checkout: \`${masked(by, fetch.what)}\` (${place(by, fetch.at)}) fetches the contributor's code. ${token}`,
      secrets.length > 0 ? `Secrets in the job, whatever its token may do: ${listed(named, secrets.length)}.` : "The job names no other secret.",
      idToken ? `It holds \`id-token: write\` (${place(by, idToken.at)}${idToken.scope === "write-all" ? ", through write-all" : ""}), which lets it sign in to any cloud account or package registry that trusts this repository.` : "",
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
      tree.note("workflow-not-read", file, () => ({ location: masked(tree, file), reason: `the workflow file was not read: ${parsed && "problem" in parsed ? parsed.problem : "it is not a YAML mapping"}` }));
      continue;
    }
    const jobCount = root.get("jobs")?.map?.size ?? 0;
    result.workflowsExamined.push(file);
    result.jobsExamined += Math.min(jobCount, MAX_JOBS);
    const triggers = triggersOf(tree, root, file);
    if (triggers.length === 0) continue;
    for (const run of jobRuns(tree, file, root)) {
      if (tree.spent) break;
      const secrets = secretsOf(tree, run);
      if (!tree.spent && readOnly(run) && secrets.size === 0) continue;
      const { unread } = run;
      if (unread) {
        if (triggers.some((event) => run.gates.every((gate) => gatePassage(tree, gate, event)))) {
          tree.note("reusable-workflow", unread.at, () => ({ location: place(tree, unread.at), job: run.name, reason: `the job runs the reusable workflow ${quote(tree, unread.uses)}, which ${unread.inTree ? "was not read from the audited tree" : "is outside the audited tree"}` }));
        }
        continue;
      }
      const steps = stepsOf(tree, { file: run.file, env: run.env, inputs: run.inputs, conditions: [], givenActor: run.givenActor, directory: run.directory }, run.job.get("steps"));
      // An event judged after the bound was reached was read in part, so what it says is dropped and the file is noted.
      const chain = triggers.flatMap((event) => {
        const judged = tree.spent ? undefined : chainFor(tree, run, steps, event);
        return judged && !tree.spent && tree.spend(judged.open.reduce((sum, { reason }) => sum + reason.length, 0)) ? [judged] : [];
      }).sort((a, b) => a.open.length - b.open.length)[0];
      if (!chain) continue;
      const findingId = `CI-GHA-OUTSIDER-${readOnly(run) ? "SECRETS" : "CHAIN"}-${masked(tree, posix.basename(file))}-${masked(tree, run.name.slice(0, MAX_QUOTED_INPUT)).slice(0, MAX_ID_JOB).replace(/[^\w.-]/g, "_")}`;
      result.findings.push(chainFinding(tree, findingId, run, chain, [...secrets]));
      result.chains.push({
        findingId,
        job: run.name,
        trigger: chain.event.trigger,
        checkoutLocation: chain.fetch.at,
        ...(run.token.writes ? { tokenWrites: run.token.writes.map(({ scope }) => scope) } : {}),
        secretsInReach: secrets.size,
        decidedBy: [...chain.open],
      });
    }
    if (tree.spent) {
      tree.note("workflow-not-read", file, () => ({ location: masked(tree, file), reason: "not every job was judged: this check reached its bound on the script text, job lists and jobs it reads in one run" }));
    }
    if (tree.stepBudget < 0) {
      tree.note("workflow-not-read", file, () => ({ location: masked(tree, file), reason: `not every step was read: the bound of ${MAX_EXPANDED_STEPS} steps was reached` }));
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
  for (const { location, job, reason } of unresolved.slice(0, NAMED_PLACES)) places.push(`${place(undefined, location)}${job === undefined ? "" : ` (job ${quote(undefined, job)})`}: ${masked(undefined, reason)}`);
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
  const tokenRows = pipeline.filter(({ taxonomy }) => taxonomy === WRITE_ALL_TAXONOMY || taxonomy === NO_PERMISSIONS_TAXONOMY);
  // Semgrep's rows by the file a chain would print, so each is masked once and not once for every chain.
  const checkoutRows = new Map<string, Finding[]>();
  for (const row of pipeline) {
    if (!CHECKOUT_RULE.test(row.taxonomy)) continue;
    const file = masked(undefined, fileOf(row.location));
    const rows = checkoutRows.get(file);
    if (rows) rows.push(row);
    else checkoutRows.set(file, [row]);
  }
  for (const rows of checkoutRows.values()) rows.sort((a, b) => lineOf(b.location) - lineOf(a.location));
  return findings.map((chain) => {
    if (chain.category !== OUTSIDER_CHAIN_CLASS.category || (chain.taxonomy !== OUTSIDER_CHAIN_CLASS.writeTaxonomy && chain.taxonomy !== OUTSIDER_CHAIN_CLASS.secretsTaxonomy)) return chain;
    const cites = (text: string, file: string): boolean => chain.evidence.includes(`${text}(${file}:`);
    const token = tokenRows.filter(({ taxonomy, location }) =>
      (taxonomy === WRITE_ALL_TAXONOMY && cites("`write-all` ", fileOf(location)))
      || (taxonomy === NO_PERMISSIONS_TAXONOMY && chain.evidence.includes("no `permissions:` block covers the job") && cites("", fileOf(location))));
    // Semgrep's match starts at the step, whose `ref:` line is the chain's location. The chain prints its file masked;
    // Semgrep's row names it as the tree holds it.
    const near = checkoutRows.get(fileOf(chain.location))?.find(({ location }) => lineOf(location) <= lineOf(chain.location));
    const checkout = near ? [near] : [];
    const parts: string[] = [];
    for (const { id, location } of token) parts.push(`${masked(undefined, id)} (the token's permission, ${place(undefined, location)})`);
    for (const { id, location } of checkout) parts.push(`${masked(undefined, id)} (the checkout, ${place(undefined, location)})`);
    if (parts.length === 0) return chain;
    // Appended to the chain's own text: only the cited ids and places are new, and they are printed above.
    const linked = { ...chain };
    linked.evidence += ` Also reported as ${parts.length === 1 ? "a row of its own" : "rows of their own"}: ${parts.join(" and ")}. ${parts.length === 1 ? "It describes" : "Each describes"} one link of this chain, so count them as one exposure.`;
    return linked;
  });
}
