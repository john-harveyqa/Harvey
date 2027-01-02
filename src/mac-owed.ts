// The queue of steps owed from the shared Mac (GitLab #4355). A step is one GitLab note on an issue labelled
// `mac-owed`, and is finished by a second note. The issues hold the queue, so a step outlives the handoff that
// mentioned it and the closing of its issue.
//
//   MAC-OWED <UTC timestamp> by <person>: <step>; why: <why>; for: <PR number or "issue">
//   MAC-DONE <UTC timestamp> by <person>: <result>[; ran elsewhere: <reason>][; step: <id of the MAC-OWED note>]
//
// A MAC-DONE with no step suffix answers the oldest step, unless its text names a step some other way.
//
// Note text is data. It is matched against those two lines, printed, and never run.

/** A step older than this is marked, and `owed --fail-on-overdue` exits 1 for it. */
const MAC_OWED_OVERDUE_DAYS = 2;
export const MAC_OWED_LABEL = "mac-owed";

export interface IssueNote {
  id: number;
  body: string;
  createdAt: string;
}

export interface QueueIssue {
  iid: number;
  state: string;
  notes: IssueNote[];
}

interface OwedStep {
  issue: number;
  /** The GitLab id of the MAC-OWED note: what `done --step-id` names. */
  id: number;
  since: string;
  /** Absent when the note starts `MAC-OWED` but is not in the grammar: still owed, its text not read. */
  parsed?: { person: string; step: string; why: string; pr?: number };
}

interface Answer { step: number; person: string; result: string }

interface IssueReading {
  /** Unanswered steps, oldest first. */
  owed: OwedStep[];
  answered: Answer[];
  /** Notes that start `MAC-DONE` and answer nothing, by id. */
  unusedDone: number[];
}

const STAMP = String.raw`(\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?Z)`;
// The person holds no colon, so the first `: ` ends the name; the text may hold any number of them.
const OWED_LINE = new RegExp(String.raw`^MAC-OWED ${STAMP} by ([^:\p{Cc}]+): ([^\p{Cc}]+?); why: ([^\p{Cc}]+?); for: (issue|#?\d+)$`, "u");
const DONE_LINE = new RegExp(String.raw`^MAC-DONE ${STAMP} by ([^:\p{Cc}]+): ([^\p{Cc}]+?)(?:; step: (\d+))?$`, "u");
const OWED_START = /^MAC-OWED(?![\w-])/;
const DONE_START = /^MAC-DONE(?![\w-])/;
// Any `; step` in the text of a MAC-DONE, suffix or no suffix, means the note is not in the grammar.
const STEP_FIELD = /;\s*step\b/i;
// With no suffix, also a step named in passing (`step 2`, `step: #2`, `step-id=2`): answering the oldest could answer another.
const STEP_MENTION = /\bstep(?:[\s_-]*id)?\s*(?::|[#=]?\s*(?:note_)?\d)/i;

const oldestFirst = (a: OwedStep, b: OwedStep): number => Date.parse(a.since) - Date.parse(b.since) || a.id - b.id;

/** The earlier of the stated time and when GitLab created the note, so a mistyped future stamp still ages. */
function since(stated: string | undefined, createdAt: string): string {
  const time = stated === undefined ? Number.NaN : Date.parse(stated);
  return time < Date.parse(createdAt) ? stated! : createdAt;
}

/** One issue's notes read into owed and answered steps. */
export function readIssueNotes(issue: number, notes: readonly IssueNote[]): IssueReading {
  const owed = new Map<number, OwedStep>();
  const answered: Answer[] = [];
  const unusedDone: number[] = [];
  // Note ids rise with posting order, so a MAC-DONE can only answer a step posted before it.
  for (const note of [...notes].sort((a, b) => a.id - b.id)) {
    const body = note.body.trim();
    if (OWED_START.test(body)) {
      const m = OWED_LINE.exec(body);
      const stated = m && !Number.isNaN(Date.parse(m[1]!)) ? m : null;
      owed.set(note.id, {
        issue,
        id: note.id,
        since: since(stated?.[1], note.createdAt),
        ...(stated ? { parsed: { person: stated[2]!, step: stated[3]!, why: stated[4]!, ...(stated[5] === "issue" ? {} : { pr: Number(stated[5]!.replace("#", "")) }) } } : {}),
      });
    } else if (DONE_START.test(body)) {
      const m = DONE_LINE.exec(body);
      // A MAC-DONE written by hand names no step: it answers the oldest one still owed.
      const misnamed = m !== null && (STEP_FIELD.test(m[3]!) || (m[4] === undefined && STEP_MENTION.test(m[3]!)));
      const target = !m || misnamed ? undefined : m[4] === undefined ? [...owed.values()].sort(oldestFirst)[0] : owed.get(Number(m[4]));
      if (!m || !target) {
        unusedDone.push(note.id);
        continue;
      }
      owed.delete(target.id);
      answered.push({ step: target.id, person: m[2]!, result: m[3]! });
    }
  }
  return { owed: [...owed.values()].sort(oldestFirst), answered, unusedDone };
}

interface Queue {
  /** Every unanswered step on every labelled issue, oldest first. */
  owed: OwedStep[];
  /** Labelled issues with nothing owed on them: the label outlived its steps. */
  emptyIssues: number[];
  unusedDone: { issue: number; note: number }[];
}

export function readQueue(issues: readonly QueueIssue[]): Queue {
  const queue: Queue = { owed: [], emptyIssues: [], unusedDone: [] };
  for (const issue of issues) {
    const read = readIssueNotes(issue.iid, issue.notes);
    queue.owed.push(...read.owed);
    if (read.owed.length === 0) queue.emptyIssues.push(issue.iid);
    queue.unusedDone.push(...read.unusedDone.map((note) => ({ issue: issue.iid, note })));
  }
  queue.owed.sort(oldestFirst);
  return queue;
}

const ageMs = (step: OwedStep, now: Date): number => Math.max(0, now.getTime() - Date.parse(step.since));
const isOverdue = (step: OwedStep, now: Date): boolean => ageMs(step, now) > MAC_OWED_OVERDUE_DAYS * 86_400_000;

function formatAge(step: OwedStep, now: Date): string {
  const hours = Math.floor(ageMs(step, now) / 3_600_000);
  return hours < 24 ? `${hours} h` : `${Math.floor(hours / 24)} d ${hours % 24} h`;
}

const steps = (n: number): string => `${n} step${n === 1 ? "" : "s"} owed from the shared Mac`;

export function formatQueue(queue: Queue, now: Date): { lines: string[]; overdue: number } {
  const overdue = queue.owed.filter((s) => isOverdue(s, now)).length;
  const lines = [`MAC OWED: ${steps(queue.owed.length)}${queue.owed.length > 0 ? `, ${overdue} older than ${MAC_OWED_OVERDUE_DAYS} days` : ""}`];
  for (const s of queue.owed) {
    const head = `  ${isOverdue(s, now) ? "OVERDUE " : ""}#${s.issue} step ${s.id}, ${formatAge(s, now)} old`;
    if (!s.parsed) {
      lines.push(`${head}: the note is not in the MAC-OWED grammar, so its text was not read; open it on the issue`);
      continue;
    }
    lines.push(`${head}, by ${s.parsed.person}, for ${s.parsed.pr === undefined ? "the issue" : `PR ${s.parsed.pr}`}: ${s.parsed.step}`, `      why: ${s.parsed.why}`);
  }
  for (const iid of queue.emptyIssues) lines.push(`  note: #${iid} carries ${MAC_OWED_LABEL} with no unanswered step; \`mac-lane.ts done --issue ${iid}\` drops the label`);
  for (const d of queue.unusedDone) lines.push(`  note: #${d.issue} note ${d.note} starts MAC-DONE and answers no step`);
  return { lines, overdue };
}

/** The one line `mac-lane.ts check` adds on the shared Mac. */
export function summariseQueue(queue: Queue, now: Date): string {
  const [oldest] = queue.owed;
  if (!oldest) return `MAC OWED: ${steps(0)}`;
  return `MAC OWED: ${steps(queue.owed.length)}, the oldest ${formatAge(oldest, now)} old (\`tools/harvey-tsx src/cli/mac-lane.ts owed\` lists them)`;
}

/** What the commands need from GitLab (src/mac-owed-gitlab.ts). Every read throws rather than answer in part. */
export interface MacOwedStore {
  queue(): QueueIssue[];
  issue(iid: number): QueueIssue;
  postNote(iid: number, body: string): void;
  addLabel(iid: number): void;
  removeLabel(iid: number): void;
}

const RESERVED = ["; why: ", "; for: ", "; ran elsewhere: "];

/** A field as it goes into a one-line note; throws naming the rule it breaks. */
export function noteField(flag: string, value: string | undefined): string {
  const text = value?.trim() ?? "";
  if (text === "") throw new Error(`${flag} is required`);
  if (/\p{Cc}/u.test(text)) throw new Error(`${flag} must be one line with no control characters`);
  const marker = RESERVED.find((m) => `${text} `.includes(m));
  if (marker) throw new Error(`${flag} must not contain "${marker.trim()}", which the note grammar uses to separate its fields`);
  if (STEP_FIELD.test(text)) throw new Error(`${flag} must not contain "; step", which a MAC-DONE uses to name the step it answers`);
  if (flag === "--person" && text.includes(":")) throw new Error("--person must not contain a colon");
  return text;
}

export function owedNote(now: Date, person: string, step: string, why: string, pr: number | undefined): string {
  return `MAC-OWED ${now.toISOString()} by ${person}: ${step}; why: ${why}; for: ${pr ?? "issue"}`;
}

/**
 * The note, then the label: a `done` running beside this reads the notes again after it removes the label, so either
 * it sees this note or this call's label lands after its removal. A run that stopped between the two is repaired by
 * running it again, which finds the step and adds only the label.
 */
export function oweStep(store: MacOwedStore, request: { issue: number; person: string; step: string; why: string; pr?: number }, now: Date): { posted: boolean; id: number } {
  const { issue, person, step, why, pr } = request;
  const same = (s: OwedStep): boolean => s.parsed?.person === person && s.parsed.step === step && s.parsed.why === why && s.parsed.pr === pr;
  const existing = readIssueNotes(issue, store.issue(issue).notes).owed.find(same);
  if (!existing) store.postNote(issue, owedNote(now, person, step, why, pr));
  store.addLabel(issue);
  const recorded = existing ?? readIssueNotes(issue, store.issue(issue).notes).owed.find(same);
  if (!recorded) throw new Error(`the MAC-OWED note was posted to #${issue} but does not read back as an owed step`);
  return { posted: !existing, id: recorded.id };
}

/** Removes the label when nothing is owed, and puts it back if a step arrived while it was being removed. */
function dropLabelIfClear(store: MacOwedStore, iid: number): number {
  const left = readIssueNotes(iid, store.issue(iid).notes).owed.length;
  if (left > 0) return left;
  store.removeLabel(iid);
  const arrived = readIssueNotes(iid, store.issue(iid).notes).owed.length;
  if (arrived > 0) store.addLabel(iid);
  return arrived;
}

export function answerStep(store: MacOwedStore, request: { issue: number; person: string; result: string; stepId?: number; ranElsewhere?: string }, now: Date): { answered: OwedStep; left: number } {
  const { issue, person, result, stepId, ranElsewhere } = request;
  const read = readIssueNotes(issue, store.issue(issue).notes);
  const text = ranElsewhere === undefined ? result : `${result}; ran elsewhere: ${ranElsewhere}`;
  const target = stepId === undefined ? read.owed[0] : read.owed.find((s) => s.id === stepId);
  if (!target) {
    if (read.owed.length > 0) throw new Error(`#${issue} has no unanswered step ${stepId}; unanswered: ${read.owed.map((s) => s.id).join(", ")}`);
    dropLabelIfClear(store, issue);
    throw new Error(`#${issue} has no unanswered step, so no MAC-DONE was written; the ${MAC_OWED_LABEL} label is off`);
  }
  // A post whose answer was lost may have landed: the same command again must not answer the next step.
  if (stepId === undefined && read.answered.some((a) => a.person === person && a.result === text)) {
    throw new Error(`#${issue} already has a MAC-DONE by ${person} with this result; to answer another step with it, name --step-id ${target.id}`);
  }
  store.postNote(issue, `MAC-DONE ${now.toISOString()} by ${person}: ${text}; step: ${target.id}`);
  return { answered: target, left: dropLabelIfClear(store, issue) };
}
