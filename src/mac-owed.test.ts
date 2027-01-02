import { describe, expect, it } from "vitest";
import { answerStep, formatQueue, noteField, owedNote, oweStep, readIssueNotes, readQueue, summariseQueue, type IssueNote, type MacOwedStore } from "./mac-owed.js";

// A step read as answered when it was not, or not read at all, is a Mac step nobody runs.

const NOW = new Date("2027-01-10T12:00:00.000Z");
const note = (id: number, body: string, createdAt = "2027-01-09T00:00:00Z"): IssueNote => ({ id, body, createdAt });
const owe = (id: number, at: string, step = `step ${id}`, tail = "for: issue"): IssueNote => note(id, `MAC-OWED ${at} by Priya: ${step}; why: cloud session; ${tail}`, at);
const done = (id: number, tail = ""): IssueNote => note(id, `MAC-DONE 2027-01-09T01:00:00Z by Jenny: exit 0${tail}`);
const ids = (notes: IssueNote[]) => readIssueNotes(7, notes).owed.map((s) => s.id);

describe("reading MAC-OWED and MAC-DONE notes", () => {
  it("reads every field of a step, the pull request included, and keeps colons and semicolons in its text", () => {
    const [step] = readIssueNotes(7, [owe(1, "2027-01-08T00:00:00Z", "pnpm x: y; z", "for: 612")]).owed;
    expect(step).toEqual({ issue: 7, id: 1, since: "2027-01-08T00:00:00Z", parsed: { person: "Priya", step: "pnpm x: y; z", why: "cloud session", pr: 612 } });
  });

  it("lists unanswered steps oldest first, whatever order the notes arrive in", () => {
    const notes = [owe(3, "2027-01-07T00:00:00Z"), owe(1, "2027-01-09T00:00:00Z"), owe(2, "2027-01-08T00:00:00Z")];
    expect(ids(notes)).toEqual([3, 2, 1]);
  });

  it("answers the step a MAC-DONE names, and the oldest one when it names none", () => {
    const two = [owe(1, "2027-01-07T00:00:00Z"), owe(2, "2027-01-08T00:00:00Z")];
    expect(ids([...two, done(3, "; step: 2")])).toEqual([1]);
    expect(ids([...two, done(3)])).toEqual([2]);
    expect(ids([...two, done(3), done(4)])).toEqual([]);
  });

  it.each(["; step: #2", "; step: 2.", "; step: #note_2", "; step:2", "; Step: 2", "; step: 2 (run 77)", "; step: 2; ran elsewhere: hosted", "; step 2", ", step: 2", " (step 2)", "; step-id=2", "; step: 2; step: 1"])(
    "answers nothing, rather than the oldest step, for a MAC-DONE ending %j",
    (tail) => {
      const read = readIssueNotes(7, [owe(1, "2027-01-07T00:00:00Z"), owe(2, "2027-01-08T00:00:00Z"), done(3, tail)]);
      expect(read.owed.map((s) => s.id)).toEqual([1, 2]);
      expect(read.unusedDone).toEqual([3]);
    },
  );

  it("still answers the oldest step for an unnamed MAC-DONE whose result says step, and the named one for a suffix after it", () => {
    const two = [owe(1, "2027-01-07T00:00:00Z"), owe(2, "2027-01-08T00:00:00Z")];
    expect(ids([...two, done(3, ", the step passed with exit 0")])).toEqual([2]);
    expect(ids([...two, done(3, ", workflow step 4 passed; step: 2")])).toEqual([1]);
  });

  it("does not let a MAC-DONE answer a step posted after it", () => {
    const read = readIssueNotes(7, [done(1), owe(2, "2027-01-08T00:00:00Z")]);
    expect(read.owed.map((s) => s.id)).toEqual([2]);
    expect(read.unusedDone).toEqual([1]);
  });

  it("does not let a MAC-DONE for an unknown step, or one outside the grammar, answer anything", () => {
    const one = owe(1, "2027-01-08T00:00:00Z");
    for (const answer of [done(2, "; step: 99"), note(2, "MAC-DONE yes I ran it"), note(2, "MAC-DONE 2027-01-09T01:00:00Z by Jenny: exit 0\nand more")]) {
      const read = readIssueNotes(7, [one, answer]);
      expect(read.owed.map((s) => s.id)).toEqual([1]);
      expect(read.unusedDone).toEqual([2]);
    }
  });

  it.each([
    ["no time of day", "MAC-OWED 2027-01-08 by Priya: run it; why: cloud; for: issue"],
    ["a date that does not exist", "MAC-OWED 2027-13-45T00:00:00Z by Priya: run it; why: cloud; for: issue"],
    ["no why", "MAC-OWED 2027-01-08T00:00:00Z by Priya: run it; for: issue"],
    ["a second line", "MAC-OWED 2027-01-08T00:00:00Z by Priya: run it; why: cloud; for: issue\nrm -rf /"],
    ["a terminal escape", "MAC-OWED 2027-01-08T00:00:00Z by Priya: run \u001b[2Jit; why: cloud; for: issue"],
  ])("still owes a MAC-OWED note with %s, without reading its text", (_name, body) => {
    const [step] = readIssueNotes(7, [note(4, body)]).owed;
    expect(step).toEqual({ issue: 7, id: 4, since: "2027-01-09T00:00:00Z" });
    const text = formatQueue(readQueue([{ iid: 7, state: "opened", notes: [note(4, body)] }]), NOW).lines.join("\n");
    expect(text).toContain("#7 step 4");
    expect(text).toContain("not in the MAC-OWED grammar");
    expect(text).not.toContain("run");
  });

  it("reads only notes that start with the two words", () => {
    expect(ids([note(1, "The MAC-OWED 2027-01-08T00:00:00Z by Priya: x; why: y; for: issue note"), note(2, "MAC-OWEDNESS"), note(3, "CLAIMED by Priya")])).toEqual([]);
  });

  it("ages a step from when GitLab made the note if its stamp is later than that", () => {
    const [step] = readIssueNotes(7, [note(1, "MAC-OWED 2099-01-01T00:00:00Z by Priya: run it; why: cloud; for: issue", "2027-01-01T00:00:00Z")]).owed;
    expect(step!.since).toBe("2027-01-01T00:00:00Z");
  });
});

describe("the queue across issues", () => {
  const issues = [
    { iid: 10, state: "opened", notes: [owe(5, "2027-01-09T00:00:00Z"), owe(6, "2027-01-02T00:00:00Z")] },
    { iid: 11, state: "closed", notes: [owe(7, "2027-01-08T12:00:00Z")] },
    { iid: 12, state: "closed", notes: [owe(8, "2027-01-01T00:00:00Z"), done(9, "; step: 8")] },
  ];

  it("orders steps of several issues by age, keeps a closed issue's step, and names a label with nothing owed", () => {
    const queue = readQueue(issues);
    expect(queue.owed.map((s) => [s.issue, s.id])).toEqual([[10, 6], [11, 7], [10, 5]]);
    expect(queue.emptyIssues).toEqual([12]);
    expect(readQueue([...issues].reverse()).owed).toEqual(queue.owed);
  });

  it("keeps a MAC-DONE on one issue from answering a step of another", () => {
    const queue = readQueue([{ iid: 1, state: "opened", notes: [owe(1, "2027-01-08T00:00:00Z")] }, { iid: 2, state: "opened", notes: [done(2)] }]);
    expect(queue.owed.map((s) => s.id)).toEqual([1]);
    expect(queue.unusedDone).toEqual([{ issue: 2, note: 2 }]);
  });

  it("marks only steps strictly older than two days, and counts them", () => {
    const at = (iso: string) => formatQueue(readQueue([{ iid: 1, state: "opened", notes: [owe(1, iso)] }]), NOW);
    expect(at("2027-01-08T12:00:00.000Z").overdue).toBe(0);
    expect(at("2027-01-08T11:59:59.000Z").overdue).toBe(1);
    const both = formatQueue(readQueue(issues), NOW);
    expect(both.overdue).toBe(1);
    expect(both.lines[0]).toBe("MAC OWED: 3 steps owed from the shared Mac, 1 older than 2 days");
    expect(both.lines[1]).toBe("  OVERDUE #10 step 6, 8 d 12 h old, by Priya, for the issue: step 6");
  });

  it("prints a count line for an empty queue", () => {
    expect(formatQueue(readQueue([]), NOW)).toEqual({ lines: ["MAC OWED: 0 steps owed from the shared Mac"], overdue: 0 });
    expect(summariseQueue(readQueue([]), NOW)).toBe("MAC OWED: 0 steps owed from the shared Mac");
    expect(summariseQueue(readQueue(issues), NOW)).toContain("3 steps owed from the shared Mac, the oldest 8 d 12 h old");
  });
});

/** One GitLab holding notes and labels; `during` runs inside a write, as a second session would. */
function fakeGitLab(notes: Record<number, IssueNote[]> = {}) {
  const labelled = new Set<number>(Object.keys(notes).map(Number));
  const log: string[] = [];
  let next = 100;
  const during: { removeLabel?: () => void } = {};
  const store: MacOwedStore = {
    queue: () => [...labelled].map((iid) => ({ iid, state: "opened", notes: notes[iid] ?? [] })),
    issue: (iid) => ({ iid, state: "opened", notes: [...(notes[iid] ?? [])] }),
    postNote: (iid, body) => { log.push(`note ${iid}`); (notes[iid] ??= []).push(note(next++, body)); },
    addLabel: (iid) => { log.push(`label ${iid}`); labelled.add(iid); },
    removeLabel: (iid) => { log.push(`unlabel ${iid}`); during.removeLabel?.(); labelled.delete(iid); },
  };
  return { store, notes, labelled, log, during };
}

const request = { issue: 7, person: "Priya", step: "pnpm dry-run", why: "cloud session" };

describe("owe", () => {
  it("writes the note in the grammar, then adds the label", () => {
    const gl = fakeGitLab();
    expect(oweStep(gl.store, { ...request, pr: 612 }, NOW)).toEqual({ posted: true, id: 100 });
    expect(gl.notes[7]![0]!.body).toBe("MAC-OWED 2027-01-10T12:00:00.000Z by Priya: pnpm dry-run; why: cloud session; for: 612");
    expect(gl.log).toEqual(["note 7", "label 7"]);
  });

  it("run again adds the label and no second note", () => {
    const gl = fakeGitLab();
    oweStep(gl.store, request, NOW);
    expect(oweStep(gl.store, request, NOW)).toEqual({ posted: false, id: 100 });
    expect(gl.notes[7]).toHaveLength(1);
    expect(oweStep(gl.store, { ...request, step: "another" }, NOW).posted).toBe(true);
  });

  it("refuses a field that would not read back", () => {
    for (const [flag, value] of [["--step", "a\nb"], ["--step", "a; why: b"], ["--why", "x; for:"], ["--result", "x; step: 3"], ["--result", "x;Step 3"], ["--person", "Priya: x"], ["--step", "  "], ["--why", undefined]] as const) {
      expect(() => noteField(flag, value), `${flag} ${value}`).toThrow(flag);
    }
    const step = noteField("--step", " run `a: b`; then c ");
    expect(readIssueNotes(1, [note(1, owedNote(NOW, "Priya", step, "why", undefined))]).owed[0]!.parsed!.step).toBe("run `a: b`; then c");
  });
});

describe("done", () => {
  const two = () => ({ 7: [owe(1, "2027-01-07T00:00:00Z"), owe(2, "2027-01-08T00:00:00Z")] });

  it("answers the oldest step and keeps the label while another is owed, then removes it", () => {
    const gl = fakeGitLab(two());
    const first = answerStep(gl.store, { issue: 7, person: "Jenny", result: "run 5" }, NOW);
    expect([first.answered.id, first.left, gl.labelled.has(7)]).toEqual([1, 1, true]);
    expect(gl.log).toEqual(["note 7"]);
    expect(gl.notes[7]!.at(-1)!.body).toBe("MAC-DONE 2027-01-10T12:00:00.000Z by Jenny: run 5; step: 1");
    const second = answerStep(gl.store, { issue: 7, person: "Jenny", result: "run 6" }, NOW);
    expect([second.answered.id, second.left, gl.labelled.has(7)]).toEqual([2, 0, false]);
  });

  it("answers the step named, records why it ran elsewhere, and refuses one that is not owed", () => {
    const gl = fakeGitLab(two());
    answerStep(gl.store, { issue: 7, person: "Jenny", result: "exit 0", stepId: 2, ranElsewhere: "a hosted macOS runner" }, NOW);
    expect(gl.notes[7]!.at(-1)!.body).toContain(": exit 0; ran elsewhere: a hosted macOS runner; step: 2");
    expect(readIssueNotes(7, gl.notes[7]!).owed.map((s) => s.id)).toEqual([1]);
    expect(() => answerStep(gl.store, { issue: 7, person: "Jenny", result: "again", stepId: 2 }, NOW)).toThrow("unanswered: 1");
    expect(gl.notes[7]).toHaveLength(3);
  });

  it("run again with the same result answers no second step unless it is named", () => {
    const gl = fakeGitLab(two());
    const same = { issue: 7, person: "Jenny", result: "run 5" };
    answerStep(gl.store, same, NOW);
    expect(() => answerStep(gl.store, same, NOW)).toThrow("--step-id 2");
    expect(readIssueNotes(7, gl.notes[7]!).owed.map((s) => s.id)).toEqual([2]);
    expect(answerStep(gl.store, { ...same, stepId: 2 }, NOW).left).toBe(0);
  });

  it("drops a label that outlived its steps, writing no note", () => {
    const gl = fakeGitLab({ 7: [owe(1, "2027-01-07T00:00:00Z"), done(2, "; step: 1")] });
    expect(() => answerStep(gl.store, { issue: 7, person: "Jenny", result: "x" }, NOW)).toThrow("no unanswered step");
    expect(gl.labelled.has(7)).toBe(false);
    expect(gl.notes[7]).toHaveLength(2);
  });

  it("puts the label back when a step arrives while it is being removed", () => {
    const gl = fakeGitLab({ 7: [owe(1, "2027-01-07T00:00:00Z")] });
    gl.during.removeLabel = () => gl.notes[7]!.push(owe(200, "2027-01-10T00:00:00Z"));
    expect(answerStep(gl.store, { issue: 7, person: "Jenny", result: "ok" }, NOW).left).toBe(1);
    expect(gl.labelled.has(7)).toBe(true);
  });
});
