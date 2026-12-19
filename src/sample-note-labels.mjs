// How a coverage row's note is worded, for the report renderer (render.mjs) and the public sample page (site/app/sample-report).
// The notes a capture carries are genuine limits of the method and read "Method note". Every other note in the sample's data is
// a line the sample generator (src/sample-report.ts) added with a label of its own, and is shown as written: a coverage notice
// under the label its class has (src/coverage-presentation.mjs, GitLab #3157), and the sample's own withheld and set-aside lines.
// src/sample-report.test.ts splits the sample's notes by the capture's own notes and requires each added one to pass through
// unchanged, so a generator line whose label is missing here fails that test.
import { COVERAGE_NOTICE_PREFIXES, coveragePresentation } from "./coverage-presentation.mjs";

export const LABELLED_NOTE_PREFIXES = [
  ...COVERAGE_NOTICE_PREFIXES,
  "Withheld from this sample: ",
  "Not offered as this sample's example: ",
];

export const isLabelledNote = (note) => LABELLED_NOTE_PREFIXES.some((prefix) => note.startsWith(prefix));

export const sampleNoteText = (note) => (isLabelledNote(note) ? note : `${coveragePresentation("method-limit").label}: ${note}`);
