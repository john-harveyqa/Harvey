// How a coverage row's note is worded, for the report renderer (render.mjs) and the public sample page (site/app/sample-report).
// The notes a capture carries are genuine limits of the method and read "Method note". Every other note in the sample's data is
// a line the sample generator (src/sample-report.ts) added with a label of its own, and is shown as written.
// src/sample-report.test.ts splits the sample's notes by the capture's own notes and requires each added one to pass through
// unchanged, so a generator line whose label is missing here fails that test.
export const LABELLED_NOTE_PREFIXES = [
  "Coverage notice ",
  "Not assessed in this run: ",
  "Not applicable to this app: ",
  "Withheld from this sample: ",
  "Not offered as this sample's example: ",
];

export const isLabelledNote = (note) => LABELLED_NOTE_PREFIXES.some((prefix) => note.startsWith(prefix));

export const sampleNoteText = (note) => (isLabelledNote(note) ? note : `Method note: ${note}`);
