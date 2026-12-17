// How the public sample page words a module's note. The notes the capture carries are genuine limits of the method and read
// "Method note"; every other note in the page's data is a line the generator (src/sample-report.ts) added with a label of its
// own, and is shown as written. src/sample-report.test.ts splits the page's notes by the capture's own notes and requires each
// added one to pass through unchanged, so a generator line whose label is missing here fails that test.
export const LABELLED_NOTE_PREFIXES = [
  "Coverage notice ",
  "Not assessed in this run: ",
  "Not applicable to this app: ",
  "Withheld from this sample: ",
  "Not offered as this sample's example: ",
] as const;

export function sampleNoteText(note: string): string {
  return LABELLED_NOTE_PREFIXES.some((prefix) => note.startsWith(prefix)) ? note : `Method note: ${note}`;
}
