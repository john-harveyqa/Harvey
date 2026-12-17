// How the public sample page words a module's note. The generator (src/sample-report.ts) writes a coverage notice, scope the
// run left out, a layer the app does not hold, a kind the sample withholds and an instance it sets aside with the label already
// in the text; only a genuine limit of the method is a "Method note". src/sample-report.test.ts ties this list to the
// generator's own lines, so a label the generator adds cannot be shown here as a method note.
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
