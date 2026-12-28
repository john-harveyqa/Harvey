// GitLab #3537 — the counter of search work the growth rows of src/pentest/report.test.ts and
// src/pentest/service-credential.test.ts share. While `run` runs, a stand-in charges each RegExp execution the characters it
// spanned (from where it started to the end of its match, to the end of the text when it found none, one for a sticky miss),
// each indexOf the characters up to the end of its match or of the string, and each lastIndexOf those back to its match or to
// the string's start. `ran` is told of every expression executed. The steps inside one execution are not counted.
export const scannedBy = (run: () => void, ran?: (expression: RegExp) => void): number => {
  const exec = RegExp.prototype.exec;
  const indexOf = String.prototype.indexOf;
  const lastIndexOf = String.prototype.lastIndexOf;
  let scanned = 0;
  RegExp.prototype.exec = function (this: RegExp, text: string) {
    const from = this.global || this.sticky ? this.lastIndex : 0;
    const match = exec.call(this, text);
    ran?.(this);
    scanned += 1 + (match ? match.index + match[0].length - from : this.sticky ? 0 : text.length - from);
    return match;
  };
  String.prototype.indexOf = function (this: string, search: string, position?: number) {
    const from = Math.max(0, position ?? 0);
    const at = indexOf.call(this, search, position);
    scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
    return at;
  };
  String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
    const from = Math.max(0, Math.min(position ?? this.length, this.length));
    const at = lastIndexOf.call(this, search, position);
    scanned += 1 + (at >= 0 ? from - at : from);
    return at;
  };
  try {
    run();
  } finally {
    RegExp.prototype.exec = exec;
    String.prototype.indexOf = indexOf;
    String.prototype.lastIndexOf = lastIndexOf;
  }
  return scanned;
};
