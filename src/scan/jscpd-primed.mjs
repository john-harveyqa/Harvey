// GitLab #2474: jscpd with a client `ignorePattern` applied to every file it reads, whatever their order. runJscpd
// (src/scan/duplication.ts) starts it as a script of Harvey's own Node (437-R1-1).
//
// @jscpd/tokenizer 4.2.6 adds the patterns to a language's grammar only AFTER it has tokenized a file of that language
// (createTokenMapBasedOnCode, dist/index.js:11934-11935), so the first file of each language in a run is read without
// them and every later one with them; and the Vue, Astro and Svelte readers tokenize their blocks with whatever grammar
// the block's language has by then (:11304, :11374, :11404, :11541). Which file comes first is jscpd's file order, which
// is not in its report. Run as a program, this file is jscpd's own command line (its bin calls the same `jscpd` function
// with the same arguments) with one addition, only under an `ignorePattern`: before jscpd reads its first file, every
// format jscpd supports is read once as an empty text with the run's options, through jscpd's own
// createTokenMapBasedOnCode (primeIgnorePatterns), so every real file is read with the grammar the patterns give.
// Nothing else differs: jscpd's own options, files, detector and reporters, from the copies jscpd itself loads.

import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

/**
 * Reads every format `tokenizer` (an @jscpd/tokenizer module) supports once, as an empty text, under `ignorePattern`, so
 * that each grammar holds the patterns before a real file is read. An empty text makes no token, so nothing is compared
 * and no mode function is called. jscpd's warning for a format that has no grammar is not written: no real file was read.
 */
export function primeIgnorePatterns(tokenizer, ignorePattern) {
  const options = { mode: () => true, ignorePattern: [...ignorePattern] };
  const warn = console.warn;
  console.warn = () => {};
  try {
    for (const format of tokenizer.getSupportedFormats()) tokenizer.createTokenMapBasedOnCode("", "", format, options);
  } finally {
    console.warn = warn;
  }
}

/**
 * Makes `tokenizer`'s Tokenizer (the one jscpd's detector reads every file through) prime the grammars with the run's
 * `ignorePattern` before it reads its first file. False, changing nothing, when the module lacks a function this uses.
 */
export function primeOnFirstRead(tokenizer) {
  const proto = tokenizer.Tokenizer?.prototype;
  if (typeof proto?.generateMaps !== "function" || typeof tokenizer.createTokenMapBasedOnCode !== "function" || typeof tokenizer.getSupportedFormats !== "function") return false;
  const generateMaps = proto.generateMaps;
  let first = true;
  proto.generateMaps = function (id, data, format, options) {
    if (first) {
      first = false;
      const patterns = options?.ignorePattern;
      if (Array.isArray(patterns) && patterns.length > 0) primeIgnorePatterns(tokenizer, patterns);
    }
    return generateMaps.call(this, id, data, format, options);
  };
  return true;
}

function runJscpdPrimed() {
  const fromHarvey = createRequire(import.meta.url);
  if (!primeOnFirstRead(createRequire(fromHarvey.resolve("jscpd"))("@jscpd/tokenizer"))) {
    process.stderr.write("Harvey could not apply the jscpd ignorePattern setting to every file alike: the installed @jscpd/tokenizer does not have the functions it uses\n");
    process.exit(70);
  }
  // jscpd's own bin (bin/jscpd, dist/bin/jscpd.js), word for word.
  const { jscpd } = fromHarvey("jscpd");
  (async () => {
    try {
      await jscpd(process.argv, process.exit);
    } catch (e) {
      console.log(e);
      process.exit(1);
    }
  })();
}

function startedAsProgram() {
  try {
    return process.argv[1] !== undefined && realpathSync.native(process.argv[1]) === realpathSync.native(fileURLToPath(import.meta.url));
  } catch {
    // The first argument is not a file (`node -e` with an argument): this file was imported, not started.
    return false;
  }
}

if (startedAsProgram()) runJscpdPrimed();
