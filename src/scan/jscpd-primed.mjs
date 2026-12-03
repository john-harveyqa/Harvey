// GitLab #2474: jscpd with a client `ignorePattern` applied to every file it reads, whatever their order. runJscpd
// (src/scan/duplication.ts) starts it as a script of Harvey's own Node (437-R1-1).
//
// @jscpd/tokenizer 4.2.6 adds the patterns to a language's grammar only AFTER it has tokenized a file of that language
// (createTokenMapBasedOnCode, dist/index.js:11934-11935), so the first file of each language in a run is read without
// them and every later one with them; and the Vue, Astro and Svelte readers tokenize their blocks with whatever grammar
// the block's language has by then (:11304, :11374, :11404, :11541). Which file comes first is jscpd's file order, which
// is not in its report. Run as a program, this file is jscpd's own command line (its bin calls the same `jscpd` function
// with the same arguments) with two additions, both only under an `ignorePattern`:
//   - before jscpd reads its first file, every format jscpd supports is read once as an empty text with the run's
//     options, through jscpd's own createTokenMapBasedOnCode (primeIgnorePatterns), so every real file is read with the
//     grammar the patterns give;
//   - when jscpd is done, the tokens it compared in each file its report names are written beside the report
//     (writeComparedTokens), read with that same grammar, for the clone quote's walk of two copies (comparedTokens in
//     src/scan/duplication.ts). This process is the only one whose grammars hold the patterns: they stay in the grammars
//     of the module that read them, so Harvey's own process does not read them.
// Nothing else differs: jscpd's own options, files, detector and reporters, from the copies jscpd itself loads.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** The file writeComparedTokens writes in jscpd's output folder. */
export const COMPARED_TOKENS_FILE = "harvey-compared-tokens.json";
/**
 * The most tokens writeComparedTokens writes in one run; a file whose tokens would pass it, and every file after it, is
 * left out, and the quote hides what it has no partner for in them. MEASURED 2026-12-03 under a pattern matching every
 * quoted string: the files named by documenso's 2,023 clones held 876,492 tokens, ghostfolio's 733 clones 249,451.
 */
export const COMPARED_TOKEN_LIMIT = 2_000_000;

// Formats @jscpd/tokenizer reads with a tokenizer of its own (comparedTokens gives no reading for them either).
const OWN_TOKENIZER = new Set(["vue", "astro", "svelte", "markdown"]);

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
 * `ignorePattern` before it reads its first file, and calls `primed` with the run's options when it has. False, changing
 * nothing, when the module lacks a function this uses.
 */
export function primeOnFirstRead(tokenizer, primed = () => {}) {
  const proto = tokenizer.Tokenizer?.prototype;
  if (typeof proto?.generateMaps !== "function" || typeof tokenizer.createTokenMapBasedOnCode !== "function" || typeof tokenizer.getSupportedFormats !== "function") return false;
  const generateMaps = proto.generateMaps;
  let first = true;
  proto.generateMaps = function (id, data, format, options) {
    if (first) {
      first = false;
      const patterns = options?.ignorePattern;
      if (Array.isArray(patterns) && patterns.length > 0) {
        primeIgnorePatterns(tokenizer, patterns);
        primed(options);
      }
    }
    return generateMaps.call(this, id, data, format, options);
  };
  return true;
}

/**
 * Writes, in `outDir`, the tokens jscpd compared in each file its report there names (read as the run read them: the
 * format from the run's tables, `tokenize`, the run's mode function), with the SHA-256 of the text read, under the
 * report's own names. Each file is `{ sha256, types, formats, tokens }`, `tokens` four numbers a token: its type and
 * format as indexes into `types` and `formats`, its start and its end. A file whose read or tokenizing throws is left
 * out. Nothing is written when there is no report.
 */
export function writeComparedTokens(tokenizer, options, outDir) {
  const reportPath = join(outDir, "jscpd-report.json");
  if (!existsSync(reportPath)) return;
  const report = JSON.parse(readFileSync(reportPath, "utf8"));
  const names = [...new Set(report.duplicates.flatMap((dup) => [dup.firstFile.name, dup.secondFile.name]))].sort();
  const files = {};
  let left = COMPARED_TOKEN_LIMIT;
  for (const name of names) {
    let entry;
    try {
      const text = readFileSync(name, "utf8");
      const format = tokenizer.getFormatByFile(name, options.formatsExts, options.formatsNames);
      if (format === undefined || OWN_TOKENIZER.has(format)) continue;
      const tokens = tokenizer.tokenize(text, format).filter((token) => options.mode(token, options));
      if (tokens.length > left) break;
      left -= tokens.length;
      const types = [], formats = [], quads = [];
      for (const token of tokens) {
        let type = types.indexOf(token.type), filed = formats.indexOf(token.format);
        if (type < 0) type = types.push(token.type) - 1;
        if (filed < 0) filed = formats.push(token.format) - 1;
        quads.push(type, filed, token.range[0], token.range[1]);
      }
      entry = { sha256: createHash("sha256").update(text).digest("hex"), types, formats, tokens: quads };
    } catch {
      continue;
    }
    files[name] = entry;
  }
  writeFileSync(join(outDir, COMPARED_TOKENS_FILE), JSON.stringify({ files }));
}

function runJscpdPrimed() {
  const fromHarvey = createRequire(import.meta.url);
  const tokenizer = createRequire(fromHarvey.resolve("jscpd"))("@jscpd/tokenizer");
  const installed = primeOnFirstRead(tokenizer, (options) => {
    process.on("exit", () => {
      try {
        if (typeof options.output === "string" && typeof options.mode === "function") writeComparedTokens(tokenizer, options, options.output);
      } catch {
        // No tokens are written, and the quote hides what it has no partner for.
      }
    });
  });
  if (!installed) {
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
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    // The first argument is not a file (`node -e` with an argument): this file was imported, not started.
    return false;
  }
}

if (startedAsProgram()) runJscpdPrimed();
