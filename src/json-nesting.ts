// GitLab #2205: a configuration file nested past what a recursive parser survives used to end the scan before any
// depth screen ran. This module imports nothing, so the source inventory can screen a tsconfig.json without loading
// the TypeScript compiler, which it defers until a configuration is actually present.

export function isStackOverflow(error: unknown): boolean {
  return error instanceof RangeError && /call stack/i.test(error.message);
}

// TypeScript's configuration parser recurses once per JSON level with a deeper stack per level than the source
// parser. MEASURED 2026-11-24 (Node 24.19, typescript 5.9.3, default stack, productSourceInventoryForTarget called
// from a script): a tsconfig.json whose value nests 450 objects deep was read, 500 threw RangeError. The limit is
// under half of that, as the source screen's MAX_WALK_DEPTH is, because the caller's stack depth varies.
export const MAX_JSON_CONFIG_DEPTH = 200;

/**
 * Why a JSON or JSONC configuration file (a tsconfig.json, a package.json) is too deeply nested to parse and walk,
 * or undefined. One pass counting `{`/`[` nesting outside strings and comments, so it is safe at any depth.
 */
export function jsonNestingReason(text: string): string | undefined {
  let depth = 0;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (char === "\"") {
      for (index++; index < text.length && text[index] !== "\""; index++) if (text[index] === "\\") index++;
    } else if (char === "/" && text[index + 1] === "/") {
      while (index < text.length && text[index] !== "\n") index++;
    } else if (char === "/" && text[index + 1] === "*") {
      const end = text.indexOf("*/", index + 2);
      index = end === -1 ? text.length : end + 1;
    } else if (char === "{" || char === "[") {
      if (++depth > MAX_JSON_CONFIG_DEPTH) {
        return `it nests more than ${MAX_JSON_CONFIG_DEPTH} levels deep, past what the TypeScript configuration parser (which recurses once per level) is measured to survive`;
      }
    } else if (char === "}" || char === "]") {
      depth--;
    }
  }
  return undefined;
}
