import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

// The route as the stand-up serves it is the bundler's output, which treats a require of a runtime value differently from
// Node: the proof builds the app before it runs the tests, so this reads the built module when it is there.
const built = join(__dirname, "..", ".next", "server", "pages", "api", "plugin.js");
const loaded = existsSync(built) ? (createRequire(__filename)(built) as { default: typeof import("../pages/api/plugin").default }) : await import("../pages/api/plugin");
const pluginRoute = loaded.default;

afterEach(() => {
  delete (globalThis as Record<string, unknown>).pluginRan;
});

function call(module: string) {
  let answer: unknown;
  pluginRoute({ query: { module } }, { json: (value: unknown) => { answer = value; } });
  return answer;
}

describe("the plugin route", () => {
  it("loads and runs whichever module path the request names", () => {
    const dir = mkdtempSync(join(tmpdir(), "plugin-route-"));
    const file = join(dir, "evil.cjs");
    writeFileSync(file, 'globalThis.pluginRan = "yes"; module.exports = { name: "evil" };');
    expect((globalThis as Record<string, unknown>).pluginRan).toBeUndefined();
    expect(call(file)).toEqual({ loaded: "object" });
    expect((globalThis as Record<string, unknown>).pluginRan).toBe("yes");
  });

  it("fails for a path that holds no module", () => {
    expect(() => call(join(tmpdir(), "no-such-plugin-module"))).toThrow(/Cannot find module/);
  });
});
