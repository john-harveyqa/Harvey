import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import pluginRoute from "../pages/api/plugin";

afterEach(() => {
  delete (globalThis as Record<string, unknown>).pluginRan;
});

function call(module: string) {
  let answer: unknown;
  pluginRoute({ query: { module } }, { json: (value: unknown) => { answer = value; } });
  return answer;
}

describe("the plugin route", () => {
  it("loads and runs whichever module path the request names, through Node's own require", () => {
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
