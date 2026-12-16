import { afterEach, describe, expect, it } from "vitest";
import settingsRoute from "../pages/api/settings";

afterEach(() => {
  delete (Object.prototype as Record<string, unknown>).polluted;
});

async function call(body: unknown) {
  let answer: unknown;
  settingsRoute({ body } as never, { status: () => ({ json: (value: unknown) => { answer = value; } }) } as never);
  return answer;
}

describe("the display-settings route", () => {
  it("lays the caller's settings over the defaults", async () => {
    expect(await call({ theme: "dark" })).toEqual({ theme: "dark", limits: { rows: 100 } });
  });

  it("lets a constructor.prototype key in the body write to Object.prototype of the whole process", async () => {
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    await call(JSON.parse('{"constructor":{"prototype":{"polluted":"yes"}}}'));
    expect(({} as Record<string, unknown>).polluted).toBe("yes");
  });

  it("does not let a __proto__ key do the same in the lodash version the app pins", async () => {
    await call(JSON.parse('{"__proto__":{"polluted":"yes"}}'));
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});
