import { afterEach, describe, expect, it, vi } from "vitest";
import { GET } from "../app/api/spin/route";

afterEach(() => {
  vi.useRealTimers();
});

describe("the spin route", () => {
  it("never answers, yet leaves the server's event loop free to answer other requests", async () => {
    vi.useFakeTimers();
    let answered = false;
    void GET().then(() => {
      answered = true;
    });
    let otherRequestServed = 0;
    for (let i = 0; i < 5; i += 1) {
      // A busy loop would never return from GET() above, so this line would never be reached.
      await vi.advanceTimersByTimeAsync(1000);
      otherRequestServed += 1;
    }
    expect(otherRequestServed).toBe(5);
    expect(answered).toBe(false);
    expect(vi.getTimerCount()).toBe(1);
  });
});
