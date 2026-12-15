import { describe, expect, it, vi } from "vitest";

function notifyAll(recipients: string[], send: (to: string) => void) {
  for (const r of recipients) send(r);
}

describe("notifier", () => {
  it("notifies every recipient", () => {
    const send = vi.fn();
    notifyAll(["a", "b"], send);
    expect(send).toHaveBeenCalledTimes(2);
  });
});
