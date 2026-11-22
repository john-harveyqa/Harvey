import { createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { openCapacitySqlSession } from "./capacity-postgres.js";

// GitLab #2107 (288-S3-1). The session's dials are slow here on purpose: `connect` is wrapped so a
// dial starts its TCP connection after a chosen delay (null: never), which is what a slow or
// congested route to a client's database looks like. The listeners are local; every value is made up.
const dial = vi.hoisted(() => ({ delays: [] as (number | null)[], calls: 0 }));
vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return {
    ...actual,
    connect: (options: { host: string; port: number }) => {
      const delay = dial.calls < dial.delays.length ? dial.delays[dial.calls]! : 0;
      dial.calls += 1;
      const socket = new actual.Socket();
      if (delay !== null) setTimeout(() => { if (!socket.destroyed) socket.connect(options.port, options.host); }, delay);
      return socket;
    },
  };
});

const TEN_SECONDS = 10_000;

describe("giving up on the capacity database session", () => {
  const sockets = new Set<Socket>();
  let server: Server | undefined;
  afterEach(async () => {
    vi.useRealTimers();
    for (const socket of sockets) socket.destroy();
    sockets.clear();
    await new Promise<void>((resolve) => (server === undefined ? resolve() : server.close(() => resolve())));
    server = undefined;
  });

  async function listen(): Promise<{ port: number; accepted: () => number; logins: () => number; closed: () => number }> {
    let accepted = 0;
    let logins = 0;
    let closed = 0;
    server = createServer((socket) => {
      accepted += 1;
      sockets.add(socket);
      socket.on("error", () => undefined);
      socket.on("close", () => { closed += 1; });
      // The startup message names the role; reading it is what "a login reached the server" means.
      socket.on("data", (chunk: Buffer) => { if (chunk.toString("latin1").includes("made_up_role")) logins += 1; });
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    return { port: (server.address() as AddressInfo).port, accepted: () => accepted, logins: () => logins, closed: () => closed };
  }
  const open = (port: number, deadlineMs?: number): Promise<unknown> =>
    openCapacitySqlSession(`postgresql://made_up_role:made-up-password@127.0.0.1:${port}/app`, { host: "127.0.0.1", port, name: "app" }, deadlineMs);
  const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

  it("destroys a dial still in flight at the deadline, so no connection and no login reach the server afterwards", async () => {
    const listener = await listen();
    dial.delays = [400];
    dial.calls = 0;
    await expect(open(listener.port, 100)).rejects.toMatchObject({ code: "CONNECT_DEADLINE" });
    await wait(700);
    expect({ accepted: listener.accepted(), logins: listener.logins(), dials: dial.calls }).toEqual({ accepted: 0, logins: 0, dials: 1 });
  });

  it("dials nothing once the session has been given up, even when the driver asks again", async () => {
    const listener = await listen();
    // The first dial is dropped by the server after login starts, so the driver redials; the deadline falls during the second.
    dial.delays = [0, 600, 0];
    dial.calls = 0;
    server!.on("connection", (socket) => socket.once("data", () => socket.destroy()));
    await expect(open(listener.port, 300)).rejects.toMatchObject({ code: "CONNECT_DEADLINE" });
    const dialsAtGiveUp = dial.calls;
    await wait(900);
    expect({ dials: dial.calls, accepted: listener.accepted() }).toEqual({ dials: dialsAtGiveUp, accepted: 1 });
  });

  it("leaves no connection open whichever instant the deadline lands on, including just after a connect", async () => {
    const listener = await listen();
    for (const deadline of [1, 4, 10, 20, 40]) {
      dial.delays = [15];
      dial.calls = 0;
      await expect(open(listener.port, deadline)).rejects.toMatchObject({ code: "CONNECT_DEADLINE" });
    }
    await wait(300);
    expect({ closed: listener.closed(), accepted: listener.accepted() }).toEqual({ closed: listener.accepted(), accepted: listener.accepted() });
    expect(sockets.size).toBe(listener.accepted());
    const stillOpen = [...sockets].filter((socket) => !socket.destroyed).length;
    expect(stillOpen).toBe(0);
  });

  it("ends a dial that never connects at its ten-second timer", async () => {
    vi.useFakeTimers();
    dial.delays = [null, null, null, null];
    dial.calls = 0;
    // A deadline far beyond the dial timers, so only they can end this.
    let outcome: { code?: string } | "pending" = "pending";
    const opening = open(1, 1_000_000_000).catch((error: { code?: string }) => { outcome = error; });
    // The driver is loaded by a real dynamic import, so the first dial starts a little later than this line.
    await vi.waitFor(() => expect(dial.calls).toBe(1));
    await vi.advanceTimersByTimeAsync(TEN_SECONDS - 1_000);
    expect(outcome).toBe("pending");
    await vi.advanceTimersByTimeAsync(2_000);
    expect(outcome).toMatchObject({ code: "CONNECT_TIMEOUT" });
    expect(dial.calls).toBe(1);
    await opening;
  });
});
