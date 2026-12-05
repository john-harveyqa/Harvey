// GitLab #2450 (448-S2-1): Harvey's own listeners on the local ports it picked for the services an app's start script
// boots (assignServicePorts in src/client-app-run.ts). A port is picked by holding it, not by reading who listens:
// binding fails with EADDRINUSE for any process's listener, another account's too, which lsof run as the operator does
// not list. Harvey holds the port until just before it starts the app's server, and, after the app answers, holds again
// every address of a service port the app itself did not bind, until the stand-up stops; so nothing else can listen
// there while the sandboxed app may connect to it.
//
// MEASURED 2026-12-04 (macOS 27, Node v24.19.0, two processes of one account): a listener on one address does not stop
// another process binding the same port on another address (127.0.0.1 held: 0.0.0.0, :: and ::1 all bound; :: held:
// 127.0.0.1 and ::1 bound, 0.0.0.0 refused). So a port is held on every address the sandbox's `localhost` reaches:
// 127.0.0.1, ::1, both wildcards and each address of this machine's interfaces, bound one after another in that order.
// 448-S3-2: 0.0.0.0 is held itself, before `::`. MEASURED by the security review of !448 (round 3): with 0.0.0.0 left
// out, each other bind succeeded over another process's existing 0.0.0.0 listener, so its port was picked; with 0.0.0.0
// bound first a free port held on all four addresses and that listener returned ['0.0.0.0'], while 0.0.0.0 bound after
// `::` conflicted with Harvey's own `::`.
//
// The stand-ups run synchronously (their runner seam is synchronous), and a Node listen on a host completes only on the
// event loop, so the listeners live in a worker thread with its own loop; the stand-up asks it and waits on shared
// memory (Atomics.wait).
import { networkInterfaces } from "node:os";
import { Worker } from "node:worker_threads";

/** Every address a sandboxed `localhost:<port>` grant reaches on this machine, as Harvey holds a port on it. */
export function holdAddresses(): string[] {
  const own = Object.values(networkInterfaces()).flatMap((list) => list ?? [])
    .filter((address) => !address.internal && !(address.family === "IPv6" && address.address.toLowerCase().startsWith("fe80")))
    .map((address) => address.address);
  return [...new Set(["127.0.0.1", "::1", "0.0.0.0", "::", ...own])];
}

const WORKER_SOURCE = `
const { workerData } = require("node:worker_threads");
const net = require("node:net");
const control = new Int32Array(workerData.control);
const addresses = workerData.addresses;
const held = new Map();
let seen = 0;
const listen = (port, host) => new Promise((resolve) => {
  const server = net.createServer((socket) => socket.destroy());
  server.once("error", (error) => resolve({ code: error.code === "EADDRINUSE" ? 1 : 2 }));
  server.listen({ port, host, exclusive: true }, () => resolve({ code: 0, server }));
});
const close = (servers) => Promise.all(servers.map((server) => new Promise((done) => server.close(() => done()))));
const answer = (seq) => { Atomics.store(control, 4, seq); Atomics.notify(control, 4); };
const timer = setInterval(async () => {
  const seq = Atomics.load(control, 0);
  if (seq === seen) return;
  seen = seq;
  const op = Atomics.load(control, 1);
  const port = Atomics.load(control, 2);
  const skip = Atomics.load(control, 3);
  if (op === 1) {
    const results = [];
    for (const [i, host] of addresses.entries()) results.push((skip >> i) & 1 ? { code: 0 } : await listen(port, host));
    results.forEach((result, i) => Atomics.store(control, 5 + i, result.code));
    const servers = results.flatMap((result) => (result.server ? [result.server] : []));
    if (results.some((result) => result.code === 1)) await close(servers);
    else held.set(port, [...(held.get(port) ?? []), ...servers]);
  } else if (op === 2) {
    await close(held.get(port) ?? []);
    held.delete(port);
  } else if (op === 3) {
    await close([...held.values()].flat());
    held.clear();
    clearInterval(timer);
  }
  answer(seq);
}, 2);
`;

const WAIT_MS = 10_000;

/**
 * The worker that holds ports for one stand-up. `hold` binds `port` on every address of `addresses` but those `skip`
 * names (the app's own) and keeps them; it returns the addresses that were already taken (EADDRINUSE) or failed, and
 * holds nothing of that port then. `release` closes one port's listeners, `stop` closes all and ends the worker.
 */
export class PortHolder {
  private readonly control = new Int32Array(new SharedArrayBuffer(4 * 64));
  private readonly worker: Worker;
  private seq = 0;
  private stopped = false;

  constructor(readonly addresses: readonly string[] = holdAddresses()) {
    if (addresses.length > 32) throw new Error("PortHolder holds at most 32 addresses per port");
    this.worker = new Worker(WORKER_SOURCE, { eval: true, workerData: { control: this.control.buffer, addresses } });
    this.worker.unref();
  }

  private ask(op: number, port: number, skip = 0): boolean {
    if (this.stopped) return false;
    Atomics.store(this.control, 1, op);
    Atomics.store(this.control, 2, port);
    Atomics.store(this.control, 3, skip);
    const seq = ++this.seq;
    Atomics.store(this.control, 0, seq);
    const deadline = Date.now() + WAIT_MS;
    while (Atomics.load(this.control, 4) !== seq) {
      const left = deadline - Date.now();
      if (left <= 0) return false;
      Atomics.wait(this.control, 4, Atomics.load(this.control, 4), left);
    }
    return true;
  }

  /**
   * Holds `port` on every address but `skip`; the addresses something else already listens on (EADDRINUSE), or undefined
   * when none does. A bind that fails for another reason (an address family this host lacks, such as IPv6) means no
   * other process listens there either, so it refuses nothing. When the worker does not answer, every address is returned.
   */
  hold(port: number, skip: readonly string[] = []): string[] | undefined {
    const mask = this.addresses.reduce((bits, address, i) => (skip.includes(address) ? bits | (1 << i) : bits), 0);
    if (!this.ask(1, port, mask)) return [...this.addresses];
    const failed = this.addresses.filter((_, i) => Atomics.load(this.control, 5 + i) === 1);
    return failed.length > 0 ? failed : undefined;
  }

  release(port: number): void {
    this.ask(2, port);
  }

  stop(): void {
    if (this.stopped) return;
    this.ask(3, 0);
    this.stopped = true;
    void this.worker.terminate();
  }
}
