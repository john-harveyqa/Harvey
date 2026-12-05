// GitLab #2450 (448-S2-1): Harvey's own listeners on the ports it picks for an app's services. A second process's bind
// on any address of a held port fails, a port something already listens on (on any one address) is reported and not
// held, and a released port is free again.
import { spawn, spawnSync } from "node:child_process";
import { createServer, type Server } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { holdAddresses, PortHolder } from "./port-hold.js";

const holders: PortHolder[] = [];
const servers: Server[] = [];
afterEach(() => {
  for (const holder of holders.splice(0)) holder.stop();
  for (const server of servers.splice(0)) server.close();
});

/** What another process gets when it binds `port` on `host`: "bound", or its error code. */
function otherProcessBinds(port: number, host: string): string {
  const script = `const s = require("net").createServer(); s.on("error", (e) => { console.log(e.code); process.exit(0); }); s.listen({ port: ${port}, host: ${JSON.stringify(host)} }, () => { console.log("bound"); s.close(); });`;
  return spawnSync(process.execPath, ["-e", script], { encoding: "utf8" }).stdout.trim();
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const { port } = server.address() as { port: number };
  await new Promise<void>((done) => server.close(() => done()));
  return port;
}

// The stand-ups hold ports only where the sandbox runs (macOS); a host there has IPv6 loopback.
describe.runIf(process.platform === "darwin")("PortHolder (GitLab #2450, 448-S2-1)", () => {
  it("holds a port on loopback, the wildcards and this machine's addresses, so no other process can listen there", async () => {
    expect(holdAddresses().slice(0, 4)).toEqual(["127.0.0.1", "::1", "0.0.0.0", "::"]);
    const holder = new PortHolder();
    holders.push(holder);
    const port = await freePort();
    expect(holder.hold(port)).toBeUndefined();
    for (const host of ["127.0.0.1", "::1", "0.0.0.0", "::"]) expect(otherProcessBinds(port, host), host).toBe("EADDRINUSE");
    holder.release(port);
    expect(otherProcessBinds(port, "127.0.0.1")).toBe("bound");
  });

  it("reports a port another listener holds on one address, holds nothing of it, and holds it around an address it is told to skip", async () => {
    const holder = new PortHolder();
    holders.push(holder);
    const port = await freePort();
    const outside = createServer();
    await new Promise<void>((done) => outside.listen(port, "::1", () => done()));
    servers.push(outside);
    expect(holder.hold(port)).toEqual(["::1"]);
    expect(otherProcessBinds(port, "127.0.0.1")).toBe("bound");
    expect(holder.hold(port, ["::1"])).toBeUndefined();
    expect(otherProcessBinds(port, "127.0.0.1")).toBe("EADDRINUSE");
  });

  // 448-S3-2, the security review's reproduction (probeK.mts): another process of this account listening on 0.0.0.0. With
  // 0.0.0.0 left out of the held addresses every other bind succeeded over it and the port was picked.
  it("reports a port another process listens on at the IPv4 wildcard, and holds nothing of it", async () => {
    const holder = new PortHolder();
    holders.push(holder);
    const port = await freePort();
    const outside = spawn(process.execPath, ["-e", `require("net").createServer().listen({ port: ${port}, host: "0.0.0.0" }, () => console.log("up")); setTimeout(() => {}, 30000);`], { stdio: ["ignore", "pipe", "ignore"] });
    try {
      await new Promise((done) => outside.stdout!.once("data", done));
      expect(holder.hold(port)).toEqual(["0.0.0.0"]);
      outside.kill("SIGKILL");
      await new Promise((done) => outside.once("exit", done));
      expect(holder.hold(port)).toBeUndefined();
    } finally {
      outside.kill("SIGKILL");
    }
  });
});
