// GitLab #4070: opening a socket on macOS fails with EOPNOTSUPP, which Node reports only as `Unknown system error -102`.
// The open and the platform's errno table are stood in here, so the shape is held on the Linux runner too.

import type * as Fs from "node:fs";
import type * as Os from "node:os";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { readRegularFileText, RefusedTargetFileError } from "./fs-walk.js";

const MACOS_EOPNOTSUPP = 102;
const LINUX_EOPNOTSUPP = 95;
const host = vi.hoisted(() => ({ eopnotsupp: 0, openErrno: 0 }));

vi.mock("node:os", async (original) => {
  const os = await original<typeof Os>();
  const errno = { ...os.constants.errno };
  Object.defineProperty(errno, "EOPNOTSUPP", { get: () => host.eopnotsupp });
  return { ...os, constants: { ...os.constants, errno } };
});
vi.mock("node:fs", async (original) => ({
  ...(await original<typeof Fs>()),
  openSync: () => {
    const code = `Unknown system error ${host.openErrno}`;
    throw Object.assign(new Error(`${code}, open`), { errno: host.openErrno, code, syscall: "open" });
  },
}));

const thrownBy = (): unknown => {
  try {
    readRegularFileText("/harvey-4070/absent");
  } catch (error) {
    return error;
  }
  return undefined;
};

describe("an open that fails with an error Node does not name (GitLab #4070)", () => {
  beforeEach(() => {
    host.eopnotsupp = MACOS_EOPNOTSUPP;
    host.openErrno = -MACOS_EOPNOTSUPP;
  });

  it("refuses the macOS socket shape, errno -102 with no known code", () => {
    expect(thrownBy()).toBeInstanceOf(RefusedTargetFileError);
  });

  it("throws -102 on as itself where the platform's EOPNOTSUPP is another number", () => {
    host.eopnotsupp = LINUX_EOPNOTSUPP;
    const error = thrownBy();
    expect(error).not.toBeInstanceOf(RefusedTargetFileError);
    expect(error).toMatchObject({ errno: -MACOS_EOPNOTSUPP });
  });

  it("throws any other unnamed error on as itself", () => {
    host.openErrno = -99999;
    const error = thrownBy();
    expect(error).not.toBeInstanceOf(RefusedTargetFileError);
    expect(error).toMatchObject({ errno: -99999 });
  });
});
