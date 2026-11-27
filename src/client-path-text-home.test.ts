// GitLab #2233 item 2: the last check on client text looked for the home folder only as the process gives it, so a
// spelling of the same folder that the process does not give (its real path on another volume, or macOS's
// `/System/Volumes/Data` firmlink) printed. The home folder and its real path are made up here, in their own file
// because node:os and node:fs are replaced for the whole module.
import { describe, expect, it, vi } from "vitest";

const HOME = "/Users/jane";
const REAL_HOME = "/Volumes/Homes/jane";

vi.mock("node:os", async (importOriginal) => ({ ...(await importOriginal<typeof import("node:os")>()), homedir: () => HOME }));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const realpathSync = Object.assign(
    (path: Parameters<typeof fs.realpathSync>[0], options?: Parameters<typeof fs.realpathSync>[1]) => (path === HOME ? REAL_HOME : fs.realpathSync(path, options)),
    { native: fs.realpathSync.native },
  );
  return { ...fs, realpathSync };
});

const { renderClientText, reportFrame } = await import("./client-path-text.js");

describe("the home folder is held in every spelling the operator's disk has for it", () => {
  const frame = reportFrame("/srv/acme");
  const said = (text: string): string => renderClientText([text], frame);

  it("lists the home folder as given, as its real path, and in their /System/Volumes/Data forms", () => {
    expect(frame.operatorDirectories).toEqual(expect.arrayContaining(["/users/jane", "/volumes/homes/jane", "/system/volumes/data/users/jane", "/system/volumes/data/volumes/homes/jane"]));
  });

  it.each([
    ["the real path, quoted", `ENOENT: no such file or directory, open '${REAL_HOME}/.npmrc'`],
    ["the real path with a name glued onto its front", `x${REAL_HOME}/.npmrc`],
    ["the real path's own folder, ending the text", `nothing was read under ${REAL_HOME}`],
    ["the firmlinked spelling", "open '/System/Volumes/Data/Users/jane/.npmrc'"],
  ])("withholds %s", (_why, text) => {
    const shown = said(text);
    expect(shown).toMatch(/^detail withheld/);
    expect(shown).not.toContain("jane");
  });

  it.each([
    // `/Volumes/Homes` leads to the real home, so it is held like the target's ancestors; a longer name is not it.
    ["a longer name beside the real home's folder", "open '/Volumes/Homesick/x'"],
    ["another volume", "open '/Volumes/Other/x'"],
  ])("shows %s", (_why, text) => {
    expect(said(text)).toBe(text);
  });

  it("names the real home folder itself only as the placeholder", () => {
    expect(renderClientText([{ absolutePath: REAL_HOME }], frame)).toBe("<outside the scanned target>");
  });
});
