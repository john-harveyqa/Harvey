import { writeFileSync } from "node:fs";

/**
 * A `--require` preload that swaps the made-up script `fake` in for the jscpd child `runJscpd` starts (src/scan/duplication.ts).
 *
 * `runJscpd` starts jscpd as this process's own Node running src/scan/jscpd-primed.mjs (`execFileSync(process.execPath,
 * [JSCPD_PRIMED, ...])`, since !437), so the preload matches that call: the same Node, with the wrapper after nothing
 * but Node options. The wrapper is found by value, not at position 0: the test-deps tracer main's full light run installs
 * puts `--import=<tracer>` ahead of every Node child's arguments. Options must be single `-...` arguments (the tracer and
 * runJscpd both use that form), so a child that merely passes the wrapper's path later as data is not swapped. Only the
 * wrapper is replaced, every option before it is kept; the fake still receives runJscpd's real arguments, cwd, timeout and stdio, and
 * the adapter, its catch, the receipt and the findings assembly run unchanged. GitLab #2547: the earlier copies matched a
 * program named `jscpd`, stopped matching when !437 changed the launch, and let the real jscpd run in their place; the
 * light row in src/scan/duplication.test.ts holds this preload to runJscpd's launch so the next change fails there.
 */
export function writeFakeJscpdPreload(preload: string, fake: string): void {
  writeFileSync(preload, `const cp=require('node:child_process');const {syncBuiltinESMExports}=require('node:module');
const original=cp.execFileSync;
cp.execFileSync=function(file,args,options){
const at=file===process.execPath&&Array.isArray(args)?args.findIndex(a=>String(a).endsWith('/jscpd-primed.mjs')):-1;
const jscpd=at>=0&&args.slice(0,at).every(a=>String(a).startsWith('-'));
return original.call(this,file,jscpd?[...args.slice(0,at),${JSON.stringify(fake)},...args.slice(at+1)]:args,options);};
syncBuiltinESMExports();`);
}
