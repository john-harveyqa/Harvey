import { writeFileSync } from "node:fs";

/**
 * A `--require` preload that swaps the made-up script `fake` in for the jscpd child `runJscpd` starts (src/scan/duplication.ts).
 *
 * `runJscpd` starts jscpd as this process's own Node running src/scan/jscpd-primed.mjs (`execFileSync(process.execPath,
 * [JSCPD_PRIMED, ...])`, since !437), so the preload matches that call: the same Node, with the wrapper as its first
 * argument. Only the wrapper is replaced; the fake still receives runJscpd's real arguments, cwd, timeout and stdio, and
 * the adapter, its catch, the receipt and the findings assembly run unchanged. GitLab #2547: the earlier copies matched a
 * program named `jscpd`, stopped matching when !437 changed the launch, and let the real jscpd run in their place; the
 * light row in src/scan/duplication.test.ts holds this preload to runJscpd's launch so the next change fails there.
 */
export function writeFakeJscpdPreload(preload: string, fake: string): void {
  writeFileSync(preload, `const cp=require('node:child_process');const {syncBuiltinESMExports}=require('node:module');
const original=cp.execFileSync;
cp.execFileSync=function(file,args,options){
const jscpd=file===process.execPath&&Array.isArray(args)&&String(args[0]).endsWith('/jscpd-primed.mjs');
return original.call(this,file,jscpd?[${JSON.stringify(fake)},...args.slice(1)]:args,options);};
syncBuiltinESMExports();`);
}
