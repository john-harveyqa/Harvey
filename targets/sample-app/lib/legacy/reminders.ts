declare function doWork(): void;

export function run(): void {
  // TODO: handle the retry path
  // XXX this rounding is fragile
  // HACK work around the upstream API bug
  doWork(); // needs auth (TODO) before launch
}
