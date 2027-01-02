/** The imports under `module` in a Go source, by the name the file calls each one. */
export function importsOf(text: string, module: string): Map<string, string> {
  const imports = new Map<string, string>();
  for (const m of text.matchAll(/^[^\S\n\r\u2028\u2029]*(?:(\w+)\s+)?"([^"]+)"\s*$/gm)) {
    const path = m[2]!;
    if (!path.startsWith(module)) continue;
    imports.set(m[1] ?? path.split("/").pop()!, path.slice(module.length));
  }
  return imports;
}
