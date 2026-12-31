// A gzipped tar as GitHub's tarball route serves one, for the acceptance gate's tests (GitLab #4026).
import { gzipSync } from "node:zlib";

/** One ustar entry: a regular file unless `type` says otherwise ("g" is git's global header, "2" a symlink). */
export function tarEntry(name: string, content: string | Buffer, type = "0"): Buffer {
  const data = Buffer.from(content);
  const header = Buffer.alloc(512);
  header.write(name, 0, 100);
  header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, "latin1");
  header.write(type, 156, "latin1");
  return Buffer.concat([header, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}

/** The files as one archive under a top directory, closed by tar's two zero blocks. */
export function tarGz(files: Record<string, string | Buffer>): Buffer {
  const entries = Object.entries(files).map(([path, content]) => tarEntry(`widgets-abc/${path}`, content));
  return gzipSync(Buffer.concat([tarEntry("pax_global_header", "52 comment=x\n", "g"), ...entries, Buffer.alloc(1024)]));
}
