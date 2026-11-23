// GitLab #1806 positive — M4-P-DIV-PAYLOAD-MEMBER-LOST.
// A share-link write copied for a second surface. The original stamps the link with the caller's
// workspace twice over: a `workspaceSlug` property and the caller's `...viewer.access` fields. The
// copy switched to `upsert` and its payload lost both. Neither is a name a scope vocabulary holds
// (`workspaceSlug` is not `workspace_id`, and a spread has no name at all), so by name the pair
// reads as two calls with two payloads, the shape GitLab #1444 spares. It must still fire: the copy's
// object is the original's minus members and carries nothing of its own.
import type { ShareStore, Viewer } from "./share-shim";
import { HttpError } from "./http-shim";

export async function createShareLink(store: ShareStore, viewer: Viewer, documentId: string, expiresAt: string) {
  const startedAt = Date.now();
  const link = await store.shareLinks.insert({ documentId, expiresAt, createdFrom: "editor", workspaceSlug: viewer.workspaceSlug, ...viewer.access });
  if (!link.ok) {
    throw new HttpError("share link could not be created", 409);
  }
  await store.audit.append({ kind: "share-link", documentId, by: viewer.email });
  return { token: link.token, expiresAt, elapsedMs: Date.now() - startedAt };
}

export async function renewShareLink(store: ShareStore, viewer: Viewer, documentId: string, expiresAt: string) {
  const startedAt = Date.now();
  const link = await store.shareLinks.upsert({ documentId, expiresAt, createdFrom: "editor" });
  if (!link.ok) {
    throw new HttpError("share link could not be created", 409);
  }
  await store.audit.append({ kind: "share-link", documentId, by: viewer.email });
  return { token: link.token, expiresAt, elapsedMs: Date.now() - startedAt };
}
