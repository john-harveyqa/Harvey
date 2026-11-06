import sanitizeHtml from "sanitize-html";
import { admin } from "../lib/supabaseAdmin";

// TRUE NEGATIVE (N-STORED-DSIH-SANITIZED-TWIN, GitLab #1090): the benign twin of pages/comment.js
// for harvey-dangerously-set-inner-html-stored. The same database read reaches the same __html
// sink, but through sanitize-html — a server-compatible sanitizer the rule declares (and the
// pattern-not harvey-dangerously-set-inner-html-prop carves out). sanitize-html rather than
// DOMPurify on purpose: this is an async, server-rendered component, where a browser-only
// sanitizer would itself be the defect the ssr-sanitizer detector reports.
export default async function CommentPageSafe({ params }) {
  const result = await admin.from("comments").select("content").eq("id", params.id).single();
  return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(result.data.content) }} />;
}
