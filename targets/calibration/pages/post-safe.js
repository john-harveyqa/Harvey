import DOMPurify from "dompurify";
import { useRouter } from "next/router";

// TRUE NEGATIVE (N-DSIH-DOMPURIFY-TWIN, GitLab #1090): the benign twin of pages/post.js for
// harvey-dangerously-set-inner-html and harvey-dangerously-set-inner-html-prop. The same
// request-controlled router.query.body reaches the same __html sink, but through
// DOMPurify.sanitize — the library sanitizer both rules declare (a taint sanitizer for the first,
// a pattern-not on the prop value for the second). Contrast pages/about.js (N-DSIH-SANITIZED),
// whose name the twin derivation cannot pair with pages/post.js.
export default function PostSafe() {
  const router = useRouter();
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(router.query.body) }} />;
}
