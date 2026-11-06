import DOMPurify from "dompurify";
import { useEffect, useRef } from "react";
import { useRouter } from "next/router";

// TRUE NEGATIVE (N-INNERHTML-DOMPURIFY-TWIN, GitLab #1090): the benign twin of components/Widget.jsx
// for harvey-dom-innerhtml. The same request-controlled router.query.q reaches the same .innerHTML
// sink, but through DOMPurify.sanitize — the library sanitizer the rule declares. A Client
// Component, so DOMPurify has the browser DOM it needs.
export default function WidgetSafe() {
  const ref = useRef(null);
  const router = useRouter();
  useEffect(() => {
    if (ref.current) ref.current.innerHTML = DOMPurify.sanitize(router.query.q);
  }, [router.query.q]);
  return <div ref={ref} />;
}
