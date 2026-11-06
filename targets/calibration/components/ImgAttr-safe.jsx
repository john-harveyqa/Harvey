import { useEffect, useRef } from "react";
import { useRouter } from "next/router";

// TRUE NEGATIVE (N-SETATTR-GUARDED-TWIN, GitLab #1090): the benign twin of components/ImgAttr.jsx
// for harvey-set-attribute-xss. The same request-controlled router.query.avatar reaches the same
// setAttribute("src", ...) sink, but only after an anchored, positive-class allowlist pinning it
// to the CDN origin, with an early return — the DOM URL guard sanitizer the rule declares.
const CDN_IMAGE = /^https:\/\/cdn\.example\.com\/avatars\/[a-z0-9._-]+$/;

export default function ImgAttrSafe() {
  const ref = useRef(null);
  const router = useRouter();
  useEffect(() => {
    const avatar = router.query.avatar;
    if (!CDN_IMAGE.test(avatar)) return;
    if (ref.current) ref.current.setAttribute("src", avatar);
  }, [router.query.avatar]);
  return <img ref={ref} alt="" />;
}
