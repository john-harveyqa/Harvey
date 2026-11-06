import { useEffect } from "react";

// TRUE NEGATIVE (N-DOCWRITE-CONSTANT-TWIN, GitLab #1090): the benign twin of components/Embed.jsx
// for harvey-document-write. document.write() is still called, but only with a constant markup
// string the code owns; the URL fragment is rendered as TEXT through textContent, which cannot
// execute. The rule is a taint flow from a DOM/URL source into document.write(); a constant
// argument is never tainted, and textContent is not the sink.
const EMBED_SHELL = '<div id="embed-root" class="embed"></div>';

export default function EmbedSafe() {
  useEffect(() => {
    document.write(EMBED_SHELL);
    const label = document.createElement("span");
    label.textContent = location.hash.slice(1);
    document.getElementById("embed-root")?.append(label);
  }, []);
  return null;
}
