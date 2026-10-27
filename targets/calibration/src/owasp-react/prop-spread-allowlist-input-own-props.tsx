// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-OWN-PROPS, #1517). The commonest place a `type`
// admitting allow-list meets a native <input> is a design-system wrapper that forwards a subset of
// ITS OWN props — the object came from the parent component, not from a request or the URL, so the
// caller choosing the input's type is the wrapper's whole purpose. harvey-jsx-prop-allowlist-
// admits-type is a taint rule whose allow-list label only applies to an untrusted object; without
// that tie it would report every such wrapper in every React codebase, which is the unshippable
// outcome the first prop-spread rule's sanitizer exists to avoid.

const FORWARDED = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function TextInput(props: Record<string, unknown>) {
  const forwarded = Object.fromEntries(Object.entries(props).filter(([key]) => FORWARDED.has(key)));
  return <input {...forwarded} />;
}
