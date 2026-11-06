// TRUE NEGATIVE (N-POSTMESSAGE-ORIGIN-TWIN, GitLab #1090): the benign twin of
// components/PostMessageWild.jsx for harvey-postmessage-wildcard. The same session hand-off to the
// parent frame, with the targetOrigin pinned to the one host allowed to receive it. The rule
// matches only the literal "*" targetOrigin.
const SSO_ORIGIN = "https://sso.example.com";

export function SsoBridgeSafe({ session }) {
  function send() {
    window.parent.postMessage(session, SSO_ORIGIN);
  }
  return <button onClick={send}>Sync session</button>;
}
