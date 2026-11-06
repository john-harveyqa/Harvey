// TRUE NEGATIVE (N-WSS-URL-TWIN, GitLab #1090): the benign twin of lib/ws-client.js for
// harvey-insecure-ws-url. The same WebSocket to the same host over wss:// (TLS). The rule's
// metavariable-regex matches only a URL literal starting with "ws://".
export function connectLiveFeed() {
  return new WebSocket("wss://feed.internal.example.com/stream");
}
