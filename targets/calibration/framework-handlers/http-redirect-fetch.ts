import https from "node:https";

// BENIGN TWIN (N-SSRF-HTTP-REDIRECT-CALLBACK, GitLab #1640): the standard Node redirect idiom. The first
// parameter of an `https.get(url, (res) => ...)` callback is the RESPONSE of an outbound request, not a
// request this server received; `res.headers.location` is not a request source.
export function download(url: string) {
  https.get(url, (res) => {
    if (res.statusCode === 302) {
      fetch(res.headers.location as string);
    }
  });
}
