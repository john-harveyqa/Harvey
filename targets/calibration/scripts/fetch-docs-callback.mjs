import fs from "node:fs";
import path from "node:path";
import request from "request";

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-CALLBACK-CLIENT-LOW, GitLab #2099): a docs sync script that CALLS an API
// with a path literal and a Node-style callback `(err, data) => ...`. A client callback is not a route handler
// and the file creates no router, so it takes no requests and its own path read stays at Low.
const api = request.defaults({ baseUrl: "https://cms.example.com", json: true });

export function pullDoc(file) {
  api.get("/v1/docs", (err, data) => {
    if (err) throw err;
    fs.writeFileSync(path.join("docs-cache", file), JSON.stringify(data));
  });
}
