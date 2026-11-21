import fs from "node:fs";
import path from "node:path";
import axios from "axios";

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-HTTP-CLIENT-LOW, MR !287 fix round 2, 287-R1-2): a docs sync script
// that CALLS an API with a path literal and an options object. An outbound client call is not a route, so
// the file takes no requests and its own path read stays at Low.
const api = axios.create({ baseURL: "https://cms.example.com" });

export async function pullDoc(file) {
  const { data } = await api.get("/v1/docs", { params: { file } });
  fs.writeFileSync(path.join("docs-cache", file), data);
  return data;
}
