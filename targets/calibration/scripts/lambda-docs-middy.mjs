import fs from "node:fs";
import path from "node:path";
import middy from "@middy/core";

// PLANTED BUG (P-PATH-MIDDY-LAMBDA, GitLab #2099): a Lambda handler under scripts/ exported through a middy
// wrapper. API Gateway invokes it with the request, so `..` in the path parameter reads any file the function
// can.
export async function base(event) {
  return { statusCode: 200, body: fs.readFileSync(path.join("docs-src", event.pathParameters.slug), "utf8") };
}

export const handler = middy(base);
