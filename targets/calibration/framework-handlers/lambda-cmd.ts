import { exec } from "node:child_process";

// PLANTED BUG (P-CMD-LAMBDA-EVENT, GitLab #1640): an AWS Lambda API Gateway handler receives the
// request as `event`; the query string is `event.queryStringParameters`. The object is bound by the
// function named `handler` that receives it.
export const handler = async (event: { queryStringParameters?: Record<string, string> }) => {
  const host = event.queryStringParameters?.host;
  exec(`nslookup ${host}`);
  return { statusCode: 200, body: "ok" };
};
