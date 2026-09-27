import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [, , renderer, findings, htmlPath] = process.argv;
const { renderReport } = await import(pathToFileURL(renderer).href);
await renderReport(JSON.parse(await readFile(findings, "utf8")), { htmlPath });
console.log("Shipping renderReport wrote the engagement HTML.");
