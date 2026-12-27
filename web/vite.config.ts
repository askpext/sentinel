import { defineConfig } from "vite";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

// Embed the fixed bootstrap so an offline frame never needs a navigation
// request. Both policies authorize just this one inline script by hash.
const read = (name: string) =>
  readFileSync(new URL("./src/" + name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("reader.js");
const hash = createHash("sha256").update(source).digest("base64");
const frame = read("reader.html")
  .replace("READER_HASH", hash)
  .replace("READER_SOURCE", () => source);
export default defineConfig({
  base: "./",
  worker: { format: "es" },
  define: { __READER_HTML__: JSON.stringify(frame) },
  plugins: [{
    name: "reader-policy",
    transformIndexHtml: (html) => html.replace("READER_HASH", hash),
  }],
});
