// Only shipped static files are cached. Never cache arbitrary requests or user data.
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
// Pin the only script the sandbox may run. No network script sources
// remain available to the blob worker, even on the application origin.
const reader = readFileSync("dist/reader.js", "utf8").replace(/\r\n/g, "\n");
const digest = createHash("sha256").update(reader).digest("base64");
writeFileSync(
  "dist/reader.html",
  readFileSync("dist/reader.html", "utf8")
    .replace("script-src 'self'", "script-src 'sha256-" + digest + "'")
    .replace(
      '<script src="./reader.js"></script>',
      () => "<script>" + reader + "</script>",
    ),
);
const paths = [
  "./",
  "./index.html",
  "./reader.html",
  ...readdirSync("dist/assets").map((n) => "./assets/" + n),
];
const version = createHash("sha256")
  .update(readFileSync("dist/index.html"))
  .update(readFileSync("dist/reader.html"))
  .update(readFileSync("dist/reader.js"))
  .update(JSON.stringify(paths))
  .digest("hex")
  .slice(0, 16);
writeFileSync(
  "dist/sw.js",
  `
const assets=${JSON.stringify(paths)}.map(p=>new URL(p,self.registration.scope).href)
const prefix='sentinel:'+self.registration.scope+':'
const current=prefix+'${version}'
self.addEventListener('install',e=>e.waitUntil(caches.open(current).then(c=>c.addAll(assets))))
self.addEventListener('activate',e=>e.waitUntil((async()=>{
  for (const key of await caches.keys()) if(key.startsWith(prefix)&&key!==current)await caches.delete(key)
  await self.clients.claim()
})()))
self.addEventListener('fetch',e=>{
  const url = new URL(e.request.url)
  url.hash = ''
  if(e.request.method!=='GET'||!assets.includes(url.href))return
  e.respondWith(caches.open(current).then(async c=>(await c.match(url.href))||fetch(e.request)))
})
`,
);
