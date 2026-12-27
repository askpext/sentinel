// Only shipped static files are cached. Never cache arbitrary requests or user data.
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
const paths = [
  "./",
  "./index.html",
  ...readdirSync("dist/assets").map((n) => "./assets/" + n),
];
const version = createHash("sha256")
  .update(readFileSync("dist/index.html"))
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
