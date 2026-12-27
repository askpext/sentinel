import { initSync, inspect, Folder } from "./pkg/sentinel_wasm";
type Entry = { path: string; file: File };
self.onmessage = async ({
  data,
}: {
  data: { entries: Entry[]; wasm: ArrayBuffer; root: string };
}) => {
  try {
    const { entries, root } = data;
    postMessage({ progress: "Loading scanner" });
    initSync({ module: data.wasm });
    let json: string;
    if (root) {
      const folder = new Folder();
      for (const [i, { path, file }] of entries.entries()) {
        if (i % 20 === 0)
          postMessage({
            progress: "Reading file " + (i + 1) + " / " + entries.length,
          });
        folder.add(path, new Uint8Array(await file.arrayBuffer()));
      }
      postMessage({ progress: "Inspecting repository" });
      json = folder.finish(root);
    } else {
      const { file } = entries[0];
      postMessage({ progress: "Reading " + file.name });
      const bytes = new Uint8Array(await file.arrayBuffer());
      postMessage({ progress: "Hashing and inspecting bytes" });
      json = inspect(file.name, bytes);
    }
    postMessage({ result: JSON.parse(json) });
  } catch (e) {
    postMessage({ error: String(e) });
  }
};
