// Loaded by a sandboxed frame with an opaque origin. No storage or fetch.
addEventListener("message", function bind(event) {
  if (
    self === parent ||
    event.source !== parent ||
    event.origin !== new URL(document.baseURI).origin ||
    !event.ports[0]
  )
    return;
  removeEventListener("message", bind);
  const port = event.ports[0];
  let worker;
  const fail = () =>
    port.postMessage({ error: "Isolated scan failed. No verdict issued." });
  port.onmessage = ({ data }) => {
    if (worker) return;
    try {
      const url = URL.createObjectURL(
        new Blob([data.code], { type: "text/javascript" }),
      );
      worker = new Worker(url);
      worker.onerror = worker.onmessageerror = fail;
      worker.onmessage = (e) => port.postMessage(e.data);
      worker.postMessage(data.scan, [data.scan.wasm]);
      addEventListener("pagehide", () => {
        worker.terminate();
        URL.revokeObjectURL(url);
      });
    } catch {
      fail();
    }
  };
  port.postMessage({ ready: true });
});
