import workerUrl from "./worker.ts?worker&url";
import wasmUrl from "./pkg/sentinel_wasm_bg.wasm?url";

declare const __READER_HTML__: string;

export function isolate(scan: object, receive: (data: any) => void) {
  const abort = new AbortController();
  const frame = document.createElement("iframe");
  frame.hidden = true;
  frame.title = "Isolated static reader";
  frame.sandbox.add("allow-scripts");
  const { port1, port2 } = new MessageChannel();
  const fail = () => {
    if (!abort.signal.aborted)
      receive({
        error:
          "Could not load the isolated scanner. Reload or try the native app.",
      });
  };
  async function asset(url: string) {
    const response = await fetch(url, {
      mode: "same-origin",
      credentials: "omit",
      redirect: "error",
      signal: abort.signal,
    });
    if (!response.ok) throw Error("Missing scanner asset");
    return response.arrayBuffer();
  }
  port1.onmessageerror = frame.onerror = fail;
  port1.onmessage = async ({ data }) => {
    if (abort.signal.aborted) return;
    if (!data.ready) return receive(data);
    try {
      const [code, wasm] = await Promise.all([
        asset(workerUrl),
        asset(wasmUrl),
      ]);
      if (!abort.signal.aborted)
        port1.postMessage({ code, scan: { ...scan, wasm } }, [code, wasm]);
    } catch {
      fail();
    }
  };
  // Only a port crosses the opaque origin boundary. No window message listener in the UI.
  frame.addEventListener(
    "load",
    () => frame.contentWindow?.postMessage(null, "*", [port2]),
    { once: true },
  );
  frame.srcdoc = __READER_HTML__;
  document.body.append(frame);
  return {
    terminate() {
      abort.abort();
      port1.close();
      frame.remove();
    },
  };
}
