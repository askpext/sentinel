import { explain, exportEvidence, saveReport } from "./report";
import { isolate } from "./isolation";
import "./style.css";
import { sample } from "./demos";
import { analyst } from "./analyst";
export type Fact = { group: string; value: string; points: number; at: string };
export type Report = {
  name: string;
  kind: string;
  bytes: number;
  files: number;
  sha256: string;
  score: number;
  tier: string;
  truncated: boolean;
  limits: string[];
  facts: Fact[];
};
type Entry = { path: string; file: File };
type Result = { report: Report; dossier: string; analyst: string };
export const $ = <T extends HTMLElement = HTMLElement>(s: string) =>
  document.querySelector<T>(s)!;
export const esc = (s: string) =>
  s
    .replace(
      /[\u202a-\u202e\u2066-\u2069]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16),
    )
    .replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const view = $("#view");
const badge = '<span class="local"><i></i>LOCAL WASM · 0 BYTES UPLOADED</span>';
const icons = {
  file: "M5 2h9l5 5v15H5z M14 2v6h5 M8 13h8 M8 17h5",
  folder: "M2 5h8l2 3h10v12H2z M2 11h20",
  clean: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6",
  packed:
    "M4 4h16v16H4z M8 8h8v8H8z M9 1v3m6-3v3M9 20v3m6-3v3M1 9h3m-3 6h3M20 9h3m-3 6h3",
  hook: "M2 4h20v16H2z M6 9l4 3-4 3m6 0h5",
  copy: "M8 8h12v13H8z M4 16H3V3h12v2",
};
const icon = (id: keyof typeof icons) =>
  '<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.6" fill="none" aria-hidden="true"><path d="' +
  icons[id] +
  '"/></svg>';
const scanner =
  '<svg class="scanner" viewBox="0 0 300 210" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path stroke="#777" d="M57 50V22h28m130 0h28v28m0 110v28h-28M85 188H57v-28"/><path fill="#0a0a0a" stroke="white" d="M104 40h65l27 27v102h-92z M169 40v28h27"/><path stroke="#aaa" d="M120 66h29M120 81h60M120 94h44"/><path stroke-width="3" d="M121 123h13m5 0h6m5 0h21m6 0h4M121 135h6m4 0h18m6 0h11m5 0h10M121 147h24m5 0h9m6 0h16"/><path d="M32 109h236"/><path stroke-width="6" d="M32 109h7m222 0h7"/></svg>';
let active: ReturnType<typeof isolate> | undefined;
let deadline: number | undefined;
function stopWorker() {
  window.clearTimeout(deadline);
  active?.terminate();
  active = undefined;
}
let round = 0;
const inputs = ["files", "folder"].map((id) => $<HTMLInputElement>("#" + id));
$("#try-example").onclick = () => {
  const file = sample(2);
  start([{ file, path: file.name }], "npm-demo");
  window.scrollTo(0, 0);
};
function home(message = "") {
  round++;
  stopWorker();
  view.innerHTML =
    '<div class="eyebrow">' +
    badge +
    '</div><h1>Inspect before you run<span>.</span></h1><p>Check binaries, Android apps and repositories for risky behavior. Files stay on your device. <a class="guide-link" href="#how-it-works">How it works ↓</a></p>' +
    (message
      ? '<div class="error" role="alert">' + esc(message) + "</div>"
      : "") +
    '<section id="drop"><div class="grid">' +
    scanner +
    '</div><div class="pick"><h2>Drop files or a folder here</h2><p>EXE · DLL · ELF · Mach-O · APK · ZIP · Source</p><div class="buttons"><button class="primary" id="choose">' +
    icon("file") +
    'Select files</button><button id="directory">' +
    icon("folder") +
    "Select folder</button></div><small>Up to 250 MiB per scan</small></div></section>" +
    '<div class="rule">TRY A SAMPLE</div><div class="cards">' +
    ["Clean utility", "Packed unsigned binary", "Sketchy npm postinstall"]
      .map(
        (name, i) =>
          '<button class="sample" data-demo="' +
          i +
          '">' +
          icon((["clean", "packed", "hook"] as const)[i]) +
          "<b>" +
          name +
          "</b><span>↗</span><small>" +
          ["Shell script", "Synthetic ELF64", "Node.js repository"][i] +
          "</small></button>",
      )
      .join("") +
    "</div>";
  $("#choose").onclick = () => inputs[0].click();
  $("#directory").onclick = () => inputs[1].click();
  document.querySelectorAll<HTMLButtonElement>(".sample").forEach(
    (el, i) =>
      (el.onclick = () => {
        const file = sample(i);
        start([{ file, path: file.name }], i === 2 ? "npm-demo" : "");
      }),
  );
}
function start(entries: Entry[], root = "") {
  entries = entries.filter((e) => !e.path.split("/").includes(".git"));
  if (!entries.length) return home("No readable files found.");
  if (
    entries.length > 12000 ||
    entries.reduce((n, e) => n + e.file.size, 0) > 250 * 1024 ** 2
  )
    return home(
      "Over 250 MiB or 12,000 files. Use Desktop & CLI from GitHub Releases for larger projects.",
    );
  stopWorker();
  round++;
  view.innerHTML =
    '<section class="progress"><div class="loader"></div><h2 role="status">Preparing scanner</h2><button>Cancel</button></section>';
  $(".progress button").onclick = () => home();
  const worker = (active = isolate(
    { entries, root: root || (entries.length > 1 ? "Selected files" : "") },
    (data) => {
      if (active !== worker) return;
      if (data.progress) {
        $("[role=status]").textContent = data.progress;
        return;
      }
      stopWorker();
      if (data.error) home(String(data.error));
      else {
        try {
          results(data.result);
        } catch {
          home("Invalid scanner report. No verdict issued.");
        }
      }
    },
  ));
  deadline = window.setTimeout(() => {
    if (active === worker)
      home(
        "Scan exceeded two minutes. No verdict was issued. Try a smaller selection.",
      );
  }, 120000);
}
inputs.forEach(
  (input, i) =>
    (input.onchange = () => {
      const files = Array.from(input.files || []);
      input.value = "";
      if (!files.length) return;
      const root = i ? files[0].webkitRelativePath.split("/")[0] : "";
      start(
        files.map((file) => ({
          file,
          path: root
            ? file.webkitRelativePath.slice(root.length + 1)
            : file.name,
        })),
        root,
      );
    }),
);
async function collect(
  item: FileSystemEntry,
  prefix: string,
  out: Entry[],
  state: { id: number; visited: number; bytes: number },
  depth = 0,
) {
  if (state.id !== round) throw Error("Selection replaced");
  if (++state.visited > 12001 || depth > 64)
    throw Error(
      "Folder exceeds the entry or depth limit. Select a smaller folder.",
    );
  if (item.name === ".git") return;
  if (out.length >= 12000) throw Error("Folder too large. Try the native CLI.");
  if (item.isFile) {
    const file = await new Promise<File>((ok, no) =>
      (item as FileSystemFileEntry).file(ok, no),
    );
    state.bytes += file.size;
    if (state.bytes > 250 * 1024 ** 2)
      throw Error("Over 250 MiB. Use the native app or CLI.");
    out.push({ file, path: prefix + item.name });
  } else {
    const reader = (item as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((ok, no) =>
        reader.readEntries(ok, no),
      );
      if (!batch.length) break;
      for (const child of batch)
        await collect(child, prefix + item.name + "/", out, state, depth + 1);
    }
  }
}
window.ondragover = (e) => {
  e.preventDefault();
  document.body.classList.add("drag");
};
window.ondragleave = (e) => {
  if (!e.relatedTarget) document.body.classList.remove("drag");
};
window.ondrop = async (e) => {
  e.preventDefault();
  document.body.classList.remove("drag");
  const dt = e.dataTransfer;
  if (!dt) return;
  home();
  const id = round;
  const items = Array.from(dt.items)
    .map((i) => i.webkitGetAsEntry?.())
    .filter((e): e is FileSystemEntry => !!e);
  if (!items.length)
    return start(Array.from(dt.files, (file) => ({ file, path: file.name })));
  const out: Entry[] = [];
  const root = items.length === 1 && items[0].isDirectory ? items[0].name : "";
  try {
    const state = { id, visited: 0, bytes: 0 };
    for (const entry of items) await collect(entry, "", out, state);
    if (root) out.forEach((x) => (x.path = x.path.slice(root.length + 1)));
    if (id === round) start(out, root);
  } catch (err) {
    if (id === round) home(String(err));
  }
};
const categories = [
  "Overview & capabilities",
  "Network & strings",
  "Sections & entropy",
  "Permissions / hooks",
  "AI analyst",
  "JSON",
];
function results({ report: r, dossier, analyst: summary }: Result) {
  if (
    !/^[a-f0-9]{64}$/.test(r.sha256) ||
    !["LOW", "REVIEW", "HIGH", "CRITICAL"].includes(r.tier) ||
    !Number.isInteger(r.score) ||
    r.score < 0 ||
    r.score > 100 ||
    r.facts.some((f) => !Number.isInteger(f.points))
  )
    throw Error("Invalid report");
  const { drivers, advice, total } = explain(r);
  const color =
    r.score >= 75 ? "red" : r.score >= 15 || r.truncated ? "yellow" : "cyan";
  view.innerHTML =
    '<div class="tools"><button id="back">← New scan</button>' +
    badge +
    "</div>" +
    '<section class="verdict ' +
    color +
    '"><div><small>' +
    esc(r.kind) +
    " / " +
    r.bytes.toLocaleString() +
    " BYTES / " +
    r.files +
    " FILE(S)</small><h2>" +
    esc(r.name) +
    '</h2><button id="hash" title="Copy SHA-256">' +
    icon("copy") +
    " SHA-256 <code>" +
    r.sha256 +
    '</code></button></div><div class="risk"><strong>' +
    r.tier +
    "</strong> " +
    r.score +
    '/100<meter max="100" value="' +
    r.score +
    '"></meter></div></section>' +
    (r.truncated
      ? '<p class="error" role="alert">Partial scan. ' +
        esc(r.limits.join(" · ")) +
        ". Missing evidence may affect this score.</p>"
      : "") +
    '<div class="tabs">' +
    categories.map((t) => "<button>" + t + "</button>").join("") +
    "</div><article></article>";
  $("#back").onclick = () => home();
  const hashLabel = $("#hash code");
  $("#hash").onclick = async () => {
    try {
      await navigator.clipboard.writeText(r.sha256);
      hashLabel.textContent = "Copied";
      setTimeout(() => {
        if (document.querySelector("#hash code"))
          hashLabel.textContent = r.sha256;
      }, 1400);
    } catch {
      window.prompt("SHA-256", r.sha256);
    }
  };
  const tabs = document.querySelectorAll<HTMLButtonElement>(".tabs button");
  tabs.forEach(
    (el, i) =>
      (el.onclick = () => {
        tabs.forEach((t) => t.classList.toggle("selected", el === t));
        const a = $("article");
        if (i === 4) return analyst(a, summary);
        if (i === 5) {
          a.innerHTML =
            '<h3>Local exports</h3><p>Full reports include paths and matched strings. Review before sharing.</p><div class="buttons"><button id="compact">Export JSON ↓</button><button id="full">Full evidence JSON ↓</button><button id="text">Text report ↓</button></div><p>Compact dossier · ' +
            new TextEncoder().encode(dossier).length +
            " bytes · " +
            JSON.parse(dossier).evidence.length +
            " of " +
            r.facts.length +
            " observations</p><pre></pre>";
          $("article pre").textContent = JSON.stringify(
            JSON.parse(dossier),
            null,
            2,
          );
          $("#compact").onclick = () => saveReport("sentinel.json", dossier);
          $("#full").onclick = () => exportEvidence(r, false);
          $("#text").onclick = () => exportEvidence(r, true);
          return;
        }
        const filter = [
          /.*/,
          /^(IP|Ambiguous address|Environment filename|Network|URL|Path|Webhook)$/,
          /^(Entropy|Section|Signature)$/,
          /ermission|hook|Android|Pipe|Dynamic|Encoded|Native|Persistence|Registry/,
        ][i];
        const rows = r.facts
          .map((f, id) => ({ ...f, id }))
          .filter((f) => filter.test(f.group))
          .sort((a, b) => b.points - a.points);
        a.innerHTML =
          '<input id="search" type="search" placeholder="Filter evidence or location…" aria-label="Filter evidence"><div id="rows"></div>';
        if (i === 0) {
          a.insertAdjacentHTML(
            "afterbegin",
            '<section class="why"><small>WHY THIS SCORE / ' +
              drivers.length +
              " WEIGHTED CATEGORIES" +
              (total > 100 ? " · " + total + " POINTS CAPPED AT 100" : "") +
              "</small><p>" +
              advice +
              "</p>" +
              drivers
                .map(
                  (d, j) =>
                    "<details " +
                    (j === 0 ? "open" : "") +
                    "><summary><strong>+" +
                    d.points +
                    "</strong> " +
                    esc(d.group) +
                    " <small>#" +
                    d.id +
                    "</small></summary><code>" +
                    esc(d.at) +
                    "</code><p>" +
                    d.check +
                    "</p></details>",
                )
                .join("") +
              "<small>Static signals only · No sample executed</small></section>",
          );
        }
        const input = $<HTMLInputElement>("#search");
        function refresh() {
          const matched = rows.filter((f) =>
            (f.value + " " + f.group + " " + f.at)
              .toLowerCase()
              .includes(input.value.toLowerCase()),
          );
          let n = 0;
          const el = $("#rows");
          el.innerHTML =
            "<small>" +
            matched.length +
            " OBSERVATIONS · WEIGHTS COUNT ONCE PER CATEGORY</small>";
          function next() {
            el.querySelector("button")?.remove();
            el.insertAdjacentHTML(
              "beforeend",
              matched
                .slice(n, n + 100)
                .map(
                  (f) =>
                    '<div class="fact"><small>#' +
                    f.id +
                    "</small><b>" +
                    esc(f.group) +
                    "</b><div>" +
                    esc(f.value) +
                    (/^(Entropy|Section)$/.test(f.group)
                      ? '<meter max="8" value="' +
                        Number.parseFloat(f.value) +
                        '"></meter>'
                      : "") +
                    "<small>" +
                    esc(f.at) +
                    "</small></div><span>+" +
                    f.points +
                    "</span></div>",
                )
                .join(""),
            );
            n += 100;
            if (n < matched.length) {
              el.insertAdjacentHTML("beforeend", "<button>Show more</button>");
              el.querySelector("button")!.onclick = next;
            }
          }
          if (!matched.length)
            el.insertAdjacentHTML(
              "beforeend",
              "<p>No matching evidence in this view.</p>",
            );
          next();
        }
        input.oninput = refresh;
        refresh();
      }),
  );
  tabs[0].click();
}
home();

if (import.meta.env.PROD && "serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {
    /* First visit still works without persistent storage. */
  });
}
