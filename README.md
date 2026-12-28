# SENTINEL

**Inspect before you run.** Drop a file or folder into SENTINEL to see what it might do, where the evidence came from and what to check next. The scanner reads bytes without launching the program or running installation scripts.

**[Open SENTINEL in your browser](https://askpext.github.io/sentinel/)** · [Benchmark results](BENCHMARKS.md) · [Security model](SECURITY.md) · [Native downloads](https://github.com/askpext/sentinel/releases)

## Try in Browser (Zero Upload)

Drop an EXE, DLL, ELF, Mach-O, APK, ZIP, script or repository folder into the [web app](https://askpext.github.io/sentinel/). No installation or account is required. Try **Sketchy npm postinstall** to see a score of **87/100** and expand the strongest finding to see what triggered it.

Local scans stay on your device. The optional AI analyst sends a reduced summary only when you request it. A LOW score cannot establish that a file is safe.

## How it works

SENTINEL uses **static analysis**. It reads a program like a document, without starting it or running its installation scripts. The same Rust code scans files in the CLI, desktop app and browser. In the browser, WebAssembly (WASM) runs in a Web Worker so the page stays responsive.

1. **Identify the format.** Many files start with a recognizable sequence called *magic bytes*. Changing the extension leaves those bytes intact. SENTINEL checks the internal structure too. For example, an APK is a ZIP archive containing an Android manifest.
2. **Fingerprint the file.** SHA-256 turns the contents into a 64-character hash. Compare it with a trusted publisher’s hash to check whether you received the same bytes. A matching hash alone cannot establish safety.
3. **Look for capabilities.** The Goblin parser reads the operating-system functions a program imports. A socket function suggests network access. Android permissions offer similar clues. Regular expressions match patterns such as URLs, sensitive paths and installation commands. A URL in a file is no proof that the program contacted it.
4. **Measure Shannon entropy.** For each binary section, count how often each byte value occurs. A single repeated value scores 0 bits per byte. All 256 values appearing equally often score 8. SENTINEL flags values above 7 because packed or encrypted code can look like this. Compressed images can too.
5. **Add the evidence.** Each [category](#reading-the-score) contributes points once, up to 100 total. A higher score means more reason to investigate. It does not estimate the probability of malware.
6. **Optionally ask for an explanation.** The AI receives a compact evidence summary and instructions only when you request it. It never receives the file or changes the score. The summary excludes filenames, hashes and raw matches. Keep personal information out of optional notes.

**Try the example.** Open [How it works](https://askpext.github.io/sentinel/#how-it-works) and select **Scan this sample**. The synthetic npm package has an install hook (+18), an embedded URL (+4), a download piped directly into a shell (+45) and an `eval` command that treats text as code (+20). That adds up to **87/100 · CRITICAL**. The scanner finds those instructions without running any of them.

## Run the browser app locally

Use Node 24, npm and Rust. The wasm-bindgen CLI version must match Cargo.lock.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.131 --locked
cd web
npm ci
npm run build
npm run preview
```

Open the local URL printed by Vite. The production app caches only its static assets on localhost or HTTPS. Once its service worker has installed, you can reload offline. Files and reports live in memory. The browser limits each scan to 250 MiB and 12,000 files. For larger projects use the [native builds](https://github.com/askpext/sentinel/actions/workflows/release.yml). Browser memory limits vary by device.

### Read and export a browser report

Open **Overview & capabilities** to see which categories added points. Expand a reason to find its evidence ID, location and a suggested check. A score over 100 is capped, and incomplete coverage raises the minimum tier to REVIEW even at zero points. The JSON tab offers three local downloads.

- **Export JSON** saves the compact dossier (up to 4 KiB).
- **Full evidence JSON** saves all retained observations, stable IDs within this scan, score drivers and coverage limits under the `sentinel.web/1` schema.
- **Text report** saves a readable checklist with SHA-256 and cited evidence. Full reports may contain private URLs and paths. Treat them like the original files.

### Browser benchmarks

[Build `7124ce8`](https://github.com/askpext/sentinel/actions/runs/52164698593) passed **51 of 51 synthetic cases** in Chromium. The suite checks 28 expected signals, 19 LOW controls and 4 incomplete scans. The compressed WASM module was 637,832 bytes.

See [benchmark results and reproduction steps](BENCHMARKS.md) for the offline utility sample, CLI comparisons and limitations. The suite measures rule behavior. It cannot estimate malware detection accuracy.

### Privacy and hosting

**Private by default.** Local scanning sends no file bytes to a server. Use the JSON tab to export the ≤4 KiB dossier. The optional analyst sends a separate summary of categories, scores, evidence IDs and coverage limits and a fixed prompt directly to the selected provider when you click **Send dossier**. Review it first. Models can misinterpret evidence. Browser keys use session storage unless you check **Remember key**. Use a restricted key on a trusted origin. Browser storage is accessible to scripts on the same origin. A provider that blocks CORS requires the native client.

**Deploy** the contents of `web/dist` to Cloudflare Pages or another static host that serves `.wasm` as `application/wasm`. No application server or provider secrets are required. For GitHub Pages, select GitHub Actions as the Pages source, then run [Browser](.github/workflows/web.yml) manually on main with **Publish to GitHub Pages** checked. Ordinary pushes build and test without deploying.

## Native desktop and CLI

Use a recent stable Rust toolchain (developed with Rust 1.100). Install MSVC C++ Build Tools and the Windows SDK on Windows, or Xcode on macOS. On Ubuntu see the package list in [release.yml](.github/workflows/release.yml). The Linux build enables X11 and needs a graphics driver. A CLI-only install skips the UI dependencies.

```sh
cargo install --locked --path crates/cli
cargo build --release --locked
cargo run --release -p sentinel-app
```

The two programs land in `target/release` as `sentinel` and `sentinel-app` (add `.exe` on Windows). The release workflow runs on main, version tags and manual dispatch, producing separate Windows x64, Linux x64 and macOS Intel and Apple Silicon artifacts.

### Inspect a download on desktop

1. Drop one file or directory, or use **Select file** or **Select folder**. A macOS .app is a directory. Recent items live in memory for this session.
2. Check the file hash, type, score and partial-scan indicator. The table puts weighted evidence first. Filter by text or location, then use **Sections** for entropy and **Permissions & hooks** for setup behavior.
3. Open **AI analyst** to preview the outgoing summary or copy the more detailed local JSON. Settings starts in offline mode. Choose a provider, verify the URL, enter a key if needed and turn offline mode off. Only **Run AI analysis** sends a request.

### CLI examples

```sh
sentinel scan ./download
sentinel scan ./project --json > dossier.json
sentinel scan ./client.apk --ai --provider Ollama --note "An offline PDF reader"
```

## Data flow

```text
CLI / GPUI desktop ──► scan(path) ──► bounded reads and sorted directory walk
                                                         │
Web UI ──► sandboxed worker ──► crates/wasm ──► scan_bytes / scan_virtual_files
                                                         │
                                  crates/core ◄──────────┘
                                  ├─ SHA-256 and deterministic score
                                  ├─ goblin PE / ELF / Mach-O
                                  ├─ ZIP / APK → AXML / XML + DEX strings
                                  └─ source, ASCII and UTF-16LE indicators
                                               │
                                  Report + weighted evidence
                                    │                     │
                               full local view      analyst_dossier() ≤4096 B
                                                          │
                                               explicit opt-in only
                                                          ▼
                                   native reqwest or browser fetch
                                                          │
                                      OpenAI-compatible or Anthropic
                                                          │
                                         validated Analysis (separate)
```

[GPUI Kit](https://github.com/longbridge/gpui-kit) 1.1.0 re-exports standalone GPUI 0.3.0 and gpui-component. The desktop uses the kit's virtualized DataTable. No browser runtime or local service is required.

## Scan boundaries

The desktop and CLI launch a separate copy of SENTINEL to read files. The parent stops it after 120 seconds and rejects replies over 24 MiB. A reader failure produces no verdict. Each browser scan gets a fresh Web Worker in a sandboxed frame. The browser discards the frame on cancellation, completion or timeout (120 seconds). Partial scans list the reasons for incomplete coverage.

Read the [security model](SECURITY.md) before relying on a verdict. These changes apply to builds from current source and the updated website. The original v0.1.0 downloads predate them.

## Reading the score

Only the first occurrence of a category contributes. Scores cap at 100. LOW is 0–14, REVIEW 15–44, HIGH 45–74 and CRITICAL 75–100. Incomplete scans have a REVIEW floor. A score ranks follow-up work. It is neither a probability nor a safety certificate.

| Category | Points |
|---|---:|
| Download piped to a shell | 45 |
| Cross-process memory import | 32 |
| Ordinary memory management / process launch | 4 / 6 |
| Credential API, webhook | 28 each |
| Sensitive Android permission, dynamic loading | 25 each |
| Persistence | 24 |
| Shell import | 22 |
| Section entropy above 7 bits/byte, encoded blob, dynamic execution | 20 each |
| Bare `.env` filename in compiled code | 6 |
| Sensitive path, installation hook | 18 each |
| Literal IP / network API / registry write / native APK library / URL | 12 / 8 / 8 / 5 / 4 |

A lone hex digit followed by `::` may be a symbol fragment. It remains visible without IP points unless bracketed. The JavaScript expression `process.env` is listed separately from sensitive file paths.

For example, a postinstall hook with a URL piped into sh scores 18 + 4 + 45 = **67 HIGH**. An offset like `install.sh@0x28` is measured in bytes. APK offsets are relative to the decompressed member. Manifest offsets refer to decoded XML. npm lifecycle findings point to the decoded script field, e.g. `package.json@/scripts/postinstall`. Import citations identify a symbol in the import list. Fat Mach-O offsets are relative to the indicated slice.

File hashes cover file bytes. A directory hash covers files in sorted depth-first order, each framed by an eight-byte little-endian relative path length, UTF-8 relative path with slash separators and the raw SHA-256 of that file. Empty directories and .git entries are excluded. A partial directory hash covers only the files read.

## Optional analyst

CLI presets are OpenAI, DeepSeek, OpenRouter, Anthropic and Ollama. Set `SENTINEL_API_KEY` for hosted CLI presets. Ollama reads only `SENTINEL_OLLAMA_KEY` if needed. Desktop credentials are session-only. Use `--model` and `--base` to change defaults. Include the API version path in the base URL. Only loopback accepts HTTP. Check that your selected provider and model support the requested format.

```sh
sentinel scan ./client.apk --provider DeepSeek --ai --json
sentinel scan ./package.json --ai --provider Ollama --model llama3.2
```

Plain `--json` emits a compact dossier, including total observation count and a prioritized subset of evidence. The optional AI wrapper adds a separate unverified interpretation outside the 4 KiB limit. The request contains a fixed instruction, model settings, the reduced analyst summary and your note. **Local exports can contain paths, URL origins, IPs and hashes. Notes go to the selected provider.** No raw file upload. Redirects are disabled. Unknown evidence IDs and malformed responses are rejected. Valid IDs cannot guarantee truthful prose. Model output never modifies a score or runs a command.

## What this catches and misses

* PE imports and certificate directory presence, ELF dynamic imports, Mach-O imports and signature commands. Signature presence says nothing about trust. Stripped, encrypted or dynamically resolved code can hide behavior.
* APK manifests, selected sensitive permissions, native library names and ELF imports and DEX string hints. No bytecode control-flow analysis or Android signature verification.
* Installation hooks, suspicious paths, encoded strings, URLs and IPs. These are lexical indicators. Comments, tests, compressed assets and legitimate installers can trigger them. No DNS lookups, remote reputation checks, emulation or deobfuscation.
* The browser accepts up to 250 MiB total and 12,000 files. Native builds allow 250 MiB per file and up to 512 MiB and 12,000 visited entries per directory scan. Native directory scans skip links. ZIP and APK archives have a shared 10,000-entry limit across the scan, up to three archive levels, a 2 MiB manifest limit, 64 MiB per inspected member and 256 MiB aggregate expansion budget. Findings and string matches are capped. Review partial reports carefully.
* Static parsers still process hostile data. Use a stable, read-only copy and isolate especially risky inputs. Keep OS antivirus and sandbox protections enabled.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace
cargo build --release
```

Follow the [browser test instructions](BENCHMARKS.md#reproduce-the-checks) to compare WASM with the CLI, verify the isolation policy and run the offline benchmark. The analyst test uses a mock provider and requires no API key.

[MIT](LICENSE)
