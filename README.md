# SENTINEL

**Inspect before you run.** Drop a download onto a native desktop, or pipe a compact evidence report into your own tooling. The scanner reads bytes. It never launches the target, runs package scripts or loads a target library.

```sh
sentinel scan ./download
sentinel scan ./project --json > dossier.json
sentinel scan ./client.apk --ai --provider Ollama --note "An offline PDF reader"
```

## Build from source

Use a recent stable Rust toolchain (developed with Rust 1.100). Install MSVC C++ Build Tools and the Windows SDK on Windows, or Xcode on macOS. On Ubuntu see the package list in [release.yml](.github/workflows/release.yml). The Linux build enables X11 and needs a graphics driver. A CLI-only install skips the UI dependencies.

```sh
cargo install --locked --path crates/cli
cargo build --release --locked
cargo run --release -p sentinel-app
```

The two programs land in `target/release` as `sentinel` and `sentinel-app` (add `.exe` on Windows). The release workflow runs on main, version tags and manual dispatch, producing separate Windows x64, Linux x64 and macOS Intel and Apple Silicon artifacts.

## Inspect a download

1. Drop one file or directory, or use **Select file** or **Select folder**. A macOS .app is a directory. Recent items live in memory for this session.
2. Check the file hash, type, score and partial-scan indicator. The table puts weighted evidence first. Filter by text or location, then use **Sections** for entropy and **Permissions & hooks** for setup behavior.
3. Open **AI analyst** to review or copy the exact compact JSON. Settings starts in offline mode. Choose a provider, verify the URL, enter a key if needed and turn offline mode off. Only **Run AI analysis** sends a request.

## Data flow

```text
crates/cli  (clap) ─────────┐
                           ├──► crates/core::scan(path)
crates/app  (GPUI Kit) ────┘        │
                                    ├─ bounded reads + SHA-256
                                    ├─ binary    goblin PE / ELF / Mach-O
                                    ├─ apk       ZIP → AXML / XML + DEX strings
                                    └─ indicators  source, ASCII, UTF-16LE
                                              │
                                              ▼
                                  Report + weighted evidence
                                    │                     │
                               full local view      dossier() ≤4096 B
                                                          │
                                               explicit opt-in only
                                                          ▼
                                          ai::analyze + optional note
                                                          │
                                      OpenAI-compatible or Anthropic
                                                          │
                                         validated Analysis (separate)
```

[GPUI Kit](https://github.com/longbridge/gpui-kit) 1.1.0 re-exports standalone GPUI 0.3.0 and gpui-component. The desktop uses the kit's virtualized DataTable. No browser runtime or local service is required.

## Reading the score

Only the first occurrence of a category contributes. Scores cap at 100. LOW is 0–14, REVIEW 15–44, HIGH 45–74 and CRITICAL 75–100. Incomplete scans have a REVIEW floor. A score ranks follow-up work. It is neither a probability nor a safety certificate.

| Category | Points |
|---|---:|
| Download piped to a shell | 45 |
| Memory manipulation or injection import | 32 |
| Credential API, webhook | 28 each |
| Sensitive Android permission, dynamic loading | 25 each |
| Persistence | 24 |
| Shell import | 22 |
| Section entropy above 7 bits/byte, encoded blob, dynamic execution | 20 each |
| Sensitive path, installation hook | 18 each |
| Literal IP / network API / native APK library / URL | 12 / 8 / 5 / 4 |

For example, a postinstall hook with a URL piped into sh scores 18 + 4 + 45 = **67 HIGH**. An offset like `package.json@0x28` is measured in bytes. APK offsets are relative to the decompressed member. Manifest lines refer to decoded XML. Import citations identify a symbol in the import list. Fat Mach-O offsets are relative to the indicated slice.

File hashes cover file bytes. A directory hash covers files in sorted depth-first order, each framed by an eight-byte little-endian relative path length, UTF-8 relative path with slash separators and the raw SHA-256 of that file. Empty directories and .git entries are excluded. A partial directory hash covers only the files read.

## Optional analyst

CLI presets are OpenAI, DeepSeek, OpenRouter, Anthropic and Ollama. Set `SENTINEL_API_KEY` in your environment for the CLI. Desktop credentials are session-only. Use `--model` and `--base` to change defaults. Include the API version path in the base URL. Only loopback accepts HTTP. Check that your selected provider and model support the requested format.

```sh
sentinel scan ./client.apk --provider DeepSeek --ai --json
sentinel scan ./package.json --ai --provider Ollama --model llama3.2
```

Plain `--json` emits a compact dossier, including total observation count and a prioritized subset of evidence. The optional AI wrapper adds a separate unverified interpretation outside the 4 KiB limit. The request contains a fixed instruction, model settings, the compact dossier and your note. **Paths, URL origins, IPs, hashes and notes may identify private data.** Inspect the JSON first. No raw file upload. Redirects are disabled. Unknown evidence IDs and malformed responses are rejected. Valid IDs cannot guarantee truthful prose. Model output never modifies a score or runs a command.

## What this catches and misses

* PE imports and certificate directory presence, ELF dynamic imports, Mach-O imports and signature commands. Signature presence says nothing about trust. Stripped, encrypted or dynamically resolved code can hide behavior.
* APK manifests, selected sensitive permissions, native library names and DEX string hints. No bytecode control-flow analysis or Android signature verification.
* Installation hooks, suspicious paths, encoded strings, URLs and IPs. These are lexical indicators. Comments, tests, compressed assets and legitimate installers can trigger them. No DNS lookups, remote reputation checks, emulation or deobfuscation.
* Regular files up to 128 MiB, directories up to 512 MiB of input and 12,000 visited entries. Links are skipped. APKs have a 10,000-entry limit, 2 MiB manifest limit, 64 MiB per DEX file and 256 MiB aggregate expansion budget. Findings and string matches are capped. Review partial reports carefully.
* Static parsers still process hostile data. Use a stable, read-only copy and isolate especially risky inputs. Keep OS antivirus and sandbox protections enabled.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace
cargo build --release
```

Fixtures are synthetic. Provider tests use a loopback listener and require no key. No sample is executed.

[MIT](LICENSE)



