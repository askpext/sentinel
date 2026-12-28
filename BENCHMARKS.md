# SENTINEL browser benchmarks

[Open the scanner](https://askpext.github.io/sentinel/) · [Reference run](https://github.com/askpext/sentinel/actions/runs/52164698593) · [Latest browser runs](https://github.com/askpext/sentinel/actions/workflows/web.yml)

## Reference results

The [deployed revision](https://github.com/askpext/sentinel/commit/7124ce8ebf8c5bd54839f5aab6356b3c7fcdddd7) passed **51 of 51 synthetic cases** in Chromium. The same cases passed against the public site. The production WASM module measured 1,879,355 bytes before compression and 637,832 bytes with gzip. These sizes exclude page assets.

| Synthetic cases | Passed | What the test checks |
| --- | ---: | --- |
| Expected signals | 28/28 | Expected category, exact tier and complete coverage |
| Controls | 19/19 | LOW with complete coverage, even if informational evidence appears |
| Incomplete inputs | 4/4 | Partial warning and REVIEW, counted separately |

The [fixtures](web/scripts/benchmark.py) include synthetic ELF sections, Android permissions, npm install hooks, nested ZIPs, UTF-16LE text and documentation examples. A script referring to `./.env` and a compiled default filename exercise different scoring rules. The threshold for counting a signal is REVIEW or higher. The suite also checks the exact expected tier and category.

These cases were designed alongside the rules. They test regressions and cannot establish malware detection accuracy, sensitivity or a real-world false-positive rate. The scanner never executes a fixture.

## Offline utility sample

The browser reads installed utilities with networking disabled. Each file’s SHA-256 must match Python’s `hashlib.sha256`. The table counts tiers by command name. Distinct hashes show how many different file contents were present.

| Environment | Names | Distinct hashes | LOW | REVIEW | HIGH | CRITICAL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux, GitHub Actions | 14 | 4 | 3 | 11 | 0 | 0 |
| Windows, local Chromium with the deployed site cached | 14 | 14 | 11 | 3 | 0 | 0 |

The [earlier Linux run](https://github.com/askpext/sentinel/actions/runs/52163623672) reported 11 HIGH ratings across 14 names and just four distinct hashes. Multiple names shared one binary. Scoring now distinguishes ambiguous address fragments from explicit IPs and bare compiled environment filenames from sensitive paths. The reduction in HIGH ratings is a calibration observation on this small sample. Installed utilities vary by OS and version and have no independent safety labels. Tier counts are observations, not pass criteria.

## Additional checks

- Compare compact browser exports byte for byte with the native CLI for a script, folder, ZIP and APK.
- Check full JSON evidence references and the text report against the same scan.
- Scan the built-in examples, reload offline and exercise cancellation and the oversized-file guard.
- Monitor local scan requests for unexpected uploads. A separate controlled worker checks that the scanner has an opaque origin and that browser policy blocks its test fetch.
- Intercept an opt-in analyst request with a mock provider and verify the reduced summary excludes raw file content, name and hash.

## Reproduce the checks

From the repository root, use Node 24, Python 3, Rust and the [native build prerequisites](README.md#native-desktop-and-cli). Use a Python virtual environment. The commands below assume Chromium’s OS dependencies are installed. On Linux CI, use `python -m playwright install --with-deps chromium` instead of the Chromium install command below.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.131 --locked
npm --prefix web ci
npm --prefix web run build
cargo build --locked -p sentinel
python -m pip install playwright
python -m playwright install chromium
python web/scripts/smoke.py
```

The [smoke test](web/scripts/smoke.py) serves the production bundle locally and runs both suites. No provider key is needed. Successful [Browser workflow](.github/workflows/web.yml) runs publish aggregate counts and module sizes in the GitHub Actions job summary. For comparisons, record the commit, operating system and distinct hash count. Refresh this snapshot when the fixture set or scoring rules change.
