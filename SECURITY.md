# Security model

SENTINEL reads files as data. It does not launch the inspected program, install a package or run a hook. LOW means the implemented rules saw few signals. It cannot establish that a file is safe. A partial scan or parser failure warrants further investigation.

## Boundaries

- The native reader runs as your account with a cleared environment (except Windows SystemRoot), a time limit and bounded output. This isolates parser crashes. It has no OS sandbox, hard memory quota or network restriction. Use a disposable, isolated environment for untrusted samples. Avoid scanning a tree while another process can change it.
- Archive limits cover inspected entries and expanded data. Metadata parsing, library allocations and nested buffers can still consume significant memory. Android analysis covers selected members only. Static rules can miss behavior loaded or generated at runtime.

## Browser isolation and privacy

The page loads the WASM module and worker code, then passes them and your selection through a private MessageChannel. Each scan runs in a new worker inside a sandboxed frame with an opaque origin. The frame’s Content Security Policy pins its startup script by hash and blocks network connections. The scanner cannot read the page’s stored analyst keys. Completion, cancellation or the two-minute timeout discards the frame.

The main page still has access to the selected files and analyst settings. Isolation depends on the browser and the integrity of the delivered site. The service worker caches only static app assets for offline use. Downloaded reports remain on disk until you remove them and can contain sensitive paths or URLs.

The optional analyst sends a reduced summary to your chosen endpoint on request. Native notes are included verbatim. Verify the endpoint before entering credentials. Browser keys use session storage by default. Choosing **Remember key** persists the key in local storage. Scripts on the same origin can access browser storage. Treat model output as untrusted.

The [benchmark](BENCHMARKS.md) checks the production bundle with synthetic inputs and installed utilities. It does not establish detection rates, false-negative rates or independent assurance.

## Verify a build

For binaries from the attestation-enabled workflow after v0.1.0, extract the artifact and run
`gh attestation verify <path-to-binary> --repo askpext/sentinel`. Check the workflow and source revision against the build you intended to download. Provenance identifies the build process. It does not replace platform signing or a security review.

## Reporting

Please open a GitHub issue requesting a private security contact, with only the affected version and a broad area. Wait for a maintainer to arrange a private channel before sharing details. Keep sensitive files, reports, credentials and reproduction details out of public issues.
