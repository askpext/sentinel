# Security model

SENTINEL reads files as data. It does not launch the inspected program, install a package or run a hook. LOW means the implemented rules saw few signals. It cannot establish that a file is safe. A partial scan or parser failure warrants further investigation.

## Boundaries

- The native reader runs as your account with a cleared environment (except Windows SystemRoot), a time limit and bounded output. This isolates parser crashes. It has no OS sandbox, hard memory quota or network restriction. Use a disposable, isolated environment for untrusted samples. Avoid scanning a tree while another process can change it.
- Archive limits cover inspected entries and expanded data. Metadata parsing, library allocations and nested buffers can still consume significant memory. Android analysis covers selected members only. Static rules can miss behavior loaded or generated at runtime.
- The production scanner runs in a fresh blob worker inside an opaque-origin sandboxed frame. Its policy pins the bootstrap script by hash and denies connections. The page loads static assets and transfers them and selected files through a private MessageChannel. The worker cannot read page storage. Cancellation, timeout and completion discard the frame. The main page remains trusted and has access to selected files and optional analyst settings. This is browser isolation, with no guarantee against browser flaws or a compromised site. Loading the site still requests static assets. The optional analyst sends a reduced summary to your configured endpoint on request. Native notes are included verbatim. Check the endpoint before entering credentials. Protect exported reports as sensitive data. Treat generated text as untrusted.
- The scores are heuristic. Regression fixtures check known behaviors. They do not establish detection rates, false-negative rates or independent assurance.

## Verify a build

For binaries from the attestation-enabled workflow after v0.1.0, extract the artifact and run
`gh attestation verify <path-to-binary> --repo askpext/sentinel`. Check the workflow and source revision against the build you intended to download. Provenance identifies the build process. It does not replace platform signing or a security review.

## Reporting

Please open a GitHub issue requesting a private security contact, with only the affected version and a broad area. Wait for a maintainer to arrange a private channel before sharing details. Keep sensitive files, reports, credentials and reproduction details out of public issues.
