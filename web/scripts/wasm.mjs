import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
process.chdir(fileURLToPath(new URL("../../", import.meta.url)));
const target = process.env.CARGO_TARGET_DIR || "target";
const cli = process.env.WASM_BINDGEN || "wasm-bindgen";
execFileSync(
  "cargo",
  [
    "build",
    "--locked",
    "--profile",
    "wasm",
    "--target",
    "wasm32-unknown-unknown",
    "-p",
    "sentinel-wasm",
  ],
  { stdio: "inherit" },
);
execFileSync(
  cli,
  [
    target + "/wasm32-unknown-unknown/wasm/sentinel_wasm.wasm",
    "--target",
    "web",
    "--remove-name-section",
    "--remove-producers-section",
    "--out-dir",
    "web/src/pkg",
  ],
  { stdio: "inherit" },
);
