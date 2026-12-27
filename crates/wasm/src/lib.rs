use sentinel_core::{Report, scan_bytes, scan_virtual_files};
use wasm_bindgen::prelude::*;

fn encode(r: Report) -> String {
    serde_json::json!({"dossier":r.dossier(),"analyst":r.analyst_dossier(),"report":r}).to_string()
}
#[wasm_bindgen]
pub fn inspect(name: &str, bytes: &[u8]) -> Result<String, String> {
    scan_bytes(name, bytes)
        .map(encode)
        .map_err(|e| format!("{e:#}"))
}
#[wasm_bindgen]
#[derive(Default)]
pub struct Folder {
    files: Vec<(String, Vec<u8>)>,
}
#[wasm_bindgen]
impl Folder {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, path: String, bytes: Vec<u8>) {
        self.files.push((path, bytes))
    }
    pub fn finish(self, name: &str) -> Result<String, String> {
        scan_virtual_files(name, self.files)
            .map(encode)
            .map_err(|e| format!("{e:#}"))
    }
}
