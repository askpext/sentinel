use std::{fs, process::Command};
use tempfile::tempdir;
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
}
#[test]
fn child_round_trip_with_spaces_and_large_reply() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sample with spaces.txt");
    let bytes = (0..1500)
        .map(|i| format!("https://example.invalid/{i}\n"))
        .collect::<String>();
    fs::write(&path, &bytes).unwrap();
    let proc = cli().arg("scan").arg(&path).arg("--json").output().unwrap();
    assert!(proc.status.success(), "{:?}", proc.stderr);
    assert_eq!(
        String::from_utf8(proc.stdout).unwrap().trim(),
        sentinel_core::scan(&path).unwrap().dossier()
    );
}
#[test]
fn reader_errors_have_no_verdict() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("broken.exe");
    fs::write(&path, b"MZ").unwrap();
    let output = cli().arg("scan").arg(&path).arg("--json").output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}
#[test]
fn only_reads_package_files() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"install":"echo unexpected > marker.txt"}}"#,
    )
    .unwrap();
    let output = cli()
        .current_dir(dir.path())
        .args(["scan", ".", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!dir.path().join("marker.txt").exists());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["score"],
        18
    );
}
