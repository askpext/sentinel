//! Crash and timeout containment for SENTINEL's two native front ends.
//! A fresh process runs the current application in parser mode. It has no
//! analyst credentials or inherited input. This is not an OS sandbox.
use crate::Report;
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MODE: &str = "--sentinel-static-reader-v1";
const MAX_REPLY: u64 = 24 * 1024 * 1024;
type Reply = Result<Report, String>;

/// Call before initializing the GUI, argument parser or async runtime.
pub fn dispatch() {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(MODE)) {
        return;
    }
    let Some(path) = args.next() else {
        std::process::exit(2)
    };
    if args.next().is_some() {
        std::process::exit(2)
    }
    let reply: Reply = crate::scan(path).map_err(|e| crate::short(&format!("{e:#}"), 500));
    let mut output = io::stdout().lock();
    let ok = serde_json::to_writer(&mut output, &reply).is_ok() && output.flush().is_ok();
    std::process::exit(if ok { 0 } else { 1 });
}

pub fn scan(path: impl AsRef<Path>) -> Result<Report> {
    run(path.as_ref(), Duration::from_secs(120))
}

fn run(path: &Path, timeout: Duration) -> Result<Report> {
    // Never use the inspected path as a command or look up the worker in PATH.
    let mut command = Command::new(env::current_exe()?);
    command
        .arg(MODE)
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Some(root) = env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn().context("could not start SENTINEL reader")?;
    let stdout = child.stdout.take().context("missing reader pipe")?;
    let started = Instant::now();
    // Drain concurrently so reports larger than a pipe buffer cannot stall.
    let reader = thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        stdout.take(MAX_REPLY + 1).read_to_end(&mut buf)?;
        Ok::<_, io::Error>(buf)
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if reader.is_ok() && started.elapsed() < timeout => {
                thread::sleep(Duration::from_millis(15))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("reader timed out or stopped unexpectedly; no verdict")
            }
        }
    };
    let bytes = reader?
        .join()
        .map_err(|_| anyhow::anyhow!("reader pipe failed"))??;
    ensure!(
        status.success() && bytes.len() as u64 <= MAX_REPLY,
        "reader failed or exceeded its output budget; no verdict"
    );
    let reply: Reply = serde_json::from_slice(&bytes).context("invalid reader response")?;
    reply.map_err(anyhow::Error::msg)
}
