use anyhow::{Context, Result};
use clap::Parser;
use sentinel_core::{
    ai::{self, PRESETS},
    worker::scan,
};
use std::{env, path::PathBuf};

#[derive(Parser)]
#[command(version, about = "SENTINEL • static file and repository inspection")]
enum Command {
    /// Read local evidence without executing the target
    Scan {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Explicitly send compact evidence to the chosen provider
        #[arg(long)]
        ai: bool,
        #[arg(long, default_value = "OpenAI")]
        provider: String,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, default_value = "")]
        note: String,
    },
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    sentinel_core::worker::dispatch();
    let Command::Scan {
        path,
        json,
        ai,
        provider,
        base,
        model,
        note,
    } = Command::parse();
    let r = scan(path)?;
    if !json {
        println!(
            "{}  {}/100  {}  {}  {} bytes\nSHA-256 {}",
            r.tier, r.score, r.kind, r.name, r.bytes, r.sha256
        );
        if r.truncated {
            println!(
                "PARTIAL SCAN — {}",
                r.limits.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        }
        for (i, f) in r.facts.iter().enumerate() {
            println!("[{i}] +{} {}  {}  ({})", f.points, f.group, f.value, f.at)
        }
    }
    if ai {
        let &(name, url, default) = PRESETS
            .iter()
            .find(|p| p.0.eq_ignore_ascii_case(&provider))
            .context("unknown provider")?;
        let a = ai::analyze(
            &r,
            ai::Config {
                base: base.unwrap_or(url.into()),
                model: model.unwrap_or(default.into()),
                key: if name == "Ollama" {
                    env::var("SENTINEL_OLLAMA_KEY").unwrap_or_default()
                } else {
                    env::var("SENTINEL_API_KEY").unwrap_or_default()
                },
                anthropic: name == "Anthropic",
            },
            &note,
        )
        .await?;
        if json {
            println!(
                "{}",
                serde_json::json!({"dossier":serde_json::from_str::<serde_json::Value>(&r.dossier())?,"unverified_analysis":a})
            )
        } else {
            println!(
                "Unverified AI interpretation\n{}",
                serde_json::to_string_pretty(&a)?
            )
        }
    } else if json {
        println!("{}", r.dossier())
    }
    Ok(())
}
