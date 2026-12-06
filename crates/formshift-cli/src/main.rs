// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

mod boot;
mod bytes;
mod catalog;
mod hii;
mod stage;

use catalog::{Catalog, Snapshot, Variable};
use clap::{Args, Parser, Subcommand, ValueEnum};
use formshift_common::VarsArchive;
use std::{
    error::Error,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "formshift",
    version,
    about = "Inspect UEFI setup snapshots and stage CAS-verified firmware patches"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Parse an exported firmware snapshot
    Parse {
        snapshot_dir: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Search questions in a snapshot directory or catalog JSON
    Search {
        snapshot_or_catalog: PathBuf,
        query: String,
        #[arg(long)]
        hidden_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a declarative patch against a snapshot and prepare it for apply
    Stage {
        patch_json: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        /// Override the generated patch ID with 32 hexadecimal digits
        #[arg(long)]
        patch_id: Option<String>,
    },
    /// Verify a backup against the current snapshot and stage a restore patch
    Rollback {
        backup_bin: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        /// Override the generated patch ID with 32 hexadecimal digits
        #[arg(long)]
        patch_id: Option<String>,
    },
    /// Install the collector and select it for the next boot
    ArmCollect {
        efi_path: PathBuf,
        #[command(flatten)]
        options: BootOptions,
    },
    /// Validate a staged patch and arm one-shot BootNext for the EFI applier
    ArmApply {
        efi_path: PathBuf,
        #[command(flatten)]
        options: BootOptions,
    },
    /// Remove installed EFI application files after their one-shot boot
    Cleanup {
        #[command(flatten)]
        options: BootOptions,
    },
    /// Inspect the apply result and inventory full variable backups
    InspectResult { formshift_dir: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Markdown,
}

#[derive(Args)]
struct BootOptions {
    #[arg(long)]
    esp: Option<PathBuf>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("formshift: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Action) -> Result<()> {
    match command {
        Action::Parse {
            snapshot_dir,
            out,
            format,
        } => {
            let snapshot = Snapshot::load(&snapshot_dir)?;
            let mut output: Box<dyn Write> = match out {
                Some(path) => Box::new(fs::File::create(path)?),
                None => Box::new(io::stdout().lock()),
            };
            match format {
                OutputFormat::Json => print_json(&mut output, &snapshot.catalog),
                OutputFormat::Markdown => {
                    output.write_all(snapshot.catalog.markdown().as_bytes())?;
                    output.flush()?;
                    Ok(())
                }
            }
        }
        Action::Search {
            snapshot_or_catalog,
            query,
            hidden_only,
            json,
        } => {
            let catalog: Catalog = if snapshot_or_catalog.is_dir() {
                Snapshot::load(&snapshot_or_catalog)?.catalog
            } else {
                serde_json::from_slice(&read(snapshot_or_catalog)?)?
            };
            let hits = catalog.search(&query, hidden_only);
            let mut output = io::stdout().lock();
            if json {
                print_json(&mut output, &hits)
            } else {
                output.write_all(catalog::search_table(&hits).as_bytes())?;
                Ok(())
            }
        }
        Action::Stage {
            patch_json,
            snapshot,
            out_dir,
            dry_run,
            patch_id,
        } => stage::run(
            &patch_json,
            &snapshot,
            &out_dir,
            dry_run,
            patch_id.as_deref(),
        ),
        Action::Rollback {
            backup_bin,
            snapshot,
            out_dir,
            dry_run,
            patch_id,
        } => stage::rollback(
            &backup_bin,
            &snapshot,
            &out_dir,
            dry_run,
            patch_id.as_deref(),
        ),
        Action::ArmCollect { efi_path, options } => arm(&efi_path, options, false),
        Action::ArmApply { efi_path, options } => arm(&efi_path, options, true),
        Action::Cleanup { options } => boot::cleanup(
            options.esp.as_deref(),
            options.name.as_deref(),
            options.dry_run,
        ),
        Action::InspectResult { formshift_dir } => inspect(&formshift_dir),
    }
}

fn arm(efi: &Path, options: BootOptions, apply: bool) -> Result<()> {
    boot::arm(
        efi,
        options.esp.as_deref(),
        options.name.as_deref(),
        options.dry_run,
        apply,
    )
}

fn inspect(dir: &Path) -> Result<()> {
    let result: serde_json::Value = serde_json::from_slice(&read(dir.join("apply_result.json"))?)?;
    let backups = dir.join("backups");
    let mut paths = Vec::new();
    match fs::read_dir(backups) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    let backup = entry.path().join("backup.bin");
                    if backup.try_exists()? {
                        paths.push(backup);
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    paths.sort();
    let mut inventory = Vec::new();
    for path in paths {
        // F1 ← D1, D3
        let archive = VarsArchive::decode(&read(&path)?)
            .map_err(|error| invalid(format!("{}: {error}", path.display())))?;
        inventory.push(serde_json::json!({
            "path": path.strip_prefix(dir)?,
            "variables": archive.entries.iter().map(Variable::from).collect::<Vec<_>>(),
        }));
    }
    print_json(
        &mut io::stdout().lock(),
        &serde_json::json!({
            "apply_result": result,
            "backups": inventory,
        }),
    )
}

fn print_json(out: &mut impl Write, value: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let path = path.as_ref();
    fs::read(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod test_support {
    use super::*;

    pub struct TestDir(pub PathBuf);

    impl TestDir {
        pub fn new() -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
            fs::create_dir_all(&root).unwrap();
            let id = stage::random_id().unwrap();
            let dir = root.join(format!("formshift-test-{}", bytes::hex(&id)));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
