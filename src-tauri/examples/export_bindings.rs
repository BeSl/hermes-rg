//! Перегенерирует `src/bindings.ts`: `pnpm gen:bindings`.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(hermes_rg_lib::BINDINGS_PATH);
    match hermes_rg_lib::export_bindings(&path) {
        Ok(()) => {
            println!("привязки записаны: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("не удалось сгенерировать привязки: {e}");
            ExitCode::FAILURE
        }
    }
}
