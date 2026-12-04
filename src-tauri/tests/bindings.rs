//! Проверяет, что закоммиченные TS-привязки совпадают с Rust-командами (задача 1.5).

use std::fs;
use std::path::PathBuf;

fn normalize(s: &str) -> String {
    s.replace("\r\n", "\n").trim_end().to_owned()
}

#[test]
fn bindings_are_up_to_date() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let committed_path = manifest.join(hermes_rg_lib::BINDINGS_PATH);
    // Каталог Cargo внутри target/: не зависит от прав на %TEMP%.
    let generated_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hrg-bindings-{}.ts", std::process::id()));

    hermes_rg_lib::export_bindings(&generated_path).expect("экспорт привязок");
    let generated = fs::read_to_string(&generated_path).expect("чтение сгенерированных привязок");
    let _ = fs::remove_file(&generated_path);
    let committed = fs::read_to_string(&committed_path).unwrap_or_default();

    assert!(
        normalize(&generated) == normalize(&committed),
        "src/bindings.ts устарел относительно Rust-команд: выполните `pnpm gen:bindings` и закоммитьте результат"
    );
}
