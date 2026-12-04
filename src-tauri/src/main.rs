// В release-сборке не открывать консольное окно на Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    hermes_rg_lib::run();
}
