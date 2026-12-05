#![forbid(unsafe_code)]

mod blackbox;
mod commands;
mod config;
mod history;
mod oc_baseline;
mod store;
mod telemetry;

fn main() {
    std::process::exit(commands::run_cli(std::env::args().collect()));
}
