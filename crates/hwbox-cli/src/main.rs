#![forbid(unsafe_code)]

mod archive_budget;
mod archive_writer;
mod blackbox;
mod commands;
mod config;
mod context_ingest;
mod forensics;
mod history;
mod kdump_ownership;
mod oc_baseline;
mod store;
mod telemetry;

fn main() {
    std::process::exit(commands::run_cli(std::env::args().collect()));
}
