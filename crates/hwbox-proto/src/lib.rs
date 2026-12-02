#![forbid(unsafe_code)]

pub mod api;
pub mod fault;
pub mod hash;
pub mod ingest;
pub mod report;
pub mod udp;

pub const PRODUCT_NAME: &str = "hwbox";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");
