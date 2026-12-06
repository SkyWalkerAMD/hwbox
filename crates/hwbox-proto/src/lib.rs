#![forbid(unsafe_code)]

pub mod api;
pub mod fault;
pub mod hash;
pub mod ingest;
pub mod report;
pub mod udp;

pub const PRODUCT_NAME: &str = "hwbox";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use report::{
    BundleIndexEntry, BundleIndexV1, HostIdentity, LiveSnapshotV1, UserspaceCrashSummary,
    BUNDLE_INDEX_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
};
