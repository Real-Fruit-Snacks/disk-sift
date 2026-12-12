//! Core of disk-sift: a fast drive scanner, an installed-app inventory, and
//! rules that turn both into removal suggestions.
//!
//! Windows only.

pub mod actions;
pub mod apps;
pub mod breakdown;
pub mod cache;
pub mod diff;
pub mod drives;
pub mod dupes;
pub mod elevate;
pub mod forensics;
pub mod mcp;
pub mod mft;
pub mod ntdir;
pub mod optimize;
pub mod plans;
pub mod policy;
pub mod rules;
pub mod scan;
pub mod search;
pub mod tree;
pub mod usage;

pub use scan::{scan, Progress, ScanMethod, ScanOptions, ScanResult};
pub use tree::{Node, Tree};
