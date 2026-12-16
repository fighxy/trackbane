//! Trackbane tracker database: Ghostery `trackerdb.json` schema, compiler and fast lookup.
//!
//! Data source: Ghostery Tracker Database (<https://github.com/ghostery/trackerdb>),
//! licensed under CC-BY-NC-SA-4.0.

mod convert;
mod db;
mod raw;

pub use db::{
    ARTIFACT_MAGIC, Category, DataError, Database, DomainEntry, FilterEntry, HostMatch,
    Organization, Pattern, normalize_host,
};
