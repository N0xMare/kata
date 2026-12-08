//! Library surface of `kata-control` exposing durable-authority locks and
//! offline administration operations (`config check`, `backup`, `restore`,
//! `upgrade`, `repair-nucleus`, `node environment release`) for both the
//! `kata-control` binary and its integration test suite.

#![forbid(unsafe_code)]

pub mod admin;
pub(crate) mod authority_file;
pub mod backup_spool;
pub mod build_info;
pub mod data_dir_lock;
