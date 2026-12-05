//! ArchiveForge: open, browse, extract and create archives safely.
//!
//! The logic lives in this library so it can be tested; `main.rs` only reads
//! the command line and starts the window.
pub mod checksum;
pub mod cli;
pub mod codepage;
pub mod context_menu;
pub mod convert;
pub mod create;
pub mod demo;
pub mod extract;
pub mod formats;
pub mod handoff;
pub mod jobs;
pub mod model;
pub mod multivol;
pub mod passwords;
pub mod repair;
pub mod safety;
pub mod selftest;
pub mod settings;
pub mod sfx;
pub mod shell;
pub mod sys;
pub mod ui;
pub mod update;
pub mod util;

#[cfg(test)]
mod tests;
