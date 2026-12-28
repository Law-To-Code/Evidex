#![forbid(unsafe_code)]
#![allow(
    clippy::chunks_exact_to_as_chunks,
    clippy::collapsible_if,
    clippy::collapsible_str_replace,
    clippy::if_same_then_else,
    clippy::manual_find,
    clippy::manual_flatten,
    clippy::manual_range_patterns,
    clippy::needless_option_as_deref,
    clippy::needless_range_loop,
    clippy::only_used_in_recursion,
    clippy::redundant_closure,
    clippy::type_complexity,
    clippy::unnecessary_unwrap
)]
//! Pure-Rust implementation of Evidex discovery (Wave 3).

pub mod answers;
pub mod build;
pub mod classify;
pub mod detect;
pub mod evidence_brief;
pub mod findings;
pub mod five_op;
pub mod forms;
pub mod hcl;
pub mod html;
pub mod ids;
pub mod lineage;
pub mod live;
pub mod model;
pub mod models;
pub mod py_ast;
pub mod python_code;
pub mod python_index;
pub mod questions;
pub mod run;
pub mod sqlite;
pub mod terraform;
pub mod trace;
pub mod walk;

pub use model::{Collected, Column, Failure, Match};

pub use model::Error;
