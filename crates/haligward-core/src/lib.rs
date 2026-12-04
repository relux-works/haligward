//! Verified Haligward protocol core (`SPEC-021`, `SPEC-022`): pure `#![no_std]`,
//! zero-dependency, `#![forbid(unsafe_code)]` kernel extracted to Lean 4.36.0 via Charon + Aeneas.
#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::if_same_then_else)]

pub mod types;

pub use types::*;
