//! Thin Rust `std` shell over `haligward-core` + `haligward-wire`: transactional config engine,
//! hashed gitops repo cache, 4-harness managed-home materializer, fail-closed `providers.*` runner,
//! and shared `agentapi` engine (`SPEC-021`, `SPEC-022`).
#![forbid(unsafe_code)]

pub mod gitops;
pub mod profiles;
pub mod homes;
pub mod launch;
