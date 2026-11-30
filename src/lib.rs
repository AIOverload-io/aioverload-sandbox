//! Agent sandbox for AiOverload: container environments for agents, driven by
//! declarative manifests, isolation by default.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod events;
pub mod exec;
pub mod isolation;
pub mod manifest;
pub mod orchestrator;
pub mod services;
pub mod toolsets;

pub use aioverload_shared::SharedResult;
