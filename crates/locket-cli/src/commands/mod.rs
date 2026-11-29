//! CLI command implementations grouped by domain.

pub mod agent;
pub mod audit;
pub mod check;
pub mod ci;
pub mod command_help;
pub mod config;
pub mod debug;
pub mod default_home;
pub mod diagnostics;
pub mod discovery;
pub mod exec;
pub mod fleet;
pub mod grant_batch;
pub mod hook;
mod legacy_automation_clients;
pub mod legacy_items;
pub mod mcp;
pub mod parity;
pub mod policy;
pub mod policy_approval;
pub mod project;
pub mod scan;
pub mod secrets;
pub mod team;
pub mod trust;
pub mod vault;
