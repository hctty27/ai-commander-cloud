#[cfg(all(feature = "business-profile", feature = "connection-profile"))]
compile_error!("Cloud service profiles are mutually exclusive; build them separately");

mod abuse;
mod account_auth;
mod account_http;
mod account_mail;
mod call_results;
mod call_retention;
pub mod calls;
mod cimd;
pub mod cluster_operator;
mod connection_plane;
pub mod db;
mod device_binding;
mod device_groups;
#[allow(dead_code)]
mod device_memory;
mod ingress;
mod membership;
pub mod named_server;
mod oauth_db;
pub mod oauth_issuer;
pub mod oauth_resource;
mod oidc_login;
mod operator_admin_store;
pub mod relay;
#[path = "file_transfer_resources.rs"]
mod resources;
mod shared_space_http;
#[allow(dead_code)]
mod shared_spaces;
mod storage;
pub mod support;
mod tenant_migration;
mod tenant_scope;
pub mod tls;
mod usage;

pub use ai_commander_protocol::{inventory, local_tool_catalog, public_net, tls_client, wire};
pub use storage::migrate::run as migrate_sqlite_to_postgres;
