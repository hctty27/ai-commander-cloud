#[cfg(not(feature = "connection-profile"))]
compile_error!("cloud-connection requires connection-profile");
include!("../server_entrypoint.rs");
