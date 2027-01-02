#[cfg(any(feature = "business-profile", feature = "connection-profile"))]
compile_error!("server is the unified binary; build the dedicated split target instead");
include!("../server_entrypoint.rs");
