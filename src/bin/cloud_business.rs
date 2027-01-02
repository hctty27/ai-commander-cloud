#[cfg(not(feature = "business-profile"))]
compile_error!("cloud-business requires business-profile");
include!("../server_entrypoint.rs");
