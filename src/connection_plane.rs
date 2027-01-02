//! Deployment roles on the existing authenticated cluster transport.
//! Keep direct, authenticated peer transfer/result paths reachable on both
//! roles while rejecting accidental public routes at the serving instance.
use anyhow::{Result, ensure};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceRole {
    Unified,
    Business,
    Connection,
}

impl ServiceRole {
    fn parse(value: &str, clustered: bool) -> Result<Self> {
        let role = match value {
            "unified" => Self::Unified,
            "business" => Self::Business,
            "connection" => Self::Connection,
            _ => anyhow::bail!("AIC_SERVICE_ROLE must be unified, business or connection"),
        };
        ensure!(
            role == Self::Unified || clustered,
            "split service roles require the PostgreSQL/NATS cluster"
        );
        Ok(role)
    }

    // Split binaries have a fixed compile-time role. A deployment may keep
    // the existing role variable, but it cannot change the compiled role.
    fn compiled_role() -> Option<Self> {
        if cfg!(feature = "business-profile") {
            Some(Self::Business)
        } else if cfg!(feature = "connection-profile") {
            Some(Self::Connection)
        } else {
            None
        }
    }

    pub(crate) fn check_compiled_role() -> Result<()> {
        if let Some(expected) = Self::compiled_role() {
            match std::env::var("AIC_SERVICE_ROLE") {
                Ok(value) => ensure!(
                    value == expected.as_str(),
                    "AIC_SERVICE_ROLE does not match compiled Cloud role"
                ),
                Err(std::env::VarError::NotPresent) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn from_env(clustered: bool) -> Result<Self> {
        Self::check_compiled_role()?;
        let default = Self::compiled_role().unwrap_or(Self::Unified);
        match std::env::var("AIC_SERVICE_ROLE") {
            Ok(value) => Self::parse(&value, clustered),
            Err(std::env::VarError::NotPresent) => Self::parse(default.as_str(), clustered),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unified => "unified",
            Self::Business => "business",
            Self::Connection => "connection",
        }
    }

    pub(crate) fn serves_business(self) -> bool {
        self != Self::Connection
    }

    /// /file-transfer and /internal/retained-result also carry existing
    /// authenticated direct peer traffic, using the exact peer TLS address
    /// registered in PostgreSQL. Do not block these at a business owner
    /// during a mixed-version or mixed-role transition.
    fn permits(self, path: &str) -> bool {
        match self {
            Self::Unified => true,
            Self::Business => path != "/agent",
            Self::Connection => {
                path == "/agent"
                    || path == "/health/ready"
                    || path.starts_with("/file-transfer/")
                    || path.starts_with("/internal/retained-result/")
            }
        }
    }

    pub(crate) fn restrict_ingress(self, router: Router) -> Router {
        if self == Self::Unified {
            router
        } else {
            router.layer(middleware::from_fn_with_state(self, restrict))
        }
    }
}

async fn restrict(State(role): State<ServiceRole>, request: Request, next: Next) -> Response {
    if !role.permits(request.uri().path()) {
        // Role is operator-provided, never chosen by request headers.
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_config_requires_shared_cluster_for_split() {
        assert_eq!(
            ServiceRole::parse("unified", false).unwrap(),
            ServiceRole::Unified
        );
        assert!(ServiceRole::parse("business", false).is_err());
        assert!(ServiceRole::parse("connection", false).is_err());
        assert!(ServiceRole::parse("Connection", true).is_err());
        assert!(ServiceRole::parse("", true).is_err());
    }

    #[test]
    fn each_role_rejects_wrong_plane_preserving_internal_authorized_data_paths() {
        let business = ServiceRole::Business;
        let connection = ServiceRole::Connection;
        assert!(!business.permits("/agent"));
        assert!(connection.permits("/agent"));
        for path in [
            "/mcp",
            "/",
            "/token",
            "/account/login",
            "/device/approve",
            "/device/poll",
            "/install/linux.sh",
        ] {
            assert!(business.permits(path));
            assert!(!connection.permits(path));
        }
        for path in [
            "/health/ready",
            "/file-transfer/upload/id",
            "/file-transfer/download/id",
            "/file-transfer/internal-copy/id/data",
            "/internal/retained-result/id/attempt",
        ] {
            assert!(business.permits(path));
            assert!(connection.permits(path));
        }
        assert!(!connection.permits("/agent/"));
        assert!(!connection.permits("/file-transfer-lookalike/upload/id"));
    }
}
