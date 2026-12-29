use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Unified gateway error mapped to OpenAI-compatible JSON error payloads.
#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Upstream error ({status}): {message}")]
    UpstreamError { status: StatusCode, message: String },

    #[error("Database error: {0}")]
    DatabaseError(String),

    #[error("Internal error: {0}")]
    InternalError(String),
}

impl From<rusqlite::Error> for GatewayError {
    fn from(err: rusqlite::Error) -> Self {
        Self::DatabaseError(err.to_string())
    }
}

impl From<anyhow::Error> for GatewayError {
    fn from(err: anyhow::Error) -> Self {
        Self::InternalError(err.to_string())
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let (status, err_type, code, message) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "invalid_request_error", "bad_request", msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "authentication_error", "unauthorized", msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "permission_error", "forbidden", msg),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found_error", "not_found", msg),
            Self::UpstreamError { status, message } => (status, "upstream_error", "upstream_error", message),
            Self::DatabaseError(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "gateway_database_error",
                "database_error",
                msg,
            ),
            Self::InternalError(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "gateway_internal_error",
                "internal_error",
                msg,
            ),
        };

        let body = json!({
            "error": {
                "message": message,
                "type": err_type,
                "code": code
            }
        });

        (status, Json(body)).into_response()
    }
}
