//! Request and response envelope types exchanged over the v1 protocol.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::Zeroize as _;

use crate::PROTOCOL_VERSION;
use crate::error::ProtocolError;
use crate::method::AgentMethod;

// Agents of the same release built before operation-bound unlocks must
// reject these requests instead of silently ignoring the reason.
pub const EXECUTION_UNLOCK_CLIENT_VERSION: &str =
    concat!(env!("CARGO_PKG_VERSION"), "/execution-unlock");

pub fn is_execution_unlock(method: AgentMethod, payload: &Value) -> bool {
    matches!(method, AgentMethod::Unlock | AgentMethod::UnlockBatch)
        && payload.get("reason_detail").is_some_and(Value::is_string)
}

/// JSON request envelope sent after the v1 length prefix.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct RequestEnvelope {
    /// Protocol version.
    pub v: u16,
    /// Client-generated request id.
    pub id: String,
    /// Method name.
    pub kind: String,
    /// Method payload.
    pub payload: Value,
    /// The client release this write is bound to. An agent refuses a request
    /// whose `client_version` is not its own build version
    /// (`AgentVersionMismatch`), so a write the CLI checked against one agent
    /// cannot land on another agent version started after the check.
    /// [`Self::new`] sets it on the writes that bind; other requests omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
}

impl std::fmt::Debug for RequestEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestEnvelope")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("payload", &"[redacted]")
            .field("client_version", &self.client_version)
            .finish()
    }
}

impl Drop for RequestEnvelope {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.payload);
    }
}

fn zeroize_json_value(root: &mut Value) {
    let mut stack = vec![root];
    while let Some(value) = stack.pop() {
        match value {
            Value::String(secret) => secret.zeroize(),
            Value::Array(items) => stack.extend(items.iter_mut()),
            Value::Object(map) => stack.extend(map.values_mut()),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

impl RequestEnvelope {
    /// Creates a v1 request envelope for a typed method. Protected writes
    /// (see [`binds_client_version`]) carry this build's version.
    #[must_use]
    pub fn new(id: impl Into<String>, method: AgentMethod, payload: Value) -> Self {
        let client_version = if is_execution_unlock(method, &payload) {
            Some(EXECUTION_UNLOCK_CLIENT_VERSION.to_owned())
        } else {
            binds_client_version(method, &payload).then(|| crate::BUILD_VERSION.to_owned())
        };
        Self {
            v: PROTOCOL_VERSION,
            id: id.into(),
            kind: method.as_str().to_owned(),
            payload,
            client_version,
        }
    }

    /// Returns the validated typed method.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnknownMethod`] when `kind` is not a supported
    /// v1 method name.
    pub fn method(&self) -> Result<AgentMethod, ProtocolError> {
        self.kind.parse().map_err(ProtocolError::UnknownMethod)
    }
}

/// Whether a `method` request with `payload` binds to the client's version.
///
/// This covers protected writes, `UnlockBatch` with `all`, and unlocks that
/// carry a reason for a specific execution.
#[must_use]
pub fn binds_client_version(method: AgentMethod, payload: &Value) -> bool {
    match method {
        AgentMethod::ImportDotenv
        | AgentMethod::RecordEnvArchive
        | AgentMethod::CreateProfile
        | AgentMethod::RequestGrant
        | AgentMethod::RequestGrantBatch
        | AgentMethod::ReserveRunAudit
        | AgentMethod::RecordRunPolicy
        | AgentMethod::ApproveCommandPolicies => true,
        AgentMethod::UnlockBatch if payload.get("all").and_then(Value::as_bool) == Some(true) => {
            true
        }
        AgentMethod::Unlock | AgentMethod::UnlockBatch => is_execution_unlock(method, payload),
        _ => false,
    }
}

/// JSON response envelope sent after the v1 length prefix.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ResponseEnvelope {
    /// Successful response.
    Success(SuccessEnvelope),
    /// Error response.
    Error(ErrorEnvelope),
}

fn deserialize_ok<'de, const EXPECTED: bool, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    let ok = bool::deserialize(deserializer)?;
    if ok != EXPECTED {
        return Err(serde::de::Error::custom("response status does not match its body"));
    }
    Ok(ok)
}

/// Successful response envelope.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct SuccessEnvelope {
    /// Protocol version.
    pub v: u16,
    /// Request id being answered.
    pub id: String,
    /// Success marker.
    #[serde(deserialize_with = "deserialize_ok::<true, _>")]
    pub ok: bool,
    /// Response payload.
    pub payload: Value,
}

impl std::fmt::Debug for SuccessEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SuccessEnvelope")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("payload", &"[redacted]")
            .finish()
    }
}

impl SuccessEnvelope {
    /// Creates a successful v1 response.
    #[must_use]
    pub fn new(id: impl Into<String>, payload: Value) -> Self {
        Self { v: PROTOCOL_VERSION, id: id.into(), ok: true, payload }
    }

    /// Borrows the payload value.
    #[must_use]
    pub const fn payload(&self) -> &Value {
        &self.payload
    }
}

/// Error response envelope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorEnvelope {
    /// Protocol version.
    pub v: u16,
    /// Request id being answered.
    pub id: String,
    /// Success marker. Always false for this variant.
    #[serde(deserialize_with = "deserialize_ok::<false, _>")]
    pub ok: bool,
    /// Typed Locket error name.
    pub error: String,
    /// Redacted safe message.
    pub message: String,
    /// Whether the client may retry the request unchanged.
    pub retryable: bool,
}

impl ErrorEnvelope {
    /// Creates a redacted v1 error response.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        error: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: id.into(),
            ok: false,
            error: error.into(),
            message: message.into(),
            retryable,
        }
    }
}
