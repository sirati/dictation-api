//! Shared DDP 0.1 discovery, metadata, relay, and error types (`ddp-common.schema.json`).

use crate::{
    constants::status_states,
    validation::{ValidationError, validate_endpoint, validate_hello_reply},
};
use serde::{Deserialize, Deserializer, Serialize};
use ts_rs::TS;

/// Helper for fields that are required on the wire even when their value is `null`.
///
/// Without `#[serde(deserialize_with = ...)]`, `serde_derive` treats missing `Option<T>`
/// fields as `None`. Using this helper causes missing fields to fail deserialization while
/// explicit `null` deserializes to `None`.
pub(crate) fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Helper for fields that are optional when omitted, but MUST NOT be explicitly `null`.
///
/// Combine with `#[serde(default, deserialize_with = "deserialize_optional_non_null")]`:
/// when the field is absent, `default` produces `None`; when present, `T::deserialize`
/// runs directly so an explicit `null` is rejected.
pub(crate) fn deserialize_optional_non_null<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Local IPC transport advertised in `endpoint.json` (RFC §3.1, §3.2).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, TS)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Unix,
    NamedPipe,
}

/// Protocol peer role determining which Broker endpoint is connected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, TS)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Consumer,
    Provider,
}

/// Per-user Broker discovery file (`$DICTATION_API_HOME/endpoint.json`, RFC §3.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct Endpoint {
    pub major: u32,
    pub minor: u32,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

impl Endpoint {
    /// Validate this endpoint against DDP 0.1 discovery rules (RFC §3.2).
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_endpoint(self)
    }

    /// Return the endpoint path for the given role, if present.
    pub fn path_for(&self, role: Role) -> Option<&str> {
        match role {
            Role::Consumer => self.consumer.as_deref(),
            Role::Provider => self.provider.as_deref(),
        }
    }
}

/// Consumer application metadata supplied on `hello` (RFC §2.3).
/// OS process IDs MUST NOT be included.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ApplicationInfo {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_png: Option<String>,
}

/// Display-only animation telemetry (RFC §5.4.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, TS)]
pub struct VisualizationFrame {
    pub level: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bands: Option<Vec<f64>>,
}

/// Non-authoritative revisable partial transcript preview (RFC §5.4.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct LiveTranscript {
    #[ts(type = "number")]
    pub revision: u64,
    pub stable: String,
    pub tentative: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub acked_edit_revision: Option<u64>,
}

/// Consumer-supplied full-snapshot user edit of the active live transcript span (RFC §5.4.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct LiveTranscriptEdit {
    #[ts(type = "number")]
    pub edit_revision: u64,
    #[ts(type = "number")]
    pub base_revision: u64,
    pub text: String,
}

/// Session phase reported in `ProviderStatus` and `SessionStatus` (RFC §5.4.3).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, TS)]
#[serde(rename_all = "snake_case")]
pub enum SessionPhase {
    Capturing,
    Processing,
}

/// Operational status reported atomically by a Provider (RFC §5.4.3).
///
/// Providers MUST NOT include the Broker-stamped `stalled` property.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, TS)]
pub struct ProviderStatus {
    pub phase: SessionPhase,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl<'de> Deserialize<'de> for ProviderStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProviderStatusVisitor;

        impl<'de> serde::de::Visitor<'de> for ProviderStatusVisitor {
            type Value = ProviderStatus;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a ProviderStatus object without 'stalled'")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut phase: Option<SessionPhase> = None;
                let mut state: Option<String> = None;
                let mut code: Option<Option<String>> = None;
                let mut retry_after_ms: Option<Option<u32>> = None;
                let mut message: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "stalled" => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                            return Err(serde::de::Error::custom(
                                "ProviderStatus must not contain 'stalled'",
                            ));
                        }
                        "phase" => {
                            if phase.is_some() {
                                return Err(serde::de::Error::duplicate_field("phase"));
                            }
                            phase = Some(map.next_value()?);
                        }
                        "state" => {
                            if state.is_some() {
                                return Err(serde::de::Error::duplicate_field("state"));
                            }
                            state = Some(map.next_value()?);
                        }
                        "code" => {
                            if code.is_some() {
                                return Err(serde::de::Error::duplicate_field("code"));
                            }
                            code = Some(map.next_value()?);
                        }
                        "retry_after_ms" => {
                            if retry_after_ms.is_some() {
                                return Err(serde::de::Error::duplicate_field("retry_after_ms"));
                            }
                            retry_after_ms = Some(map.next_value()?);
                        }
                        "message" => {
                            if message.is_some() {
                                return Err(serde::de::Error::duplicate_field("message"));
                            }
                            message = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                let phase = phase.ok_or_else(|| serde::de::Error::missing_field("phase"))?;
                let state = state.ok_or_else(|| serde::de::Error::missing_field("state"))?;
                Ok(ProviderStatus {
                    phase,
                    state,
                    code: code.flatten(),
                    retry_after_ms: retry_after_ms.flatten(),
                    message: message.flatten(),
                })
            }
        }

        deserializer.deserialize_map(ProviderStatusVisitor)
    }
}

/// Operational status delivered to Consumers with Broker-stamped `stalled` (RFC §5.4.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct SessionStatus {
    pub phase: SessionPhase,
    pub state: String,
    pub stalled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl SessionStatus {
    /// Initial `SessionStatus` when a session enters `Capturing` (RFC §5.1).
    pub fn initial_capturing() -> Self {
        Self {
            phase: SessionPhase::Capturing,
            state: status_states::OK.to_string(),
            stalled: false,
            code: None,
            retry_after_ms: None,
            message: None,
        }
    }

    /// Construct a `SessionStatus` from a `ProviderStatus` and Broker stall state.
    pub fn from_provider(status: ProviderStatus, stalled: bool) -> Self {
        Self {
            phase: status.phase,
            state: status.state,
            stalled,
            code: status.code,
            retry_after_ms: status.retry_after_ms,
            message: status.message,
        }
    }
}

/// Final authoritative transcript delivered to the owning Consumer (RFC §5.4.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct Transcript {
    pub text: String,
    #[serde(default)]
    pub submit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub acked_edit_revision: Option<u64>,
}

/// One typed context entry supplied by a Consumer (RFC §5.4.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ContextItem {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    pub text: String,
}

/// Optional Consumer-supplied input and view context snapshot (RFC §5.4.5).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct DictationContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<ContextItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vocabulary: Option<Vec<String>>,
}

/// Structured command error returned inside `{ "id": ..., "error": ... }` (RFC §8.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

/// Reply payload to `hello` on both Consumer and Provider connections (RFC §4.1, §5.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct HelloReply {
    pub major: u32,
    pub minor: u32,
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_levels: Option<Vec<String>>,
}

impl HelloReply {
    /// Validate this `hello` reply against DDP 0.1 schema and bounds (RFC §4.1, §5.5).
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_hello_reply(self)
    }
}

/// Empty success payload `{}` for commands without reply fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct EmptyOk {}

/// Wire error response envelope `{ "id": UInt32, "error": ApiError }`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ErrorResponse {
    pub id: u32,
    pub error: ApiError,
}

/// Payload fields of a terminal `ended` event (RFC §8.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct EndedEvent {
    pub session: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Payload fields of a connection-level `disconnected` event (RFC §8.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct DisconnectedEvent {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
