//! DDP 0.1 Provider protocol messages (`ddp-provider.schema.json`, RFC §7).

use crate::types::{
    ApplicationInfo, DictationContext, EmptyOk, HelloReply, LiveTranscript, ProviderStatus,
    Transcript, VisualizationFrame, deserialize_required_nullable,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Reply payload to Provider `begin` (RFC §7.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct BeginReply {
    pub session: String,
}

/// Provider-to-Broker command payload (tagged by `"op"`, RFC §7).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, TS)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ProviderRequest {
    Hello {
        major: u32,
        minor: u32,
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    Begin,
    StartResult {
        session: String,
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Visualization {
        session: String,
        frame: VisualizationFrame,
    },
    LiveTranscript {
        session: String,
        transcript: LiveTranscript,
    },
    Status {
        session: String,
        status: ProviderStatus,
    },
    Heartbeat {
        session: String,
    },
    ResolveEnd {
        session: String,
        #[ts(type = "number")]
        request_id: u64,
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Complete {
        session: String,
        transcript: Transcript,
    },
    Cancel {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

/// Flat Provider wire command `{ "id": UInt32, "op": "...", ... }`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, TS)]
pub struct ProviderCommand {
    pub id: u32,
    #[serde(flatten)]
    pub request: ProviderRequest,
}

/// Union of reply payloads for Provider commands (for TypeScript export).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
#[serde(untagged)]
pub enum ProviderReply {
    Hello(HelloReply),
    Begin(BeginReply),
    Empty(EmptyOk),
}

/// Broker-to-Provider event frame (tagged by `"event"`, RFC §7.5).
#[derive(Debug, Clone, Serialize, PartialEq, Eq, TS)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProviderEvent {
    StartSession {
        session: String,
        captured: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<ApplicationInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
        features: Vec<String>,
    },
    TargetUpdated {
        session: String,
        captured: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<ApplicationInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
        features: Vec<String>,
    },
    Context {
        session: String,
        /// Required on the wire even when `null` (clears context).
        context: Option<DictationContext>,
    },
    EndRequested {
        session: String,
        #[ts(type = "number")]
        request_id: u64,
    },
    Finished {
        session: String,
        applied: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Ended {
        session: String,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Disconnected {
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum ProviderEventWire {
    StartSession {
        session: String,
        captured: bool,
        #[serde(default)]
        target: Option<ApplicationInfo>,
        #[serde(default)]
        context: Option<DictationContext>,
        features: Vec<String>,
    },
    TargetUpdated {
        session: String,
        captured: bool,
        #[serde(default)]
        target: Option<ApplicationInfo>,
        #[serde(default)]
        context: Option<DictationContext>,
        features: Vec<String>,
    },
    Context {
        session: String,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        context: Option<DictationContext>,
    },
    EndRequested {
        session: String,
        request_id: u64,
    },
    Finished {
        session: String,
        applied: bool,
        #[serde(default)]
        message: Option<String>,
    },
    Ended {
        session: String,
        code: String,
        #[serde(default)]
        message: Option<String>,
    },
    Disconnected {
        code: String,
        #[serde(default)]
        message: Option<String>,
    },
}

impl<'de> Deserialize<'de> for ProviderEvent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match ProviderEventWire::deserialize(deserializer)? {
            ProviderEventWire::StartSession {
                session,
                captured,
                target,
                context,
                features,
            } => Self::StartSession {
                session,
                captured,
                target,
                context,
                features,
            },
            ProviderEventWire::TargetUpdated {
                session,
                captured,
                target,
                context,
                features,
            } => Self::TargetUpdated {
                session,
                captured,
                target,
                context,
                features,
            },
            ProviderEventWire::Context { session, context } => Self::Context { session, context },
            ProviderEventWire::EndRequested {
                session,
                request_id,
            } => Self::EndRequested {
                session,
                request_id,
            },
            ProviderEventWire::Finished {
                session,
                applied,
                message,
            } => Self::Finished {
                session,
                applied,
                message,
            },
            ProviderEventWire::Ended {
                session,
                code,
                message,
            } => Self::Ended {
                session,
                code,
                message,
            },
            ProviderEventWire::Disconnected { code, message } => {
                Self::Disconnected { code, message }
            }
        })
    }
}

impl ProviderEvent {
    /// Returns true if `name` is one of the DDP 0.1 Provider event names.
    pub fn is_known_event_name(name: &str) -> bool {
        matches!(
            name,
            "start_session"
                | "target_updated"
                | "context"
                | "end_requested"
                | "finished"
                | "ended"
                | "disconnected"
        )
    }
}
