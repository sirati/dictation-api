//! DDP 0.1 Provider protocol messages (`ddp-provider.schema.json`, RFC §7).

use crate::types::{
    ApplicationInfo, DictationContext, EmptyOk, HelloReply, LiveTranscript, LiveTranscriptEdit,
    ProviderStatus, Transcript, VisualizationFrame, deserialize_optional_non_null,
    deserialize_required_nullable,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Provider pipeline role declared on `hello` (RFC §7.1). Defaults to `Capture` when omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRole {
    #[default]
    Capture,
    Processor,
}

/// Reply payload to Provider `begin` (RFC §7.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct BeginReply {
    pub session: String,
}

/// Provider-to-Broker command payload (tagged by `"op"`, RFC §7).
#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ProviderRequest {
    Hello {
        major: u32,
        minor: u32,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ProviderRole>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        post_process: Option<bool>,
    },
    Cancel {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ProviderRequestWire {
    Hello {
        major: u32,
        minor: u32,
        name: String,
        #[serde(default, deserialize_with = "deserialize_optional_non_null")]
        role: Option<ProviderRole>,
        #[serde(default)]
        features: Vec<String>,
    },
    Begin,
    StartResult {
        session: String,
        accepted: bool,
        #[serde(default)]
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
        request_id: u64,
        accepted: bool,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
    Complete {
        session: String,
        transcript: Transcript,
        #[serde(default, deserialize_with = "deserialize_optional_non_null")]
        post_process: Option<bool>,
    },
    Cancel {
        session: String,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
}

impl<'de> Deserialize<'de> for ProviderRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match ProviderRequestWire::deserialize(deserializer)? {
            ProviderRequestWire::Hello {
                major,
                minor,
                name,
                role,
                features,
            } => Self::Hello {
                major,
                minor,
                name,
                role,
                features,
            },
            ProviderRequestWire::Begin => Self::Begin,
            ProviderRequestWire::StartResult {
                session,
                accepted,
                message,
            } => Self::StartResult {
                session,
                accepted,
                message,
            },
            ProviderRequestWire::Visualization { session, frame } => {
                Self::Visualization { session, frame }
            }
            ProviderRequestWire::LiveTranscript {
                session,
                transcript,
            } => Self::LiveTranscript {
                session,
                transcript,
            },
            ProviderRequestWire::Status { session, status } => Self::Status { session, status },
            ProviderRequestWire::Heartbeat { session } => Self::Heartbeat { session },
            ProviderRequestWire::ResolveEnd {
                session,
                request_id,
                accepted,
                code,
                message,
            } => Self::ResolveEnd {
                session,
                request_id,
                accepted,
                code,
                message,
            },
            ProviderRequestWire::Complete {
                session,
                transcript,
                post_process,
            } => Self::Complete {
                session,
                transcript,
                post_process,
            },
            ProviderRequestWire::Cancel {
                session,
                code,
                message,
            } => Self::Cancel {
                session,
                code,
                message,
            },
        })
    }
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

/// Broker-to-Provider event frame (tagged by `"event"`, RFC §7.6).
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ProcessSession {
        session: String,
        transcript: Transcript,
        #[ts(type = "number")]
        last_revision: u64,
        captured: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<ApplicationInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latest_edit: Option<LiveTranscriptEdit>,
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
    LiveTranscriptEdit {
        session: String,
        edit: LiveTranscriptEdit,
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
        transcript: Option<Transcript>,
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
        #[serde(default)]
        reason: Option<String>,
    },
    ProcessSession {
        session: String,
        transcript: Transcript,
        last_revision: u64,
        captured: bool,
        #[serde(default)]
        target: Option<ApplicationInfo>,
        #[serde(default)]
        context: Option<DictationContext>,
        #[serde(default)]
        latest_edit: Option<LiveTranscriptEdit>,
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
    LiveTranscriptEdit {
        session: String,
        edit: LiveTranscriptEdit,
    },
    EndRequested {
        session: String,
        request_id: u64,
    },
    Finished {
        session: String,
        applied: bool,
        #[serde(default)]
        transcript: Option<Transcript>,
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
                reason,
            } => Self::StartSession {
                session,
                captured,
                target,
                context,
                features,
                reason,
            },
            ProviderEventWire::ProcessSession {
                session,
                transcript,
                last_revision,
                captured,
                target,
                context,
                latest_edit,
                features,
            } => Self::ProcessSession {
                session,
                transcript,
                last_revision,
                captured,
                target,
                context,
                latest_edit,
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
            ProviderEventWire::LiveTranscriptEdit { session, edit } => {
                Self::LiveTranscriptEdit { session, edit }
            }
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
                transcript,
                message,
            } => Self::Finished {
                session,
                applied,
                transcript,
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
                | "process_session"
                | "target_updated"
                | "context"
                | "live_transcript_edit"
                | "end_requested"
                | "finished"
                | "ended"
                | "disconnected"
        )
    }
}
