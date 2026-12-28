//! DDP 0.1 Consumer protocol messages (`ddp-consumer.schema.json`, RFC §6).

use crate::types::{
    ApplicationInfo, DictationContext, EmptyOk, HelloReply, LiveTranscript, LiveTranscriptEdit,
    SessionStatus, Transcript, VisualizationFrame, deserialize_required_nullable,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Session descriptor returned by `start`, `accept`, and `claim` (RFC §6.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct SessionSnapshot {
    pub session: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_level: Option<String>,
    pub features: Vec<String>,
    pub status: SessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_transcript: Option<LiveTranscript>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub last_edit_revision: Option<u64>,
}

/// Strict yes/no reply to `query_active` (RFC §6.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ActiveStatusReply {
    pub active: bool,
}

/// Direct confirmation or rejection reply to `end` (RFC §6.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct EndReply {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Consumer-to-Broker command payload (tagged by `"op"`, RFC §6).
#[derive(Debug, Clone, Serialize, PartialEq, Eq, TS)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ConsumerRequest {
    Hello {
        major: u32,
        minor: u32,
        application: ApplicationInfo,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_security: Option<String>,
    },
    SetSecurity {
        /// Required on the wire even when `null` (clears standing `min_security`).
        min_security: Option<String>,
    },
    Start {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_security: Option<String>,
    },
    Accept {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
    },
    Decline {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_security: Option<String>,
    },
    QueryActive,
    Claim {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<DictationContext>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_security: Option<String>,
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
    End {
        session: String,
    },
    Ack {
        session: String,
        applied: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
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
enum ConsumerRequestWire {
    Hello {
        major: u32,
        minor: u32,
        application: ApplicationInfo,
        #[serde(default)]
        features: Vec<String>,
        #[serde(default)]
        min_security: Option<String>,
    },
    SetSecurity {
        #[serde(deserialize_with = "deserialize_required_nullable")]
        min_security: Option<String>,
    },
    Start {
        #[serde(default)]
        context: Option<DictationContext>,
        #[serde(default)]
        min_security: Option<String>,
    },
    Accept {
        session: String,
        #[serde(default)]
        context: Option<DictationContext>,
    },
    Decline {
        session: String,
        #[serde(default)]
        min_security: Option<String>,
    },
    QueryActive,
    Claim {
        #[serde(default)]
        context: Option<DictationContext>,
        #[serde(default)]
        min_security: Option<String>,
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
    End {
        session: String,
    },
    Ack {
        session: String,
        applied: bool,
        #[serde(default)]
        message: Option<String>,
    },
    Cancel {
        session: String,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
}

impl<'de> Deserialize<'de> for ConsumerRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match ConsumerRequestWire::deserialize(deserializer)? {
            ConsumerRequestWire::Hello {
                major,
                minor,
                application,
                features,
                min_security,
            } => Self::Hello {
                major,
                minor,
                application,
                features,
                min_security,
            },
            ConsumerRequestWire::SetSecurity { min_security } => Self::SetSecurity { min_security },
            ConsumerRequestWire::Start {
                context,
                min_security,
            } => Self::Start {
                context,
                min_security,
            },
            ConsumerRequestWire::Accept { session, context } => Self::Accept { session, context },
            ConsumerRequestWire::Decline {
                session,
                min_security,
            } => Self::Decline {
                session,
                min_security,
            },
            ConsumerRequestWire::QueryActive => Self::QueryActive,
            ConsumerRequestWire::Claim {
                context,
                min_security,
            } => Self::Claim {
                context,
                min_security,
            },
            ConsumerRequestWire::Context { session, context } => Self::Context { session, context },
            ConsumerRequestWire::LiveTranscriptEdit { session, edit } => {
                Self::LiveTranscriptEdit { session, edit }
            }
            ConsumerRequestWire::End { session } => Self::End { session },
            ConsumerRequestWire::Ack {
                session,
                applied,
                message,
            } => Self::Ack {
                session,
                applied,
                message,
            },
            ConsumerRequestWire::Cancel {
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

/// Flat Consumer wire command `{ "id": UInt32, "op": "...", ... }`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
pub struct ConsumerCommand {
    pub id: u32,
    #[serde(flatten)]
    pub request: ConsumerRequest,
}

/// Union of reply payloads for Consumer commands (for TypeScript export).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
#[serde(untagged)]
pub enum ConsumerReply {
    Hello(HelloReply),
    Session(SessionSnapshot),
    ActiveStatus(ActiveStatusReply),
    End(EndReply),
    Empty(EmptyOk),
}

/// Broker-to-Consumer event frame (tagged by `"event"`, RFC §6.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, TS)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ConsumerEvent {
    Offer {
        session: String,
        provider: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_level: Option<String>,
        features: Vec<String>,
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
        status: SessionStatus,
    },
    Transcript {
        session: String,
        transcript: Transcript,
    },
    Ended {
        session: String,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    ActiveCleared,
    Disconnected {
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

impl ConsumerEvent {
    /// Returns true if `name` is one of the DDP 0.1 Consumer event names.
    pub fn is_known_event_name(name: &str) -> bool {
        matches!(
            name,
            "offer"
                | "visualization"
                | "live_transcript"
                | "status"
                | "transcript"
                | "ended"
                | "active_cleared"
                | "disconnected"
        )
    }
}
