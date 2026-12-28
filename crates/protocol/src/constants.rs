//! Normative constants, bounds, timeouts, feature IDs, and standard codes for DDP 0.1.

use std::time::Duration;

/// Protocol major version (DDP 0.1).
pub const PROTOCOL_MAJOR: u32 = 0;

/// Protocol minor version (DDP 0.1).
pub const PROTOCOL_MINOR: u32 = 1;

// Normative bounds (RFC §8.3 & §2.3)

/// Maximum NDJSON wire frame size in octets, including trailing LF (`%x0A`).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum nested JSON container depth (objects and arrays).
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum decoded PNG icon payload in octets (64 KiB).
pub const MAX_ICON_BYTES: usize = 64 * 1024;

/// Minimum standard Base64 character count for `icon_png`.
pub const MIN_ICON_BASE64_CHARS: usize = 4;

/// Maximum standard Base64 character count for `icon_png`.
pub const MAX_ICON_BASE64_CHARS: usize = 87_384;

/// Maximum PNG icon width or height in pixels (`1..=256`).
pub const MAX_ICON_DIMENSION: u32 = 256;

/// Maximum number of frequency bands in a `VisualizationFrame` (`1..=16`).
pub const MAX_VISUALIZATION_BANDS: usize = 16;

/// Maximum outbound `visualization` event rate per session in Hz.
pub const MAX_VISUALIZATION_HZ: u32 = 30;

/// Maximum UTF-8 octet length per `ContextText` field in `DictationContext`.
pub const MAX_CONTEXT_TEXT_BYTES: usize = 4096;

/// Maximum number of `ContextItem` entries in `DictationContext.items`.
pub const MAX_CONTEXT_ITEMS: usize = 32;

/// Maximum combined UTF-8 octet length across all text fields in a `DictationContext`.
pub const MAX_CONTEXT_TOTAL_BYTES: usize = 65_536;

/// Maximum number of unique entries in `DictationContext.vocabulary`.
pub const MAX_CONTEXT_VOCABULARY: usize = 128;

/// Maximum number of unique entries in a `FeatureList`.
pub const MAX_FEATURES: usize = 64;

/// Maximum number of unique entries in a `SecurityLevelList` (RFC §5.5).
pub const MAX_SECURITY_LEVELS: usize = 64;

/// Default Broker-ordered Provider security levels from least to most secure (RFC §5.5).
pub const DEFAULT_SECURITY_LEVELS: &[&str] = &[security_levels::ONLINE, security_levels::OFFLINE];

/// Maximum UTF-8 octet length of a `NonEmptyIdentifier`.
pub const MAX_IDENTIFIER_BYTES: usize = 256;

/// Maximum UTF-8 octet length of a `SessionId`.
pub const MAX_SESSION_ID_BYTES: usize = 128;

/// Maximum UTF-8 octet length of a `DiagnosticMessage`.
pub const MAX_DIAGNOSTIC_MESSAGE_BYTES: usize = 256;

/// Maximum ASCII octet length of an `OpenCode`.
pub const MAX_OPEN_CODE_BYTES: usize = 64;

/// Maximum ASCII octet length of an `ExtensionId`.
pub const MAX_EXTENSION_ID_BYTES: usize = 128;

/// Maximum UTF-8 octet length of an endpoint path in `Endpoint`.
pub const MAX_ENDPOINT_PATH_BYTES: usize = 4096;

/// Maximum exact IEEE 754 binary64 integer (`2^53 - 1`, RFC §2.3 `PositiveSafeInt` / `NonNegativeSafeInt`).
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

// Normative timeouts in milliseconds (RFC §8.3)

pub const HELLO_TIMEOUT_MS: u64 = 5_000;
pub const START_TIMEOUT_MS: u64 = 5_000;
pub const OFFER_TIMEOUT_MS: u64 = 5_000;
pub const STALL_TIMEOUT_MS: u64 = 1_000;
pub const PROVIDER_TIMEOUT_MS: u64 = 30_000;
pub const DELIVERY_TIMEOUT_MS: u64 = 10_000;
pub const END_INTENT_TIMEOUT_MS: u64 = 5_000;
pub const FOCUS_QUERY_WINDOW_MS: u64 = 2_000;

// Normative timeouts as `Duration` (RFC §8.3)

pub const HELLO_TIMEOUT: Duration = Duration::from_millis(HELLO_TIMEOUT_MS);
pub const START_TIMEOUT: Duration = Duration::from_millis(START_TIMEOUT_MS);
pub const OFFER_TIMEOUT: Duration = Duration::from_millis(OFFER_TIMEOUT_MS);
pub const STALL_TIMEOUT: Duration = Duration::from_millis(STALL_TIMEOUT_MS);
pub const PROVIDER_TIMEOUT: Duration = Duration::from_millis(PROVIDER_TIMEOUT_MS);
pub const DELIVERY_TIMEOUT: Duration = Duration::from_millis(DELIVERY_TIMEOUT_MS);
pub const END_INTENT_TIMEOUT: Duration = Duration::from_millis(END_INTENT_TIMEOUT_MS);
pub const FOCUS_QUERY_WINDOW: Duration = Duration::from_millis(FOCUS_QUERY_WINDOW_MS);

// Core optional feature identifiers (RFC §4.3)

pub const FEATURE_VISUALIZATION: &str = "visualization";
pub const FEATURE_LIVE_TRANSCRIPT: &str = "live_transcript";
pub const FEATURE_LIVE_TRANSCRIPT_EDIT: &str = "live_transcript_edit";
pub const FEATURE_END_INTENT: &str = "end_intent";
pub const FEATURE_CONTEXT: &str = "context";

/// All DDP 0.1 core optional features.
pub const CORE_FEATURES: &[&str] = &[
    FEATURE_VISUALIZATION,
    FEATURE_LIVE_TRANSCRIPT,
    FEATURE_LIVE_TRANSCRIPT_EDIT,
    FEATURE_END_INTENT,
    FEATURE_CONTEXT,
];

/// Core optional features permitted for `Processing` / `"processor"` Provider stages (RFC §4.3).
pub const PROCESSING_FEATURES: &[&str] = &[
    FEATURE_LIVE_TRANSCRIPT,
    FEATURE_LIVE_TRANSCRIPT_EDIT,
    FEATURE_CONTEXT,
];

/// Default Provider security level identifiers (RFC §5.5).
pub mod security_levels {
    pub const ONLINE: &str = "online";
    pub const OFFLINE: &str = "offline";
}

/// Standard `StartSession.reason` values (RFC §7.2).
pub mod start_reasons {
    pub const CONSUMER_START: &str = "consumer_start";
    pub const BROKER_TRIGGER: &str = "broker_trigger";
    pub const SECURITY_SWITCH: &str = "security_switch";
}

/// Standard `ApiError.code` values (RFC §8.1).
pub mod error_codes {
    pub const UNSUPPORTED_VERSION: &str = "unsupported_version";
    pub const UNSUPPORTED_OPERATION: &str = "unsupported_operation";
    pub const INVALID_ARGUMENT: &str = "invalid_argument";
    pub const NOT_AUTHORIZED: &str = "not_authorized";
    pub const NOT_FOCUSED: &str = "not_focused";
    pub const OTHER_DICTATION_ACTIVE: &str = "other_dictation_active";
    pub const QUERY_UNAVAILABLE: &str = "query_unavailable";
    pub const CLAIM_UNAVAILABLE: &str = "claim_unavailable";
    pub const UNKNOWN_SESSION: &str = "unknown_session";
    pub const INVALID_STATE: &str = "invalid_state";
    pub const UNSUPPORTED_FEATURE: &str = "unsupported_feature";
    pub const LIMIT_EXCEEDED: &str = "limit_exceeded";
    pub const PROVIDER_UNAVAILABLE: &str = "provider_unavailable";
    pub const INSUFFICIENT_SECURITY: &str = "insufficient_security";
}

/// Standard `ended.code` values (RFC §8.2).
pub mod ended_codes {
    pub const USER_CANCELLED: &str = "user_cancelled";
    pub const TRANSFERRED: &str = "transferred";
    pub const PROVIDER_DISCONNECTED: &str = "provider_disconnected";
    pub const CONSUMER_DISCONNECTED: &str = "consumer_disconnected";
    pub const OFFER_EXPIRED: &str = "offer_expired";
    pub const INSUFFICIENT_SECURITY: &str = "insufficient_security";
    pub const NO_SPEECH: &str = "no_speech";
    pub const TIMEOUT: &str = "timeout";
    pub const ERROR: &str = "error";
}

/// Standard `disconnected.code` values (RFC §8.2).
pub mod disconnected_codes {
    pub const BROKER_SHUTDOWN: &str = "broker_shutdown";
    pub const PROTOCOL_ERROR: &str = "protocol_error";
    pub const SLOW_CONSUMER: &str = "slow_consumer";
}

/// Standard `StatusState` values (RFC §5.4.3).
pub mod status_states {
    pub const OK: &str = "ok";
    pub const RETRYING: &str = "retrying";
    pub const DEGRADED: &str = "degraded";
    pub const ERROR: &str = "error";
}

/// Standard `SessionStatus.code` / `ProviderStatus.code` values (RFC §5.4.3).
pub mod status_codes {
    pub const UPLOADING: &str = "uploading";
    pub const TRANSCRIBING: &str = "transcribing";
    pub const FORMATTING: &str = "formatting";
    pub const MODEL_LOADING: &str = "model_loading";
    pub const QUEUED: &str = "queued";
    pub const OFFLINE: &str = "offline";
    pub const NETWORK_ERROR: &str = "network_error";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const SERVICE_UNAVAILABLE: &str = "service_unavailable";
    pub const AUTH_REQUIRED: &str = "auth_required";
    pub const QUOTA_EXCEEDED: &str = "quota_exceeded";
    pub const MIC_SILENT: &str = "mic_silent";
    pub const MIC_UNAVAILABLE: &str = "mic_unavailable";
    pub const TIMEOUT: &str = "timeout";
}

/// Standard `DictationContext.field_kind` values (RFC §5.4.5).
pub mod field_kinds {
    pub const PLAIN_TEXT: &str = "plain_text";
    pub const CHAT: &str = "chat";
    pub const EMAIL: &str = "email";
    pub const CODE: &str = "code";
    pub const TERMINAL: &str = "terminal";
    pub const SEARCH: &str = "search";
    pub const PROMPT: &str = "prompt";
    pub const COMMENT: &str = "comment";
}

/// Standard `ContextItem.kind` values (RFC §5.4.5).
pub mod context_item_kinds {
    pub const SURROUNDING_BEFORE: &str = "surrounding_before";
    pub const SURROUNDING_AFTER: &str = "surrounding_after";
    pub const CONVERSATION_TURN: &str = "conversation_turn";
    pub const QUOTED_EXCERPT: &str = "quoted_excerpt";
    pub const REFERENCE: &str = "reference";
}

/// Standard `EndReply.code` rejection values (RFC §6.4).
pub mod end_reject_codes {
    pub const USER_CONTINUING: &str = "user_continuing";
    pub const BUSY: &str = "busy";
    pub const POLICY: &str = "policy";
    pub const TIMEOUT: &str = "timeout";
}
